//! The block engine session the validator's `BlockEngineStage` ran, signed in
//! with the validator's identity on the endpoint it chose: packets and bundles
//! for the scheduler, the block builder fee info for the tip crank, the
//! endpoint's shredstream receiver for the validator's turbine.

use {
    crate::admin_rpc,
    agave_transaction_view::transaction_view::SanitizedTransactionView,
    jito_protos::proto::{
        auth::{
            GenerateAuthChallengeRequest, GenerateAuthTokensRequest, RefreshAccessTokenRequest,
            Role, Token, auth_service_client::AuthServiceClient,
        },
        block_engine::{
            BlockBuilderFeeInfoRequest, BlockEngineEndpoint, GetBlockEngineEndpointRequest,
            GetBlockEngineEndpointResponse, SubscribeBundlesRequest, SubscribePacketsRequest,
            block_engine_validator_client::BlockEngineValidatorClient,
        },
        packet::Packet,
    },
    log::{debug, info, warn},
    solana_keypair::{Keypair, Signer},
    solana_metrics::{datapoint_info, datapoint_warn},
    solana_perf::sigverify::verify_transaction_view_signatures,
    solana_pubkey::Pubkey,
    std::{
        collections::HashMap,
        convert::Infallible,
        net::{SocketAddr, ToSocketAddrs},
        num::Saturating,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc::Sender,
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    },
    tokio::{
        sync::watch,
        time::{interval, sleep, timeout},
    },
    tonic::{
        Code, Request, Status,
        transport::{Channel, ClientTlsConfig, Endpoint},
    },
};

/// `BlockEngineStage`'s bound on a connection or a call.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
/// `BlockEngineStage`'s wait before signing in again after an error.
const CONNECTION_BACKOFF: Duration = Duration::from_secs(5);
/// Three `CONNECTION_TIMEOUT`s: a candidate that failed later had been streaming.
const NEW_ROUND: Duration = Duration::from_secs(30);
/// Endpoint requests per RTT probe.
const PROBE_SAMPLES: usize = 3;
const TCP_KEEPALIVE: Duration = Duration::from_secs(60);
/// `BlockEngineStage`'s `METRICS_TICK`: stats are reported and tokens checked
/// this often, tokens renewed when they expire within it.
const TOKEN_CHECK: Duration = Duration::from_secs(1);
const FEE_INFO_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// `BundleStorage::MAX_PACKETS_PER_BUNDLE`.
const MAX_BUNDLE_MEMBERS: usize = 5;
/// `v1::MAX_TRANSACTION_SIZE`, the largest transaction.
const MAX_TRANSACTION_SIZE: usize = 4096;

type Error = Box<dyn std::error::Error + Send + Sync>;
/// An endpoint's shredstream receiver and best RTT.
type Candidate = (Option<SocketAddr>, u64);
type Candidates = HashMap<String, Candidate>;

/// `AuthenticationPermissionDenied`: hot spares get it on every try.
#[derive(Debug, thiserror::Error)]
#[error("permission denied. not on leader schedule. ignore if hot-spare.")]
struct Denied;

/// Only `verify` makes one: the validator checks no signature the scheduler puts in shared memory.
pub struct Verified {
    packet: Packet,
    message: std::ops::Range<usize>,
}

impl Verified {
    pub fn bytes(&self) -> &[u8] {
        &self.packet.data
    }

    fn message(&self) -> &[u8] {
        &self.packet.data[self.message.clone()]
    }
}

pub enum Received {
    Packet(Verified),
    Bundle(Vec<Verified>),
    Refused { packets: usize, reason: Refusal },
}

/// `BundleStorageError`, for `bundle_stage-loop_stats`.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    EmptyBatch,
    ContainerFull,
    /// A member failed verification, as `BundleSigverifyStage` marked it.
    PacketMarkedDiscard,
    PacketFilterError,
    BundleTooLarge,
    DuplicateTransaction,
}

/// `BlockEngineStageStats`: reported when replaced and when the session ends.
#[derive(Default)]
struct Stats {
    num_bundles: Saturating<u64>,
    num_bundle_packets: Saturating<u64>,
    num_packets: Saturating<u64>,
    num_empty_packets: Saturating<u64>,
    num_empty_bundles: Saturating<u64>,
}

impl Drop for Stats {
    fn drop(&mut self) {
        datapoint_info!(
            "block_engine_stage-stats",
            ("num_bundles", self.num_bundles.0, i64),
            ("num_empty_bundles", self.num_empty_bundles.0, i64),
            ("num_bundle_packets", self.num_bundle_packets.0, i64),
            ("num_packets", self.num_packets.0, i64),
            ("num_empty_packets", self.num_empty_packets.0, i64)
        );
    }
}

/// `trusted` skips the signatures only.
pub fn verify(packet: Packet, trusted: bool) -> Option<Verified> {
    let size = packet.meta.as_ref().map_or(0, |meta| meta.size);
    if packet.data.len() > MAX_TRANSACTION_SIZE || size > packet.data.len() as u64 {
        return None;
    }
    let view = SanitizedTransactionView::try_new_sanitized(&packet.data[..]).ok()?;
    if !trusted && !verify_transaction_view_signatures(&view) {
        return None;
    }
    let message = packet.data.subslice_range(view.message_data())?.into();
    Some(Verified { packet, message })
}

/// `BundleStorage`'s admission: one to five members, no transaction twice, and
/// no member dropped alone.
pub fn admit_bundle(packets: Vec<Packet>) -> Result<Vec<Verified>, Refusal> {
    if packets.is_empty() {
        return Err(Refusal::EmptyBatch);
    }
    if packets.len() > MAX_BUNDLE_MEMBERS {
        return Err(Refusal::BundleTooLarge);
    }
    let members: Vec<Verified> = packets
        .into_iter()
        .map(|packet| verify(packet, false))
        .collect::<Option<_>>()
        .ok_or(Refusal::PacketMarkedDiscard)?;
    let duplicate = members.iter().enumerate().any(|(at, member)| {
        members[..at]
            .iter()
            .any(|earlier| earlier.message() == member.message())
    });
    if duplicate {
        return Err(Refusal::DuplicateTransaction);
    }
    Ok(members)
}

/// The validator's block engine flags, with their meaning.
pub struct Config {
    pub url: String,
    pub disable_autoconfig: bool,
    /// Packets skip signature verification; bundles never do.
    pub trust_packets: bool,
}

pub fn spawn(
    config: Config,
    admin: PathBuf,
    fee_info: Arc<Mutex<Option<(Pubkey, u64)>>>,
    identity: watch::Receiver<Arc<Keypair>>,
    sender: Sender<Received>,
    up: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("schedBlockEng".to_owned())
        .spawn(move || {
            let context = Context {
                config: &config,
                admin: &admin,
                fee_info: &fee_info,
                sender: &sender,
                up: &up,
            };
            runtime.block_on(run(context, identity))
        })?;
    Ok(())
}

/// What every sign-in shares.
#[derive(Clone, Copy)]
struct Context<'a> {
    config: &'a Config,
    admin: &'a Path,
    fee_info: &'a Mutex<Option<(Pubkey, u64)>>,
    sender: &'a Sender<Received>,
    /// Set while a session is subscribed.
    up: &'a AtomicBool,
}

/// Signs in again at once on a new identity, also while waiting out an error.
async fn run(context: Context<'_>, mut identity: watch::Receiver<Arc<Keypair>>) {
    // The channel's placeholder is never signed in with.
    let _ = identity.changed().await;
    loop {
        let keypair = identity.borrow_and_update().clone();
        let ended = tokio::select! {
            ended = connect(context, &keypair) => ended.err(),
            _ = identity.changed() => None,
        };
        context.up.store(false, Ordering::Relaxed);
        if let Some(err) = ended {
            warn!("block engine {}: {err}", context.config.url);
            tokio::select! {
                () = sleep(CONNECTION_BACKOFF) => {}
                _ = identity.changed() => {}
            }
        }
    }
}

/// `BlockEngineStage`'s endpoint: the global one, or with autoconfig the regioned ones by RTT.
async fn connect(context: Context<'_>, keypair: &Keypair) -> Result<Infallible, Error> {
    let entrypoint = endpoint(&context.config.url)?;
    if !context.config.disable_autoconfig {
        datapoint_info!(
            "block_engine_stage-connect",
            "type" => "autoconfig",
            ("count", 1, i64),
        );
        return autoconfig(context, keypair, endpoints(&entrypoint).await?).await;
    }
    let global = endpoints(&entrypoint)
        .await?
        .global_endpoint
        .ok_or("Block engine configuration failed: no global endpoint found")?;
    let backend = endpoint(&global.block_engine_url)?;
    datapoint_info!(
        "block_engine_stage-connect",
        "type" => "direct",
        ("count", 1, i64),
    );
    let shredstream = resolve(&global.shredstream_receiver_address);
    stream(context, keypair, &backend, shredstream).await
}

/// A candidate that fails after a new round's worth of time ends the round,
/// so endpoints are probed again; one that fails sooner passes to the next.
async fn autoconfig(
    context: Context<'_>,
    keypair: &Keypair,
    endpoints: GetBlockEngineEndpointResponse,
) -> Result<Infallible, Error> {
    let probed = probe(endpoints.regioned_endpoints).await;
    let candidates = ranked(probed, endpoints.global_endpoint)?;
    let count = candidates.len();
    let mut all_denied = true;
    for (url, (shredstream, latency_us)) in candidates {
        let backend = endpoint(&url)?;
        info!(
            "Trying Block Engine url: {url}, Shredstream socket: {shredstream:?}, rtt: ({:?})",
            Duration::from_micros(latency_us)
        );
        let start = Instant::now();
        let Err(err) = stream(context, keypair, &backend, shredstream).await;
        context.up.store(false, Ordering::Relaxed);
        let new_round = start.elapsed() > NEW_ROUND;
        if err.is::<Denied>() {
            warn!("block engine {err}");
        } else {
            all_denied = false;
            if !new_round {
                datapoint_warn!(
                    "block_engine_stage-autoconfig_error",
                    "type" => "proxy_err",
                    ("url", url, String),
                    ("count", 1, i64),
                    ("err", sanitize_status_message_for_influx(&err.to_string()), String),
                );
            }
        }
        if new_round {
            return Err(err);
        }
    }
    if all_denied {
        return Err(Denied.into());
    }
    Err(format!("autoconfig failed: all {count} candidate endpoints failed to connect").into())
}

/// The probed endpoints by RTT, or the global one when none answered.
fn ranked(
    probed: Candidates,
    global: Option<BlockEngineEndpoint>,
) -> Result<Vec<(String, Candidate)>, Error> {
    let mut candidates: Vec<_> = probed.into_iter().collect();
    if candidates.is_empty() {
        let global =
            global.ok_or("Block engine configuration failed: no reachable endpoints found")?;
        let shredstream = resolve(&global.shredstream_receiver_address);
        candidates.push((global.block_engine_url, (shredstream, u64::MAX)));
    }
    candidates.sort_unstable_by_key(|(_, (_, latency_us))| *latency_us);
    Ok(candidates)
}

/// `probe_and_rank_endpoints`: every regioned endpoint probed at once.
async fn probe(endpoints: Vec<BlockEngineEndpoint>) -> Candidates {
    let regioned_count = endpoints.len();
    let probes: Vec<_> = endpoints
        .into_iter()
        .map(|endpoint| {
            tokio::spawn(async move {
                let rtt_us = rtt_us(&endpoint.block_engine_url).await;
                (endpoint, rtt_us)
            })
        })
        .collect();
    let mut candidates = Candidates::with_capacity(regioned_count);
    let (mut best_url, mut best_us) = (String::new(), u64::MAX);
    for probe in probes {
        let Ok((endpoint, rtt_us)) = probe.await else {
            continue;
        };
        let rtt_us = match rtt_us {
            Ok(Some(rtt_us)) => rtt_us,
            // Each failed sample reported its own row.
            Ok(None) => continue,
            Err(err) => {
                datapoint_warn!(
                    "block_engine_stage-autoconfig_error",
                    "type" => "probe",
                    ("url", endpoint.block_engine_url.as_str(), String),
                    ("count", 1, i64),
                    ("err", sanitize_status_message_for_influx(&err.to_string()), String),
                );
                continue;
            }
        };
        if rtt_us <= best_us {
            best_us = rtt_us;
            best_url.clone_from(&endpoint.block_engine_url);
        }
        candidates
            .entry(endpoint.block_engine_url)
            .and_modify(|candidate| candidate.1 = rtt_us.min(candidate.1))
            .or_insert_with(|| (resolve(&endpoint.shredstream_receiver_address), rtt_us));
    }
    let latency_us = (best_us != u64::MAX).then(|| i64::try_from(best_us).unwrap_or(i64::MAX));
    datapoint_info!(
        "block_engine_stage-autoconfig",
        ("regioned_count", regioned_count, i64),
        ("endpoints_count", candidates.len(), i64),
        ("best_endpoint_url", best_url.as_str(), String),
        ("best_endpoint_latency_us", latency_us, Option<i64>),
        ("count", 1, i64),
    );
    candidates
}

/// `probe_grpc_rtt_us`: the best of a few requests on one connection, so the
/// handshake is not ranked; `None` when none succeeded.
async fn rtt_us(url: &str) -> Result<Option<u64>, Error> {
    let channel = within(endpoint(url)?.connect()).await?;
    let mut client = BlockEngineValidatorClient::new(channel);
    let mut best_us = None;
    for sample in 0..PROBE_SAMPLES {
        let start = Instant::now();
        let request = GetBlockEngineEndpointRequest {};
        match timeout(
            CONNECTION_TIMEOUT,
            client.get_block_engine_endpoints(request),
        )
        .await
        {
            Ok(Ok(_)) => {
                let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                best_us = Some(best_us.map_or(elapsed_us, |best_us: u64| best_us.min(elapsed_us)));
                datapoint_info!(
                    "block_engine_stage-autoconfig_ping",
                    "method" => "grpc",
                    ("endpoint", url, String),
                    ("latency_us", elapsed_us, i64),
                    ("sample", sample, i64),
                );
            }
            Ok(Err(status)) => datapoint_warn!(
                "block_engine_stage-autoconfig_error",
                "type" => "probe_request",
                ("url", url, String),
                ("count", 1, i64),
                (
                    "err",
                    format!(
                        "GrpcError: code={}, message={}",
                        status.code(),
                        sanitize_status_message_for_influx(status.message())
                    ),
                    String
                ),
            ),
            Err(_) => datapoint_warn!(
                "block_engine_stage-autoconfig_error",
                "type" => "probe_timeout",
                ("url", url, String),
                ("count", 1, i64),
                ("err", "timeout", String),
            ),
        }
    }
    Ok(best_us)
}

/// `get_block_engine_endpoints`, which needs no sign-in.
async fn endpoints(endpoint: &Endpoint) -> Result<GetBlockEngineEndpointResponse, Error> {
    let mut client = BlockEngineValidatorClient::new(within(endpoint.connect()).await?);
    let request = GetBlockEngineEndpointRequest {};
    Ok(within(client.get_block_engine_endpoints(request))
        .await?
        .into_inner())
}

/// `resolve_shredstream_receiver_address`, IPv4 only as the validator's setter takes.
fn resolve(address: &str) -> Option<SocketAddr> {
    address
        .to_socket_addrs()
        .inspect_err(|err| {
            datapoint_warn!(
                "block_engine_stage-autoconfig_error",
                "type" => "shredstream_resolve",
                ("address", address, String),
                ("count", 1, i64),
                ("err", sanitize_status_message_for_influx(&err.to_string()), String),
            );
        })
        .ok()
        .and_then(|mut addresses| addresses.find(SocketAddr::is_ipv4))
}

fn endpoint(url: &str) -> Result<Endpoint, Error> {
    let mut endpoint = Endpoint::from_shared(url.to_owned())?.tcp_keepalive(Some(TCP_KEEPALIVE));
    if url.starts_with("https") {
        endpoint = endpoint.tls_config(ClientTlsConfig::new().with_enabled_roots())?;
    }
    Ok(endpoint)
}

async fn stream(
    context: Context<'_>,
    keypair: &Keypair,
    endpoint: &Endpoint,
    shredstream: Option<SocketAddr>,
) -> Result<Infallible, Error> {
    let Context {
        config,
        admin,
        fee_info: latest_fee_info,
        sender,
        up,
    } = context;
    let channel = within(endpoint.connect()).await?;
    let mut auth = AuthServiceClient::new(channel.clone());
    let (mut access, mut refresh) = sign_in(&mut auth, keypair).await?;
    let mut client = BlockEngineValidatorClient::new(channel);
    let mut packets =
        within(client.subscribe_packets(authorized(SubscribePacketsRequest {}, &access)?))
            .await?
            .into_inner();
    let mut bundles =
        within(client.subscribe_bundles(authorized(SubscribeBundlesRequest {}, &access)?))
            .await?
            .into_inner();
    fetch_fee_info(&mut client, &access, latest_fee_info).await?;
    info!(
        "signed in to block engine {} as {}",
        endpoint.uri(),
        keypair.pubkey()
    );
    up.store(true, Ordering::Relaxed);
    let mut stats = Stats::default();
    let mut tokens = interval(TOKEN_CHECK);
    let mut fee_info = interval(FEE_INFO_INTERVAL);
    fee_info.reset();
    loop {
        tokio::select! {
            response = packets.message() => {
                let batch = response?.ok_or("the packet stream ended")?.batch;
                let Some(batch) = batch.filter(|batch| !batch.packets.is_empty()) else {
                    stats.num_empty_packets += 1;
                    continue;
                };
                stats.num_packets += batch.packets.len() as u64;
                for packet in batch.packets {
                    match verify(packet, config.trust_packets) {
                        Some(packet) => sender.send(Received::Packet(packet))?,
                        None => debug!("dropped a block engine packet that failed verification"),
                    }
                }
            }
            response = bundles.message() => {
                for bundle in response?.ok_or("the bundle stream ended")?.bundles {
                    let Some(inner) = bundle.bundle else {
                        stats.num_empty_bundles += 1;
                        continue;
                    };
                    let packets = inner.packets.len();
                    stats.num_bundles += 1;
                    stats.num_bundle_packets += packets as u64;
                    let received = admit_bundle(inner.packets).map_or_else(
                        |reason| {
                            debug!("dropped bundle {}: {reason:?}", bundle.uuid);
                            Received::Refused { packets, reason }
                        },
                        Received::Bundle,
                    );
                    sender.send(received)?;
                }
            }
            _ = tokens.tick() => {
                stats = Stats::default();
                // Also first thing, and again each tick: a restarted validator
                // starts without it.
                let admin = admin.to_owned();
                tokio::task::spawn_blocking(move || {
                    admin_rpc::set_shredstream_receiver_address(&admin, shredstream)
                });
                let deadline = unix_now().saturating_add_unsigned(TOKEN_CHECK.as_secs());
                // As `BlockEngineStage`: new tokens under the running subscriptions.
                if expires_by(&refresh, deadline) {
                    (access, refresh) = sign_in(&mut auth, keypair).await?;
                } else if expires_by(&access, deadline) {
                    let refresh_token = refresh.value.clone();
                    let request = RefreshAccessTokenRequest { refresh_token };
                    let reply = within(auth.refresh_access_token(request)).await?;
                    access = token(reply.into_inner().access_token)?;
                }
            }
            _ = fee_info.tick() => fetch_fee_info(&mut client, &access, latest_fee_info).await?,
        }
    }
}

async fn sign_in(
    auth: &mut AuthServiceClient<Channel>,
    keypair: &Keypair,
) -> Result<(Token, Token), Error> {
    let pubkey = keypair.pubkey();
    let challenge = within(auth.generate_auth_challenge(GenerateAuthChallengeRequest {
        role: Role::Validator as i32,
        pubkey: pubkey.as_ref().to_vec(),
    }))
    .await
    .map_err(|err| match err.downcast_ref::<Status>() {
        Some(status) if status.code() == Code::PermissionDenied => Denied.into(),
        _ => err,
    })?
    .into_inner()
    .challenge;
    let challenge = format!("{pubkey}-{challenge}");
    let tokens = within(auth.generate_auth_tokens(GenerateAuthTokensRequest {
        signed_challenge: keypair.sign_message(challenge.as_bytes()).as_ref().to_vec(),
        challenge,
        client_pubkey: pubkey.as_ref().to_vec(),
    }))
    .await?
    .into_inner();
    Ok((token(tokens.access_token)?, token(tokens.refresh_token)?))
}

fn token(token: Option<Token>) -> Result<Token, Error> {
    token
        .filter(|token| !token.value.is_empty() && token.expires_at_utc.is_some())
        .ok_or_else(|| "the block engine sent an invalid token".into())
}

fn expires_by(token: &Token, deadline: i64) -> bool {
    token
        .expires_at_utc
        .as_ref()
        .is_none_or(|expiry| expiry.seconds <= deadline)
}

fn unix_now() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(now.as_secs()).unwrap_or(i64::MAX)
}

/// Checked as `BlockEngineStage` checked it, then kept for the tip crank.
async fn fetch_fee_info(
    client: &mut BlockEngineValidatorClient<Channel>,
    access: &Token,
    latest: &Mutex<Option<(Pubkey, u64)>>,
) -> Result<(), Error> {
    let fee_info = within(
        client.get_block_builder_fee_info(authorized(BlockBuilderFeeInfoRequest {}, access)?),
    )
    .await?
    .into_inner();
    if fee_info.commission > 100 {
        return Err("block builder commission must be <= 100".into());
    }
    let block_builder = fee_info
        .pubkey
        .parse::<Pubkey>()
        .ok()
        .filter(|pubkey| *pubkey != Pubkey::default())
        .ok_or_else(|| format!("invalid block builder pubkey {:?}", fee_info.pubkey))?;
    *latest.lock().unwrap() = Some((block_builder, fee_info.commission));
    Ok(())
}

fn authorized<T>(message: T, access: &Token) -> Result<Request<T>, Error> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {}", access.value).parse()?);
    Ok(request)
}

const SANITIZED_MESSAGE_LIMIT: usize = 128;

fn sanitize_status_message_for_influx(input: &str) -> String {
    input
        .chars()
        .filter(|c| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' | ' '))
        .take(SANITIZED_MESSAGE_LIMIT)
        .collect()
}

async fn within<T, E: std::error::Error + Send + Sync + 'static>(
    call: impl Future<Output = Result<T, E>>,
) -> Result<T, Error> {
    Ok(timeout(CONNECTION_TIMEOUT, call).await??)
}

#[cfg(test)]
pub(crate) mod tests {
    use {super::*, solana_keypair::Keypair};

    /// A signed legacy transaction write-locking `payer` and `writable`, with
    /// no instructions; `nonce` tells otherwise equal ones apart.
    pub(crate) fn transaction(payer: &Keypair, writable: &[Pubkey], nonce: u8) -> Vec<u8> {
        let keys = u8::try_from(writable.len().saturating_add(1)).unwrap();
        let mut message = vec![1, 0, 0, keys];
        message.extend_from_slice(payer.pubkey().as_ref());
        writable
            .iter()
            .for_each(|key| message.extend_from_slice(key.as_ref()));
        message.extend_from_slice(&[nonce; 32]);
        message.push(0);
        let mut transaction = vec![1];
        transaction.extend_from_slice(payer.sign_message(&message).as_ref());
        transaction.extend(message);
        transaction
    }

    pub(crate) fn packet(data: Vec<u8>) -> Packet {
        Packet {
            data: data.into(),
            meta: None,
        }
    }

    /// A signed v1 transaction write-locking `payer` and `writable`, with no
    /// instructions; its signature follows the message.
    pub(crate) fn v1(payer: &Keypair, writable: Pubkey) -> Vec<u8> {
        let mut transaction = vec![0x81, 1, 0, 0, 0, 0, 0, 0];
        transaction.extend_from_slice(&[0; 32]);
        transaction.extend([0, 2]);
        transaction.extend_from_slice(payer.pubkey().as_ref());
        transaction.extend_from_slice(writable.as_ref());
        let signature = payer.sign_message(&transaction);
        transaction.extend_from_slice(signature.as_ref());
        transaction
    }

    fn forged(mut data: Vec<u8>) -> Vec<u8> {
        data[1] ^= 1;
        data
    }

    #[test]
    fn no_sign_in_before_the_first_identity() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (identity, receiver) = watch::channel(Arc::new(Keypair::new()));
        let (sender, _received) = std::sync::mpsc::channel();
        let config = Config {
            url,
            disable_autoconfig: false,
            trust_packets: false,
        };
        let admin = PathBuf::new();
        spawn(
            config,
            admin,
            Arc::default(),
            receiver,
            sender,
            Arc::default(),
        )
        .unwrap();
        let connected = |tries| {
            (0..tries).any(|_| {
                std::thread::sleep(Duration::from_millis(10));
                listener.accept().is_ok()
            })
        };
        assert!(!connected(10), "signed in with the placeholder");
        identity.send_replace(Arc::new(Keypair::new()));
        assert!(connected(500));
    }

    #[test]
    fn forged_packets_are_dropped_unless_trusted_and_oversized_ones_always() {
        let data = transaction(&Keypair::new(), &[], 0);
        assert!(verify(packet(data.clone()), false).is_some());
        assert!(verify(packet(forged(data.clone())), false).is_none());
        assert!(verify(packet(forged(data.clone())), true).is_some());
        let mut oversized = packet(data);
        oversized.meta.get_or_insert_default().size = u64::MAX;
        assert!(verify(oversized, true).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn endpoint_discovery_times_out_when_the_block_engine_never_answers() {
        // The kernel completes the handshake into the backlog; nothing ever answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = endpoint(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let ended = timeout(CONNECTION_TIMEOUT.saturating_mul(3), endpoints(&endpoint))
            .await
            .expect("ends on its own");
        assert!(ended.unwrap_err().is::<tokio::time::error::Elapsed>());
    }

    #[test]
    fn an_endpoint_is_built_from_a_valid_url_only() {
        assert!(endpoint("https://localhost:443").is_ok());
        assert!(endpoint("not a valid url").is_err());
    }

    #[test]
    fn candidates_go_by_rtt_and_fall_back_to_the_global_endpoint() {
        let shredstream = |port| Some(SocketAddr::from(([127, 0, 0, 1], port)));
        let probed = HashMap::from([
            ("slow".to_owned(), (shredstream(1), 2)),
            ("fast".to_owned(), (shredstream(2), 1)),
        ]);
        let global = BlockEngineEndpoint {
            block_engine_url: "global".to_owned(),
            shredstream_receiver_address: "127.0.0.1:3".to_owned(),
        };
        let expected = [
            ("fast".to_owned(), (shredstream(2), 1)),
            ("slow".to_owned(), (shredstream(1), 2)),
        ];
        assert_eq!(ranked(probed, Some(global.clone())).unwrap(), expected);
        let fallback = [("global".to_owned(), (shredstream(3), u64::MAX))];
        assert_eq!(ranked(HashMap::new(), Some(global)).unwrap(), fallback);
        assert!(ranked(HashMap::new(), None).is_err());
    }

    #[test]
    fn bundle_admission_follows_bundle_storage() {
        let payer = Keypair::new();
        let members = |count: u8| {
            (0..count)
                .map(|nonce| packet(transaction(&payer, &[], nonce)))
                .collect()
        };
        let refusal = |packets| admit_bundle(packets).err();
        assert_eq!(refusal(Vec::new()), Some(Refusal::EmptyBatch));
        assert_eq!(refusal(members(6)), Some(Refusal::BundleTooLarge));
        let twice = transaction(&payer, &[], 0);
        let duplicate = vec![packet(twice.clone()), packet(twice)];
        assert_eq!(refusal(duplicate), Some(Refusal::DuplicateTransaction));
        assert_eq!(refusal(members(5)), None);
        for at in [0, 4] {
            let mut packets: Vec<Packet> = members(5);
            packets[at].data = forged(packets[at].data.to_vec()).into();
            let refused = refusal(packets);
            assert_eq!(refused, Some(Refusal::PacketMarkedDiscard), "member {at}");
        }
        // Duplicates are told apart by message, which a v1 transaction's signatures follow.
        let v1 = v1(&payer, Pubkey::new_unique());
        let member = &admit_bundle(vec![packet(v1.clone())]).unwrap()[0];
        assert_eq!(member.message(), &v1[..v1.len() - 64]);
        // A v1 transaction past a legacy packet's 1232 bytes: one instruction invoking the
        // second address with 1059 bytes of data.
        let mut large = vec![0x81, 1, 0, 0, 0, 0, 0, 0];
        large.extend_from_slice(&[0; 32]);
        large.extend([1, 2]);
        large.extend_from_slice(payer.pubkey().as_ref());
        large.extend_from_slice(Pubkey::new_unique().as_ref());
        large.extend([1, 0]);
        large.extend(1059u16.to_le_bytes());
        large.resize(large.len() + 1059, 0);
        large.extend_from_slice(payer.sign_message(&large).as_ref());
        assert!(large.len() > 1232);
        assert!(admit_bundle(vec![packet(large)]).is_ok());
    }

    fn expiring(value: &str, seconds: i64) -> Token {
        let mut token = Token {
            value: value.to_owned(),
            ..Token::default()
        };
        token.expires_at_utc.get_or_insert_default().seconds = seconds;
        token
    }

    #[test]
    fn expiry_is_signed_and_inclusive() {
        for (seconds, expected) in [(-1, true), (10, true), (11, false)] {
            assert_eq!(expires_by(&expiring("token", seconds), 10), expected);
        }
    }

    #[test]
    fn token_requires_value_and_expiry() {
        assert!(token(Some(expiring("token", 1))).is_ok());
        let mut no_expiry = expiring("token", 1);
        no_expiry.expires_at_utc = None;
        for invalid in [None, Some(expiring("", 1)), Some(no_expiry)] {
            assert!(token(invalid).is_err());
        }
    }
}

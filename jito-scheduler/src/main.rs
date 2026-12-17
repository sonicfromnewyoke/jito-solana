//! Agave's greedy scheduler for transactions and BundleStage's rules for
//! bundles, as one external scheduler on the validator's scheduler bindings. It
//! runs the validator's block engine session itself.

mod admin_rpc;
mod block_engine;
mod scheduler;
mod tip_crank;

use {
    agave_scheduler_handshake::{ClientHandshakeError, ClientLogon, ClientSession, client},
    block_engine::Received,
    log::{error, info, warn},
    scheduler::Scheduler,
    solana_pubkey::Pubkey,
    std::{
        collections::HashSet,
        error::Error,
        io::ErrorKind,
        path::{Path, PathBuf},
        process::ExitCode,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc::{self, Receiver},
        },
        time::{Duration, Instant},
    },
    tip_crank::{TipCranks, TipPrograms},
};

const USAGE: &str = "usage: jito-scheduler --ledger DIR --block-engine-url URL \
                     --tip-payment-program-pubkey PUBKEY --tip-distribution-program-pubkey PUBKEY \
                     --merkle-root-upload-authority PUBKEY [--commission-bps BPS] \
                     [--block-production-num-workers N] [--disable-block-engine-autoconfig] \
                     [--block-production-pacing-fill-time-millis MS|disabled] [--check-workers N] \
                     [--filter-keys PUBKEY...] [--trust-block-engine-packets]";
/// The validator opens its bindings socket once its banking stage starts.
const CONNECT_RETRY: Duration = Duration::from_millis(10);
/// A refused logon changes only with the validator's next start.
const HANDSHAKE_RETRY: Duration = Duration::from_secs(1);

struct Args {
    ledger: PathBuf,
    block_engine: block_engine::Config,
    /// Transaction workers, the validator's default; one more runs bundles.
    workers: usize,
    check_workers: usize,
    /// The validator's flag of the same name; `None` when disabled.
    fill_time_ms: Option<u64>,
    /// The validator's flag of the same name, and the tip payment program.
    filter_keys: HashSet<Pubkey>,
    tips: TipPrograms,
}

fn main() -> ExitCode {
    agave_logger::setup_with_default("info");
    // A thread that died alone would leave the scheduler running without it.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::abort();
    }));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args = parse(std::env::args().skip(1))?;
    let admin = args.ledger.join("admin.rpc");
    let validator = Arc::new(AtomicBool::new(false));
    let block_engine = Arc::new(AtomicBool::new(false));
    let fee_info = Arc::default();
    let identity = admin_rpc::follow_identity(admin.clone(), validator.clone())?;
    let mut cranks = tip_crank::follow_tip_cranks(
        admin.clone(),
        args.tips,
        Arc::clone(&fee_info),
        identity.clone(),
    )?;
    let (sender, received) = mpsc::channel();
    block_engine::spawn(
        args.block_engine,
        admin,
        fee_info,
        identity,
        sender,
        block_engine.clone(),
    )?;
    attach_while(
        &args.ledger.join("scheduler_bindings.ipc"),
        logon(args.workers, args.check_workers),
        args.fill_time_ms,
        &args.filter_keys,
        &received,
        &mut cranks,
        &validator,
        &block_engine,
    )
}

/// Attaches once the block engine is up, then stays attached: a detach stops the validator packing.
fn attach_while(
    path: &Path,
    logon: ClientLogon,
    fill_time_ms: Option<u64>,
    filter_keys: &HashSet<Pubkey>,
    received: &Receiver<Received>,
    cranks: &mut TipCranks,
    validator: &AtomicBool,
    block_engine: &AtomicBool,
) -> ! {
    loop {
        // Only an attached scheduler takes what the block engine sends.
        received.try_iter().for_each(drop);
        if !(validator.load(Ordering::Relaxed) && block_engine.load(Ordering::Relaxed)) {
            std::thread::sleep(CONNECT_RETRY);
            continue;
        }
        match client::connect(path, logon, Duration::from_secs(1)) {
            Ok(session) => {
                info!("attached to {}", path.display());
                schedule(
                    session,
                    fill_time_ms,
                    filter_keys,
                    received,
                    cranks,
                    validator,
                );
                warn!("detached from {}", path.display());
            }
            Err(ClientHandshakeError::Io(err))
                if matches!(
                    err.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                std::thread::sleep(CONNECT_RETRY);
            }
            Err(err) => {
                warn!("cannot attach to {}: {err}", path.display());
                std::thread::sleep(HANDSHAKE_RETRY);
            }
        }
    }
}

/// Runs until the validator is gone; what the scheduler holds goes with the
/// session.
fn schedule(
    session: ClientSession,
    fill_time_ms: Option<u64>,
    filter_keys: &HashSet<Pubkey>,
    received: &Receiver<Received>,
    cranks: &mut TipCranks,
    validator: &AtomicBool,
) {
    let ClientSession {
        allocator,
        mut tpu_to_pack,
        mut progress_tracker,
        workers,
        check_workers,
        ..
    } = session;
    let checks = check_workers.expect("the logon asks for check workers");
    let mut scheduler = Scheduler::new(
        allocator,
        workers,
        checks,
        fill_time_ms,
        filter_keys.clone(),
    );
    while validator.load(Ordering::Relaxed) {
        let now = Instant::now();
        while let Some(progress) = progress_tracker.try_read() {
            scheduler.on_progress(progress, now);
        }
        cranks.ask(scheduler.crank_wanted());
        cranks
            .answers
            .try_iter()
            .for_each(|(bank, crank)| scheduler.on_crank(bank, crank));
        while let Some(message) = tpu_to_pack.try_read() {
            scheduler.on_tpu(message);
        }
        received
            .try_iter()
            .for_each(|received| scheduler.on_block_engine(received));
        scheduler.send_checks();
        scheduler.poll_checks();
        scheduler.poll_workers(now);
        scheduler.maybe_dispatch(now);
        scheduler.maybe_report(now);
        if scheduler.idle() {
            std::thread::sleep(Duration::from_micros(50));
        } else {
            std::hint::spin_loop();
        }
    }
    // The crank thread retries an ask until it is withdrawn.
    cranks.ask(None);
}

fn parse(args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut args = args.peekable();
    let (mut ledger, mut block_engine_url, mut workers, mut check_workers) = (None, None, 4, 2);
    let mut fill_time_ms = Some(scheduler::FILL_TIME_MS);
    let mut filter_keys = HashSet::new();
    let (mut disable_autoconfig, mut trust_packets) = (false, false);
    let (mut tip_payment, mut tip_distribution, mut upload_authority) = (None, None, None);
    let mut commission_bps = 0;
    let count = |value: String| value.parse().ok().filter(|count| *count > 0).ok_or(USAGE);
    let pubkey = |value: String| value.parse::<Pubkey>().map_err(|_| USAGE);
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or(USAGE);
        match flag.as_str() {
            "--ledger" => ledger = Some(PathBuf::from(value()?)),
            "--block-engine-url" => block_engine_url = Some(value()?),
            "--disable-block-engine-autoconfig" => disable_autoconfig = true,
            "--trust-block-engine-packets" => trust_packets = true,
            "--block-production-num-workers" => workers = count(value()?)?,
            "--check-workers" => check_workers = count(value()?)?,
            "--tip-payment-program-pubkey" => tip_payment = Some(pubkey(value()?)?),
            "--tip-distribution-program-pubkey" => tip_distribution = Some(pubkey(value()?)?),
            "--merkle-root-upload-authority" => upload_authority = Some(pubkey(value()?)?),
            "--commission-bps" => commission_bps = value()?.parse().map_err(|_| USAGE)?,
            "--block-production-pacing-fill-time-millis" => {
                let value = value()?;
                fill_time_ms = if value.eq_ignore_ascii_case("disabled") {
                    None
                } else {
                    Some(value.parse().ok().filter(|ms| *ms > 0).ok_or(USAGE)?)
                }
            }
            "--filter-keys" => {
                filter_keys.insert(pubkey(value()?)?);
                while let Some(value) = args.next_if(|value| !value.starts_with("--")) {
                    filter_keys.insert(pubkey(value)?);
                }
            }
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    let tip_payment = tip_payment.ok_or(USAGE)?;
    // As the validator filtered: only the crank may set the tip receiver.
    filter_keys.insert(tip_payment);
    Ok(Args {
        ledger: ledger.ok_or(USAGE)?,
        block_engine: block_engine::Config {
            url: block_engine_url.ok_or(USAGE)?,
            disable_autoconfig,
            trust_packets,
        },
        workers,
        check_workers,
        fill_time_ms,
        filter_keys,
        // No program defaults: wrong ones would create the epoch's tip
        // distribution account wrongly on chain.
        tips: TipPrograms::new(
            tip_payment,
            tip_distribution.ok_or(USAGE)?,
            upload_authority.ok_or(USAGE)?,
            commission_bps,
        ),
    })
}

fn logon(workers: usize, check_workers: usize) -> ClientLogon {
    ClientLogon {
        worker_count: workers.saturating_add(1),
        check_worker_count: check_workers,
        simulate_worker_count: 0,
        allocator_size: 2 * 1024 * 1024 * 1024,
        allocator_handles: 1,
        tpu_to_pack_capacity: 64 * 1024,
        progress_tracker_capacity: 128,
        pack_to_worker_capacity: 128,
        worker_to_pack_capacity: 256,
        pack_to_check_worker_capacity: 128,
        check_worker_to_pack_capacity: 256,
        pack_to_simulate_worker_capacity: 0,
        simulate_worker_to_pack_capacity: 0,
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*, agave_scheduler_handshake::server::Server, solana_keypair::Keypair,
        tokio::sync::watch,
    };

    #[test]
    fn only_a_gone_validator_detaches() {
        let path =
            std::env::temp_dir().join(format!("jito-sched-bindings-{}.ipc", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut server = Server::new(&path).unwrap();
        let (accepted, sessions) = mpsc::channel();
        std::thread::spawn(
            move || {
                while accepted.send(server.accept().unwrap()).is_ok() {}
            },
        );
        // Shared queues under 1024 entries do not fit macOS's 16 KiB pages.
        let logon = ClientLogon {
            allocator_size: 64 * 1024 * 1024,
            progress_tracker_capacity: 1024,
            pack_to_worker_capacity: 1024,
            worker_to_pack_capacity: 1024,
            pack_to_check_worker_capacity: 1024,
            check_worker_to_pack_capacity: 1024,
            ..logon(1, 1)
        };
        let validator = Arc::new(AtomicBool::new(true));
        let block_engine = Arc::new(AtomicBool::new(true));
        let flags = (validator.clone(), block_engine.clone());
        std::thread::spawn(move || {
            let (_sender, received) = mpsc::channel();
            let tips = TipPrograms::new(
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                0,
            );
            let identity = watch::channel(Arc::new(Keypair::new())).1;
            let mut cranks =
                tip_crank::follow_tip_cranks(PathBuf::new(), tips, Arc::default(), identity)
                    .unwrap();
            attach_while(
                &path,
                logon,
                None,
                &HashSet::new(),
                &received,
                &mut cranks,
                &flags.0,
                &flags.1,
            )
        });
        let flip = |flag: &AtomicBool, up| {
            flag.store(up, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(50));
        };
        let wait = Duration::from_secs(5);
        let _first = sessions.recv_timeout(wait).unwrap();
        flip(&block_engine, false);
        flip(&block_engine, true);
        assert!(sessions.try_recv().is_err(), "a block engine drop detached");
        flip(&validator, false);
        flip(&block_engine, false);
        flip(&validator, true);
        assert!(
            sessions.try_recv().is_err(),
            "attached without the block engine"
        );
        block_engine.store(true, Ordering::Relaxed);
        let _second = sessions.recv_timeout(wait).unwrap();
        validator.store(false, Ordering::Relaxed);
    }

    #[test]
    fn filter_keys_take_several_values_and_the_tip_payment_program() {
        let keys: Vec<String> = (0..3).map(|_| Pubkey::new_unique().to_string()).collect();
        let args = [
            "--ledger",
            "ledger",
            "--block-engine-url",
            "url",
            "--filter-keys",
            &keys[0],
            &keys[1],
            "--trust-block-engine-packets",
            "--tip-payment-program-pubkey",
            &keys[2],
            "--tip-distribution-program-pubkey",
            &keys[2],
            "--merkle-root-upload-authority",
            &keys[2],
            "--commission-bps",
            "0",
        ];
        let args = parse(args.into_iter().map(String::from)).unwrap();
        let expected: HashSet<Pubkey> = keys.iter().map(|key| key.parse().unwrap()).collect();
        assert_eq!(args.filter_keys, expected);
        assert!(args.block_engine.trust_packets && !args.block_engine.disable_autoconfig);
    }

    #[test]
    fn the_tip_programs_are_required_and_the_commission_defaults_to_zero() {
        let key = Pubkey::new_unique();
        let pubkey = key.to_string();
        let programs = [
            ("--tip-payment-program-pubkey", pubkey.as_str()),
            ("--tip-distribution-program-pubkey", &pubkey),
            ("--merkle-root-upload-authority", &pubkey),
        ];
        let parse_with = |tip_flags: &[(&str, &str)]| {
            let required = [("--ledger", "ledger"), ("--block-engine-url", "url")];
            let args = required.iter().chain(tip_flags);
            parse(args.flat_map(|(flag, value)| [flag.to_string(), value.to_string()]))
        };
        let tips = |tip_flags: &[(&str, &str)]| parse_with(tip_flags).map(|args| args.tips);
        assert_eq!(tips(&programs), Ok(TipPrograms::new(key, key, key, 0)));
        assert_eq!(
            tips(&[&programs[..], &[("--commission-bps", "800")]].concat()),
            Ok(TipPrograms::new(key, key, key, 800))
        );
        assert!(
            parse_with(&[&programs[..], &[("--commission-bps", "65536")]].concat()).is_err(),
            "basis points are a u16"
        );
        for (flag, _) in programs {
            let without: Vec<_> = programs.into_iter().filter(|tip| tip.0 != flag).collect();
            assert!(parse_with(&without).is_err(), "{flag}");
        }
    }
}

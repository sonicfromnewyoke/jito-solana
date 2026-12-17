//! The validator's admin RPC: JSON-RPC over the `admin.rpc` Unix socket in the
//! ledger directory, one connection per call.

use {
    log::{error, info, warn},
    serde_json::{Value, json},
    solana_account::Account,
    solana_keypair::{Keypair, Signer},
    solana_pubkey::Pubkey,
    std::{
        io::{self, BufReader, Write},
        net::SocketAddr,
        os::unix::net::UnixStream,
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    },
    tokio::sync::watch,
};

const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
/// The validator's answer to every call until its start-up completes.
const STARTING: &str = "Retry once validator start up is complete";
/// The validator answers at once; this only bounds a hung one.
const CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// The validator can lead a slot right after it starts.
const STARTUP_RETRY: Duration = Duration::from_millis(10);
/// An `agave-validator set-identity` is followed within it.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("admin RPC i/o failed")]
    Io(#[from] io::Error),
    #[error("admin RPC sent no valid answer")]
    Json(#[from] serde_json::Error),
    #[error("the admin RPC connection closed")]
    Closed,
    #[error("{method} failed with code {code}: {message}")]
    Rpc {
        method: &'static str,
        code: i64,
        message: String,
    },
    #[error("getIdentity returned invalid keypair bytes")]
    Keypair,
    #[error("account {0} is missing")]
    AccountMissing(Pubkey),
    #[error("the rent sysvar does not parse")]
    Rent(#[source] wincode::ReadError),
    #[error("invalid tip payment config")]
    TipPaymentConfig,
    #[error("tip crank serialization failed")]
    Serialization(#[from] wincode::WriteError),
}

fn call(path: &Path, method: &'static str, params: Value) -> Result<Value, Error> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(CALL_TIMEOUT))?;
    stream.set_write_timeout(Some(CALL_TIMEOUT))?;
    let request = json!({"jsonrpc": "2.0", "id": 0, "method": method, "params": params});
    stream.write_all(format!("{request}\n").as_bytes())?;
    let mut answer: Value = serde_json::Deserializer::from_reader(BufReader::new(stream))
        .into_iter()
        .next()
        .ok_or(Error::Closed)??;
    if let Some(error) = answer.get("error") {
        return Err(Error::Rpc {
            method,
            code: error["code"].as_i64().unwrap_or_default(),
            message: error["message"].as_str().unwrap_or_default().to_owned(),
        });
    }
    Ok(answer["result"].take())
}

fn identity(path: &Path) -> Result<Keypair, Error> {
    let bytes: Vec<u8> = serde_json::from_value(call(path, "getIdentity", json!([]))?)?;
    Keypair::try_from(bytes.as_slice()).map_err(|_| Error::Keypair)
}

/// Where turbine sends shredstream its shreds; a validator that is gone gets
/// it again from the next call.
pub fn set_shredstream_receiver_address(path: &Path, address: Option<SocketAddr>) {
    let address = address.map(|address| address.to_string());
    match call(path, "setShredstreamReceiverAddress", json!([address])) {
        Err(err) if !gone(&err) => warn!("cannot set the shredstream receiver address: {err}"),
        _ => {}
    }
}

pub fn vote_account(path: &Path) -> Result<Pubkey, Error> {
    let status = call(path, "validatorAdmissionTicketStatus", json!([]))?;
    Ok(serde_json::from_value(status["vote_account"].clone())?)
}

pub fn account(path: &Path, pubkey: &Pubkey, slot: u64) -> Result<Option<Account>, Error> {
    let params = serde_json::to_value((pubkey, slot))?;
    Ok(serde_json::from_value(call(path, "getAccount", params)?)?)
}

/// Publishes the validator's identity into a channel that starts with a
/// placeholder nothing signs in with, and whether the validator answers.
pub fn follow_identity(
    path: PathBuf,
    answers: Arc<AtomicBool>,
) -> io::Result<watch::Receiver<Arc<Keypair>>> {
    let (sender, receiver) = watch::channel(Arc::new(Keypair::new()));
    std::thread::Builder::new()
        .name("schedIdentity".to_owned())
        .spawn(move || {
            // Outside the log macro, which skips its arguments when logging is off.
            let err = follow(&path, &sender, &answers);
            error!("{err}");
            std::process::exit(1);
        })?;
    Ok(receiver)
}

/// Returns only for a validator without `getIdentity`, which would never answer.
fn follow(path: &Path, sender: &watch::Sender<Arc<Keypair>>, answers: &AtomicBool) -> Error {
    info!("following the validator's identity at {}", path.display());
    let mut started = false;
    loop {
        match identity(path) {
            Ok(keypair) => {
                started = true;
                if keypair.pubkey() != sender.borrow().pubkey() {
                    info!("the validator's identity is {}", keypair.pubkey());
                    // As the validator's own set-identity does.
                    solana_metrics::set_host_id(keypair.pubkey().to_string());
                    sender.send_replace(Arc::new(keypair));
                }
                if !answers.swap(true, Ordering::Relaxed) {
                    info!("the validator answers");
                }
            }
            Err(
                err @ Error::Rpc {
                    code: METHOD_NOT_FOUND,
                    ..
                },
            ) => return err,
            Err(err) if gone(&err) => {
                if answers.swap(false, Ordering::Relaxed) {
                    warn!("the validator is gone: {err}");
                }
            }
            Err(err) => warn!("cannot read the validator's identity: {err}"),
        }
        std::thread::sleep(if started {
            POLL_INTERVAL
        } else {
            STARTUP_RETRY
        });
    }
}

/// Nothing listens on the socket, or the validator restarted and is starting:
/// either way its session is gone.
fn gone(err: &Error) -> bool {
    match err {
        Error::Io(err) => matches!(
            err.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
        ),
        Error::Rpc { code, message, .. } => *code == INVALID_PARAMS && message == STARTING,
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use {
        super::*,
        std::{os::unix::net::UnixListener, sync::mpsc},
    };

    /// An admin RPC answering its `n`th call, `request`, with
    /// `answer(n, request)`, or closing it unanswered on `Value::Null`;
    /// returns the requests it got.
    pub(crate) fn serve(
        test: &str,
        answer: impl Fn(usize, &Value) -> Value + Send + 'static,
    ) -> (PathBuf, mpsc::Receiver<Value>) {
        let path =
            std::env::temp_dir().join(format!("jito-sched-{test}-{}.rpc", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let (sender, requests) = mpsc::channel();
        std::thread::spawn(move || {
            for (n, stream) in listener.incoming().enumerate() {
                let mut stream = stream.unwrap();
                let request: Value = serde_json::Deserializer::from_reader(BufReader::new(
                    stream.try_clone().unwrap(),
                ))
                .into_iter()
                .next()
                .unwrap()
                .unwrap();
                let mut reply = answer(n, &request);
                let closed = reply.is_null();
                reply["jsonrpc"] = "2.0".into();
                reply["id"] = request["id"].clone();
                sender.send(request).unwrap();
                if !closed {
                    stream.write_all(format!("{reply}\n").as_bytes()).unwrap();
                }
            }
        });
        (path, requests)
    }

    #[test]
    fn identity_survives_a_refused_socket_and_a_restart() {
        let path =
            std::env::temp_dir().join(format!("jito-sched-refused-{}.rpc", std::process::id()));
        let _ = std::fs::remove_file(&path);
        // The socket file outlives its listener: connections are refused.
        drop(UnixListener::bind(&path).unwrap());
        let answers = Arc::new(AtomicBool::new(false));
        let identity = follow_identity(path, answers.clone()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let keypair = Keypair::new();
        let bytes = keypair.to_bytes().to_vec();
        // Answers once, then as a restarted validator that is starting.
        let (path, _requests) = serve("refused", move |n, _| {
            if n == 0 {
                json!({"result": bytes})
            } else {
                json!({"error": {"code": INVALID_PARAMS, "message": STARTING}})
            }
        });
        let eventually = |done: &dyn Fn() -> bool| {
            (0..300).any(|_| {
                std::thread::sleep(STARTUP_RETRY);
                done()
            })
        };
        assert!(eventually(&|| {
            answers.load(Ordering::Relaxed) && identity.borrow().pubkey() == keypair.pubkey()
        }));
        assert!(
            eventually(&|| !answers.load(Ordering::Relaxed)),
            "restart unseen"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_validator_without_get_identity_fails_at_once() {
        let (path, requests) = serve(
            "no-identity",
            |_, _| json!({"error": {"code": METHOD_NOT_FOUND, "message": "no"}}),
        );
        let (sender, _receiver) = watch::channel(Arc::new(Keypair::new()));
        let err = follow(&path, &sender, &AtomicBool::new(false));
        assert!(
            matches!(
                err,
                Error::Rpc {
                    code: METHOD_NOT_FOUND,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(requests.try_iter().count(), 1);
        std::fs::remove_file(path).unwrap();
    }
}

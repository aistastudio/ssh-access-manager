//! Windows host-key discovery. Stay in the SSH handshake, without launching a
//! console, loading ssh_config, naming a user or attempting authentication.
use russh::{
    client,
    keys::{Algorithm, PublicKey, PublicKeyOrCertificate},
    AlgorithmKind, Error,
};
use ssh_access_core::keys::fingerprint::fingerprint_of_blob;
use ssh_access_core::{CoreError, ErrorCode, Result};
use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{timeout_at, Instant},
};

type HostKey = (String, Vec<u8>);

pub(crate) struct Scan {
    pub keys: Vec<HostKey>,
    pub complete: bool,
}

const SCAN_TIMEOUT: Duration = Duration::from_secs(10);
const OPTIONAL_TIMEOUT: Duration = Duration::from_secs(2);

struct Observe(Arc<OnceLock<HostKey>>);

impl client::Handler for Observe {
    type Error = Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = presented {
            if let Ok(bytes) = key.to_bytes() {
                let _ = self.0.set((key.algorithm().as_str().to_owned(), bytes));
            }
        }
        // Never accept the key here. The caller checks known_hosts, revocation
        // and the independent fingerprint again before committing the profile.
        Ok(false)
    }
}

fn handshake_error() -> CoreError {
    CoreError::io("Сервер не передал ключ SSH. Проверьте порт и настройки SSH на сервере.")
}

fn timeout_error() -> CoreError {
    CoreError::retryable(
        ErrorCode::Io,
        "Сервер не ответил вовремя. Проверьте адрес, порт и подключение к сети.",
    )
}

fn network_error(error: std::io::Error) -> CoreError {
    match error.kind() {
        ErrorKind::ConnectionRefused => CoreError::io(
            "Сервер отклонил соединение. Проверьте номер порта и состояние службы SSH.",
        ),
        ErrorKind::TimedOut => timeout_error(),
        _ => CoreError::io(
            "Не удалось подключиться к серверу. Проверьте адрес, порт и доступ к сети.",
        ),
    }
}

async fn connect(host: &str, port: u16) -> Result<TcpStream> {
    let addresses: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map(|a| a.collect())
        .unwrap_or_default();
    if addresses.is_empty() {
        return Err(CoreError::io(
            "Не удалось определить адрес сервера. Проверьте имя и DNS.",
        ));
    }
    TcpStream::connect(addresses.as_slice())
        .await
        .map_err(network_error)
}

fn key_type(algorithm: &Algorithm) -> &str {
    match algorithm {
        Algorithm::Rsa { .. } => "ssh-rsa",
        _ => algorithm.as_str(),
    }
}

// Revocation is by fingerprint of the actual blob, including when the type
// label in known_hosts is different from the one inside the blob.
pub(crate) fn revoked_key_type(blob: &[u8]) -> Option<String> {
    PublicKey::from_bytes(blob)
        .ok()
        .map(|key| key_type(&key.algorithm()).to_owned())
}

enum Exchange {
    Key(HostKey),
    UnsupportedKey,
}

async fn exchange(
    socket: Option<TcpStream>,
    address: SocketAddr,
    algorithms: Vec<Algorithm>,
) -> Result<Exchange> {
    let stream = match socket {
        Some(s) => s,
        None => TcpStream::connect(address).await.map_err(network_error)?,
    };
    let mut config = client::Config::default();
    config.preferred.key = algorithms.into();
    let observed = Arc::new(OnceLock::new());
    match client::connect_stream(Arc::new(config), stream, Observe(observed.clone())).await {
        Err(Error::UnknownKey) => observed
            .get()
            .cloned()
            .map(Exchange::Key)
            .ok_or_else(handshake_error),
        Err(Error::NoCommonAlgo {
            kind: AlgorithmKind::Key,
            ..
        }) => Ok(Exchange::UnsupportedKey),
        Err(Error::NoCommonAlgo { .. }) => Err(algorithms_error()),
        _ => Err(handshake_error()),
    }
}

fn algorithms_error() -> CoreError {
    CoreError::new(
        ErrorCode::Unsupported,
        "Нет совместимых алгоритмов SSH. Уточните настройки сервера у администратора.",
    )
}

async fn collect(
    host: &str,
    port: u16,
    required_types: &[String],
    fingerprint: Option<&str>,
) -> Result<Scan> {
    let deadline = Instant::now() + SCAN_TIMEOUT;
    let first = timeout_at(deadline, connect(host, port))
        .await
        .map_err(|_| timeout_error())??;
    let address = first.peer_addr().map_err(network_error)?;
    let mut socket = Some(first);
    let mut algorithms = client::Config::default().preferred.key.into_owned();
    algorithms.retain(|a| {
        matches!(
            a,
            Algorithm::Ed25519 | Algorithm::Ecdsa { .. } | Algorithm::Rsa { hash: Some(_) }
        )
    });
    let mut scan = Scan {
        keys: Vec::new(),
        complete: true,
    };
    // Exchanges stay on one resolved endpoint. After the first key, check
    // remaining known_hosts types before trying unrelated algorithms.
    while !algorithms.is_empty() {
        let required: Vec<_> = algorithms
            .iter()
            .filter(|a| required_types.iter().any(|kind| kind == key_type(a)))
            .cloned()
            .collect();
        let have_key = !scan.keys.is_empty();
        if have_key
            && required.is_empty()
            && fingerprint.is_some_and(|fp| {
                scan.keys
                    .iter()
                    .any(|(_, blob)| fingerprint_of_blob(blob) == fp)
            })
        {
            return Ok(scan);
        }
        let optional = have_key && required.is_empty() && fingerprint.is_none();
        let offered = if !have_key || required.is_empty() {
            &algorithms
        } else {
            &required
        };
        let exchange_deadline = if optional {
            deadline.min(Instant::now() + OPTIONAL_TIMEOUT)
        } else {
            deadline
        };
        let result = timeout_at(
            exchange_deadline,
            exchange(socket.take(), address, offered.clone()),
        )
        .await
        .map_err(|_| timeout_error())
        .and_then(|result| result);
        match result {
            Ok(Exchange::Key((name, bytes))) => {
                if !offered.iter().any(|algorithm| key_type(algorithm) == name) {
                    return Err(handshake_error());
                }
                algorithms.retain(|a| key_type(a) != name);
                scan.keys.push((name, bytes));
            }
            Ok(Exchange::UnsupportedKey) if !have_key => return Err(algorithms_error()),
            Ok(Exchange::UnsupportedKey) => {
                let unsupported = offered.clone();
                algorithms.retain(|a| !unsupported.contains(a));
            }
            Err(_) if optional => {
                scan.complete = false;
                break;
            }
            Err(error) => return Err(error),
        }
    }
    if scan.keys.is_empty() {
        return Err(handshake_error());
    }
    Ok(scan)
}

pub(crate) fn scan_host_keys(
    host: &str,
    port: u16,
    required_types: &[String],
    fingerprint: Option<&str>,
) -> Result<Scan> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| handshake_error())?;
    let result = runtime.block_on(collect(host, port, required_types, fingerprint));
    // DNS may still be in the OS resolver when the deadline expires.
    runtime.shutdown_background();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::{SecureRandom, SystemRandom};
    use russh::{
        keys::{
            ssh_key::{private::Ed25519Keypair, rand_core, EcdsaCurve},
            PrivateKey,
        },
        server,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::{task::JoinHandle, time::timeout};

    struct Fixture(Arc<AtomicBool>);
    impl server::Handler for Fixture {
        type Error = Error;
        async fn auth_none(&mut self, _: &str) -> std::result::Result<server::Auth, Error> {
            self.0.store(true, Ordering::SeqCst);
            Ok(server::Auth::reject())
        }
    }

    async fn fixture(
        keys: Vec<PrivateKey>,
        exchanges: Vec<bool>,
    ) -> (u16, JoinHandle<()>, Arc<AtomicBool>) {
        let mut config = server::Config::default();
        config.keys = keys;
        let server = Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth = Arc::new(AtomicBool::new(false));
        let flag = auth.clone();
        let serving = tokio::spawn(async move {
            for respond in exchanges {
                let (stream, _) = listener.accept().await.unwrap();
                if !respond {
                    continue;
                }
                if let Ok(session) =
                    server::run_stream(server.clone(), stream, Fixture(flag.clone())).await
                {
                    let _ = session.await;
                }
            }
        });
        (port, serving, auth)
    }

    fn ed25519() -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))
    }

    fn ecdsa(curve: EcdsaCurve) -> PrivateKey {
        struct FixtureRng(SystemRandom);
        impl rand_core::TryRng for FixtureRng {
            type Error = std::convert::Infallible;

            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                let mut bytes = [0; 4];
                self.try_fill_bytes(&mut bytes)?;
                Ok(u32::from_ne_bytes(bytes))
            }

            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                let mut bytes = [0; 8];
                self.try_fill_bytes(&mut bytes)?;
                Ok(u64::from_ne_bytes(bytes))
            }

            fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> std::result::Result<(), Self::Error> {
                self.0.fill(bytes).unwrap();
                Ok(())
            }
        }
        impl rand_core::TryCryptoRng for FixtureRng {}
        PrivateKey::random(
            &mut FixtureRng(SystemRandom::new()),
            Algorithm::Ecdsa { curve },
        )
        .unwrap()
    }

    async fn no_authentication(serving: JoinHandle<()>, auth: Arc<AtomicBool>) {
        timeout(Duration::from_secs(3), serving)
            .await
            .unwrap()
            .unwrap();
        assert!(!auth.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn collects_wire_key_before_user_authentication() {
        let key = ed25519();
        let expected = key.public_key().to_bytes().unwrap();
        let (port, serving, auth) = fixture(vec![key], vec![true, true]).await;
        let found =
            tokio::task::spawn_blocking(move || scan_host_keys("127.0.0.1", port, &[], None))
                .await
                .unwrap()
                .unwrap();
        assert!(found.complete);
        assert_eq!(found.keys, vec![("ssh-ed25519".to_owned(), expected)]);
        no_authentication(serving, auth).await;
        assert!(collect("127.0.0.1", port, &[], None)
            .await
            .err()
            .unwrap()
            .message
            .contains("отклонил"));
    }

    #[tokio::test]
    async fn retains_first_key_after_optional_disconnect_and_confirms_it_in_one_exchange() {
        let key = ed25519();
        let expected = key.public_key().to_bytes().unwrap();
        let (port, serving, auth) = fixture(vec![key], vec![true, false, true]).await;
        let first = collect("127.0.0.1", port, &[], None).await.unwrap();
        assert!(!first.complete);
        assert_eq!(first.keys, [("ssh-ed25519".into(), expected.clone())]);

        let fp = fingerprint_of_blob(&expected);
        let confirmed = collect("127.0.0.1", port, &["ssh-ed25519".into()], Some(&fp))
            .await
            .unwrap();
        assert_eq!(confirmed.keys, first.keys);
        no_authentication(serving, auth).await;
    }

    #[tokio::test]
    async fn a_failed_exchange_for_a_required_type_cannot_confirm_the_first_key() {
        let key = ed25519();
        let fp = fingerprint_of_blob(&key.public_key().to_bytes().unwrap());
        let (port, serving, auth) = fixture(vec![key], vec![true, false]).await;
        let error = collect("127.0.0.1", port, &["ssh-rsa".into()], Some(&fp))
            .await
            .err()
            .expect("required host key exchange must fail");
        assert_eq!(error.code, ErrorCode::Io);
        no_authentication(serving, auth).await;
    }

    #[tokio::test]
    async fn multiple_ecdsa_types_are_distinct_and_can_be_required_for_confirmation() {
        let key = ed25519();
        let fp = fingerprint_of_blob(&key.public_key().to_bytes().unwrap());
        let p256 = ecdsa(EcdsaCurve::NistP256);
        let p384 = ecdsa(EcdsaCurve::NistP384);
        let (port, serving, auth) = fixture(vec![key, p256, p384], vec![true; 3]).await;
        let found = collect(
            "127.0.0.1",
            port,
            &["ecdsa-sha2-nistp256".into(), "ecdsa-sha2-nistp384".into()],
            Some(&fp),
        )
        .await
        .unwrap();
        let kinds: Vec<_> = found.keys.iter().map(|(kind, _)| kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"]
        );
        assert_eq!(
            revoked_key_type(&found.keys[2].1).as_deref(),
            Some(kinds[2])
        );
        no_authentication(serving, auth).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_profile_can_save_after_partial_observation_and_blocks_revoked_alternate() {
        use crate::connect::{confirm_pin, host_trust, observe};
        use ssh_access_core::{
            connect::{ConnectDraft, LoginMethod, Target},
            hostkey::TrustStatus,
        };

        let ed25519 = ed25519();
        let ed25519_fp = fingerprint_of_blob(&ed25519.public_key().to_bytes().unwrap());
        let revoked = ecdsa(EcdsaCurve::NistP384);
        let revoked_key = revoked.public_key().to_openssh().unwrap();
        let (port, serving, auth) = fixture(
            vec![ed25519, revoked],
            vec![true, false, true, true, true, true],
        )
        .await;
        tokio::task::spawn_blocking(move || {
            let guard = crate::test_support::ENV_LOCK.blocking_lock();
            let dir = tempfile::tempdir().unwrap();
            let _env =
                crate::test_support::IsolatedEnv::new(guard, dir.path(), dir.path().join("data"));
            let host = "127.0.0.1";
            let observation = observe(host, port).unwrap();
            assert!(!observation.scan_complete);
            assert!(!observation.changed);
            assert_eq!(observation.fingerprint.as_ref(), Some(&ed25519_fp));

            let line = confirm_pin(host, port, &ed25519_fp).unwrap();
            let registry = crate::plans::Registry::default();
            let preview = crate::changes::prepare(
                Some(ConnectDraft {
                    name: "Loopback".into(),
                    target: Target {
                        host: host.into(),
                        port,
                        user: Some("fixture".into()),
                    },
                    method: LoginMethod::Password,
                }),
                None,
                Some((ed25519_fp.clone(), line)),
                &registry,
            )
            .unwrap();
            let saved = crate::changes::commit(registry.take(&preview.plan_id).unwrap()).unwrap();
            assert_eq!(host_trust(saved).status, TrustStatus::Verified);

            let paths = crate::commands::app_paths();
            std::fs::create_dir_all(paths.ssh_dir).unwrap();
            let (_, blob) = revoked_key.split_once(' ').unwrap();
            // Deliberately use a different label. Revocation applies to the blob.
            std::fs::write(
                paths.known_hosts,
                format!("@revoked [{host}]:{port} ssh-rsa {blob}\n"),
            )
            .unwrap();
            assert_eq!(
                confirm_pin(host, port, &ed25519_fp).unwrap_err().code,
                ErrorCode::HostKeyChanged
            );
        })
        .await
        .unwrap();
        no_authentication(serving, auth).await;
    }
}

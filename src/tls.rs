//! Optional HTTPS listener. The certificate and key are read from files that an
//! external ACME client renews; `reload` swaps them for new handshakes without
//! interrupting established connections.

use anyhow::{Context, Result};
use rustls::{
    ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const MAX_PEM_BYTES: u64 = 1024 * 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in progress at once; further connections wait in the backlog.
pub const MAX_HANDSHAKES: usize = 1024;

pub fn ensure_crypto_provider() {
    let _ = aws_lc_rs::default_provider().install_default();
}

fn provider() -> CryptoProvider {
    aws_lc_rs::default_provider()
}

fn read_pem(path: &Path, kind: &str) -> Result<Vec<u8>> {
    // Errors name the file role only; PEM contents never reach logs or stderr.
    // Check before opening: opening a FIFO would block the reload.
    let metadata =
        std::fs::metadata(path).with_context(|| format!("cannot open TLS {kind} file"))?;
    anyhow::ensure!(metadata.is_file(), "TLS {kind} must be a regular file");
    let file = std::fs::File::open(path).with_context(|| format!("cannot open TLS {kind} file"))?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "TLS {kind} must be a regular file"
    );
    let mut contents = Vec::new();
    file.take(MAX_PEM_BYTES + 1).read_to_end(&mut contents)?;
    anyhow::ensure!(
        contents.len() as u64 <= MAX_PEM_BYTES,
        "TLS {kind} file exceeds 1 MiB"
    );
    Ok(contents)
}

/// Load a PEM certificate chain and its private key, requiring that they match.
pub fn load_key(certificate: &Path, private_key: &Path) -> Result<Arc<CertifiedKey>> {
    let chain = read_pem(certificate, "certificate")?;
    let certs = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("invalid TLS certificate PEM"))?;
    anyhow::ensure!(!certs.is_empty(), "TLS certificate file has no certificate");
    // A corrupt intermediate would otherwise be served and fail client checks.
    for cert in &certs {
        ParsedCertificate::try_from(cert)
            .map_err(|_| anyhow::anyhow!("invalid certificate in the TLS certificate chain"))?;
    }
    let key = PrivateKeyDer::from_pem_slice(&read_pem(private_key, "private key")?)
        .map_err(|_| anyhow::anyhow!("invalid TLS private key PEM"))?;
    let signing_key = provider()
        .key_provider
        .load_private_key(key)
        .map_err(|_| anyhow::anyhow!("unsupported TLS private key"))?;
    let certified = CertifiedKey::new(certs, signing_key);
    // Unlike CertifiedKey::from_der, never accept an undeterminable match.
    certified
        .keys_match()
        .map_err(|_| anyhow::anyhow!("TLS private key does not match the certificate"))?;
    Ok(Arc::new(certified))
}

/// The one certificate served for every SNI name, replaceable at runtime.
#[derive(Debug)]
pub struct Certificates(RwLock<Arc<CertifiedKey>>);

impl Certificates {
    pub fn new(key: Arc<CertifiedKey>) -> Self {
        Self(RwLock::new(key))
    }

    pub fn replace(&self, key: Arc<CertifiedKey>) {
        *self.0.write().expect("certificate lock poisoned") = key;
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().expect("certificate lock poisoned").clone())
    }
}

pub fn server_config(certificates: Arc<Certificates>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    // The HTTP server speaks HTTP/1.1 only (including Emby WebSocket upgrades).
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// A TCP listener that completes TLS handshakes concurrently, so one slow or
/// silent client cannot delay other connections. Each handshake, including its
/// handoff to the server, is bounded by the timeout, and at most
/// `max_handshakes` run at once. Failed handshakes are dropped without logging.
pub struct TlsListener {
    local: SocketAddr,
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    accept: tokio::task::JoinHandle<()>,
}

impl TlsListener {
    pub fn new(
        listener: TcpListener,
        config: Arc<ServerConfig>,
        timeout: Duration,
        max_handshakes: usize,
    ) -> Result<Self> {
        let local = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (sender, ready) = mpsc::channel(64);
        let handshakes = Arc::new(Semaphore::new(max_handshakes));
        let accept = tokio::spawn(async move {
            loop {
                let permit = handshakes
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("handshake semaphore is never closed");
                let (tcp, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) if connection_error(&error) => continue,
                    Err(_) => {
                        // Like axum: back off on resource exhaustion (EMFILE).
                        tracing::error!("TLS listener accept failed");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let sender = sender.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(timeout, async {
                        if let Ok(stream) = acceptor.accept(tcp).await {
                            let _ = sender.send((stream, peer)).await;
                        }
                    })
                    .await;
                });
            }
        });
        Ok(Self {
            local,
            ready,
            accept,
        })
    }
}

fn connection_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // The accept task owns a sender for as long as this listener exists.
        self.ready.recv().await.expect("TLS accept loop stopped")
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use axum::serve::Listener;
    use std::path::PathBuf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub struct Pair {
        pub dir: PathBuf,
        pub certificate: PathBuf,
        pub private_key: PathBuf,
        pub ca_pem: String,
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Write a fresh self-signed certificate for `names` into a new directory.
    pub fn pair(names: &[&str]) -> Pair {
        let dir = std::env::temp_dir().join(format!("emby-proxy-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let generated = rcgen::generate_simple_self_signed(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let certificate = dir.join("fullchain.pem");
        let private_key = dir.join("privkey.pem");
        let ca_pem = generated.cert.pem();
        std::fs::write(&certificate, &ca_pem).unwrap();
        std::fs::write(&private_key, generated.signing_key.serialize_pem()).unwrap();
        Pair {
            dir,
            certificate,
            private_key,
            ca_pem,
        }
    }

    pub fn https_client(pair: &Pair, name: &str, addr: SocketAddr) -> reqwest::Client {
        ensure_crypto_provider();
        reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(pair.ca_pem.as_bytes()).unwrap())
            .resolve(name, addr)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap()
    }

    #[test]
    fn load_key_accepts_matching_pairs_and_rejects_everything_else() {
        let good = pair(&["proxy.example.com"]);
        load_key(&good.certificate, &good.private_key).unwrap();
        let other = pair(&["proxy.example.com"]);
        let message = |cert: &Path, key: &Path| format!("{:#}", load_key(cert, key).unwrap_err());

        assert!(message(&good.certificate, &other.private_key).contains("does not match"));
        assert!(
            message(&good.dir.join("absent"), &good.private_key)
                .contains("cannot open TLS certificate")
        );
        assert!(
            message(&good.certificate, &good.dir.join("absent"))
                .contains("cannot open TLS private key")
        );
        assert!(message(&good.dir, &good.private_key).contains("must be a regular file"));

        let invalid = good.dir.join("invalid.pem");
        std::fs::write(
            &invalid,
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(message(&invalid, &good.private_key).contains("invalid TLS certificate PEM"));
        std::fs::write(&invalid, "no pem here").unwrap();
        assert!(message(&invalid, &good.private_key).contains("has no certificate"));
        assert!(message(&good.certificate, &invalid).contains("invalid TLS private key PEM"));
        // A structurally valid PKCS#8 envelope that aws-lc-rs cannot load.
        std::fs::write(
            &invalid,
            "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(message(&good.certificate, &invalid).contains("unsupported TLS private key"));
        std::fs::write(&invalid, vec![b'a'; MAX_PEM_BYTES as usize + 1]).unwrap();
        assert!(message(&invalid, &good.private_key).contains("exceeds 1 MiB"));
        // A valid leaf followed by a corrupt intermediate is rejected.
        std::fs::write(
            &invalid,
            format!(
                "{}-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
                good.ca_pem
            ),
        )
        .unwrap();
        assert!(message(&invalid, &good.private_key).contains("invalid certificate in the TLS"));
        // A FIFO is refused before open() could block the reload.
        let fifo = good.dir.join("fifo.pem");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(message(&fifo, &good.private_key).contains("must be a regular file"));
        // Errors never echo key material.
        let secret = std::fs::read_to_string(&other.private_key).unwrap();
        let text = message(&good.certificate, &other.private_key);
        assert!(!text.contains(secret.lines().nth(1).unwrap()));
    }

    #[tokio::test]
    async fn listener_serves_replaced_certificates_and_survives_bad_clients() {
        let first = pair(&["proxy.example.com"]);
        let second = pair(&["proxy.example.com"]);
        let certificates = Arc::new(Certificates::new(
            load_key(&first.certificate, &first.private_key).unwrap(),
        ));
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut listener = TlsListener::new(
            tcp,
            server_config(certificates.clone()),
            Duration::from_millis(300),
            8,
        )
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await;
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        // A silent client and a non-TLS client do not block real handshakes.
        let _silent = TcpStream::connect(addr).await.unwrap();
        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();

        let url = "https://proxy.example.com/";
        let response = https_client(&first, "proxy.example.com", addr)
            .get(url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "ok");
        assert!(
            https_client(&second, "proxy.example.com", addr)
                .get(url)
                .send()
                .await
                .is_err()
        );

        certificates.replace(load_key(&second.certificate, &second.private_key).unwrap());
        let response = https_client(&second, "proxy.example.com", addr)
            .get(url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            https_client(&first, "proxy.example.com", addr)
                .get(url)
                .send()
                .await
                .is_err()
        );

        // The silent connection is closed once the handshake deadline passes.
        let mut silent = _silent;
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        server.abort();
    }

    #[tokio::test]
    async fn handshake_limit_queues_connections_until_a_slot_frees() {
        let pair = pair(&["proxy.example.com"]);
        let certificates = Arc::new(Certificates::new(
            load_key(&pair.certificate, &pair.private_key).unwrap(),
        ));
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut listener = TlsListener::new(
            tcp,
            server_config(certificates),
            Duration::from_millis(400),
            1,
        )
        .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await;
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        // The silent client holds the only slot until its deadline.
        let _silent = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = std::time::Instant::now();
        let response = https_client(&pair, "proxy.example.com", addr)
            .get("https://proxy.example.com/")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 204);
        assert!(started.elapsed() >= Duration::from_millis(250));
    }

    #[test]
    fn only_connection_level_accept_errors_retry_immediately() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
        ] {
            assert!(connection_error(&Error::from(kind)));
        }
        assert!(!connection_error(&Error::other("too many open files")));
    }
}

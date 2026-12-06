use crate::{Shared, config::Config};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    command: String,
    config_path: PathBuf,
}
#[derive(Serialize, Deserialize)]
struct Reply {
    ok: bool,
    error: Option<String>,
}

pub struct Control {
    task: tokio::task::JoinHandle<()>,
    path: PathBuf,
    inode: u64,
    _lock: fs::File,
}
impl Drop for Control {
    fn drop(&mut self) {
        self.task.abort();
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub async fn start(path: &Path, shared: Arc<Shared>) -> Result<Control> {
    let parent = path.parent().context("control socket has no parent")?;
    fs::create_dir_all(parent)?;
    let lock_path = parent.join(format!(
        ".{}.lock",
        path.file_name()
            .context("invalid socket filename")?
            .to_string_lossy()
    ));
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(lock_path)?;
    lock.try_lock()
        .context("another proxy owns the control socket lock")?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        ensure!(
            metadata.file_type().is_socket(),
            "control socket path is not a socket"
        );
        match UnixStream::connect(path).await {
            Ok(_) => anyhow::bail!("another proxy owns the control socket"),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            Err(e) => return Err(e.into()),
        }
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let metadata = fs::symlink_metadata(path)?;
    let owner = metadata.uid();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut connection, _)) = listener.accept().await else {
                break;
            };
            let Ok(peer) = connection.peer_cred() else {
                continue;
            };
            if peer.uid() != 0 && peer.uid() != owner {
                continue;
            }
            let shared = shared.clone();
            tokio::spawn(async move {
                let operation = async {
                    let mut bytes = Vec::new();
                    (&mut connection).take(4097).read_to_end(&mut bytes).await?;
                    ensure!(bytes.len() <= 4096, "control request is too large");
                    let command: Command = serde_json::from_slice(&bytes)?;
                    ensure!(command.command == "reload", "unknown command");
                    ensure!(
                        shared.path.as_ref() == Some(&command.config_path),
                        "configuration path does not match the running service"
                    );
                    shared.reload().await
                };
                let result = match tokio::time::timeout(Duration::from_secs(10), operation).await {
                    Ok(result) => result,
                    Err(_) => Err(anyhow::anyhow!("control request timed out")),
                };
                let reply = match result {
                    Ok(()) => Reply {
                        ok: true,
                        error: None,
                    },
                    Err(error) => {
                        tracing::warn!(
                            "configuration reload rejected; previous configuration retained"
                        );
                        Reply {
                            ok: false,
                            error: Some(format!("{error:#}").chars().take(1024).collect()),
                        }
                    }
                };
                if let Ok(bytes) = serde_json::to_vec(&reply) {
                    let _ = connection.write_all(&bytes).await;
                }
            });
        }
    });
    Ok(Control {
        task,
        path: path.into(),
        inode: metadata.ino(),
        _lock: lock,
    })
}

pub async fn reload(path: &Path, socket: Option<&Path>) -> Result<()> {
    // Validate the complete file before contacting the running process. The
    // process validates again and builds a replacement before its atomic swap.
    let config =
        Config::load(Some(path)).context("configuration validation failed; reload not sent")?;
    let mut stream = UnixStream::connect(socket.unwrap_or(&config.control_socket))
        .await
        .context("cannot connect to the running proxy control socket")?;
    let request = Command {
        command: "reload".into(),
        config_path: fs::canonicalize(path)?,
    };
    stream.write_all(&serde_json::to_vec(&request)?).await?;
    stream.shutdown().await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(15),
        (&mut stream).take(8193).read_to_end(&mut bytes),
    )
    .await??;
    ensure!(bytes.len() <= 8192, "control reply is too large");
    let reply: Reply = serde_json::from_slice(&bytes)?;
    ensure!(
        reply.ok,
        "{}",
        reply.error.unwrap_or_else(|| "reload failed".into())
    );
    println!("Configuration validated and reloaded successfully.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let raw = std::env::temp_dir().join(format!("ep-ctl-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&raw).unwrap();
            Self(fs::canonicalize(raw).unwrap())
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_config(
        config_path: &Path,
        socket_path: &Path,
        log_dir: &Path,
        port: u16,
        origin: &str,
    ) {
        let toml = format!(
            "listen = \"127.0.0.1:{port}\"\n\
             default_upstream = \"{origin}\"\n\
             log_directory = \"{}\"\n\
             control_socket = \"{}\"\n",
            log_dir.display(),
            socket_path.display(),
        );
        fs::write(config_path, toml).unwrap();
    }

    fn make_shared(config_path: &Path) -> Arc<Shared> {
        let canonical = fs::canonicalize(config_path).unwrap();
        let config = Config::load(Some(&canonical)).unwrap();
        let budget = Arc::new(tokio::sync::Semaphore::new(
            config.max_buffered_request_bytes as usize,
        ));
        let app = crate::build_app(config, budget, crate::playback_auth::Limits::new()).unwrap();
        Arc::new(Shared {
            current: RwLock::new(Arc::new(app)),
            path: Some(canonical),
            reload_lock: tokio::sync::Mutex::new(()),
            certificates: None,
        })
    }

    async fn send_raw(socket_path: &Path, payload: &[u8]) -> Reply {
        let mut stream = UnixStream::connect(socket_path).await.unwrap();
        stream.write_all(payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        serde_json::from_slice(&out).unwrap()
    }

    #[tokio::test]
    async fn start_rejects_invalid_paths_and_regular_file() {
        let dir = TempDir::new();
        let config_path = dir.path().join("proxy.toml");
        let socket_path = dir.path().join("control.sock");
        let log_dir = dir.path().join("logs");
        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://origin.example.com",
        );
        let shared = make_shared(&config_path);

        let err = start(Path::new("/"), shared.clone()).await.err().unwrap();
        assert!(format!("{err:#}").contains("control socket has no parent"));

        let err = start(Path::new("/tmp/.."), shared.clone())
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("invalid socket filename"));

        fs::write(&socket_path, b"not a socket").unwrap();
        let err = start(&socket_path, shared).await.err().unwrap();
        assert!(format!("{err:#}").contains("control socket path is not a socket"));
    }

    #[tokio::test]
    async fn start_replaces_stale_socket_checks_conflicts_and_cleans_up_on_drop() {
        let dir = TempDir::new();
        let config_path = dir.path().join("proxy.toml");
        let socket_path = dir.path().join("control.sock");
        let log_dir = dir.path().join("logs");
        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://origin.example.com",
        );
        let shared = make_shared(&config_path);

        // Create and immediately drop a std UnixListener without unlinking so a stale socket remains.
        let stale = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        drop(stale);
        assert!(
            fs::symlink_metadata(&socket_path)
                .unwrap()
                .file_type()
                .is_socket()
        );

        let ctl = start(&socket_path, shared.clone()).await.unwrap();
        assert_eq!(
            fs::symlink_metadata(&socket_path).unwrap().mode() & 0o777,
            0o600
        );

        // Duplicate start on same path hits lock contention.
        let dup_err = start(&socket_path, shared.clone()).await.err().unwrap();
        assert!(format!("{dup_err:#}").contains("another proxy owns the control socket lock"));

        // Live socket at another path where .lock is not held hits active connect check.
        let live_socket_path = dir.path().join("live.sock");
        let _live_listener = UnixListener::bind(&live_socket_path).unwrap();
        let live_err = start(&live_socket_path, shared).await.err().unwrap();
        assert!(format!("{live_err:#}").contains("another proxy owns the control socket"));

        drop(ctl);
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn reload_updates_snapshot_and_validates_client_side_errors() {
        let dir = TempDir::new();
        let config_path = dir.path().join("proxy.toml");
        let socket_path = dir.path().join("control.sock");
        let log_dir = dir.path().join("logs");
        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://origin.example.com",
        );
        let shared = make_shared(&config_path);
        let _ctl = start(&socket_path, shared.clone()).await.unwrap();

        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://next-a.example.com",
        );
        reload(&config_path, None).await.unwrap();
        assert_eq!(
            shared.snapshot().config.default_upstream,
            "https://next-a.example.com"
        );

        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://next-b.example.com",
        );
        reload(&config_path, Some(&socket_path)).await.unwrap();
        assert_eq!(
            shared.snapshot().config.default_upstream,
            "https://next-b.example.com"
        );

        let bad_config = dir.path().join("bad.toml");
        fs::write(&bad_config, "default_upstream = [\n").unwrap();
        let err = reload(&bad_config, Some(&socket_path)).await.unwrap_err();
        assert!(format!("{err:#}").contains("configuration validation failed; reload not sent"));

        let missing_sock = dir.path().join("missing.sock");
        let err = reload(&config_path, Some(&missing_sock)).await.unwrap_err();
        assert!(format!("{err:#}").contains("cannot connect to the running proxy control socket"));

        // Oversized reply (> 8192 bytes) and empty-error failure reply from custom mock sockets.
        let big_sock = dir.path().join("big.sock");
        let big_listener = UnixListener::bind(&big_sock).unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = big_listener.accept().await.unwrap();
            let mut req = Vec::new();
            conn.read_to_end(&mut req).await.unwrap();
            conn.write_all(&vec![b'x'; 8193]).await.unwrap();
        });
        let err = reload(&config_path, Some(&big_sock)).await.unwrap_err();
        assert!(format!("{err:#}").contains("control reply is too large"));

        let null_err_sock = dir.path().join("null-err.sock");
        let null_listener = UnixListener::bind(&null_err_sock).unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = null_listener.accept().await.unwrap();
            let mut req = Vec::new();
            conn.read_to_end(&mut req).await.unwrap();
            conn.write_all(br#"{"ok":false,"error":null}"#)
                .await
                .unwrap();
        });
        let err = reload(&config_path, Some(&null_err_sock))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("reload failed"));
    }

    #[tokio::test]
    async fn daemon_rejects_bad_requests_and_restart_required_changes() {
        let dir = TempDir::new();
        let config_path = dir.path().join("proxy.toml");
        let socket_path = dir.path().join("control.sock");
        let log_dir = dir.path().join("logs");
        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://origin.example.com",
        );
        let shared = make_shared(&config_path);
        let _ctl = start(&socket_path, shared.clone()).await.unwrap();

        let oversized = send_raw(&socket_path, &vec![b'a'; 4097]).await;
        assert!(!oversized.ok);
        assert!(
            oversized
                .error
                .as_deref()
                .unwrap_or("")
                .contains("control request is too large")
        );

        let unknown = send_raw(
            &socket_path,
            br#"{"command":"other","config_path":"/tmp/proxy.toml"}"#,
        )
        .await;
        assert!(!unknown.ok);
        assert!(
            unknown
                .error
                .as_deref()
                .unwrap_or("")
                .contains("unknown command")
        );

        let mismatch = send_raw(
            &socket_path,
            br#"{"command":"reload","config_path":"/tmp/other.toml"}"#,
        )
        .await;
        assert!(!mismatch.ok);
        assert!(
            mismatch
                .error
                .as_deref()
                .unwrap_or("")
                .contains("does not match")
        );

        // Changing `listen` passes client-side Config::load, then fails daemon validate_reload.
        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18081,
            "https://origin.example.com",
        );
        let err = reload(&config_path, Some(&socket_path)).await.unwrap_err();
        assert!(format!("{err:#}").contains("requires a service restart"));
        assert_eq!(
            shared.snapshot().config.listen,
            "127.0.0.1:18080".parse().unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn daemon_times_out_stalled_control_connection() {
        let dir = TempDir::new();
        let config_path = dir.path().join("proxy.toml");
        let socket_path = dir.path().join("control.sock");
        let log_dir = dir.path().join("logs");
        write_config(
            &config_path,
            &socket_path,
            &log_dir,
            18080,
            "https://origin.example.com",
        );
        let shared = make_shared(&config_path);
        let _ctl = start(&socket_path, shared).await.unwrap();

        let mut stream = UnixStream::connect(&socket_path).await.unwrap();
        stream.write_all(b"{").await.unwrap();
        // Do not shut down write half; advance paused clock past 10s daemon timeout.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(11)).await;
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        let reply: Reply = serde_json::from_slice(&out).unwrap();
        assert!(!reply.ok);
        assert!(
            reply
                .error
                .as_deref()
                .unwrap_or("")
                .contains("control request timed out")
        );
    }
}

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_emby-proxy");

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let raw = std::env::temp_dir().join(format!("ep-bin-{}", uuid::Uuid::new_v4()));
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

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_local_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn write_proxy_toml(
    path: &Path,
    listen: SocketAddr,
    upstream: &str,
    log_dir: &Path,
    control_socket: &Path,
) {
    let content = format!(
        "listen = \"{listen}\"\n\
         default_upstream = \"{upstream}\"\n\
         allow_private_upstreams = true\n\
         log_directory = \"{}\"\n\
         control_socket = \"{}\"\n",
        log_dir.display(),
        control_socket.display(),
    );
    fs::write(path, content).unwrap();
}

#[test]
fn cli_flags_help_version_and_invalid_invocations() {
    let ver = Command::new(BIN).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("emby-proxy"));

    let help = Command::new(BIN).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("reload"));

    for bad_args in [
        &["--config"][..],
        &["--socket"][..],
        &["--bad-flag"][..],
        &["--socket", "/tmp/x.sock", "--version"][..],
        &["badcmd"][..],
        &[
            "--config",
            "/tmp/ep-missing-file-does-not-exist.toml",
            "--check-config",
        ][..],
    ] {
        let out = Command::new(BIN).args(bad_args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for args: {bad_args:?}"
        );
    }
}

#[test]
fn cli_check_config_and_relative_file_commands() {
    let dir = TempDir::new();
    let config_path = dir.path().join("proxy.toml");
    let log_dir = dir.path().join("logs");
    let socket_path = dir.path().join("control.sock");
    let listen = free_local_addr();
    let mock_addr = free_local_addr();
    let upstream = format!("http://{mock_addr}");
    write_proxy_toml(&config_path, listen, &upstream, &log_dir, &socket_path);

    let chk = Command::new(BIN)
        .args(["--config", config_path.to_str().unwrap(), "--check-config"])
        .output()
        .unwrap();
    assert!(chk.status.success());
    assert_eq!(
        String::from_utf8_lossy(&chk.stdout).trim(),
        "configuration valid"
    );

    let chk_json = Command::new(BIN)
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "--check-config-json",
        ])
        .output()
        .unwrap();
    assert!(chk_json.status.success());
    let json_text = String::from_utf8_lossy(&chk_json.stdout);
    assert!(json_text.contains("\"valid\":true"));
    assert!(json_text.contains("\"playback_auth_enabled\":false"));

    // Relative `--config proxy.toml` inside `current_dir` exercises `.` parent resolution in cli::edit.
    let get_def = Command::new(BIN)
        .current_dir(dir.path())
        .args(["--config", "proxy.toml", "default"])
        .output()
        .unwrap();
    assert!(get_def.status.success());
    assert_eq!(String::from_utf8_lossy(&get_def.stdout).trim(), upstream);

    let set_def = Command::new(BIN)
        .current_dir(dir.path())
        .args(["--config", "proxy.toml", "default", &upstream])
        .output()
        .unwrap();
    assert!(set_def.status.success());

    let route_list = Command::new(BIN)
        .current_dir(dir.path())
        .args(["--config", "proxy.toml", "route", "list"])
        .output()
        .unwrap();
    assert!(route_list.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&route_list.stdout).unwrap();
    assert_eq!(parsed["default_upstream"], upstream);
}

#[test]
fn binary_daemon_serves_reloads_and_exits_cleanly_on_sigterm() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    upstream_listener.set_nonblocking(true).unwrap();

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = stop.clone();
    let upstream_thread = thread::spawn(move || {
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            match upstream_listener.accept() {
                Ok((mut conn, _)) => {
                    conn.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 1024];
                    let _ = conn.read(&mut buf);
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir = TempDir::new();
    let config_path = dir.path().join("proxy.toml");
    let log_dir = dir.path().join("logs");
    let socket_path = dir.path().join("control.sock");
    let listen = free_local_addr();
    let upstream = format!("http://{upstream_addr}");
    write_proxy_toml(&config_path, listen, &upstream, &log_dir, &socket_path);

    let child = Command::new(BIN)
        .args(["--config", config_path.to_str().unwrap()])
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if socket_path.exists() && TcpStream::connect(listen).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "emby-proxy daemon did not become ready within 5s");

    // Verify HTTP forwarding through the live daemon.
    let mut client = TcpStream::connect(listen).unwrap();
    client
        .write_all(b"GET /System/Info HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with("\r\n\r\nok"));

    // Reload the live daemon via explicit `--socket`.
    let reload_out = Command::new(BIN)
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "reload",
            "--socket",
            socket_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        reload_out.status.success(),
        "reload failed: {}",
        String::from_utf8_lossy(&reload_out.stderr)
    );
    assert!(String::from_utf8_lossy(&reload_out.stdout).contains("reloaded successfully"));

    // Send SIGTERM and assert clean 0 exit status via graceful shutdown.
    let mut child = guard.0.take().unwrap();
    let kill_status = Command::new("kill")
        .args(["-s", "TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success());

    let exit_status = child.wait().unwrap();
    assert!(
        exit_status.success(),
        "expected clean exit on SIGTERM, got {exit_status}"
    );
    assert!(!socket_path.exists());

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = upstream_thread.join();
}

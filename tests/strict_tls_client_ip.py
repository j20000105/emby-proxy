#!/usr/bin/env python3
"""Strict HTTPS-only TLS, HTTP/2, Host/:authority/SNI matching, and client IP forwarding."""
from __future__ import annotations

import http.client
import http.server
import os
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import cast

import protocol

PRIMARY_HOST = "proxy.example.com"
ALT_HOST = "alt.example.com"
OTHER_HOST = "other.example.com"
SUBDOMAIN_HOST = "sub.proxy.example.com"
LOOKALIKE_HOST = "proxy.example.com.evil.example"
ORIGIN_AUTH_SECRET = "origin-auth-secret-never-forward-or-log"
CLIENT_PROXY_SECRET = "client-proxy-secret-never-forward-or-log"
SLOW_BODY = b"a" * 4096 + b"b" * (65536 - 4096)


def start_gated_stream_backend() -> tuple[http.server.ThreadingHTTPServer, threading.Event]:
    release = threading.Event()

    class GatedHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(SLOW_BODY)))
            self.end_headers()
            try:
                self.wfile.write(b"a" * 4096)
                self.wfile.flush()
                release.wait(timeout=10)
                self.wfile.write(b"b" * (65536 - 4096))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GatedHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, release


def free_port() -> int:
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port: int = reserve.getsockname()[1]
        return port


def generate_cert(directory: Path, label: str, names: tuple[str, ...]) -> tuple[Path, Path]:
    cert = directory / f"{label}.crt"
    key = directory / f"{label}.key"
    san = ",".join(f"DNS:{name}" for name in names)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "2",
            "-subj",
            f"/CN={names[0]}",
            "-addext",
            f"subjectAltName={san}",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return cert, key


def assert_tls_handshake_rejected(port: int, sni: str | None) -> None:
    # Use openssl s_client to independently verify handshake fails with zero certificate sent.
    cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}"]
    if sni is None:
        cmd.append("-noservername")
    else:
        cmd.extend(["-servername", sni])
    result = subprocess.run(cmd, input=b"", capture_output=True, timeout=10)
    combined = (result.stdout + result.stderr).decode("latin-1")
    assert result.returncode != 0, f"expected openssl handshake failure for SNI={sni!r}: {combined}"
    assert "no peer certificate available" in combined, (
        f"certificate must not be sent for rejected SNI={sni!r}: {combined}"
    )
    assert "BEGIN CERTIFICATE" not in combined, f"certificate PEM leaked for SNI={sni!r}"


def listening_tcp_ports(pid: int) -> set[int]:
    inodes: set[str] = set()
    fd_dir = Path(f"/proc/{pid}/fd")
    for entry in fd_dir.iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
    ports: set[int] = set()
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if not table.exists():
            continue
        for line in table.read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            local_addr, state, inode = parts[1], parts[3], parts[9]
            if state == "0A" and inode in inodes:
                ports.add(int(local_addr.rsplit(":", 1)[1], 16))
    return ports


def tls_raw_http(
    port: int,
    cafile: Path,
    sni: str,
    request_bytes: bytes,
    alpn: list[str] | None = None,
) -> tuple[str, bytes]:
    context = ssl.create_default_context(cafile=str(cafile))
    if alpn is not None:
        context.set_alpn_protocols(alpn)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=sni) as tls_sock:
            tls_sock.sendall(request_bytes)
            chunks: list[bytes] = []
            while True:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
    payload = b"".join(chunks)
    head, _, body = payload.partition(b"\r\n\r\n")
    return head.decode("latin-1"), body


def connect_https(port: int, cafile: Path, sni: str) -> http.client.HTTPSConnection:
    context = ssl.create_default_context(cafile=str(cafile))
    context.set_alpn_protocols(["http/1.1"])
    connection = http.client.HTTPSConnection(sni, port, timeout=10, context=context)
    connection.sock = context.wrap_socket(
        socket.create_connection(("127.0.0.1", port), timeout=10),
        server_hostname=sni,
    )
    return connection


def lower_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def main() -> None:
    binary = Path(sys.argv[1]).resolve()
    curl_ver = subprocess.run(["curl", "--version"], check=True, capture_output=True, text=True, timeout=5)
    assert "HTTP2" in curl_ver.stdout, f"curl lacks HTTP/2 support: {curl_ver.stdout}"
    origin = protocol.start_backend()
    media = protocol.start_backend()
    gated_stream, release_stream = start_gated_stream_backend()
    protocol.media_port = media.server_port
    https_port = free_port()
    unused_http_port = free_port()

    with tempfile.TemporaryDirectory(prefix="emby-proxy-strict-tls-") as temporary:
        directory = Path(temporary)
        cert, key = generate_cert(directory, "strict", (PRIMARY_HOST, ALT_HOST))
        config = directory / "proxy.toml"
        control = directory / "control.sock"
        logs = directory / "logs"

        def write_config(
            *,
            listen: str = "",
            allowed_hosts: list[str] | None = None,
            redirect_follow: list[str] | None = None,
            client_ip_header: str | None = "X-Client-IP",
            client_ip_forward_hosts: list[str] | None = None,
            strip_headers: list[str] | None = None,
            extra: str = "",
        ) -> None:
            lines = [
                f'listen = "{listen}"',
                f'tls_listen = "127.0.0.1:{https_port}"',
                f'tls_certificate = "{cert}"',
                f'tls_private_key = "{key}"',
                "tls_http2 = true",
                f'default_upstream = "http://localhost:{origin.server_port}"',
                f'log_directory = "{logs}"',
                f'control_socket = "{control}"',
                "allow_private_upstreams = true",
                "read_timeout_seconds = 3",
            ]
            if allowed_hosts is not None:
                joined = ", ".join(f'"{host}"' for host in allowed_hosts)
                lines.append(f"tls_allowed_hosts = [{joined}]")
            if redirect_follow is not None:
                joined = ", ".join(f'"{domain}"' for domain in redirect_follow)
                lines.append(f"redirect_follow_domains = [{joined}]")
            if client_ip_header is not None:
                lines.append(f'client_ip_header = "{client_ip_header}"')
            if client_ip_forward_hosts is not None:
                joined = ", ".join(f'"{host}"' for host in client_ip_forward_hosts)
                lines.append(f"client_ip_forward_hosts = [{joined}]")
            if strip_headers is not None:
                joined = ", ".join(f'"{header}"' for header in strip_headers)
                lines.append(f"strip_request_headers = [{joined}]")
            if extra:
                lines.append(extra)
            config.write_text("\n".join(lines) + "\n")

        def cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [str(binary), "--config", str(config), *args],
                capture_output=True,
                text=True,
                timeout=15,
            )

        write_config(
            allowed_hosts=[PRIMARY_HOST],
            redirect_follow=["localhost"],
            client_ip_header="X-Client-IP",
            client_ip_forward_hosts=["localhost"],
            strip_headers=["X-Origin-Auth", "X-Client-Proxy"],
        )

        checked = protocol.parse_json_object(cli("--check-config-json").stdout)
        assert checked == {
            "valid": True,
            "http_enabled": False,
            "tls_enabled": True,
            "tls_strict_hosts_enabled": True,
            "tls_http2_enabled": True,
            "client_ip_forwarding_enabled": True,
            "playback_auth_enabled": False,
        }, checked

        process = subprocess.Popen(
            [str(binary), "--config", str(config)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 10
            while not control.exists():
                assert process.poll() is None and time.monotonic() < deadline, "proxy did not start"
                time.sleep(0.05)

            # 1. HTTP listener is disabled: proxy binds ONLY the TLS TCP port, and plaintext
            #    HTTP sent to the TLS port never receives an HTTP response.
            assert listening_tcp_ports(process.pid) == {https_port}, listening_tcp_ports(process.pid)
            with socket.create_connection(("127.0.0.1", https_port), timeout=5) as plain_sock:
                plain_sock.sendall(
                    f"GET /echo HTTP/1.1\r\nHost: {PRIMARY_HOST}\r\nConnection: close\r\n\r\n".encode()
                )
                raw_reply = plain_sock.recv(1024)
                assert not raw_reply.startswith(b"HTTP/"), f"unexpected plaintext HTTP reply: {raw_reply!r}"

            # 2. Strict TLS rejects missing SNI (bare IP), unknown SNI, subdomain, and lookalike at handshake.
            for rejected_sni in (None, OTHER_HOST, SUBDOMAIN_HOST, LOOKALIKE_HOST, ALT_HOST):
                assert_tls_handshake_rejected(https_port, rejected_sni)

            # 3. Exact allowed SNI succeeds; Host must match SNI (no unknown-host fallback).
            before = len(protocol.RECEIVED)
            for bad_request, expected_status in (
                (
                    f"GET /echo HTTP/1.1\r\nHost: {OTHER_HOST}\r\nConnection: close\r\n\r\n".encode(),
                    "HTTP/1.1 421 ",
                ),
                (
                    b"GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 421 ",
                ),
                (
                    f"GET /echo HTTP/1.1\r\nHost: {SUBDOMAIN_HOST}\r\nConnection: close\r\n\r\n".encode(),
                    "HTTP/1.1 421 ",
                ),
                (
                    b"GET /echo HTTP/1.0\r\n\r\n",
                    "HTTP/1.0 400 ",
                ),
                (
                    b"GET /echo HTTP/1.1\r\nHost: bad..host\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 400 ",
                ),
                (
                    (
                        f"GET /echo HTTP/1.1\r\nHost: {PRIMARY_HOST}\r\n"
                        f"Host: {PRIMARY_HOST}\r\nConnection: close\r\n\r\n"
                    ).encode(),
                    "HTTP/1.1 400 ",
                ),
            ):
                head, _ = tls_raw_http(https_port, cert, PRIMARY_HOST, bad_request, alpn=["http/1.1"])
                assert head.startswith(expected_status), (bad_request, head)
            assert len(protocol.RECEIVED) == before, "rejected requests must never reach upstream"

            # 4. Spoofed real-IP and restricted headers (including underscore aliases) are stripped;
            #    rebuilt canonical X-Client-IP is sent to authorized primary origin.
            spoof_request = (
                f"GET /echo HTTP/1.1\r\n"
                f"Host: {PRIMARY_HOST.upper()}.:{https_port}\r\n"
                f"Connection: close, X-Client-IP, X-Origin-Auth\r\n"
                f"X-Client-IP: 198.51.100.1\r\n"
                f"X-Client-IP: 198.51.100.2\r\n"
                f"X_Client_IP: 198.51.100.3\r\n"
                f"X-Client_IP: 198.51.100.4\r\n"
                f"X-Forwarded-For: 203.0.113.1, 203.0.113.2\r\n"
                f"X_Forwarded_For: 203.0.113.3\r\n"
                f"CF-Connecting-IP: 203.0.113.4\r\n"
                f"CF_Connecting_IP: 203.0.113.5\r\n"
                f"True-Client-IP: 203.0.113.6\r\n"
                f"X-Real-IP: 203.0.113.7\r\n"
                f"Forwarded: for=203.0.113.8\r\n"
                f"X-Origin-Auth: {ORIGIN_AUTH_SECRET}\r\n"
                f"X_Origin_Auth: {ORIGIN_AUTH_SECRET}\r\n"
                f"X-Origin_Auth: {ORIGIN_AUTH_SECRET}\r\n"
                f"X-Client-Proxy: {CLIENT_PROXY_SECRET}\r\n"
                f"X_Client_Proxy: {CLIENT_PROXY_SECRET}\r\n"
                f"X-Emby-Token: {protocol.SECRET}\r\n\r\n"
            ).encode()
            head, body = tls_raw_http(https_port, cert, PRIMARY_HOST.upper(), spoof_request, alpn=["http/1.1"])
            assert head.startswith("HTTP/1.1 200 "), head
            echoed = protocol.parse_json_object(body)
            hdrs = lower_headers(cast(dict[str, str], echoed["headers"]))
            assert hdrs.get("x-client-ip") == "127.0.0.1", hdrs
            assert "x-forwarded-for" not in hdrs, hdrs
            assert hdrs.get("x-forwarded-proto") == "https", hdrs
            assert hdrs.get("x-forwarded-host") == PRIMARY_HOST, hdrs
            assert hdrs.get("x-emby-token") == protocol.SECRET, hdrs
            for forbidden in (
                "x_client_ip",
                "x-client_ip",
                "x_forwarded_for",
                "cf-connecting-ip",
                "cf_connecting_ip",
                "true-client-ip",
                "x-real-ip",
                "forwarded",
                "x-origin-auth",
                "x_origin_auth",
                "x-origin_auth",
                "x-client-proxy",
                "x_client_proxy",
            ):
                assert forbidden not in hdrs, (forbidden, hdrs)
            assert ORIGIN_AUTH_SECRET not in str(hdrs) and CLIENT_PROXY_SECRET not in str(hdrs)

            # 5. Cross-origin followed redirect to authorized media host regenerates X-Client-IP
            #    while stripping client auth headers and never forwarding strip_request_headers.
            conn = connect_https(https_port, cert, PRIMARY_HOST)
            query = urllib.parse.urlencode(
                {"target": f"http://localhost:{media.server_port}/media?sig=a%2Fb+z", "status": 302}
            )
            conn.request(
                "GET",
                f"/passthrough?{query}",
                headers={
                    "Host": PRIMARY_HOST,
                    "Range": "bytes=0-65535",
                    "User-Agent": "ExamplePlayer/1.0",
                    "X-Emby-Token": protocol.SECRET,
                    "Authorization": protocol.SECRET,
                    "Cookie": protocol.SECRET,
                    "X-Client-IP": "198.51.100.99",
                    "X-Origin-Auth": ORIGIN_AUTH_SECRET,
                    "X-Client-Proxy": CLIENT_PROXY_SECRET,
                },
            )
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = lower_headers(dict(resp.getheaders()))
            assert resp.status == 206 and data == protocol.DATA[:65536]
            assert "location" not in resp_headers and "set-cookie" not in resp_headers
            assert "x-client-ip" not in resp_headers
            media_req = protocol.RECEIVED[-1]
            assert media_req.port == media.server_port
            media_hdrs = lower_headers(media_req.headers)
            assert media_hdrs.get("x-client-ip") == "127.0.0.1", media_hdrs
            assert media_hdrs.get("range") == "bytes=0-65535", media_hdrs
            assert media_hdrs.get("user-agent") == "ExamplePlayer/1.0", media_hdrs
            for stripped in (
                "x-emby-token",
                "authorization",
                "cookie",
                "x-forwarded-for",
                "x-origin-auth",
                "x-client-proxy",
            ):
                assert stripped not in media_hdrs, (stripped, media_hdrs)
            assert protocol.SECRET not in str(media_hdrs)

            # 6. Unlisted redirect (external CDN) is passed directly to client; never fetched.
            before = len(protocol.RECEIVED)
            query = urllib.parse.urlencode({"target": protocol.SIGNED_LOCATION, "status": 302})
            conn.request("GET", f"/passthrough?{query}", headers={"Host": PRIMARY_HOST})
            resp = conn.getresponse()
            _ = resp.read()
            resp_headers = lower_headers(dict(resp.getheaders()))
            assert resp.status == 302 and resp_headers.get("location") == protocol.SIGNED_LOCATION
            assert "x-client-ip" not in resp_headers
            assert len(protocol.RECEIVED) == before + 1
            conn.close()

            # 7. Cross-origin followed redirect to an unauthorized host (when follow allows all)
            #    must NOT receive X-Client-IP or client credentials.
            write_config(
                allowed_hosts=[PRIMARY_HOST],
                redirect_follow=None,
                client_ip_header="X-Client-IP",
                client_ip_forward_hosts=["localhost"],
                strip_headers=["X-Origin-Auth", "X-Client-Proxy"],
            )
            assert cli("reload").returncode == 0
            conn = connect_https(https_port, cert, PRIMARY_HOST)
            query = urllib.parse.urlencode(
                {"target": f"http://127.0.0.1:{media.server_port}/echo", "status": 302}
            )
            conn.request(
                "GET",
                f"/passthrough?{query}",
                headers={
                    "Host": PRIMARY_HOST,
                    "X-Emby-Token": protocol.SECRET,
                    "X-Client-IP": "198.51.100.77",
                    "X-Origin-Auth": ORIGIN_AUTH_SECRET,
                },
            )
            resp = conn.getresponse()
            echoed = protocol.parse_json_object(resp.read())
            assert resp.status == 200
            unauth_hdrs = lower_headers(cast(dict[str, str], echoed["headers"]))
            assert "x-client-ip" not in unauth_hdrs, unauth_hdrs
            assert "x-emby-token" not in unauth_hdrs and "x-origin-auth" not in unauth_hdrs
            conn.close()

            # Restore follow allowlist for remaining checks.
            write_config(
                allowed_hosts=[PRIMARY_HOST],
                redirect_follow=["localhost"],
                client_ip_header="X-Client-IP",
                client_ip_forward_hosts=["localhost"],
                strip_headers=["X-Origin-Auth", "X-Client-Proxy"],
            )
            assert cli("reload").returncode == 0

            # 8. HTTP/2 over TLS (negotiated via ALPN h2) supports GET, Range, HEAD, streaming,
            #    and rejects mismatched Host/:authority with 421/400.
            def curl_h2(path: str, *extra_args: str) -> subprocess.CompletedProcess[bytes]:
                return subprocess.run(
                    [
                        "curl",
                        "--noproxy",
                        "*",
                        "--http2",
                        "--silent",
                        "--show-error",
                        "--cacert",
                        str(cert),
                        "--resolve",
                        f"{PRIMARY_HOST}:{https_port}:127.0.0.1",
                        *extra_args,
                        f"https://{PRIMARY_HOST}:{https_port}{path}",
                    ],
                    capture_output=True,
                    timeout=15,
                )

            h2_echo = curl_h2(
                "/echo",
                "-H",
                f"X-Origin-Auth: {ORIGIN_AUTH_SECRET}",
                "-H",
                "X-Client-IP: 198.51.100.5",
                "-w",
                "\n%{http_version} %{http_code}",
            )
            assert h2_echo.returncode == 0, h2_echo.stderr
            body_bytes, meta_bytes = h2_echo.stdout.rsplit(b"\n", 1)
            assert meta_bytes == b"2 200", meta_bytes
            h2_hdrs = lower_headers(cast(dict[str, str], protocol.parse_json_object(body_bytes)["headers"]))
            assert h2_hdrs.get("x-client-ip") == "127.0.0.1", h2_hdrs
            assert h2_hdrs.get("x-forwarded-host") == PRIMARY_HOST, h2_hdrs
            assert h2_hdrs.get("x-forwarded-proto") == "https", h2_hdrs
            assert "x-origin-auth" not in h2_hdrs, h2_hdrs

            # HTTP/2 Range + HEAD over followed redirect.
            redir_q = urllib.parse.urlencode(
                {"target": f"http://localhost:{media.server_port}/media?sig=a%2Fb+z", "status": 302}
            )
            h2_range = curl_h2(f"/passthrough?{redir_q}", "-H", "Range: bytes=0-65535")
            assert h2_range.returncode == 0 and h2_range.stdout == protocol.DATA[:65536]
            h2_head = curl_h2(f"/passthrough?{redir_q}", "-I", "-w", "%{http_version} %{http_code}")
            assert h2_head.returncode == 0 and b"2 200" in h2_head.stdout
            # Stream over HTTP/2 through a synchronized gate: first 4096 bytes must arrive
            # BEFORE release_stream is set (proving zero whole-response buffering without timing races).
            gated_q = urllib.parse.urlencode(
                {"target": f"http://localhost:{gated_stream.server_port}/gated", "status": 302}
            )
            h2_stream = subprocess.Popen(
                [
                    "curl",
                    "--noproxy",
                    "*",
                    "--http2",
                    "--no-buffer",
                    "--silent",
                    "--show-error",
                    "--cacert",
                    str(cert),
                    "--resolve",
                    f"{PRIMARY_HOST}:{https_port}:127.0.0.1",
                    f"https://{PRIMARY_HOST}:{https_port}/passthrough?{gated_q}",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                assert h2_stream.stdout is not None
                first_chunk = b""
                read_deadline = time.monotonic() + 8
                while len(first_chunk) < 4096:
                    remaining = read_deadline - time.monotonic()
                    assert remaining > 0, "timed out waiting for first HTTP/2 streamed chunk"
                    ready, _, _ = select.select([h2_stream.stdout], [], [], remaining)
                    assert ready, "timed out waiting for HTTP/2 stdout readiness"
                    piece = os.read(h2_stream.stdout.fileno(), 4096 - len(first_chunk))
                    assert piece, "unexpected EOF reading HTTP/2 stream"
                    first_chunk += piece
                assert first_chunk == b"a" * 4096
                release_stream.set()
                rest, stream_err = h2_stream.communicate(timeout=10)
                assert h2_stream.returncode == 0, stream_err
                assert first_chunk + rest == SLOW_BODY
            finally:
                release_stream.set()
                if h2_stream.poll() is None:
                    h2_stream.kill()
                    h2_stream.wait(timeout=5)

            # HTTP/2 mismatched :authority (curl replaces :authority when overriding Host) -> exact 421.
            before = len(protocol.RECEIVED)
            h2_mismatch = curl_h2("/echo", "-H", f"Host: {OTHER_HOST}", "-o", os.devnull, "-w", "%{http_code}")
            assert h2_mismatch.returncode == 0 and h2_mismatch.stdout == b"421", h2_mismatch.stdout
            assert len(protocol.RECEIVED) == before

            # 9. WebSocket upgrade still works over strict HTTPS (HTTP/1.1 ALPN).
            ws_ctx = ssl.create_default_context(cafile=str(cert))
            ws_ctx.set_alpn_protocols(["http/1.1"])
            with socket.create_connection(("127.0.0.1", https_port), timeout=5) as raw_ws:
                with ws_ctx.wrap_socket(raw_ws, server_hostname=PRIMARY_HOST) as ws:
                    ws.sendall(
                        f"GET /ws HTTP/1.1\r\nHost: {PRIMARY_HOST}\r\nConnection: Upgrade\r\n"
                        f"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".encode()
                    )
                    header_buf = b""
                    while b"\r\n\r\n" not in header_buf:
                        chunk = ws.recv(1)
                        assert chunk, "unexpected EOF reading WebSocket upgrade headers"
                        header_buf += chunk
                    assert b"101 Switching Protocols" in header_buf
                    ws.sendall(
                        bytes([0x81, 0x84])
                        + b"abcd"
                        + bytes(x ^ b"abcd"[i % 4] for i, x in enumerate(b"ping"))
                    )
                    received = b""
                    while len(received) < 6:
                        chunk = ws.recv(6 - len(received))
                        assert chunk, "unexpected EOF reading WebSocket frame"
                        received += chunk
                    assert received == b"\x81\x04ping"

            # 10. Reload boundaries: listen toggle requires restart; invalid configs rejected;
            #     valid tls_allowed_hosts reload swaps accepted SNI immediately.
            write_config(
                listen=f"127.0.0.1:{unused_http_port}",
                allowed_hosts=[PRIMARY_HOST],
                redirect_follow=["localhost"],
                client_ip_header="X-Client-IP",
                client_ip_forward_hosts=["localhost"],
            )
            res = cli("reload")
            assert res.returncode != 0 and "listen requires a service restart" in res.stderr, res.stderr

            bad_cases: list[
                tuple[list[str] | None, str | None, list[str] | None, list[str] | None]
            ] = [
                ([], None, None, None),
                (["*.example.com"], None, None, None),
                ([PRIMARY_HOST], "X-Client-IP", None, None),
                ([PRIMARY_HOST], "X-Client-IP", ["localhost"], ["x_client_ip"]),
            ]
            for bad_allowed, bad_hdr, bad_fwd, bad_strip in bad_cases:
                write_config(
                    allowed_hosts=bad_allowed,
                    client_ip_header=bad_hdr,
                    client_ip_forward_hosts=bad_fwd,
                    strip_headers=bad_strip,
                )
                assert cli("reload").returncode != 0

            # Keep a connection open on PRIMARY_HOST, reload allowed_hosts to ALT_HOST only.
            keep_alive = connect_https(https_port, cert, PRIMARY_HOST)
            keep_alive.request("GET", "/echo", headers={"Host": PRIMARY_HOST})
            first_resp = keep_alive.getresponse()
            _ = first_resp.read()
            assert first_resp.status == 200
            write_config(
                allowed_hosts=[ALT_HOST],
                redirect_follow=["localhost"],
                client_ip_header="X-Client-IP",
                client_ip_forward_hosts=["localhost"],
                strip_headers=["X-Origin-Auth", "X-Client-Proxy"],
            )
            assert cli("reload").returncode == 0
            # Existing connection on removed SNI now receives 421; new handshake on PRIMARY_HOST fails;
            # new handshake on ALT_HOST succeeds.
            keep_alive.request("GET", "/echo", headers={"Host": PRIMARY_HOST})
            second_resp = keep_alive.getresponse()
            _ = second_resp.read()
            assert second_resp.status == 421
            keep_alive.close()
            assert_tls_handshake_rejected(https_port, PRIMARY_HOST)
            alt_conn = connect_https(https_port, cert, ALT_HOST)
            alt_conn.request("GET", "/echo", headers={"Host": ALT_HOST})
            alt_resp = alt_conn.getresponse()
            _ = alt_resp.read()
            assert alt_resp.status == 200
            alt_conn.close()
        finally:
            process.terminate()
            assert process.wait(timeout=30) == 0
            origin.shutdown()
            media.shutdown()
            gated_stream.shutdown()

        # 11. Sanitized logs: retain minimal client_ip + request_id, never leak secrets or signed URLs.
        log_text = "\n".join(path.read_text() for path in logs.glob("emby-proxy.log.*"))
        assert protocol.SECRET not in log_text
        assert ORIGIN_AUTH_SECRET not in log_text
        assert CLIENT_PROXY_SECRET not in log_text
        assert "signed%2Bvalue" not in log_text
        assert "BEGIN" not in log_text
        assert OTHER_HOST not in log_text
        events = [protocol.parse_json_object(line) for line in log_text.splitlines()]
        event_fields = [cast(dict[str, object], event["fields"]) for event in events]
        assert any(
            fields.get("client_ip") == "127.0.0.1"
            and fields.get("client_ip_forwarded") is True
            and fields.get("http_version") == "HTTP/2.0"
            for fields in event_fields
        ), "missing HTTP/2 forwarded client_ip log"
        assert any(
            fields.get("status") == 421 and fields.get("reject_reason") == "host_sni_mismatch"
            for fields in event_fields
        ), "missing sanitized 421 rejection log"

    print("PASS: strict HTTPS-only TLS, HTTP/2, Host/:authority/SNI matching, client IP forwarding, and log redaction")


if __name__ == "__main__":
    main()

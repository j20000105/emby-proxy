#!/usr/bin/env python3
"""HTTPS listener: streaming parity with HTTP, and certificate renewal by reload."""
from __future__ import annotations

import hashlib
import http.client
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from protocol import DATA, parse_json_object, start_backend

NAME = "proxy.example.com"
# The fixture backend's /slow sends 4096 bytes, pauses one second, then the rest.
SLOW_BODY = b"a" * 4096 + b"b" * (65536 - 4096)


@dataclass(frozen=True)
class Pair:
    certificate: Path
    private_key: Path

    def fingerprint(self) -> str:
        der = ssl.PEM_cert_to_DER_cert(self.certificate.read_text())
        return hashlib.sha256(der).hexdigest()


def generate(directory: Path, label: str) -> Pair:
    pair = Pair(directory / f"{label}.crt", directory / f"{label}.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "2", "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}",
            "-keyout", str(pair.private_key), "-out", str(pair.certificate),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return pair


def echoed_headers(body: bytes) -> dict[str, str]:
    headers = parse_json_object(body)["headers"]
    assert isinstance(headers, dict)
    return cast(dict[str, str], headers)


def free_port() -> int:
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port: int = reserve.getsockname()[1]
        return port


def main() -> None:
    binary = Path(sys.argv[1]).resolve()
    origin = start_backend()
    http_port, https_port = free_port(), free_port()
    with tempfile.TemporaryDirectory(prefix="emby-proxy-tls-") as temporary:
        directory = Path(temporary)
        first, second, other = (generate(directory, label) for label in ("first", "second", "other"))
        live = Pair(directory / "fullchain.pem", directory / "privkey.pem")

        def install(certificate: Pair, private_key: Pair) -> None:
            # Renewal replaces both files atomically, as the deployment does.
            pairs = ((certificate.certificate, live.certificate), (private_key.private_key, live.private_key))
            for source, target in pairs:
                staged = target.with_suffix(".next")
                staged.write_bytes(source.read_bytes())
                os.replace(staged, target)

        install(first, first)
        config = directory / "proxy.toml"
        control = directory / "control.sock"
        logs = directory / "logs"
        settings = f"""listen = "127.0.0.1:{http_port}"
default_upstream = "http://127.0.0.1:{origin.server_port}"
log_directory = "{logs}"
control_socket = "{control}"
allow_private_upstreams = true
tls_listen = "127.0.0.1:{https_port}"
tls_certificate = "{live.certificate}"
tls_private_key = "{live.private_key}"
"""
        config.write_text(settings)

        def cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [str(binary), "--config", str(config), *args], capture_output=True, text=True, timeout=15
            )

        checked = parse_json_object(cli("--check-config-json").stdout)
        assert checked == {
            "valid": True,
            "http_enabled": True,
            "playback_auth_enabled": False,
            "tls_enabled": True,
            "tls_strict_hosts_enabled": False,
            "tls_http2_enabled": False,
            "client_ip_forwarding_enabled": False,
        }, checked
        process = subprocess.Popen([str(binary), "--config", str(config)])
        try:
            deadline = time.monotonic() + 10
            while not control.exists():
                assert process.poll() is None and time.monotonic() < deadline, "proxy did not start"
                time.sleep(0.05)

            def connect(trusted: Pair) -> http.client.HTTPSConnection:
                context = ssl.create_default_context(cafile=str(trusted.certificate))
                connection = http.client.HTTPSConnection(NAME, https_port, timeout=10, context=context)
                # Resolve the public name to loopback while keeping SNI and verification.
                connection.sock = context.wrap_socket(
                    socket.create_connection(("127.0.0.1", https_port), timeout=10), server_hostname=NAME
                )
                return connection

            def served(trusted: Pair) -> str:
                connection = connect(trusted)
                assert isinstance(connection.sock, ssl.SSLSocket)
                der = connection.sock.getpeercert(binary_form=True)
                assert der is not None and connection.sock.selected_alpn_protocol() in (None, "http/1.1")
                connection.close()
                return hashlib.sha256(der).hexdigest()

            def fetch(
                connection: http.client.HTTPConnection, method: str, path: str, headers: dict[str, str]
            ) -> tuple[int, dict[str, str], bytes]:
                connection.request(method, path, headers=headers)
                response = connection.getresponse()
                return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()

            # HTTPS forwards with the right scheme; plain HTTP is unchanged.
            secure = connect(first)
            status, _, body = fetch(secure, "GET", "/echo", {})
            echoed = echoed_headers(body)
            assert status == 200
            assert echoed.get("x-forwarded-proto") == "https" and echoed.get("x-forwarded-host") == NAME, echoed
            plain = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
            status, _, body = fetch(plain, "GET", "/echo", {"Host": NAME})
            assert status == 200 and echoed_headers(body).get("x-forwarded-proto") == "http"

            # Range, suffix range, and HEAD behave exactly as over HTTP.
            for headers, expected in (
                ({"Range": "bytes=0-65535"}, DATA[:65536]),
                ({"Range": "bytes=1048576-1114111"}, DATA[1048576:1114112]),
                ({"Range": "bytes=-65536"}, DATA[-65536:]),
            ):
                status, response_headers, body = fetch(secure, "GET", "/media", headers)
                assert status == 206 and body == expected, (status, headers)
                assert response_headers["content-range"].endswith(f"/{len(DATA)}")
            status, response_headers, body = fetch(secure, "HEAD", "/media", {})
            assert status == 200 and body == b"" and response_headers["content-length"] == str(len(DATA))
            assert served(first) == first.fingerprint()

            pid = process.pid
            # A mismatched pair is rejected; the running certificate stays.
            install(second, other)
            result = cli("reload")
            assert result.returncode != 0 and "does not match" in result.stderr, result.stderr
            assert "PRIVATE KEY" not in result.stderr
            assert served(first) == first.fingerprint()
            # Moving the HTTPS listener needs a restart.
            config.write_text(settings.replace(f"127.0.0.1:{https_port}", f"127.0.0.1:{free_port()}"))
            result = cli("reload")
            assert result.returncode != 0 and "tls_listen requires a service restart" in result.stderr
            config.write_text(settings)

            def slow(make: Callable[[], http.client.HTTPConnection], results: list[bytes]) -> threading.Thread:
                def run() -> None:
                    connection = make()
                    results.append(fetch(connection, "GET", "/slow", {"Host": NAME})[2])
                    connection.close()

                thread = threading.Thread(target=run)
                thread.start()
                time.sleep(0.3)
                return thread

            # A renewed pair is served to new handshakes after reload without a restart,
            # while a response already streaming and an idle keep-alive connection continue.
            streamed: list[bytes] = []
            in_flight = slow(lambda: connect(first), streamed)
            install(second, second)
            assert cli("reload").returncode == 0
            in_flight.join(timeout=10)
            assert streamed == [SLOW_BODY]
            assert process.poll() is None and process.pid == pid
            assert served(second) == second.fingerprint()
            status, _, body = fetch(secure, "GET", "/media", {"Range": "bytes=0-1023"})
            assert status == 206 and body == DATA[:1024]
            secure.close()
            plain.close()
            # SIGTERM drains responses in flight on both listeners before exiting.
            drained: list[bytes] = []
            threads = [
                slow(lambda: connect(second), drained),
                slow(lambda: http.client.HTTPConnection("127.0.0.1", http_port, timeout=10), drained),
            ]
            process.terminate()
            for thread in threads:
                thread.join(timeout=10)
            assert drained == [SLOW_BODY, SLOW_BODY]
        finally:
            process.terminate()
            assert process.wait(timeout=30) == 0
        log = "".join(path.read_text() for path in logs.iterdir())
        assert '"scheme":"https"' in log and '"scheme":"http"' in log
        assert "BEGIN" not in log
    origin.shutdown()
    print("TLS listener checks passed")


if __name__ == "__main__":
    main()

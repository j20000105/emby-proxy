#!/usr/bin/env python3
"""End-to-end proxy regression tests using isolated loopback upstreams."""
from __future__ import annotations

import argparse
import base64
import datetime
import gzip
import hashlib
import http.client
import http.server
import json
import select
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast

DATA: bytes = bytes(range(256)) * 8192
media_port: int = 0
SECRET: str = "test-secret-never-log-this"
SIGNED_LOCATION: str = "https://A.B.CDN.EXAMPLE.NET.:8443/media?sig=signed%2Bvalue&x=a%2fb&x=1+2&empty=#part"


@dataclass(frozen=True)
class RecordedRequest:
    port: int
    path: str
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


RECEIVED: list[RecordedRequest] = []


def parse_json_object(data: bytes | str) -> dict[str, object]:
    loaded: object = json.loads(data)
    if not isinstance(loaded, dict):
        raise AssertionError("expected JSON object")
    return cast(dict[str, object], loaded)


class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"

    def _server_port(self) -> int:
        assert isinstance(self.server, http.server.HTTPServer)
        return self.server.server_port

    def log_message(self, format: str, *args: object) -> None:
        pass

    def reply(self, status: int, body: bytes = b"", headers: Mapping[str, str] | None = None) -> None:
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        path = urllib.parse.urlsplit(self.path).path
        server_port = self._server_port()
        request_headers = dict(self.headers.items())
        RECEIVED.append(RecordedRequest(server_port, self.path, request_headers, body))
        if path == "/passthrough":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            return self.reply(
                int(query.get("status", ["302"])[0]),
                b"redirect body",
                {
                    "Location": query.get("target", [SIGNED_LOCATION])[0],
                    "Content-Type": "text/plain",
                    "Cache-Control": "private, no-store",
                    "Set-Cookie": "fixture-cookie=present",
                    "Connection": "X-Remove",
                    "X-Remove": "secret",
                    "Content-Location": "/do-not-expose",
                },
            )
        if path == "/passthrough-cross":
            return self.reply(302, headers={"Location": f"http://127.0.0.1:{media_port}/passthrough"})
        if path == "/passthrough-local":
            return self.reply(302, headers={"Location": f"http://localhost:{server_port}/echo?sig=a%2Fb+z"})
        if path.startswith("/passthrough-limit/"):
            remaining = int(path.rsplit("/", 1)[1])
            location = f"/passthrough-limit/{remaining - 1}" if remaining else SIGNED_LOCATION
            return self.reply(302, headers={"Location": location})
        if path == "/redirect":
            return self.reply(
                302,
                headers={"Location": f"http://127.0.0.1:{media_port}/media?sig=signed%2Bvalue&x=a%2Fb"},
            )
        if path == "/Videos/fixture/stream":
            return self.reply(
                302,
                headers={"Location": f"http://localhost:{media_port}/media?sig=signed%2Bvalue&x=a%2Fb"},
            )
        if path == "/chain":
            return self.reply(307, headers={"Location": "/redirect"})
        if path == "/loop":
            return self.reply(302, headers={"Location": "/loop"})
        if path.startswith("/endless/"):
            return self.reply(302, headers={"Location": "/endless/" + str(int(path.rsplit("/", 1)[1]) + 1)})
        if path == "/invalid":
            return self.reply(302, headers={"Location": "file:///etc/passwd"})
        if path == "/post-redirect":
            return self.reply(302, headers={"Location": "/echo"})
        if path == "/post-preserve":
            return self.reply(307, headers={"Location": "/echo"})
        if path == "/post-cross":
            return self.reply(307, headers={"Location": f"http://127.0.0.1:{media_port}/echo"})
        if path == "/echo":
            payload = {
                "method": self.command,
                "body": body.decode(),
                "port": server_port,
                "path": self.path,
                "headers": request_headers,
            }
            return self.reply(200, json.dumps(payload).encode())
        if path == "/gzip":
            return self.reply(200, gzip.compress(b"compressed bytes"), {"Content-Encoding": "gzip"})
        if path == "/hop":
            return self.reply(200, b"ok", {"Connection": "X-Remove", "X-Remove": "secret", "X-Keep": "yes"})
        if path in ("/slow", "/passthrough-slow"):
            self.send_response(302 if path == "/passthrough-slow" else 200)
            if path == "/passthrough-slow":
                self.send_header("Location", SIGNED_LOCATION)
            self.send_header("Content-Length", "65536")
            self.end_headers()
            try:
                self.wfile.write(b"a" * 4096)
                self.wfile.flush()
                time.sleep(1)
                self.wfile.write(b"b" * (65536 - 4096))
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if path == "/ws":
            ws_key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            frame = self.rfile.read(2)
            mask = self.rfile.read(4)
            raw = self.rfile.read(frame[1] & 127)
            ws_payload = bytes(x ^ mask[i % 4] for i, x in enumerate(raw))
            self.wfile.write(bytes([0x81, len(ws_payload)]) + ws_payload)
            self.wfile.flush()
            self.close_connection = True
            return
        if path == "/media":
            first, last = 0, len(DATA) - 1
            range_header = self.headers.get("Range")
            if range_header:
                start, end = range_header.removeprefix("bytes=").split("-")
                first = int(start) if start else len(DATA) - int(end)
                last = min(int(end), len(DATA) - 1) if start and end else len(DATA) - 1
                if first >= len(DATA):
                    return self.reply(416, headers={"Content-Range": f"bytes */{len(DATA)}"})
            headers = {"Content-Type": "video/mp4", "Accept-Ranges": "bytes", "ETag": '"fixture"'}
            if range_header:
                headers["Content-Range"] = f"bytes {first}-{last}/{len(DATA)}"
            return self.reply(206 if range_header else 200, DATA[first : last + 1], headers)
        self.reply(404)


def start_backend() -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def reserve_upload(port: int, probe: Callable[[], int]) -> socket.socket:
    # Either concurrent POST can legitimately win the reservation. Retry if
    # the unfinished upload was rejected before it established the reservation.
    for _ in range(10):
        upload = socket.create_connection(("127.0.0.1", port), timeout=5)
        upload.sendall(b"POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 1024\r\n\r\nx")
        for _ in range(20):
            if select.select([upload], [], [], 0.025)[0]:
                break
            if probe() == 503:
                return upload
        upload.close()
    raise AssertionError("concurrent request-body budget not enforced")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    ns = parser.parse_args()
    binary = cast(Path, ns.binary).resolve()
    origin, media = start_backend(), start_backend()
    global media_port
    media_port = media.server_port
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="emby-proxy-test-") as temporary:
        directory = Path(temporary)
        logs = directory / "logs"
        logs.mkdir()
        expired_date = datetime.datetime.now(datetime.UTC).date() - datetime.timedelta(days=60)
        old = logs / ("emby-proxy.log." + expired_date.isoformat())
        old.write_text("old")
        unrelated = logs / "keep-me"
        unrelated.write_text("preserve")
        config = directory / "proxy.toml"
        config.write_text(
            f"""listen = "127.0.0.1:{port}"
default_upstream = "http://127.0.0.1:{origin.server_port}"
log_directory = "{logs}"
control_socket = "{directory}/control.sock"
max_request_body_bytes = 1024
max_buffered_request_bytes = 1024
read_timeout_seconds = 2
redirect_passthrough_domains = ["cdn.example.net", "localhost"]
allow_private_upstreams = true
[routes]
"different.example" = "http://127.0.0.1:{media_port}"
"relative.example" = "http://localhost:{origin.server_port}"
"""
        )
        process = subprocess.Popen(
            [str(binary), "--config", str(config)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        def request(
            path: str,
            method: str = "GET",
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
        ) -> HttpResponse:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            connection.request(method, path, body, dict(headers) if headers else {})
            response = connection.getresponse()
            result = HttpResponse(
                status=response.status,
                headers={k.lower(): v for k, v in response.getheaders()},
                body=response.read(),
            )
            connection.close()
            return result

        try:
            for _ in range(100):
                if process.poll() is not None:
                    assert process.stderr is not None
                    raise AssertionError(process.stderr.read().decode())
                try:
                    request("/echo")
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise AssertionError("proxy never started")
            assert not old.exists() and unrelated.exists(), "retention removed wrong files"
            for host in ["proxy.example.com", "unknown.example", "127.0.0.1"]:
                assert parse_json_object(request("/echo", headers={"Host": host}).body)["port"] == origin.server_port
            assert (
                parse_json_object(request("/echo", headers={"Host": "DIFFERENT.EXAMPLE:80"}).body)["port"] == media_port
            )
            chain_resp = request(
                "/chain?api_key=" + SECRET,
                headers={
                    "Range": "bytes=123-456",
                    "Authorization": SECRET,
                    "X-Emby-Token": SECRET,
                    "Cookie": SECRET,
                    "X-Custom-Secret": SECRET,
                },
            )
            assert chain_resp.status == 206 and chain_resp.body == DATA[123:457]
            assert chain_resp.headers["content-range"] == f"bytes 123-456/{len(DATA)}"
            assert "location" not in chain_resp.headers
            final = RECEIVED[-1]
            assert final.path == "/media?sig=signed%2Bvalue&x=a%2Fb"
            assert SECRET not in str(final), "cross-origin credential leak"
            assert request("/redirect", headers={"Range": "bytes=-64"}).body == DATA[-64:]
            head_resp = request("/redirect", "HEAD", {"Range": "bytes=0-31"})
            assert head_resp.status == 206 and head_resp.headers["content-length"] == "32" and head_resp.body == b""
            assert request("/redirect", headers={"Range": "bytes=99999999-"}).status == 416
            for code in (301, 302, 303, 307, 308):
                for method in ("GET", "HEAD", "POST"):
                    before = len(RECEIVED)
                    resp = request(
                        f"/passthrough?status={code}",
                        method,
                        body=b"payload" if method == "POST" else None,
                    )
                    assert resp.status == code and resp.headers["location"] == SIGNED_LOCATION
                    assert resp.body == (b"" if method == "HEAD" else b"redirect body")
                    assert resp.headers["content-length"] == "13"
                    assert resp.headers["cache-control"] == "private, no-store"
                    assert (
                        "set-cookie" in resp.headers
                        and "x-remove" not in resp.headers
                        and "content-location" not in resp.headers
                    )
                    assert len(RECEIVED) == before + 1, "passthrough target was fetched"
            for target in ("https://cdn.example.net/a?x=a%2Fb+z", "//cdn.example.net/media?sig=a%2Fb+z"):
                resp = request("/passthrough?" + urllib.parse.urlencode({"target": target}))
                expected_loc = "http:" + target if target.startswith("//") else target
                assert resp.status == 302 and resp.headers["location"] == expected_loc
            for target in (
                "https://user:password@cdn.example.net/a",
                "ftp://cdn.example.net/a",
                "file:///etc/passwd",
            ):
                assert request("/passthrough?" + urllib.parse.urlencode({"target": target})).status == 502
            cross_resp = request(
                "/passthrough-cross",
                headers={"Authorization": SECRET, "Cookie": SECRET, "Range": "bytes=0-31"},
            )
            assert (
                cross_resp.status == 302
                and cross_resp.headers["location"] == SIGNED_LOCATION
                and cross_resp.body == b"redirect body"
            )
            assert "set-cookie" not in cross_resp.headers and SECRET not in str(RECEIVED[-1])
            assert request("/passthrough-limit/10").status == 302, "no extra hop is needed to pass a redirect through"
            assert request("/passthrough-limit/11").status == 502
            assert request("/passthrough", headers={"Connection": "Upgrade", "Upgrade": "websocket"}).status == 502
            for target, resolved in [
                ("/media?sig=a%2Fb+z", f"http://localhost:{origin.server_port}/media?sig=a%2Fb+z"),
                ("?sig=a%2Fb+z", f"http://localhost:{origin.server_port}/passthrough?sig=a%2Fb+z"),
                ("http:media?sig=a%2Fb+z", f"http://localhost:{origin.server_port}/media?sig=a%2Fb+z"),
            ]:
                resp = request(
                    "/passthrough?" + urllib.parse.urlencode({"target": target}),
                    headers={"Host": "relative.example"},
                )
                assert resp.status == 302 and resp.headers["location"] == resolved
            target = f"http://127.0.0.1:{media_port}/media?name=cdn.example.net"
            assert (
                request(
                    "/passthrough?" + urllib.parse.urlencode({"target": target}),
                    headers={"Range": "bytes=0-31"},
                ).status
                == 206
            )
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            started = time.monotonic()
            conn.request("GET", "/passthrough-slow")
            response = conn.getresponse()
            assert response.status == 302 and response.getheader("Location") == SIGNED_LOCATION
            assert response.read(4096) == b"a" * 4096 and time.monotonic() - started < 0.8, "redirect body was buffered"
            conn.close()
            for path in ["/loop", "/invalid", "/post-cross"]:
                assert request(path, "POST", body=b"payload").status == 502
            before = len(RECEIVED)
            assert request("/endless/0").status == 502 and len(RECEIVED) - before == 11
            assert parse_json_object(request("/post-redirect", "POST", body=b"payload").body)["method"] == "GET"
            echoed = parse_json_object(request("/post-preserve", "POST", body=b"payload").body)
            assert echoed["method"] == "POST" and echoed["body"] == "payload"
            assert request("/echo", "POST", body=b"x" * 1025).status == 413
            with reserve_upload(port, lambda: request("/echo", "POST", body=b"x").status) as upload:
                assert request("/echo").status == 200, "empty API request blocked by uploads"
                upload.sendall(b"x" * 1023)
                raw_resp = http.client.HTTPResponse(upload)
                raw_resp.begin()
                assert raw_resp.status == 200
                raw_resp.read()
            gzip_resp = request("/gzip")
            assert (
                gzip_resp.headers["content-encoding"] == "gzip"
                and gzip.decompress(gzip_resp.body) == b"compressed bytes"
            )
            assert "x-remove" not in request("/hop").headers
            echoed = parse_json_object(
                request(
                    "/echo",
                    headers={
                        "Connection": "X-Remove",
                        "X-Remove": "gone",
                        "X-Forwarded-For": "attacker",
                        "CF-Connecting-IP": "attacker",
                    },
                ).body
            )
            echoed_headers = cast(dict[str, str], echoed["headers"])
            assert "x-remove" not in {k.lower(): v for k, v in echoed_headers.items()} and "attacker" not in str(echoed)
            assert request("http://attacker.invalid/echo").status == 400
            assert request("*", "OPTIONS").status == 400
            assert request("/ws", headers={"Upgrade": "websocket"}).status == 400
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                raw.sendall(b"GET /echo HTTP/1.0\r\n\r\n")
                raw_resp = http.client.HTTPResponse(raw)
                raw_resp.begin()
                assert raw_resp.status == 200 and parse_json_object(raw_resp.read())["port"] == origin.server_port
            before = len(RECEIVED)
            assert request("//attacker.invalid/echo").status == 404
            assert len(RECEIVED) == before + 1 and RECEIVED[-1].port == origin.server_port
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            started = time.monotonic()
            conn.request("GET", "/slow")
            response = conn.getresponse()
            assert response.read(4096) == b"a" * 4096 and time.monotonic() - started < 0.8, "response was buffered"
            conn.close()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as ws:
                ws.sendall(
                    b"GET /ws HTTP/1.1\r\nHost: proxy.example.com\r\nConnection: Upgrade\r\n"
                    b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                header = b""
                while b"\r\n\r\n" not in header:
                    header += ws.recv(1)
                assert b"101 Switching Protocols" in header
                ws.sendall(bytes([0x81, 0x84]) + b"abcd" + bytes(x ^ b"abcd"[i % 4] for i, x in enumerate(b"ping")))
                received = b""
                while len(received) < 6:
                    received += ws.recv(6 - len(received))
                assert received == b"\x81\x04ping"
            # Exercise the deployment playback verifier itself with a real
            # redirecting origin, ranged media and the running proxy. It must
            # accept configured redirects and reject unexpected redirects.
            verification = [
                "python3",
                str(Path(__file__).with_name("live_playback.py")),
                "--proxy",
                f"http://127.0.0.1:{port}",
                "--origin",
                f"http://127.0.0.1:{origin.server_port}",
            ]
            fixture = json.dumps(
                {
                    "token": SECRET,
                    "device_id": "fixture-device",
                    "item_id": "fixture",
                    "media_source_id": "fixture-source",
                }
            )
            start = len(RECEIVED)
            checked = subprocess.run(
                [*verification, "--passthrough-domain", "localhost", "--user-agent", "ExamplePlayer/verify"],
                input=fixture,
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert checked.returncode == 0, checked.stderr
            assert len(RECEIVED) > start
            for record in RECEIVED[start:]:
                assert {k.lower(): v for k, v in record.headers.items()}["user-agent"] == "ExamplePlayer/verify"
            checks = [parse_json_object(line) for line in checked.stdout.splitlines()]
            assert len(checks) == 4 and all(check["client_redirect"] for check in checks[:3])
            assert checks[3]["status"] == 302 and checks[3]["bytes"] == 0
            rejected = subprocess.run(verification, input=fixture, capture_output=True, text=True, timeout=20)
            assert rejected.returncode != 0
        finally:
            process.terminate()
            try:
                process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
            origin.shutdown()
            media.shutdown()
        text = "\n".join(p.read_text() for p in logs.glob("emby-proxy.log.*"))
        assert SECRET not in text and "signed%2Bvalue" not in text
        events = [parse_json_object(line) for line in text.splitlines()]
        event_fields = [cast(dict[str, object], e["fields"]) for e in events]
        assert any(fields.get("redirects") == 2 for fields in event_fields)
        assert any(fields.get("route") == "websocket" for fields in event_fields)
        assert any(
            fields.get("bytes_streamed") == 334 and fields.get("complete") is True for fields in event_fields
        ), "stream accounting missing"
        assert all("client_ip" not in fields for fields in event_fields), (
            "legacy config must not log client_ip"
        )
        print(
            "PASS: routing, redirect chains and configured passthrough, byte ranges, HEAD, "
            "request replay, credential isolation, framing, streaming, WebSockets, retention and log redaction"
        )


if __name__ == "__main__":
    main()

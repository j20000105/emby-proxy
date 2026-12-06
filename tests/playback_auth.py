#!/usr/bin/env python3
"""Exercise optional playback authorization against isolated HTTP fixtures."""
from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import http.server
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

WHITE: str = "white-test-credential-never-log"
PLAIN: str = "ordinary-test-credential-never-log"
DATA: bytes = bytes(range(256)) * 256
other_port: int = 0


@dataclass(frozen=True)
class AuthCheckRecord:
    path: str
    token: str


@dataclass(frozen=True)
class MediaRequestRecord:
    port: int
    path: str
    headers: dict[str, str]


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class CarrierCase:
    headers: list[tuple[str, str]]
    query: str


AUTH: list[AuthCheckRecord] = []
MEDIA: list[MediaRequestRecord] = []
LOCK: threading.Lock = threading.Lock()


class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"

    def _server_port(self) -> int:
        assert isinstance(self.server, http.server.HTTPServer)
        return self.server.server_port

    def log_message(self, format: str, *args: object) -> None:
        pass

    def reply(self, status: int, body: bytes = b"", headers: Mapping[str, str] | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def serve(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        token = self.headers.get("X-Emby-Token", "")
        if path.startswith("/check"):
            assert self.command == "POST"
            assert not urllib.parse.urlsplit(self.path).query
            assert not any(
                self.headers.get(k) for k in ("Cookie", "Authorization", "X-Emby-Authorization", "DeviceId")
            )
            assert int(self.headers.get("Content-Length", "0")) == 0
            assert self.headers.get("User-Agent", "").startswith("emby-proxy/")
            with LOCK:
                AUTH.append(AuthCheckRecord(path=path, token=token))
            if token == "slow":
                time.sleep(6)
            if token.startswith("parallel"):
                time.sleep(0.15)
            status = 204 if token == WHITE or token.startswith("parallel") else 403
            if token.startswith("status-"):
                status = int(token.split("-")[1])
            if path == "/check-deny":
                status = 403
            if token == "edge-html":
                return self.reply(403, b"<html>Challenge</html>", {"Cache-Control": "no-store"})
            if token == "missing-no-store":
                return self.reply(204)
            reply_headers: dict[str, str] = {"Cache-Control": "no-store"}
            if status == 302:
                reply_headers["Location"] = "/check-redirect-target"
            return self.reply(status, headers=reply_headers)
        if path == "/enter":
            return self.reply(302, headers={"Location": "/Videos/id/stream"})
        if path == "/cross-enter":
            return self.reply(302, headers={"Location": f"http://127.0.0.1:{other_port}/Videos/id/stream"})
        with LOCK:
            MEDIA.append(MediaRequestRecord(self._server_port(), self.path, dict(self.headers.items())))
        if path == "/Videos/rewrite/stream":
            return self.reply(302, headers={"Location": "/Videos/id/stream?api_key=" + PLAIN})
        if path == "/Videos/signed/stream":
            return self.reply(302, headers={"Location": f"http://127.0.0.1:{other_port}/media?sig=a%2Fb+z"})
        status = 206 if self.headers.get("Range") else 200
        return self.reply(status, DATA, {"Content-Range": "bytes 0-65535/65536"} if status == 206 else {})

    def do_GET(self) -> None:
        self.serve()

    def do_HEAD(self) -> None:
        self.serve()

    def do_POST(self) -> None:
        self.serve()

    def do_OPTIONS(self) -> None:
        self.serve()

    def do_DELETE(self) -> None:
        self.serve()


def start() -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> None:
    global other_port
    binary = Path(sys.argv[1]).resolve()
    origin, other = start(), start()
    other_port = other.server_port
    with tempfile.TemporaryDirectory(prefix="emby-auth-") as temporary:
        directory = Path(temporary)
        config = directory / "proxy.toml"
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port: int = reserve.getsockname()[1]
        base = (
            f'listen="127.0.0.1:{port}"\n'
            f'default_upstream="http://127.0.0.1:{origin.server_port}"\n'
            f'allow_private_upstreams=true\n'
            f'log_directory="{directory}/logs"\n'
            f'control_socket="{directory}/control.sock"\n'
        )

        def settings(endpoint: str | None) -> None:
            config.write_text(base + (f'playback_auth_url="{endpoint}"\n' if endpoint is not None else ""))

        def reload(endpoint: str) -> None:
            settings(endpoint)
            subprocess.run(
                [str(binary), "--config", str(config), "reload"],
                check=True,
                capture_output=True,
                timeout=10,
            )

        def request(
            path: str = "/Videos/id/stream",
            headers: Sequence[tuple[str, str]] = (),
            method: str = "GET",
        ) -> HttpResponse:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            connection.putrequest(method, path)
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            result = HttpResponse(
                status=response.status,
                headers={k.lower(): v for k, v in response.getheaders()},
                body=response.read(),
            )
            connection.close()
            return result

        def denied(
            path: str = "/Videos/id/stream",
            headers: Sequence[tuple[str, str]] = (),
            method: str = "GET",
            status: int = 403,
        ) -> None:
            before = len(MEDIA)
            result = request(path, headers, method)
            assert result.status == status, (path, method, result.status)
            assert result.headers.get("x-emby-proxy-gate") in ("deny", "conflict", "unavailable")
            assert "location" not in result.headers and "www-authenticate" not in result.headers
            assert result.headers.get("cache-control") == "no-store"
            assert len(MEDIA) == before, "unauthorized request reached the media origin"

        settings(None)
        process = subprocess.Popen(
            [str(binary), "--config", str(config)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError("proxy exited")
                try:
                    if request("/System/Info/Public").status == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            assert request().status == 200 and not AUTH
            endpoint = f"http://127.0.0.1:{origin.server_port}/check"
            reload(endpoint)
            for path in [
                "/Videos/id/stream",
                "/videos/id/ORIGINAL.mkv",
                "/EMBY/ViDeOs/id/stream/",
                "//emby//mediabrowser/Videos/id%2Fstream",
                "/%56ideos/id/%2573tream.mp4",
                "/x/../Videos/id/stream",
                "/Videos/id/stream%20",
                "/Videos/id/stream;foo",
                "/Videos%5Cid%5Cstream",
                "/emby;fmt/Videos/id/original/extra",
            ]:
                for method in ["GET", "HEAD", "POST", "OPTIONS", "DELETE"]:
                    denied(path, method=method)
            denied(headers=[("Upgrade", "websocket"), ("Connection", "Upgrade")])
            denied(headers=[("X-HTTP-Method-Override", "GET")], method="POST")
            denied(headers=[("Content-Length", "1000")], method="POST")  # no body is sent
            assert not AUTH, "missing tokens contacted authorization service"
            for path in [
                "/Items/id/PlaybackInfo",
                "/Items/id/Download",
                "/Items/id/Images/Primary",
                "/Videos/id/hls/segment.ts",
                "/Videos/id/master.m3u8",
                "/Audio/id/stream",
                "/embywebsocket",
            ]:
                assert request(path).status == 200
            for _ in range(2):
                denied(headers=[("X-Emby-Token", PLAIN)])
            assert sum(rec.token == PLAIN for rec in AUTH) == 2, "failure was cached"
            for status in (200, 201, 302, 401, 500):
                denied(headers=[("X-Emby-Token", f"status-{status}")], status=401 if status == 401 else 503)
            for token in ("edge-html", "missing-no-store"):
                denied(headers=[("X-Emby-Token", token)], status=503)
            assert not any(rec.path == "/check-redirect-target" for rec in AUTH)
            for name in (
                "api_key",
                "api%5Fkey",
                "APIKEY",
                "access_token",
                "X-Emby-Token",
                "X-MediaBrowser-Token",
                "token",
            ):
                denied("/Videos/id/stream?" + name + "=" + PLAIN, [("X-Emby-Token", WHITE)])
            for name in ("X-Emby-Token", "X-MediaBrowser-Token", "token", "Authorization", "X-Emby-Authorization"):
                denied(headers=[("X-Emby-Token", WHITE), (name, PLAIN)])
            denied(
                headers=[
                    ("X-Emby-Token", WHITE),
                    ("Connection", "X-Emby-Authorization"),
                    ("X-Emby-Authorization", f'Emby Token="{PLAIN}"'),
                ]
            )
            denied(headers=[("X-Emby-Token", WHITE), ("Connection", "X-Emby-Token")])
            denied(headers=[("X-Emby-Token", WHITE), ("Cookie", "token=" + PLAIN)])
            for header in ("Authorization", "X-Emby-Authorization"):
                for scheme in ("Emby", "MediaBrowser"):
                    denied(
                        headers=[
                            ("X-Emby-Token", WHITE),
                            (header, f'Emby Client="Player", {scheme} Token="{PLAIN}"'),
                        ]
                    )
                    denied(
                        headers=[
                            ("X-Emby-Token", WHITE),
                            (header, f'MediaBrowser Token="{WHITE}", {scheme} Token="{PLAIN}"'),
                        ]
                    )
                denied(headers=[("X-Emby-Token", WHITE), (header, f'Emby Client="x, Token={PLAIN}"')])
            carriers = [
                CarrierCase([("X-Emby-Token", WHITE)], ""),
                CarrierCase([], "?api_key=" + WHITE),
                CarrierCase([("X-Emby-Authorization", f'Emby Client="Test", Token="{WHITE}"')], ""),
                CarrierCase([("Authorization", f"Bearer {WHITE}")], ""),
                CarrierCase(
                    [
                        ("X-Emby-Token", WHITE),
                        ("Authorization", 'MediaBrowser Client="Player, version", Device="TV"'),
                    ],
                    "",
                ),
                CarrierCase(
                    [
                        ("X-Emby-Token", WHITE),
                        ("X-Emby-Authorization", 'Emby Client="Player", Device="TV"'),
                    ],
                    "",
                ),
            ]
            for carrier in carriers:
                result = request("/Videos/id/stream" + carrier.query, [*carrier.headers, ("Range", "bytes=0-65535")])
                assert result.status == 206 and result.body == DATA
                assert MEDIA[-1].headers["x-emby-token"] == WHITE
                assert request("/Videos/id/stream" + carrier.query, carrier.headers, "HEAD").status == 200
            assert sum(rec.token == WHITE for rec in AUTH) == 1, "success not reused across carriers and HEAD"
            denied("/enter", [])
            denied("/cross-enter", [("X-Emby-Token", WHITE)])
            before = len(MEDIA)
            result = request("/Videos/rewrite/stream", [("X-Emby-Token", WHITE)])
            assert result.status == 403 and len(MEDIA) == before + 1, "redirect credentials were not rechecked"
            assert request("/Videos/signed/stream", [("X-Emby-Token", WHITE)]).status == 200
            assert MEDIA[-1].path == "/media?sig=a%2Fb+z"
            assert not any(k.lower() in ("x-emby-token", "authorization", "cookie") for k in MEDIA[-1].headers)

            def parallel_request(_: int) -> int:
                return request(headers=[("X-Emby-Token", "parallel-one")]).status

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
                results = list(pool.map(parallel_request, range(20)))
            assert results == [200] * 20
            assert sum(rec.token == "parallel-one" for rec in AUTH) == 1
            reload(endpoint)
            assert request(headers=[("X-Emby-Token", WHITE)]).status == 200
            assert sum(rec.token == WHITE for rec in AUTH) == 2
            reload(endpoint.replace("/check", "/check-deny"))
            denied(headers=[("X-Emby-Token", WHITE)])
            reload(endpoint)
            start_time = time.monotonic()
            denied(headers=[("X-Emby-Token", "slow")], status=503)
            assert time.monotonic() - start_time < 5.8
            reload("")
            assert request().status == 200
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        logs = "".join(p.read_text() for p in (directory / "logs").glob("*"))
        for token in (WHITE, PLAIN):
            assert token not in logs and hashlib.sha256(token.encode()).hexdigest() not in logs
        assert '"gate":"hit"' in logs and '"gate":"conflict"' in logs
    origin.shutdown()
    other.shutdown()
    print(
        "PASS: optional gate, core aliases/methods, credential binding, success cache, "
        "singleflight, timeout, reload, Range/HEAD and redirect isolation"
    )


if __name__ == "__main__":
    main()

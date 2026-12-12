#!/usr/bin/env python3
"""Compare a real origin redirect and proxied byte ranges, without printing secrets.

Read fixture JSON from stdin: token, device_id, item_id, media_source_id.
No login/session mutations, filesystem scans, or full-media downloads.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, cast

REDIRECTS: tuple[int, ...] = (301, 302, 303, 307, 308)
CredentialCarrierKind = Literal["header", "query", "authorization", "metadata"]


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class FollowResult:
    response: HttpResponse
    passthrough_status: int | None


@dataclass(frozen=True)
class PlaybackFixture:
    token: str
    device_id: str
    item_id: str
    media_source_id: str

    @classmethod
    def from_json(cls, data: object) -> PlaybackFixture:
        if not isinstance(data, dict):
            raise ValueError("fixture must be a JSON object")
        raw = cast(dict[object, object], data)
        token = raw.get("token")
        device_id = raw.get("device_id")
        item_id = raw.get("item_id")
        media_source_id = raw.get("media_source_id")
        if not (
            isinstance(token, str)
            and isinstance(device_id, str)
            and isinstance(item_id, str)
            and isinstance(media_source_id, str)
        ):
            raise ValueError("fixture fields must be strings")
        return cls(
            token=token,
            device_id=device_id,
            item_id=item_id,
            media_source_id=media_source_id,
        )

    def stream_path(self) -> str:
        query = urllib.parse.urlencode(
            {
                "Static": "true",
                "DeviceId": self.device_id,
                "MediaSourceId": self.media_source_id,
            }
        )
        return "/Videos/" + urllib.parse.quote(self.item_id, safe="") + "/stream?" + query


@dataclass(frozen=True)
class RangeCheck:
    label: str
    byte_range: str


@dataclass(frozen=True)
class CheckSummary:
    check: str
    status: int
    bytes: int
    sha256: str | None = None
    client_redirect: bool | None = None

    def to_json_dict(self) -> dict[str, str | int | bool]:
        payload: dict[str, str | int | bool] = {
            "check": self.check,
            "status": self.status,
            "bytes": self.bytes,
        }
        if self.sha256 is not None:
            payload["sha256"] = self.sha256
        if self.client_redirect is not None:
            payload["client_redirect"] = self.client_redirect
        return payload


@dataclass(frozen=True)
class CliOptions:
    proxy: str
    origin: str
    user_agent: str
    passthrough_domains: list[str]
    follow_domains: list[str] | None
    credential_carrier: CredentialCarrierKind


def matches_domain(url: str, domains: Sequence[str]) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower().removesuffix(".")
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def follow(
    url: str,
    headers: Mapping[str, str],
    should_passthrough: Callable[[str], bool],
    method: str = "GET",
    retries: int = 0,
) -> FollowResult:
    passthrough_status: int | None = None
    for _ in range(11):
        response = fetch(url, headers, method, retries=retries)
        if response.status not in REDIRECTS:
            return FollowResult(response=response, passthrough_status=passthrough_status)
        url = urllib.parse.urljoin(url, response.headers["location"])
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https") or parsed.username is not None or parsed.password is not None:
            raise RuntimeError("invalid playback redirect")
        if passthrough_status is None and should_passthrough(url):
            passthrough_status = response.status
    raise RuntimeError("playback redirect limit exceeded")


def fetch(
    url: str,
    headers: Mapping[str, str],
    method: str = "GET",
    limit: int = 65536,
    retries: int = 0,
) -> HttpResponse:
    target = urllib.parse.urlsplit(url)
    if (
        target.scheme not in ("http", "https")
        or not target.hostname
        or target.username is not None
        or target.password is not None
    ):
        raise RuntimeError("invalid playback URL")
    for attempt in range(retries + 1):
        conn: http.client.HTTPConnection
        if target.scheme == "https":
            conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=90)
        else:
            conn = http.client.HTTPConnection(target.hostname, target.port, timeout=90)
        try:
            conn.request(
                method,
                urllib.parse.urlunsplit(("", "", target.path or "/", target.query, "")),
                headers=dict(headers),
            )
            response = conn.getresponse()
            body = response.read(limit + 1) if method != "HEAD" else b""
            result = HttpResponse(
                status=response.status,
                headers={k.lower(): v for k, v in response.getheaders()},
                body=body,
            )
        except (ConnectionResetError, http.client.RemoteDisconnected):
            conn.close()
            if attempt >= retries:
                raise
            time.sleep(0.2 * (attempt + 1))
            continue
        conn.close()
        if len(body) > limit:
            raise RuntimeError("upstream ignored bounded byte range")
        return result
    raise RuntimeError("unreachable")


def parse_args() -> CliOptions:
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--user-agent", default="emby-proxy-verification/1.0")
    parser.add_argument("--passthrough-domain", action="append", default=[])
    parser.add_argument("--follow-domains", nargs="*", default=None)
    parser.add_argument(
        "--credential-carrier",
        choices=("header", "query", "authorization", "metadata"),
        default="header",
    )
    ns = parser.parse_args()
    raw_passthrough = cast(list[str], ns.passthrough_domain)
    raw_follow = cast(list[str] | None, ns.follow_domains)
    passthrough_domains = [domain.lower().removesuffix(".") for domain in raw_passthrough]
    follow_domains: list[str] | None = None
    if raw_follow is not None:
        if passthrough_domains:
            parser.error("follow domains and passthrough domains cannot be combined")
        follow_domains = [domain.lower().removesuffix(".") for domain in raw_follow]
    return CliOptions(
        proxy=cast(str, ns.proxy),
        origin=cast(str, ns.origin),
        user_agent=cast(str, ns.user_agent),
        passthrough_domains=passthrough_domains,
        follow_domains=follow_domains,
        credential_carrier=cast(CredentialCarrierKind, ns.credential_carrier),
    )


def main() -> None:
    options = parse_args()
    if options.follow_domains is not None:
        follow_domains = options.follow_domains

        def should_passthrough(url: str) -> bool:
            return not matches_domain(url, follow_domains)
    else:
        passthrough_domains = options.passthrough_domains

        def should_passthrough(url: str) -> bool:
            return matches_domain(url, passthrough_domains)

    fixture = PlaybackFixture.from_json(json.load(sys.stdin))
    path = fixture.stream_path()
    authenticated: dict[str, str] = {
        "X-Emby-Token": fixture.token,
        "User-Agent": options.user_agent,
    }
    if options.credential_carrier == "query":
        authenticated.pop("X-Emby-Token")
        path += "&api_key=" + urllib.parse.quote(fixture.token, safe="")
    elif options.credential_carrier == "authorization":
        authenticated.pop("X-Emby-Token")
        authenticated["X-Emby-Authorization"] = 'Emby Token="' + fixture.token + '"'
    elif options.credential_carrier == "metadata":
        authenticated["Authorization"] = 'MediaBrowser Client="Proxy verification", Device="Test"'

    range_checks = [
        RangeCheck("start", "bytes=0-65535"),
        RangeCheck("seek", "bytes=1048576-1114111"),
        RangeCheck("tail", "bytes=-65536"),
    ]
    for check in range_checks:
        headers = {**authenticated, "Range": check.byte_range}
        origin_response = fetch(options.origin + path, headers, retries=2)
        if origin_response.status not in REDIRECTS:
            raise RuntimeError(f"origin did not redirect for {check.label}: HTTP {origin_response.status}")
        target = urllib.parse.urljoin(options.origin + path, origin_response.headers["location"])
        safe_headers = {"Range": check.byte_range, "User-Agent": authenticated["User-Agent"]}
        direct_follow = follow(target, safe_headers, should_passthrough, retries=2)
        direct_response = direct_follow.response
        expected_redirect = origin_response.status if should_passthrough(target) else direct_follow.passthrough_status
        actual_response = fetch(options.proxy.rstrip("/") + path, headers)
        client_redirect = actual_response.status in REDIRECTS
        if expected_redirect is not None:
            assert actual_response.status == expected_redirect
            actual_target = urllib.parse.urljoin(options.proxy.rstrip("/") + path, actual_response.headers["location"])
            assert should_passthrough(actual_target)
            actual_response = follow(actual_target, safe_headers, should_passthrough).response
        else:
            assert "location" not in actual_response.headers
        if direct_response.status != 206 or actual_response.status != 206:
            raise RuntimeError(
                f"range {check.label}: direct={direct_response.status}, proxy={actual_response.status}"
            )
        assert actual_response.headers["content-range"] == direct_response.headers["content-range"]
        assert len(actual_response.body) == 65536 and actual_response.body == direct_response.body
        summary = CheckSummary(
            check=check.label,
            status=actual_response.status,
            bytes=len(actual_response.body),
            sha256=hashlib.sha256(actual_response.body).hexdigest(),
            client_redirect=client_redirect,
        )
        print(json.dumps(summary.to_json_dict()), flush=True)
    # HEAD is passed through unchanged; Emby may answer from its own backend
    # instead of the GET-only media redirect handler.
    head_response = fetch(options.proxy.rstrip("/") + path, authenticated, "HEAD")
    client_status = head_response.status
    if head_response.status in REDIRECTS:
        target = urllib.parse.urljoin(options.proxy.rstrip("/") + path, head_response.headers["location"])
        assert should_passthrough(target)
        head_response = follow(
            target,
            {"User-Agent": authenticated["User-Agent"]},
            should_passthrough,
            "HEAD",
        ).response
    assert head_response.status in (200, 206) and not head_response.body, f"HEAD failed: {head_response.status}"
    head_summary = CheckSummary(check="HEAD", status=client_status, bytes=0)
    print(json.dumps(head_summary.to_json_dict()), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Exception strings from network libraries can contain signed URLs.
        print("Playback verification failed: " + type(error).__name__, file=sys.stderr)
        sys.exit(1)

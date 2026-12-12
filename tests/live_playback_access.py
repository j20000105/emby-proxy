#!/usr/bin/env python3
"""Check a real ordinary-user fixture without printing credentials or URLs."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from live_playback import REDIRECTS, PlaybackFixture, fetch, follow, matches_domain


@dataclass(frozen=True)
class CredentialCarrier:
    label: str
    headers: dict[str, str]
    query_suffix: str


@dataclass(frozen=True)
class AliasAcceptance:
    carrier: str
    method: str
    origin: int
    proxy: int
    allowed_proxy: int | None

    def to_dict(self) -> dict[str, str | int | None]:
        return {
            "carrier": self.carrier,
            "method": self.method,
            "origin": self.origin,
            "proxy": self.proxy,
            "allowed_proxy": self.allowed_proxy,
        }


@dataclass(frozen=True)
class AccessCliOptions:
    proxy: str
    origin: str
    user_agent: str
    follow_domains: list[str]
    allowed_fixture: Path


def credential_aliases(fixture: PlaybackFixture) -> list[CredentialCarrier]:
    aliases: list[CredentialCarrier] = [
        CredentialCarrier(name, {name: fixture.token}, "")
        for name in ("X-Emby-Token", "X-MediaBrowser-Token", "token")
    ]
    aliases += [
        CredentialCarrier(
            "query:" + name,
            {},
            "&" + name + "=" + urllib.parse.quote(fixture.token, safe=""),
        )
        for name in ("api_key", "ApiKey", "access_token", "X-Emby-Token", "X-MediaBrowser-Token", "token")
    ]
    aliases += [
        CredentialCarrier(
            header + ":" + scheme,
            {header: f'{scheme} Token="{fixture.token}"'},
            "",
        )
        for header in ("Authorization", "X-Emby-Authorization")
        for scheme in ("Emby", "MediaBrowser")
    ]
    aliases += [
        CredentialCarrier("Bearer", {"Authorization": "Bearer " + fixture.token}, ""),
        CredentialCarrier("cookie:token", {"Cookie": "token=" + fixture.token}, ""),
        CredentialCarrier("cookie:Authorization", {"Cookie": "Authorization=" + fixture.token}, ""),
    ]
    return aliases


def playback_path(fixture: PlaybackFixture) -> str:
    return fixture.stream_path()


def parse_args() -> AccessCliOptions:
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--user-agent", default="emby-proxy-verification/1.0")
    parser.add_argument("--follow-domains", nargs="*", required=True)
    parser.add_argument(
        "--allowed-fixture",
        required=True,
        help="private whitelist fixture file; never put its contents in arguments",
    )
    ns = parser.parse_args()
    raw_domains = cast(list[str], ns.follow_domains)
    return AccessCliOptions(
        proxy=cast(str, ns.proxy),
        origin=cast(str, ns.origin),
        user_agent=cast(str, ns.user_agent),
        follow_domains=[domain.lower().removesuffix(".") for domain in raw_domains],
        allowed_fixture=Path(cast(str, ns.allowed_fixture)),
    )


def main() -> None:
    options = parse_args()
    fixture = PlaybackFixture.from_json(json.load(sys.stdin))
    with options.allowed_fixture.open(encoding="utf-8") as source:
        allowed = PlaybackFixture.from_json(json.load(source))
    item = urllib.parse.quote(fixture.item_id, safe="")
    query = urllib.parse.urlencode(
        {
            "Static": "true",
            "DeviceId": fixture.device_id,
            "MediaSourceId": fixture.media_source_id,
        }
    )
    path = f"/Videos/{item}/stream?{query}"
    user_agent = options.user_agent
    headers = {"X-Emby-Token": fixture.token, "User-Agent": user_agent, "Range": "bytes=0-65535"}
    # Establish that the ordinary session is valid and can play on its origin.
    origin_probe = fetch(options.origin.rstrip("/") + path, headers, retries=2)
    if origin_probe.status not in REDIRECTS and origin_probe.status != 206:
        raise RuntimeError("ordinary origin fixture is not playable")
    carriers: list[CredentialCarrier] = [
        CredentialCarrier("header", {"X-Emby-Token": fixture.token}, ""),
        CredentialCarrier("query", {}, "&api_key=" + urllib.parse.quote(fixture.token, safe="")),
        CredentialCarrier("authorization", {"X-Emby-Authorization": f'Emby Token="{fixture.token}"'}, ""),
    ]
    checks = 0
    for prefix, action in [
        ("", "stream"),
        ("/emby", "stream.mkv"),
        ("/mediabrowser", "original"),
        ("", "stream%20"),
        ("", "stream/"),
        ("/EMBY", "ORIGINAL.mkv"),
    ]:
        for carrier in carriers:
            for method in ("GET", "HEAD"):
                target = options.proxy.rstrip("/") + f"{prefix}/Videos/{item}/{action}?{query}{carrier.query_suffix}"
                response = fetch(
                    target,
                    {**carrier.headers, "User-Agent": user_agent, "Range": "bytes=0-65535"},
                    method,
                )
                if (
                    response.status != 403
                    or response.headers.get("x-emby-proxy-gate") != "deny"
                    or "location" in response.headers
                ):
                    raise RuntimeError("ordinary playback gate did not reject locally")
                checks += 1

    def should_passthrough(url: str) -> bool:
        return not matches_domain(url, options.follow_domains)

    # Inventory origin acceptance independently: native HEAD and emby-pro GET
    # can recognize different aliases. Every alias must still reject locally.
    acceptance: list[dict[str, str | int | None]] = []
    for ordinary_carrier, white_carrier in zip(credential_aliases(fixture), credential_aliases(allowed), strict=True):
        for method in ("GET", "HEAD"):
            request_headers = {**ordinary_carrier.headers, "User-Agent": user_agent, "Range": "bytes=0-65535"}
            origin_url = options.origin.rstrip("/") + path + ordinary_carrier.query_suffix
            proxy_url = options.proxy.rstrip("/") + path + ordinary_carrier.query_suffix
            origin_resp = fetch(origin_url, request_headers, method, retries=2)
            proxy_resp = fetch(proxy_url, request_headers, method)
            if (
                proxy_resp.status != 403
                or proxy_resp.headers.get("x-emby-proxy-gate") != "deny"
                or "location" in proxy_resp.headers
            ):
                raise RuntimeError("credential alias was not rejected locally")
            allowed_status: int | None = None
            if origin_resp.status in (*REDIRECTS, 200, 206):
                # A denial alone cannot distinguish unsupported aliases from a
                # checked token. Prove every origin-accepted alias also allows
                # the whitelist session through the same playback path.
                white_headers = {**white_carrier.headers, "User-Agent": user_agent, "Range": "bytes=0-65535"}
                target = options.proxy.rstrip("/") + playback_path(allowed) + white_carrier.query_suffix
                white_resp = fetch(target, white_headers, method)
                if white_resp.status in REDIRECTS:
                    target = urllib.parse.urljoin(target, white_resp.headers.get("location", ""))
                    parsed = urllib.parse.urlsplit(target)
                    if (
                        parsed.scheme not in ("https", "http")
                        or parsed.username is not None
                        or parsed.password is not None
                        or matches_domain(target, options.follow_domains)
                    ):
                        raise RuntimeError("unexpected client-visible redirect for accepted alias")
                    safe_headers = {"User-Agent": user_agent, "Range": "bytes=0-65535"}
                    white_resp = follow(target, safe_headers, should_passthrough, method).response
                allowed_status = white_resp.status
                if (method == "GET" and (allowed_status != 206 or len(white_resp.body) != 65536)) or (
                    method == "HEAD" and allowed_status not in (200, 206)
                ):
                    raise RuntimeError("origin-accepted alias did not allow whitelist playback")
            acceptance.append(
                AliasAcceptance(
                    carrier=ordinary_carrier.label,
                    method=method,
                    origin=origin_resp.status,
                    proxy=proxy_resp.status,
                    allowed_proxy=allowed_status,
                ).to_dict()
            )
            checks += 1
    missing_resp = fetch(options.proxy.rstrip("/") + path, {"User-Agent": user_agent}, "HEAD")
    if missing_resp.status != 403 or missing_resp.headers.get("x-emby-proxy-gate") != "deny":
        raise RuntimeError("missing credential did not reject locally")
    public_resp = fetch(options.proxy.rstrip("/") + "/System/Info/Public", {"User-Agent": user_agent})
    if public_resp.status != 200:
        raise RuntimeError("non-playback browsing was affected")
    print(
        json.dumps(
            {
                "check": "ordinary-user-playback-denied",
                "status": 403,
                "cases": checks + 1,
                "non_playback": 200,
                "origin_alias_acceptance": acceptance,
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Playback access verification failed: " + type(error).__name__, file=sys.stderr)
        sys.exit(1)

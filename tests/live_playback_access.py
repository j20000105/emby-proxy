#!/usr/bin/env python3
"""Check a real ordinary-user fixture without printing credentials or URLs."""
import argparse
import json
import sys
import urllib.parse
from live_playback import fetch, follow, matches_domain, REDIRECTS


def credential_aliases(fixture):
    aliases = [(name, {name: fixture['token']}, '') for name in ('X-Emby-Token', 'X-MediaBrowser-Token', 'token')]
    aliases += [('query:' + name, {}, '&' + name + '=' + urllib.parse.quote(fixture['token'], safe=''))
                for name in ('api_key', 'ApiKey', 'access_token', 'X-Emby-Token', 'X-MediaBrowser-Token', 'token')]
    aliases += [(header + ':' + scheme, {header: f'{scheme} Token="{fixture["token"]}"'}, '')
                for header in ('Authorization', 'X-Emby-Authorization') for scheme in ('Emby', 'MediaBrowser')]
    aliases += [('Bearer', {'Authorization': 'Bearer ' + fixture['token']}, ''),
                ('cookie:token', {'Cookie': 'token=' + fixture['token']}, ''),
                ('cookie:Authorization', {'Cookie': 'Authorization=' + fixture['token']}, '')]
    return aliases


def playback_path(fixture):
    item = urllib.parse.quote(fixture['item_id'], safe='')
    query = urllib.parse.urlencode({'Static': 'true', 'DeviceId': fixture['device_id'], 'MediaSourceId': fixture['media_source_id']})
    return f'/Videos/{item}/stream?{query}'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--proxy', required=True)
    parser.add_argument('--origin', required=True)
    parser.add_argument('--follow-domains', nargs='*', required=True)
    parser.add_argument('--allowed-fixture', required=True, help='private whitelist fixture file; never put its contents in arguments')
    args = parser.parse_args()
    fixture = json.load(sys.stdin)
    with open(args.allowed_fixture) as source:
        allowed = json.load(source)
    item = urllib.parse.quote(fixture['item_id'], safe='')
    query = urllib.parse.urlencode({'Static': 'true', 'DeviceId': fixture['device_id'], 'MediaSourceId': fixture['media_source_id']})
    path = f'/Videos/{item}/stream?{query}'
    headers = {'X-Emby-Token': fixture['token'], 'User-Agent': 'emby-proxy-verification/1.0', 'Range': 'bytes=0-65535'}
    # Establish that the ordinary session is valid and can play on its origin.
    status, _, _ = fetch(args.origin.rstrip('/') + path, headers)
    if status not in REDIRECTS and status != 206:
        raise RuntimeError('ordinary origin fixture is not playable')
    carriers = [({'X-Emby-Token': fixture['token']}, ''),
                ({}, '&api_key=' + urllib.parse.quote(fixture['token'], safe='')),
                ({'X-Emby-Authorization': f'Emby Token="{fixture["token"]}"'}, '')]
    checks = 0
    for prefix, action in [('', 'stream'), ('/emby', 'stream.mkv'), ('/mediabrowser', 'original'),
                           ('', 'stream%20'), ('', 'stream/'), ('/EMBY', 'ORIGINAL.mkv')]:
        for credential, extra in carriers:
            for method in ('GET', 'HEAD'):
                target = args.proxy.rstrip('/') + f'{prefix}/Videos/{item}/{action}?{query}{extra}'
                status, response, _ = fetch(target, {**credential, 'User-Agent': headers['User-Agent'], 'Range': 'bytes=0-65535'}, method)
                if status != 403 or response.get('x-emby-proxy-gate') != 'deny' or 'location' in response:
                    raise RuntimeError('ordinary playback gate did not reject locally')
                checks += 1
    # Inventory origin acceptance independently: native HEAD and emby-pro GET
    # can recognize different aliases. Every alias must still reject locally.
    acceptance = []
    for (label, credential, extra), (_, white_credential, white_extra) in zip(credential_aliases(fixture), credential_aliases(allowed), strict=True):
        for method in ('GET', 'HEAD'):
            request_headers = {**credential, 'User-Agent': headers['User-Agent'], 'Range': 'bytes=0-65535'}
            origin_status, _, _ = fetch(args.origin.rstrip('/') + path + extra, request_headers, method)
            proxy_status, response, _ = fetch(args.proxy.rstrip('/') + path + extra, request_headers, method)
            if proxy_status != 403 or response.get('x-emby-proxy-gate') != 'deny' or 'location' in response:
                raise RuntimeError('credential alias was not rejected locally')
            allowed_status = None
            if origin_status in (*REDIRECTS, 200, 206):
                # A denial alone cannot distinguish unsupported aliases from a
                # checked token. Prove every origin-accepted alias also allows
                # the whitelist session through the same playback path.
                white_headers = {**white_credential, 'User-Agent': headers['User-Agent'], 'Range': 'bytes=0-65535'}
                target = args.proxy.rstrip('/') + playback_path(allowed) + white_extra
                allowed_status, white_response, body = fetch(target, white_headers, method)
                if allowed_status in REDIRECTS:
                    target = urllib.parse.urljoin(target, white_response.get('location', ''))
                    parsed = urllib.parse.urlsplit(target)
                    if parsed.scheme not in ('https', 'http') or parsed.username is not None or parsed.password is not None or matches_domain(target, args.follow_domains):
                        raise RuntimeError('unexpected client-visible redirect for accepted alias')
                    safe_headers = {'User-Agent': headers['User-Agent'], 'Range': 'bytes=0-65535'}
                    allowed_status, _, body, _ = follow(target, safe_headers, lambda url: not matches_domain(url, args.follow_domains), method)
                if (method == 'GET' and (allowed_status != 206 or len(body) != 65536)) or (method == 'HEAD' and allowed_status not in (200, 206)):
                    raise RuntimeError('origin-accepted alias did not allow whitelist playback')
            acceptance.append({'carrier': label, 'method': method, 'origin': origin_status, 'proxy': proxy_status, 'allowed_proxy': allowed_status})
            checks += 1
    status, response, _ = fetch(args.proxy.rstrip('/') + path, {'User-Agent': headers['User-Agent']}, 'HEAD')
    if status != 403 or response.get('x-emby-proxy-gate') != 'deny':
        raise RuntimeError('missing credential did not reject locally')
    status, _, _ = fetch(args.proxy.rstrip('/') + '/System/Info/Public', {'User-Agent': headers['User-Agent']})
    if status != 200:
        raise RuntimeError('non-playback browsing was affected')
    print(json.dumps({'check': 'ordinary-user-playback-denied', 'status': 403, 'cases': checks + 1, 'non_playback': 200, 'origin_alias_acceptance': acceptance}), flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('Playback access verification failed: ' + type(error).__name__, file=sys.stderr)
        sys.exit(1)

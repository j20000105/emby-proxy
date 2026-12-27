mod cli;
mod config;
mod control;
mod logging;
mod network;
mod playback_auth;
mod tls;

use anyhow::{Context, Result};
use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version, header},
};
use config::{Config, canonical_header_key, normalize_strict_domain, parse_authority_host_port};
use futures_util::StreamExt;
use logging::Access;
use reqwest::{Client, Url};
use std::{
    collections::HashSet,
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::pin,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

struct App {
    config: Config,
    client: Client,
    body_budget: Arc<tokio::sync::Semaphore>,
    auth_limits: Arc<playback_auth::Limits>,
    playback_auth: Option<playback_auth::Gate>,
    tls_key: Option<Arc<rustls::sign::CertifiedKey>>,
}

struct Shared {
    current: RwLock<Arc<App>>,
    path: Option<PathBuf>,
    reload_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for Shared {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let app = self.snapshot();
        let key = app.tls_key.as_ref()?;
        tls::select_cert(key, app.config.tls_allowed_hosts.as_deref(), client_hello)
    }
}

#[derive(Clone, Debug)]
struct ClientInfo {
    addr: SocketAddr,
    sni: Option<String>,
}

fn canonical_client_ip(ip: IpAddr) -> String {
    ip.to_canonical().to_string()
}

fn http_version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/unknown",
    }
}

impl Shared {
    fn snapshot(&self) -> Arc<App> {
        self.current
            .read()
            .expect("configuration lock poisoned")
            .clone()
    }

    async fn reload(&self) -> Result<()> {
        let _reload = self.reload_lock.lock().await;
        let path = self
            .path
            .as_deref()
            .context("service has no configuration file")?;
        let config = Config::load(Some(path)).context("configuration validation failed")?;
        let previous = self.snapshot();
        previous.config.validate_reload(&config)?;
        // Renewed certificate files are validated with the rest of the file;
        // an unreadable or mismatched pair rejects the whole reload.
        let key = config
            .tls_files()
            .map(|(certificate, private_key)| tls::load_key(certificate, private_key))
            .transpose()?;
        // Fully construct the replacement (including renewed TLS credentials)
        // before publishing a single atomic snapshot. In-flight requests keep
        // their snapshot and the shared body budget.
        let next = Arc::new(build_app(
            config,
            previous.body_budget.clone(),
            previous.auth_limits.clone(),
            key,
        )?);
        let routes = next.config.routes.len();
        let tls = next.tls_key.is_some();
        *self.current.write().expect("configuration lock poisoned") = next;
        tracing::info!(routes, tls, "configuration reloaded");
        Ok(())
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: HashSet<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(canonical_header_key)
        .collect();
    if !nominated.is_empty() {
        let to_remove: Vec<_> = headers
            .keys()
            .filter(|k| nominated.contains(&canonical_header_key(k.as_str())))
            .cloned()
            .collect();
        for name in to_remove {
            headers.remove(&name);
        }
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn coalesce_h2_cookies(headers: &mut HeaderMap) {
    // RFC 9113 §8.2.3: concatenate split HTTP/2 Cookie header fields with "; "
    // before forwarding so HTTP/1.1 upstreams observe one Cookie header.
    let mut cookies = headers.get_all(header::COOKIE).iter();
    let Some(first) = cookies.next() else {
        return;
    };
    let Some(second) = cookies.next() else {
        return;
    };
    let mut joined = Vec::with_capacity(first.len() + second.len() + 2);
    joined.extend_from_slice(first.as_bytes());
    joined.extend_from_slice(b"; ");
    joined.extend_from_slice(second.as_bytes());
    for extra in cookies {
        joined.extend_from_slice(b"; ");
        joined.extend_from_slice(extra.as_bytes());
    }
    if let Ok(value) = HeaderValue::from_bytes(&joined) {
        headers.insert(header::COOKIE, value);
    }
}

fn cross_origin_headers(headers: &HeaderMap) -> HeaderMap {
    // Credentials for Emby must never be sent to a redirected storage/CDN origin.
    let mut safe = HeaderMap::new();
    for name in [
        "accept",
        "accept-language",
        "accept-encoding",
        "user-agent",
        "range",
        "if-range",
        "if-none-match",
        "if-modified-since",
        "if-match",
        "if-unmodified-since",
    ] {
        for value in headers.get_all(name) {
            safe.append(name, value.clone());
        }
    }
    safe
}

fn target_url(origin: &str, uri: &axum::http::Uri, version: Version) -> Result<Url> {
    anyhow::ensure!(
        uri.path().starts_with('/') && (version == Version::HTTP_2 || uri.authority().is_none()),
        "request target must use origin form"
    );
    // Concatenation keeps a client path beginning // from replacing the origin.
    Ok(Url::parse(&format!(
        "{}{}",
        origin.trim_end_matches('/'),
        uri.path_and_query().map_or("/", |v| v.as_str())
    ))?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RequestRejection {
    status: StatusCode,
    reason: &'static str,
}

fn resolve_request_host(
    version: Version,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    scheme: &'static str,
    tls_sni: Option<&str>,
    tls_allowed_hosts: Option<&[String]>,
) -> std::result::Result<Option<String>, RequestRejection> {
    if version == Version::HTTP_2 {
        if uri.scheme_str() != Some(scheme) {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "invalid_scheme",
            });
        }
        if !uri.path().starts_with('/') {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "invalid_target",
            });
        }
    } else if uri.scheme().is_some() || uri.authority().is_some() || !uri.path().starts_with('/') {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "invalid_target",
        });
    }

    let strict_tls = scheme == "https" && tls_allowed_hosts.is_some();
    let mut host_values = headers.get_all(header::HOST).iter();
    let header_host = match (host_values.next(), host_values.next()) {
        (_, Some(_)) => {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "duplicate_host",
            });
        }
        (Some(raw), None) => {
            let parsed = raw.to_str().ok().and_then(parse_authority_host_port);
            if parsed.is_none() && (strict_tls || version == Version::HTTP_2) {
                return Err(RequestRejection {
                    status: StatusCode::BAD_REQUEST,
                    reason: "invalid_host",
                });
            }
            parsed
        }
        (None, None) => None,
    };

    let authority_host = if version == Version::HTTP_2 {
        match uri.authority() {
            Some(authority) => Some(parse_authority_host_port(authority.as_str()).ok_or(
                RequestRejection {
                    status: StatusCode::BAD_REQUEST,
                    reason: "invalid_authority",
                },
            )?),
            None => None,
        }
    } else {
        None
    };

    if let (Some((auth_host, auth_port)), Some((hdr_host, hdr_port))) =
        (&authority_host, &header_host)
    {
        let default_port = if scheme == "https" { 443 } else { 80 };
        if auth_host != hdr_host
            || auth_port.unwrap_or(default_port) != hdr_port.unwrap_or(default_port)
        {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "conflicting_host_authority",
            });
        }
    }

    let effective_host = authority_host.or(header_host).map(|(host, _)| host);

    if let Some(allowed) = tls_allowed_hosts
        && scheme == "https"
    {
        let sni = tls_sni
            .ok_or(RequestRejection {
                status: StatusCode::MISDIRECTED_REQUEST,
                reason: "missing_sni",
            })
            .and_then(|raw| {
                normalize_strict_domain(raw).ok_or(RequestRejection {
                    status: StatusCode::MISDIRECTED_REQUEST,
                    reason: "invalid_sni",
                })
            })?;
        if allowed.binary_search(&sni).is_err() {
            return Err(RequestRejection {
                status: StatusCode::MISDIRECTED_REQUEST,
                reason: "sni_not_allowed",
            });
        }
        let host = effective_host.ok_or(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "missing_host",
        })?;
        let domain = normalize_strict_domain(&host).ok_or(RequestRejection {
            status: StatusCode::MISDIRECTED_REQUEST,
            reason: "host_sni_mismatch",
        })?;
        if domain != sni {
            return Err(RequestRejection {
                status: StatusCode::MISDIRECTED_REQUEST,
                reason: "host_sni_mismatch",
            });
        }
        return Ok(Some(domain));
    }

    Ok(effective_host)
}

fn strip_inbound_headers(headers: &mut HeaderMap, config: &Config) {
    strip_hop_headers(headers);
    for name in [
        "host",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "cf-connecting-ip",
        "true-client-ip",
        "content-length",
    ] {
        headers.remove(name);
    }
    if config.client_ip_header.is_some() || !config.strip_request_headers.is_empty() {
        let to_remove: Vec<_> = headers
            .keys()
            .filter(|name| config.should_strip_inbound_header(name.as_str()))
            .cloned()
            .collect();
        for name in to_remove {
            headers.remove(&name);
        }
    }
}

fn connection_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
}

fn failure(status: StatusCode, access: &mut Access) -> Response<Body> {
    access.status = status.as_u16();
    access.complete = true;
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-emby-proxy-request-id", &access.id)
        .body(Body::from(
            status.canonical_reason().unwrap_or("Proxy error"),
        ))
        .unwrap()
}

fn reject_request(rejection: RequestRejection, access: &mut Access) -> Response<Body> {
    access.reject_reason = rejection.reason;
    failure(rejection.status, access)
}

fn gate_failure(denial: playback_auth::Denial, access: &mut Access) -> Response<Body> {
    access.gate = denial.kind;
    access.reject_reason = "gate_denied";
    let mut response = failure(denial.status, access);
    response
        .headers_mut()
        .insert("x-emby-proxy-gate", HeaderValue::from_static(denial.kind));
    response
}

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

async fn proxy(
    shared: Arc<Shared>,
    client: ClientInfo,
    scheme: &'static str,
    drain: tokio::sync::mpsc::Sender<()>,
    mut request: Request<Body>,
) -> Response<Body> {
    let app = shared.snapshot();
    let client_ip = canonical_client_ip(client.addr.ip());
    let log_client_ip =
        app.config.client_ip_header.is_some() || app.config.tls_allowed_hosts.is_some();
    let version = request.version();
    let path = request.uri().path().to_ascii_lowercase();
    let websocket = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let mut access = Access {
        id: uuid::Uuid::new_v4().to_string(),
        client_ip: log_client_ip.then(|| client_ip.clone()),
        scheme,
        http_version: http_version_str(version),
        method: request.method().to_string(),
        route: if websocket {
            "websocket"
        } else if path.contains("/videos/")
            || path.contains("/stream/")
            || path.ends_with("/download")
        {
            "playback"
        } else {
            "api"
        },
        started: Instant::now(),
        status: 502,
        redirects: 0,
        bytes: 0,
        complete: false,
        gate: "off",
        client_ip_forwarded: false,
        client_ip_forwarded_hops: 0,
        reject_reason: "none",
    };
    if request.method() == Method::CONNECT {
        return reject_request(
            RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "connect_not_allowed",
            },
            &mut access,
        );
    }
    if websocket
        && (version == Version::HTTP_2
            || request.method() != Method::GET
            || !connection_upgrade(request.headers()))
    {
        return reject_request(
            RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "invalid_upgrade",
            },
            &mut access,
        );
    }
    let host = match resolve_request_host(
        version,
        request.uri(),
        request.headers(),
        scheme,
        client.sni.as_deref(),
        app.config.tls_allowed_hosts.as_deref(),
    ) {
        Ok(host) => host,
        Err(rejection) => return reject_request(rejection, &mut access),
    };
    let origin = host
        .as_ref()
        .and_then(|h| app.config.routes.get(h))
        .unwrap_or(&app.config.default_upstream);
    let mut url = match target_url(origin, request.uri(), version) {
        Ok(url) => url,
        Err(_) => {
            return reject_request(
                RequestRejection {
                    status: StatusCode::BAD_REQUEST,
                    reason: "invalid_target",
                },
                &mut access,
            );
        }
    };
    let initial_origin = url.origin();
    let upgrade = if websocket {
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };
    let (parts, body) = request.into_parts();
    let mut method = parts.method;
    let mut headers = parts.headers;
    if app.playback_auth.is_some() {
        match playback_auth::protected_path(url.path()) {
            Ok(true) => {
                // Detect conflicts even in credentials a Connection header
                // attempts to remove before the actual outbound request.
                if let Err(denial) = playback_auth::token(&url, &headers) {
                    return gate_failure(denial, &mut access);
                }
            }
            Err(denial) => return gate_failure(denial, &mut access),
            _ => (),
        }
    }
    strip_inbound_headers(&mut headers, &app.config);
    if version == Version::HTTP_2 {
        coalesce_h2_cookies(&mut headers);
    }
    // Preserve legacy X-Forwarded-For only when strict client_ip_header is off;
    // when client_ip_header is configured, real client IP is emitted exclusively
    // via that header and only to explicitly authorized hops.
    if app.config.client_ip_header.is_none() {
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&client_ip).unwrap(),
        );
    }
    headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
    if let Some(host) = host.as_ref().and_then(|h| HeaderValue::from_str(h).ok()) {
        headers.insert("x-forwarded-host", host);
    }
    // Gate before buffering a request body (including OPTIONS/Upgrade). Every
    // followed redirect will be checked again with its actual URL and headers.
    if let Some(gate) = &app.playback_auth {
        match gate.authorize(&url, &mut headers).await {
            Ok(Some(outcome)) => access.gate = outcome,
            Ok(None) => (),
            Err(denial) => return gate_failure(denial, &mut access),
        }
    }
    let maximum = app.config.max_request_body_bytes as u64;
    let size = body.size_hint().upper().unwrap_or(maximum);
    if size > maximum {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, &mut access);
    }
    // Keep the permit until all possible redirect request replays are finished.
    // Empty GETs consume no budget; video response bodies are never buffered.
    let Ok(_body_permit) = app.body_budget.try_acquire_many(size as u32) else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, &mut access);
    };
    let mut data = match tokio::time::timeout(
        Duration::from_secs(app.config.read_timeout_seconds),
        to_bytes(body, app.config.max_request_body_bytes),
    )
    .await
    {
        Ok(Ok(data)) => data,
        Ok(Err(_)) => return failure(StatusCode::PAYLOAD_TOO_LARGE, &mut access),
        Err(_) => return failure(StatusCode::REQUEST_TIMEOUT, &mut access),
    };
    let mut visited = HashSet::new();
    loop {
        if access.redirects > 0
            && let Some(gate) = &app.playback_auth
        {
            match gate.authorize(&url, &mut headers).await {
                Ok(Some(outcome)) => access.gate = outcome,
                Ok(None) => (),
                Err(denial) => return gate_failure(denial, &mut access),
            }
        }
        if !network::allowed_url(&url, app.config.allow_private_upstreams) {
            return failure(StatusCode::BAD_GATEWAY, &mut access);
        }
        // A POST can legitimately redirect to a GET of the same URL.
        if !visited.insert((method.clone(), url.as_str().to_owned())) {
            return failure(StatusCode::BAD_GATEWAY, &mut access);
        }
        // Rebuild the optional canonical client IP header per hop strictly for
        // explicitly authorized destinations; strip it for all other targets.
        let mut hop_client_ip_forwarded = false;
        if let Some(header_name) = app.config.client_ip_header_name() {
            headers.remove(&header_name);
            if app.config.should_forward_client_ip(&url) {
                headers.insert(header_name, HeaderValue::from_str(&client_ip).unwrap());
                hop_client_ip_forwarded = true;
            }
        }
        access.client_ip_forwarded = hop_client_ip_forwarded;
        if hop_client_ip_forwarded {
            access.client_ip_forwarded_hops += 1;
        }
        let mut outbound = app
            .client
            .request(method.clone(), url.clone())
            .headers(headers.clone())
            .body(data.clone());
        if websocket {
            outbound = outbound
                .version(Version::HTTP_11)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket");
        }
        let upstream = match outbound.send().await {
            Ok(response) => response,
            Err(error) => {
                // reqwest's display text contains signed URLs; never log it.
                tracing::warn!(request_id=%access.id, timeout=error.is_timeout(), connect=error.is_connect(), "upstream request failed");
                let status = if error.is_timeout() {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::BAD_GATEWAY
                };
                return failure(status, &mut access);
            }
        };
        let status = upstream.status();
        let mut passthrough_location = None;
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if websocket {
                return failure(StatusCode::BAD_GATEWAY, &mut access);
            }
            let next = upstream
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| url.join(v).ok());
            let Some(mut next) = next else {
                return failure(StatusCode::BAD_GATEWAY, &mut access);
            };
            if !matches!(next.scheme(), "http" | "https")
                || !next.username().is_empty()
                || next.password().is_some()
            {
                return failure(StatusCode::BAD_GATEWAY, &mut access);
            }
            if app.config.passthrough_redirect(&next) {
                let location = upstream.headers().get(header::LOCATION).unwrap();
                // Preserve absolute signed URLs byte-for-byte. Relative and
                // scheme-relative references must resolve against the upstream,
                // not the public proxy URL (which may use a different scheme).
                let absolute =
                    location
                        .to_str()
                        .unwrap()
                        .split_once("://")
                        .is_some_and(|(scheme, _)| {
                            scheme.eq_ignore_ascii_case("http")
                                || scheme.eq_ignore_ascii_case("https")
                        });
                passthrough_location = Some(if absolute {
                    location.clone()
                } else {
                    match HeaderValue::from_str(next.as_str()) {
                        Ok(location) => location,
                        Err(_) => return failure(StatusCode::BAD_GATEWAY, &mut access),
                    }
                });
                tracing::info!(request_id=%access.id, status=status.as_u16(), "passing upstream redirect to client");
            } else {
                if access.redirects >= usize::from(app.config.max_redirects) {
                    return failure(StatusCode::BAD_GATEWAY, &mut access);
                }
                next.set_fragment(None);
                if (status == StatusCode::SEE_OTHER && method != Method::HEAD)
                    || (matches!(status.as_u16(), 301 | 302) && method == Method::POST)
                {
                    method = Method::GET;
                    data = Bytes::new();
                    for name in [
                        "content-type",
                        "content-encoding",
                        "content-language",
                        "content-location",
                        "content-range",
                        "content-md5",
                        "content-digest",
                        "repr-digest",
                        "digest",
                        "expect",
                    ] {
                        headers.remove(name);
                    }
                }
                if next.origin() != url.origin() {
                    if !data.is_empty() {
                        return failure(StatusCode::BAD_GATEWAY, &mut access);
                    }
                    headers = cross_origin_headers(&headers);
                }
                access.redirects += 1;
                tracing::info!(
                    request_id=%access.id,
                    hop=access.redirects,
                    status=status.as_u16(),
                    next_hop_client_ip_eligible=app.config.should_forward_client_ip(&next),
                    "following upstream redirect"
                );
                url = next;
                continue;
            }
        }
        access.status = status.as_u16();
        let mut response_headers = upstream.headers().clone();
        strip_hop_headers(&mut response_headers);
        response_headers.remove(header::LOCATION);
        if let Some(location) = passthrough_location {
            response_headers.insert(header::LOCATION, location);
        }
        response_headers.remove("content-location");
        if url.origin() != initial_origin {
            response_headers.remove(header::SET_COOKIE);
        }
        response_headers.insert(
            "x-emby-proxy-request-id",
            HeaderValue::from_str(&access.id).unwrap(),
        );
        if status == StatusCode::SWITCHING_PROTOCOLS {
            if !connection_upgrade(upstream.headers())
                || !upstream
                    .headers()
                    .get(header::UPGRADE)
                    .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
            {
                return failure(StatusCode::BAD_GATEWAY, &mut access);
            }
            let Some(incoming) = upgrade else {
                return failure(StatusCode::BAD_GATEWAY, &mut access);
            };
            response_headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            response_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            tokio::spawn(async move {
                let _drain = drain;
                let mut access = access;
                if let (Ok(incoming), Ok(mut outgoing)) = tokio::join!(incoming, upstream.upgrade())
                {
                    let mut incoming = hyper_util::rt::TokioIo::new(incoming);
                    if let Ok((received, sent)) =
                        tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await
                    {
                        access.bytes = received + sent;
                        access.complete = true;
                    }
                }
            });
            let mut response = Response::new(Body::empty());
            *response.status_mut() = status;
            *response.headers_mut() = response_headers;
            return response;
        }
        if method == Method::HEAD
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
        {
            access.complete = true;
            let mut response = Response::new(Body::empty());
            *response.status_mut() = status;
            *response.headers_mut() = response_headers;
            return response;
        }
        let expected_length = upstream.content_length();
        let stream = async_stream::stream! {
            let mut access = access;
            let mut stream = upstream.bytes_stream();
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(chunk) => {
                        access.bytes += chunk.len() as u64;
                        access.complete = expected_length == Some(access.bytes);
                        yield Ok::<_, std::io::Error>(chunk);
                    }
                    Err(_) => { yield Err(std::io::Error::other("upstream stream interrupted")); return; }
                }
            }
            access.complete = true;
        };
        let mut response = Response::new(Body::from_stream(stream));
        *response.status_mut() = status;
        *response.headers_mut() = response_headers;
        return response;
    }
}

fn build_app(
    config: Config,
    body_budget: Arc<tokio::sync::Semaphore>,
    auth_limits: Arc<playback_auth::Limits>,
    tls_key: Option<Arc<rustls::sign::CertifiedKey>>,
) -> Result<App> {
    tls::ensure_crypto_provider();
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(config.connect_timeout_seconds))
        .read_timeout(Duration::from_secs(config.read_timeout_seconds))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(32)
        .tcp_keepalive(Duration::from_secs(60));
    if !config.allow_private_upstreams {
        builder = builder.dns_resolver(Arc::new(network::PublicResolver));
    }
    let client = builder.build()?;
    let playback_auth = config
        .playback_auth_endpoint()?
        .map(|url| playback_auth::Gate::new(url, client.clone(), auth_limits.clone()));
    Ok(App {
        config,
        client,
        body_budget,
        auth_limits,
        playback_auth,
        tls_key,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = cli::parse()?;
    let command: Vec<_> = args.command.iter().map(String::as_str).collect();
    anyhow::ensure!(
        args.socket.is_none() || command == ["reload"],
        "--socket is only valid with reload"
    );
    let path = cli::config_path(args.path.as_deref());
    match command.as_slice() {
        ["--version"] => {
            println!("emby-proxy {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        ["--help"] => {
            println!("{}", cli::HELP);
            return Ok(());
        }
        ["reload"] => return control::reload(&path, args.socket.as_deref()).await,
        ["route", ..] | ["default", ..] => return cli::file_command(&path, &command),
        [] | ["--check-config"] | ["--check-config-json"] => {}
        _ => anyhow::bail!("{}", cli::HELP),
    }
    let path = Some(
        std::fs::canonicalize(path)
            .context("cannot open configuration file; create it and pass --config FILE")?,
    );
    let config = Config::load(path.as_deref())?;
    // A configured certificate pair must load before the file counts as valid.
    let tls_key = config
        .tls_files()
        .map(|(certificate, private_key)| tls::load_key(certificate, private_key))
        .transpose()?;
    if command == ["--check-config-json"] {
        println!(
            "{}",
            serde_json::json!({
                "valid": true,
                "http_enabled": config.listen.is_some(),
                "playback_auth_enabled": config.playback_auth_endpoint()?.is_some(),
                "tls_enabled": tls_key.is_some(),
                "tls_strict_hosts_enabled": config.tls_allowed_hosts.is_some(),
                "tls_http2_enabled": config.tls_http2,
                "client_ip_forwarding_enabled": config.client_ip_header.is_some(),
            })
        );
        return Ok(());
    }
    if command == ["--check-config"] {
        println!("configuration valid");
        return Ok(());
    }
    let _logs = logging::init(&config.log_directory, config.log_retention_days)?;
    let listener = match config.listen {
        Some(address) => Some(tokio::net::TcpListener::bind(address).await?),
        None => None,
    };
    let tls_tcp = match config.tls_listen {
        Some(address) => Some(tokio::net::TcpListener::bind(address).await?),
        None => None,
    };
    let socket = config.control_socket.clone();
    let tls_http2 = config.tls_http2;
    let listen_addr = listener.as_ref().map(|l| l.local_addr()).transpose()?;
    let body_budget = Arc::new(tokio::sync::Semaphore::new(
        config.max_buffered_request_bytes as usize,
    ));
    let shared = Arc::new(Shared {
        current: RwLock::new(Arc::new(build_app(
            config,
            body_budget,
            playback_auth::Limits::new(),
            tls_key,
        )?)),
        path,
        reload_lock: tokio::sync::Mutex::new(()),
    });
    let tls_listener = tls_tcp
        .map(|tcp| {
            tls::TlsListener::new(
                tcp,
                tls::server_config(shared.clone(), tls_http2),
                tls::HANDSHAKE_TIMEOUT,
                tls::MAX_HANDSHAKES,
            )
        })
        .transpose()?;
    let tls_listen = tls_listener.as_ref().map(|l| l.local_addr());
    let _control = control::start(&socket, shared.clone()).await?;
    tracing::info!(
        listen=?listen_addr,
        tls_listen=?tls_listen,
        version=env!("CARGO_PKG_VERSION"),
        "proxy started"
    );
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    serve(shared, listener, tls_listener, async move {
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        tracing::info!("proxy shutting down");
    })
    .await?;
    Ok(())
}

fn spawn_connection<I>(
    io: I,
    shared: Arc<Shared>,
    client: ClientInfo,
    scheme: &'static str,
    use_http2: bool,
    mut stopped: tokio::sync::watch::Receiver<bool>,
    drain: tokio::sync::mpsc::Sender<()>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service_drain = drain.clone();
    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let shared = shared.clone();
        let client = client.clone();
        let drain = service_drain.clone();
        async move {
            Ok::<_, Infallible>(proxy(shared, client, scheme, drain, req.map(Body::new)).await)
        }
    });
    let io = hyper_util::rt::TokioIo::new(io);
    tokio::spawn(async move {
        let _drain = drain;
        if use_http2 {
            // Do not enable HTTP/2 extended CONNECT; proxy rejects all CONNECT.
            let builder =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
            let mut conn = pin!(builder.serve_connection(io, service));
            loop {
                tokio::select! {
                    _ = conn.as_mut() => break,
                    changed = stopped.changed() => {
                        if changed.is_err() || *stopped.borrow() {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                            break;
                        }
                    }
                }
            }
        } else {
            let mut conn = pin!(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
            );
            loop {
                tokio::select! {
                    _ = conn.as_mut() => break,
                    changed = stopped.changed() => {
                        if changed.is_err() || *stopped.borrow() {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                            break;
                        }
                    }
                }
            }
        }
    });
}

/// Serve configured HTTP (strictly HTTP/1.1) and/or HTTPS (ALPN-bound HTTP/2 or
/// HTTP/1.1) listeners until `shutdown` completes; active connections drain gracefully.
async fn serve(
    shared: Arc<Shared>,
    listener: Option<tokio::net::TcpListener>,
    tls_listener: Option<tls::TlsListener>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_with_drain_timeout(
        shared,
        listener,
        tls_listener,
        shutdown,
        SHUTDOWN_DRAIN_TIMEOUT,
    )
    .await
}

async fn serve_with_drain_timeout(
    shared: Arc<Shared>,
    listener: Option<tokio::net::TcpListener>,
    tls_listener: Option<tls::TlsListener>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    drain_timeout: Duration,
) -> std::io::Result<()> {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (drain_tx, mut drain_rx) = tokio::sync::mpsc::channel::<()>(1);

    let http_shared = shared.clone();
    let mut http_stopped = stopped.clone();
    let http_drain = drain_tx.clone();
    let http = async move {
        let Some(listener) = listener else {
            return;
        };
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, addr)) => {
                            let _ = stream.set_nodelay(true);
                            spawn_connection(
                                stream,
                                http_shared.clone(),
                                ClientInfo { addr, sni: None },
                                "http",
                                false,
                                http_stopped.clone(),
                                http_drain.clone(),
                            );
                        }
                        Err(error) if tls::connection_error(&error) => continue,
                        Err(_) => {
                            tracing::error!("HTTP listener accept failed");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
                changed = http_stopped.changed() => {
                    if changed.is_err() || *http_stopped.borrow() {
                        break;
                    }
                }
            }
        }
    };

    let mut https_stopped = stopped.clone();
    let https_drain = drain_tx.clone();
    let https = async move {
        let Some(mut tls_listener) = tls_listener else {
            return;
        };
        loop {
            tokio::select! {
                (stream, addr) = tls_listener.accept() => {
                    let _ = stream.get_ref().0.set_nodelay(true);
                    let sni = stream
                        .get_ref()
                        .1
                        .server_name()
                        .map(|name| name.to_ascii_lowercase());
                    let use_http2 = stream.get_ref().1.alpn_protocol() == Some(&b"h2"[..]);
                    spawn_connection(
                        stream,
                        shared.clone(),
                        ClientInfo { addr, sni },
                        "https",
                        use_http2,
                        https_stopped.clone(),
                        https_drain.clone(),
                    );
                }
                changed = https_stopped.changed() => {
                    if changed.is_err() || *https_stopped.borrow() {
                        break;
                    }
                }
            }
        }
    };

    let signal = async move {
        shutdown.await;
        let _ = stop.send(true);
    };

    tokio::join!(http, https, signal);
    drop(drain_tx);
    if tokio::time::timeout(drain_timeout, drain_rx.recv())
        .await
        .is_err()
    {
        tracing::warn!("shutdown drain deadline reached; closing remaining connections");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        extract::OriginalUri,
        http::Uri,
        routing::{any, get, post},
    };
    use std::collections::HashMap;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    fn test_config(default_upstream: String) -> Config {
        Config {
            listen: Some("127.0.0.1:0".parse().unwrap()),
            default_upstream,
            allow_private_upstreams: true,
            connect_timeout_seconds: 2,
            read_timeout_seconds: 2,
            ..Config::default()
        }
    }

    fn http_client() -> Client {
        tls::ensure_crypto_provider();
        Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap()
    }

    async fn spawn_axum(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (addr, handle)
    }

    async fn spawn_proxy(
        mut config: Config,
        path: Option<PathBuf>,
    ) -> (SocketAddr, Arc<Shared>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        config.listen = Some(addr);
        let body_budget = Arc::new(tokio::sync::Semaphore::new(
            config.max_buffered_request_bytes as usize,
        ));
        let app = build_app(config, body_budget, playback_auth::Limits::new(), None).unwrap();
        let shared = Arc::new(Shared {
            current: RwLock::new(Arc::new(app)),
            path,
            reload_lock: tokio::sync::Mutex::new(()),
        });
        let shared_server = shared.clone();
        let handle = tokio::spawn(async move {
            let _ = serve(shared_server, Some(listener), None, std::future::pending()).await;
        });
        (addr, shared, handle)
    }

    async fn raw_http(addr: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request).await.unwrap();
        let headers = read_headers(&mut stream).await;
        String::from_utf8_lossy(&headers).into_owned()
    }

    async fn read_headers(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut byte).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP headers");
            buf.push(byte[0]);
        }
        buf
    }

    #[tokio::test]
    async fn helper_functions_and_shared_reload_behave_correctly() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("x-custom-hop, keep-alive"),
        );
        headers.insert("x-custom-hop", HeaderValue::from_static("drop-me"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("proxy-authorization", HeaderValue::from_static("drop"));
        headers.insert("x-keep", HeaderValue::from_static("stay"));
        assert!(!connection_upgrade(&headers));
        strip_hop_headers(&mut headers);
        assert!(headers.get("x-custom-hop").is_none());
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get("proxy-authorization").is_none());
        assert!(headers.get(header::CONNECTION).is_none());
        assert_eq!(headers.get("x-keep").unwrap(), "stay");

        let mut up_headers = HeaderMap::new();
        up_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert!(connection_upgrade(&up_headers));

        let mut origin_headers = HeaderMap::new();
        origin_headers.insert("range", HeaderValue::from_static("bytes=0-1023"));
        origin_headers.insert("user-agent", HeaderValue::from_static("emby-test/1.0"));
        origin_headers.insert("x-emby-token", HeaderValue::from_static("test-token"));
        origin_headers.insert("cookie", HeaderValue::from_static("sid=1"));
        let filtered = cross_origin_headers(&origin_headers);
        assert_eq!(filtered.get("range").unwrap(), "bytes=0-1023");
        assert_eq!(filtered.get("user-agent").unwrap(), "emby-test/1.0");
        assert!(filtered.get("x-emby-token").is_none());
        assert!(filtered.get("cookie").is_none());

        assert!(
            target_url(
                "https://origin.example.com",
                &Uri::from_static("*"),
                Version::HTTP_11
            )
            .is_err()
        );
        assert!(
            target_url(
                "https://origin.example.com",
                &"http://example.com/path".parse::<Uri>().unwrap(),
                Version::HTTP_11
            )
            .is_err()
        );
        let h2_joined = target_url(
            "https://origin.example.com",
            &"https://edge.example.com/Videos/1/stream?sig=a%2Bb"
                .parse::<Uri>()
                .unwrap(),
            Version::HTTP_2,
        )
        .unwrap();
        assert_eq!(
            h2_joined.as_str(),
            "https://origin.example.com/Videos/1/stream?sig=a%2Bb"
        );
        let joined = target_url(
            "https://origin.example.com/",
            &"//cdn.example.net/v?sig=a%2Bb".parse::<Uri>().unwrap(),
            Version::HTTP_11,
        )
        .unwrap();
        assert_eq!(
            joined.as_str(),
            "https://origin.example.com//cdn.example.net/v?sig=a%2Bb"
        );

        let mut access = Access {
            id: "req-1".into(),
            client_ip: Some("198.51.100.1".into()),
            scheme: "http",
            http_version: "HTTP/1.1",
            method: "GET".into(),
            route: "api",
            started: Instant::now(),
            status: 502,
            redirects: 0,
            bytes: 0,
            complete: false,
            gate: "off",
            client_ip_forwarded: false,
            client_ip_forwarded_hops: 0,
            reject_reason: "none",
        };
        let denied = gate_failure(playback_auth::Denial::conflict(), &mut access);
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            denied.headers().get("x-emby-proxy-gate").unwrap(),
            "conflict"
        );
        assert!(access.complete);
        assert_eq!(access.gate, "conflict");

        // Shared::reload with path = None fails cleanly; public-only build_app sets PublicResolver.
        let mut public_cfg = test_config("https://origin.example.com".into());
        public_cfg.allow_private_upstreams = false;
        let budget = Arc::new(tokio::sync::Semaphore::new(1024));
        let app = build_app(public_cfg, budget, playback_auth::Limits::new(), None).unwrap();
        let no_file_shared = Shared {
            current: RwLock::new(Arc::new(app)),
            path: None,
            reload_lock: tokio::sync::Mutex::new(()),
        };
        let err = no_file_shared.reload().await.unwrap_err();
        assert!(format!("{err:#}").contains("service has no configuration file"));
        assert!(format!("{no_file_shared:?}").contains("Shared"));
    }

    #[tokio::test]
    async fn proxy_routes_methods_headers_and_rejects_malformed_requests() {
        let default_router = Router::new()
            .route("/no-content", get(|| async { StatusCode::NO_CONTENT }))
            .route("/not-modified", get(|| async { StatusCode::NOT_MODIFIED }))
            .fallback(any(
                |method: Method, uri: OriginalUri, headers: HeaderMap| async move {
                    let body = serde_json::json!({
                        "origin": "default",
                        "method": method.as_str(),
                        "path": uri.0.to_string(),
                        "xff": headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
                        "xfp": headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()),
                        "xfh": headers.get("x-forwarded-host").and_then(|v| v.to_str().ok()),
                        "hop_present": headers.contains_key("x-custom-hop"),
                        "real_ip_present": headers.contains_key("x-real-ip"),
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-location", "/internal")
                        .body(Body::from(body.to_string()))
                        .unwrap()
                },
            ));
        let (default_addr, _h1) = spawn_axum(default_router).await;

        let routed_router = Router::new().fallback(any(|| async {
            Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("routed-origin"))
                .unwrap()
        }));
        let (routed_addr, _h2) = spawn_axum(routed_router).await;

        let mut cfg = test_config(format!("http://{default_addr}"));
        cfg.routes = HashMap::from([("media.example.com".into(), format!("http://{routed_addr}"))]);
        let (proxy_addr, _shared, _ph) = spawn_proxy(cfg, None).await;
        let client = http_client();

        // API route + header stripping + forwarded header injection.
        let resp = client
            .get(format!("http://{proxy_addr}/System/Info?a=1"))
            .header(header::HOST, "unknown.example.com")
            .header(header::CONNECTION, "x-custom-hop")
            .header("x-custom-hop", "secret-hop")
            .header("x-forwarded-for", "198.51.100.10")
            .header("x-real-ip", "198.51.100.10")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key("x-emby-proxy-request-id"));
        assert!(!resp.headers().contains_key("content-location"));
        let info: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(info["origin"], "default");
        assert_eq!(info["path"], "/System/Info?a=1");
        assert_eq!(info["xff"], "127.0.0.1");
        assert_eq!(info["xfp"], "http");
        assert_eq!(info["xfh"], "unknown.example.com");
        assert_eq!(info["hop_present"], false);
        assert_eq!(info["real_ip_present"], false);

        // Playback route patterns (/Videos/, /stream/, /Download) + HEAD + 204 + 304.
        for path in ["/Videos/1/stream", "/stream/1", "/Items/1/Download"] {
            let r = client
                .get(format!("http://{proxy_addr}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let head = client
            .head(format!("http://{proxy_addr}/Videos/1/stream"))
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert!(head.bytes().await.unwrap().is_empty());

        let r204 = client
            .get(format!("http://{proxy_addr}/no-content"))
            .send()
            .await
            .unwrap();
        assert_eq!(r204.status(), StatusCode::NO_CONTENT);

        let r304 = client
            .get(format!("http://{proxy_addr}/not-modified"))
            .send()
            .await
            .unwrap();
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);

        // Explicit Host matching `routes`.
        let routed = client
            .get(format!("http://{proxy_addr}/System/Info"))
            .header(header::HOST, "MEDIA.EXAMPLE.COM:8080")
            .send()
            .await
            .unwrap();
        assert_eq!(routed.text().await.unwrap(), "routed-origin");

        // Raw HTTP: CONNECT, absolute-URI with scheme, and asterisk-form OPTIONS *.
        let connect_resp = raw_http(
            proxy_addr,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(connect_resp.starts_with("HTTP/1.1 400 Bad Request"));

        let scheme_resp = raw_http(
            proxy_addr,
            b"GET http://example.com/System/Info HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(scheme_resp.starts_with("HTTP/1.1 400 Bad Request"));

        let star_resp = raw_http(
            proxy_addr,
            b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(star_resp.starts_with("HTTP/1.1 400 Bad Request"));
    }

    #[tokio::test]
    async fn proxy_handles_websocket_upgrades_and_rejects_invalid_handshakes() {
        // Raw TCP mock upstream handling valid WS echo, redirect on WS, bad 101, and unexpected 101.
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = ws_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let hdr_bytes = read_headers(&mut sock).await;
                    let hdr_text = String::from_utf8_lossy(&hdr_bytes);
                    let first_line = hdr_text.lines().next().unwrap_or("");
                    if first_line.starts_with("GET /ws-echo ") {
                        sock.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                        )
                        .await
                        .unwrap();
                        let mut msg = [0u8; 4];
                        sock.read_exact(&mut msg).await.unwrap();
                        assert_eq!(&msg, b"ping");
                        sock.write_all(b"pong").await.unwrap();
                        let _ = sock.shutdown().await;
                    } else if first_line.starts_with("GET /ws-redirect ") {
                        sock.write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://example.com/other\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    } else if first_line.starts_with("GET /ws-bad-101 ") {
                        sock.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    } else if first_line.starts_with("GET /unexpected-101 ") {
                        sock.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    }
                });
            }
        });

        let (proxy_addr, _shared, _ph) =
            spawn_proxy(test_config(format!("http://{ws_addr}")), None).await;
        let client = http_client();

        // Valid WebSocket upgrade with bidirectional copy.
        let mut client_sock = TcpStream::connect(proxy_addr).await.unwrap();
        client_sock
            .write_all(
                b"GET /ws-echo HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let resp_hdr = String::from_utf8(read_headers(&mut client_sock).await).unwrap();
        assert!(resp_hdr.starts_with("HTTP/1.1 101 Switching Protocols"));
        client_sock.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client_sock.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        client_sock.shutdown().await.unwrap();
        let mut tail = Vec::new();
        client_sock.read_to_end(&mut tail).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // POST with Upgrade: websocket -> 400.
        let post_ws = client
            .post(format!("http://{proxy_addr}/ws-echo"))
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .send()
            .await
            .unwrap();
        assert_eq!(post_ws.status(), StatusCode::BAD_REQUEST);

        // GET with Upgrade: websocket without Connection: upgrade -> 400.
        let missing_conn = client
            .get(format!("http://{proxy_addr}/ws-echo"))
            .header(header::UPGRADE, "websocket")
            .send()
            .await
            .unwrap();
        assert_eq!(missing_conn.status(), StatusCode::BAD_REQUEST);

        // Upstream returns 302 on WS request -> 502.
        let ws_302 = raw_http(
            proxy_addr,
            b"GET /ws-redirect HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await;
        assert!(ws_302.starts_with("HTTP/1.1 502 Bad Gateway"));

        // Upstream returns 101 without Upgrade: websocket -> 502.
        let ws_bad_101 = raw_http(
            proxy_addr,
            b"GET /ws-bad-101 HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await;
        assert!(ws_bad_101.starts_with("HTTP/1.1 502 Bad Gateway"));

        // Non-WS GET where upstream unexpectedly returns 101 -> 502 (upgrade is None).
        let unexp = client
            .get(format!("http://{proxy_addr}/unexpected-101"))
            .send()
            .await
            .unwrap();
        assert_eq!(unexp.status(), StatusCode::BAD_GATEWAY);

        upstream_task.abort();
    }

    #[tokio::test]
    async fn proxy_enforces_request_body_limits_budget_and_read_timeout() {
        let echo_router = Router::new().route("/echo", post(|body: Bytes| async move { body }));
        let (up_addr, _uh) = spawn_axum(echo_router).await;

        let mut cfg = test_config(format!("http://{up_addr}"));
        cfg.max_request_body_bytes = 64;
        cfg.max_buffered_request_bytes = 64;
        cfg.read_timeout_seconds = 1;
        let (proxy_addr, shared, _ph) = spawn_proxy(cfg, None).await;
        let client = http_client();

        // Content-Length > max_request_body_bytes -> 413.
        let r413 = client
            .post(format!("http://{proxy_addr}/echo"))
            .body(vec![b'x'; 100])
            .send()
            .await
            .unwrap();
        assert_eq!(r413.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Chunked body (no Content-Length upper bound) exceeding max_request_body_bytes -> 413.
        let chunks = futures_util::stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 40])),
            Ok(Bytes::from(vec![b'b'; 40])),
        ]);
        let r413_chunked = client
            .post(format!("http://{proxy_addr}/echo"))
            .body(reqwest::Body::wrap_stream(chunks))
            .send()
            .await
            .unwrap();
        assert_eq!(r413_chunked.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Exhaust body_budget permits -> 503 Service Unavailable.
        let app = shared.snapshot();
        let held = app.body_budget.clone().try_acquire_many_owned(64).unwrap();
        let r503 = client
            .post(format!("http://{proxy_addr}/echo"))
            .body("hello")
            .send()
            .await
            .unwrap();
        assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(held);

        // Slow request body exceeding read_timeout_seconds = 1 -> 408 Request Timeout.
        let mut slow = TcpStream::connect(proxy_addr).await.unwrap();
        slow.write_all(b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nab")
            .await
            .unwrap();
        let hdr = String::from_utf8(read_headers(&mut slow).await).unwrap();
        assert!(hdr.starts_with("HTTP/1.1 408 Request Timeout"));
    }

    #[tokio::test]
    async fn proxy_handles_upstream_errors_timeouts_private_rejection_and_broken_streams() {
        let client = http_client();

        // 1. Closed upstream port -> 502 Bad Gateway.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let (closed_proxy, _, _ph1) =
            spawn_proxy(test_config(format!("http://{closed_addr}")), None).await;
        let r502 = client
            .get(format!("http://{closed_proxy}/System/Info"))
            .send()
            .await
            .unwrap();
        assert_eq!(r502.status(), StatusCode::BAD_GATEWAY);

        // 2. allow_private_upstreams = false against 127.0.0.1 -> 502 Bad Gateway.
        let mut disallow_cfg = test_config(format!("http://{closed_addr}"));
        disallow_cfg.allow_private_upstreams = false;
        let (disallow_proxy, _, _ph2) = spawn_proxy(disallow_cfg, None).await;
        let r_priv = client
            .get(format!("http://{disallow_proxy}/System/Info"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_priv.status(), StatusCode::BAD_GATEWAY);

        // 3. Slow upstream exceeding read_timeout_seconds = 1 -> 504 Gateway Timeout,
        //    and truncated upstream stream -> interrupted body error.
        let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_addr = raw_listener.local_addr().unwrap();
        let raw_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = raw_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let hdr = String::from_utf8_lossy(&read_headers(&mut sock).await).into_owned();
                    if hdr.starts_with("GET /slow ") {
                        tokio::time::sleep(Duration::from_millis(1400)).await;
                    } else if hdr.starts_with("GET /truncated ") {
                        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")
                            .await
                            .unwrap();
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });
        let mut timeout_cfg = test_config(format!("http://{raw_addr}"));
        timeout_cfg.read_timeout_seconds = 1;
        let (timeout_proxy, _, _ph3) = spawn_proxy(timeout_cfg, None).await;

        let r504 = client
            .get(format!("http://{timeout_proxy}/slow"))
            .send()
            .await
            .unwrap();
        assert_eq!(r504.status(), StatusCode::GATEWAY_TIMEOUT);

        let trunc = client
            .get(format!("http://{timeout_proxy}/truncated"))
            .send()
            .await
            .unwrap();
        assert_eq!(trunc.status(), StatusCode::OK);
        assert!(trunc.bytes().await.is_err());

        raw_task.abort();
    }

    #[tokio::test]
    async fn proxy_follows_and_passes_through_redirects_safely() {
        // Secondary upstream (simulates cross-origin target on a second port).
        let secondary_router = Router::new().route(
            "/cdn-video",
            any(
                |method: Method, headers: HeaderMap, body: Bytes| async move {
                    let summary = serde_json::json!({
                        "method": method.as_str(),
                        "has_token": headers.contains_key("x-emby-token"),
                        "has_cookie": headers.contains_key("cookie"),
                        "range": headers.get("range").and_then(|v| v.to_str().ok()),
                        "body_len": body.len(),
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::SET_COOKIE, "cdn_track=1")
                        .body(Body::from(summary.to_string()))
                        .unwrap()
                },
            ),
        );
        let (sec_addr, _sh) = spawn_axum(secondary_router).await;

        let sec_base = format!("http://{sec_addr}");
        let primary_router = Router::new()
            .route("/no-loc", get(|| async { StatusCode::FOUND }))
            .route(
                "/bad-scheme",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "file:///etc/passwd")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/bad-creds",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "https://user:pass@example.com/v")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/abs-signed",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "https://cdn.example.net/v?sig=a%2Bb")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/rel-signed",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/signed/path?sig=1")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/post-303",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::SEE_OTHER)
                        .header(header::LOCATION, "/landed#frag")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/post-302",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/landed")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/landed",
                any(
                    |method: Method, headers: HeaderMap, body: Bytes| async move {
                        let has_rep_header = [
                            "content-type",
                            "content-encoding",
                            "content-language",
                            "content-location",
                            "content-range",
                            "content-md5",
                            "content-digest",
                            "repr-digest",
                            "digest",
                            "expect",
                        ]
                        .iter()
                        .any(|name| headers.contains_key(*name));
                        let range = headers
                            .get(header::RANGE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let if_range = headers
                            .get(header::IF_RANGE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        format!(
                            "{}:{}:{}:{}:{}",
                            method,
                            body.len(),
                            has_rep_header,
                            range,
                            if_range
                        )
                    },
                )
                .post(|| async {
                    Response::builder()
                        .status(StatusCode::SEE_OTHER)
                        .header(header::LOCATION, "/landed")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/cross-307",
                post({
                    let sec_base = sec_base.clone();
                    move || {
                        let target = format!("{sec_base}/cdn-video");
                        async move {
                            Response::builder()
                                .status(StatusCode::TEMPORARY_REDIRECT)
                                .header(header::LOCATION, target)
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/cross-302",
                get({
                    let sec_base = sec_base.clone();
                    move || {
                        let target = format!("{sec_base}/cdn-video");
                        async move {
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, target)
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/loop",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/loop")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/hop1",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/hop2")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/hop2",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/landed")
                        .body(Body::empty())
                        .unwrap()
                }),
            );
        let (pri_addr, _ph_up) = spawn_axum(primary_router).await;
        let client = http_client();

        // Passthrough proxy (`redirect_follow_domains = Some(vec![])`).
        let mut pass_cfg = test_config(format!("http://{pri_addr}"));
        pass_cfg.redirect_follow_domains = Some(Vec::new());
        let (pass_proxy, _, _p1) = spawn_proxy(pass_cfg, None).await;

        let abs = client
            .get(format!("http://{pass_proxy}/abs-signed"))
            .send()
            .await
            .unwrap();
        assert_eq!(abs.status(), StatusCode::FOUND);
        assert_eq!(
            abs.headers().get(header::LOCATION).unwrap(),
            "https://cdn.example.net/v?sig=a%2Bb"
        );

        let rel = client
            .get(format!("http://{pass_proxy}/rel-signed"))
            .send()
            .await
            .unwrap();
        assert_eq!(rel.status(), StatusCode::FOUND);
        assert_eq!(
            rel.headers().get(header::LOCATION).unwrap(),
            &format!("http://{pri_addr}/signed/path?sig=1")
        );

        // Following proxy (`redirect_follow_domains = None`, `max_redirects = 1`).
        let mut follow_cfg = test_config(format!("http://{pri_addr}"));
        follow_cfg.max_redirects = 1;
        let (follow_proxy, _, _p2) = spawn_proxy(follow_cfg, None).await;

        for bad in ["/no-loc", "/bad-scheme", "/bad-creds", "/loop", "/hop1"] {
            let r = client
                .get(format!("http://{follow_proxy}{bad}"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{bad}");
        }

        // POST /landed redirects back to the same URL as a bodyless GET.
        for rewrite in ["/post-303", "/post-302", "/landed"] {
            let r = client
                .post(format!("http://{follow_proxy}{rewrite}"))
                .header(header::CONTENT_TYPE, "text/plain")
                .header(header::CONTENT_ENCODING, "gzip")
                .header(header::CONTENT_LANGUAGE, "en")
                .header(header::CONTENT_LOCATION, "/body")
                .header(header::CONTENT_RANGE, "bytes 0-6/7")
                .header("content-md5", "1B2M2Y8AsgTpgAmY7PhCfg==")
                .header("content-digest", "sha-256=:AAAA:")
                .header("repr-digest", "sha-256=:AAAA:")
                .header("digest", "sha-256=AAAA")
                .header(header::EXPECT, "100-continue")
                .header(header::RANGE, "bytes=0-15")
                .header(header::IF_RANGE, "\"etag-1\"")
                .body("payload")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().await.unwrap(), "GET:0:false:bytes=0-15:\"etag-1\"");
        }

        // Cross-origin 307 with non-empty POST body -> 502.
        let cross_307 = client
            .post(format!("http://{follow_proxy}/cross-307"))
            .body("non-empty")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_307.status(), StatusCode::BAD_GATEWAY);

        // Cross-origin 302 GET strips credentials & Set-Cookie while preserving Range.
        let cross_302 = client
            .get(format!("http://{follow_proxy}/cross-302"))
            .header("x-emby-token", "test-token")
            .header(header::COOKIE, "sid=abc")
            .header(header::RANGE, "bytes=0-99")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_302.status(), StatusCode::OK);
        assert!(!cross_302.headers().contains_key(header::SET_COOKIE));
        let info: serde_json::Value =
            serde_json::from_slice(&cross_302.bytes().await.unwrap()).unwrap();
        assert_eq!(info["has_token"], false);
        assert_eq!(info["has_cookie"], false);
        assert_eq!(info["range"], "bytes=0-99");

        // Verify method-aware loop detection with a generous hop limit so loop
        // exits are distinguishable from max_redirects exhaustion.
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let loop_router = Router::new()
            .route(
                "/post-307-loop",
                post({
                    let hits = hits.clone();
                    move || {
                        let hits = hits.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            Response::builder()
                                .status(StatusCode::TEMPORARY_REDIRECT)
                                .header(header::LOCATION, "/post-307-loop")
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/head-303-loop",
                any({
                    let hits = hits.clone();
                    move || {
                        let hits = hits.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            Response::builder()
                                .status(StatusCode::SEE_OTHER)
                                .header(header::LOCATION, "/head-303-loop")
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/post-303-get-loop",
                post({
                    let hits = hits.clone();
                    move || {
                        let hits = hits.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            Response::builder()
                                .status(StatusCode::SEE_OTHER)
                                .header(header::LOCATION, "/post-303-get-loop")
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                })
                .get({
                    let hits = hits.clone();
                    move || {
                        let hits = hits.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, "/post-303-get-loop")
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            );
        let (loop_up, _lh) = spawn_axum(loop_router).await;
        let mut loop_cfg = test_config(format!("http://{loop_up}"));
        loop_cfg.max_redirects = 5;
        let (loop_proxy, _, _lp) = spawn_proxy(loop_cfg, None).await;

        hits.store(0, std::sync::atomic::Ordering::SeqCst);
        let r = client
            .post(format!("http://{loop_proxy}/post-307-loop"))
            .body("payload")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        hits.store(0, std::sync::atomic::Ordering::SeqCst);
        let r = client
            .head(format!("http://{loop_proxy}/head-303-loop"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        hits.store(0, std::sync::atomic::Ordering::SeqCst);
        let r = client
            .post(format!("http://{loop_proxy}/post-303-get-loop"))
            .body("payload")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn proxy_enforces_playback_auth_initially_and_across_redirects() {
        let auth_router = Router::new().route(
            "/check",
            post(|headers: HeaderMap| async move {
                let token = headers
                    .get("x-emby-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let status = if token.starts_with("allow") {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::FORBIDDEN
                };
                Response::builder()
                    .status(status)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::empty())
                    .unwrap()
            }),
        );
        let (auth_addr, _ah) = spawn_axum(auth_router).await;

        let upstream_router = Router::new()
            .route(
                "/open-allow",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/Videos/1/stream?api_key=allow-redirect")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/open-deny",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/Videos/1/stream?api_key=deny-redirect")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/open-public",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/System/Info")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .fallback(get(|| async { "stream-ok" }));
        let (up_addr, _uh) = spawn_axum(upstream_router).await;

        let mut cfg = test_config(format!("http://{up_addr}"));
        cfg.playback_auth_url = format!("http://{auth_addr}/check");
        let (proxy_addr, _, _ph) = spawn_proxy(cfg, None).await;
        let client = http_client();

        // Conflicting credentials -> 403 conflict.
        let conflict = client
            .get(format!(
                "http://{proxy_addr}/Videos/1/stream?api_key=allow-1"
            ))
            .header("x-emby-token", "allow-2")
            .send()
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            conflict.headers().get("x-emby-proxy-gate").unwrap(),
            "conflict"
        );

        // Over-encoded path (10x percent-encoded) -> 403 conflict.
        let mut encoded = "Videos%2F1%2Fstream".to_owned();
        for _ in 0..9 {
            encoded = encoded.replace('%', "%25");
        }
        let over_encoded = client
            .get(format!("http://{proxy_addr}/{encoded}?api_key=allow-1"))
            .send()
            .await
            .unwrap();
        assert_eq!(over_encoded.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            over_encoded.headers().get("x-emby-proxy-gate").unwrap(),
            "conflict"
        );

        // Unprotected route bypasses auth -> 200.
        let public = client
            .get(format!("http://{proxy_addr}/System/Info"))
            .send()
            .await
            .unwrap();
        assert_eq!(public.status(), StatusCode::OK);

        // Allowed token -> 200; denied token -> 403 deny.
        let allowed = client
            .get(format!(
                "http://{proxy_addr}/Videos/1/stream?api_key=allow-direct"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(allowed.text().await.unwrap(), "stream-ok");

        let denied = client
            .get(format!(
                "http://{proxy_addr}/Videos/1/stream?api_key=deny-direct"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(denied.headers().get("x-emby-proxy-gate").unwrap(), "deny");

        // Followed redirects into protected (allow/deny) and unprotected paths.
        let redir_allow = client
            .get(format!("http://{proxy_addr}/open-allow"))
            .send()
            .await
            .unwrap();
        assert_eq!(redir_allow.status(), StatusCode::OK);

        let redir_deny = client
            .get(format!("http://{proxy_addr}/open-deny"))
            .send()
            .await
            .unwrap();
        assert_eq!(redir_deny.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            redir_deny.headers().get("x-emby-proxy-gate").unwrap(),
            "deny"
        );

        let redir_pub = client
            .get(format!("http://{proxy_addr}/open-public"))
            .send()
            .await
            .unwrap();
        assert_eq!(redir_pub.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn serve_runs_http_and_https_listeners_and_reloads_certificates() {
        let upstream = Router::new().fallback(|headers: HeaderMap| async move {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        });
        let (upstream_addr, _upstream) = spawn_axum(upstream).await;
        let first = tls::tests::pair(&["proxy.example.com"]);
        let second = tls::tests::pair(&["proxy.example.com"]);
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (http_addr, https_addr) = (http.local_addr().unwrap(), https.local_addr().unwrap());
        let config_path = first.dir.join("proxy.toml");
        let write = |certificate: &std::path::Path, private_key: &std::path::Path| {
            std::fs::write(
                &config_path,
                format!(
                    "listen=\"{http_addr}\"\ntls_listen=\"{https_addr}\"\n\
                     tls_certificate=\"{}\"\ntls_private_key=\"{}\"\n\
                     default_upstream=\"http://{upstream_addr}\"\nallow_private_upstreams=true\n",
                    certificate.display(),
                    private_key.display()
                ),
            )
            .unwrap();
        };
        write(&first.certificate, &first.private_key);
        let config = Config::load(Some(&config_path)).unwrap();
        let (certificate, private_key) = config.tls_files().unwrap();
        let tls_key = Some(tls::load_key(certificate, private_key).unwrap());
        let budget = Arc::new(tokio::sync::Semaphore::new(
            config.max_buffered_request_bytes as usize,
        ));
        let shared = Arc::new(Shared {
            current: RwLock::new(Arc::new(
                build_app(config, budget, playback_auth::Limits::new(), tls_key).unwrap(),
            )),
            path: Some(config_path.clone()),
            reload_lock: tokio::sync::Mutex::new(()),
        });
        let tls_listener = tls::TlsListener::new(
            https,
            tls::server_config(shared.clone(), false),
            Duration::from_secs(5),
            tls::MAX_HANDSHAKES,
        )
        .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(
            shared.clone(),
            Some(http),
            Some(tls_listener),
            async move {
                let _ = stopped.await;
            },
        ));

        let fetch =
            |client: Client, url: String| async move { client.get(url).send().await?.text().await };
        let secure_url = "https://proxy.example.com/x".to_owned();
        let first_client = tls::tests::https_client(&first, "proxy.example.com", https_addr);
        let second_client = tls::tests::https_client(&second, "proxy.example.com", https_addr);
        assert_eq!(
            fetch(http_client(), format!("http://{http_addr}/x"))
                .await
                .unwrap(),
            "http"
        );
        assert_eq!(
            fetch(first_client.clone(), secure_url.clone())
                .await
                .unwrap(),
            "https"
        );

        // A mismatched pair rejects the whole reload and keeps serving the old one.
        write(&second.certificate, &first.private_key);
        let err = format!("{:#}", shared.reload().await.unwrap_err());
        assert!(err.contains("does not match"), "{err}");
        assert!(
            fetch(second_client.clone(), secure_url.clone())
                .await
                .is_err()
        );
        assert_eq!(
            fetch(first_client.clone(), secure_url.clone())
                .await
                .unwrap(),
            "https"
        );

        // Renewed files, even at new paths, reach new handshakes after reload.
        write(&second.certificate, &second.private_key);
        shared.reload().await.unwrap();
        assert_eq!(
            fetch(second_client, secure_url.clone()).await.unwrap(),
            "https"
        );
        // The pooled connection survives; only new handshakes see the change.
        assert_eq!(
            fetch(first_client, secure_url.clone()).await.unwrap(),
            "https"
        );
        let fresh = tls::tests::https_client(&first, "proxy.example.com", https_addr);
        assert!(fetch(fresh, secure_url).await.is_err());

        stop.send(()).unwrap();
        server.await.unwrap().unwrap();

        // Without TLS, serve runs the HTTP listener alone and stops on request.
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        serve(shared, Some(http), None, async {}).await.unwrap();
    }

    #[test]
    fn canonical_ip_http_version_and_strict_host_authority_sni_validation() {
        assert_eq!(
            canonical_client_ip("203.0.113.10".parse().unwrap()),
            "203.0.113.10"
        );
        assert_eq!(
            canonical_client_ip("::ffff:203.0.113.10".parse().unwrap()),
            "203.0.113.10"
        );
        assert_eq!(
            canonical_client_ip("2001:0db8:0000:0000::1".parse().unwrap()),
            "2001:db8::1"
        );
        assert_eq!(http_version_str(Version::HTTP_09), "HTTP/0.9");
        assert_eq!(http_version_str(Version::HTTP_10), "HTTP/1.0");
        assert_eq!(http_version_str(Version::HTTP_11), "HTTP/1.1");
        assert_eq!(http_version_str(Version::HTTP_2), "HTTP/2.0");
        assert_eq!(http_version_str(Version::HTTP_3), "HTTP/3.0");

        let allowed = vec!["alt.example.com".to_owned(), "edge.example.com".to_owned()];
        let ok_uri: Uri = "/System/Info".parse().unwrap();
        let h2_uri: Uri = "https://EDGE.EXAMPLE.COM.:443/System/Info".parse().unwrap();
        let h2_alt_port: Uri = "https://edge.example.com:8443/System/Info".parse().unwrap();

        // Valid HTTP/1.1 strict match.
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("EDGE.EXAMPLE.COM:443"),
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_11,
                &ok_uri,
                &h,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            ),
            Ok(Some("edge.example.com".to_owned()))
        );

        // Valid HTTP/2 with :authority only, with matching Host, and with matching non-default port.
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &h2_uri,
                &HeaderMap::new(),
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            ),
            Ok(Some("edge.example.com".to_owned()))
        );
        let mut matching_host = HeaderMap::new();
        matching_host.insert(header::HOST, HeaderValue::from_static("edge.example.com"));
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &h2_uri,
                &matching_host,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            ),
            Ok(Some("edge.example.com".to_owned()))
        );
        let mut alt_port_host = HeaderMap::new();
        alt_port_host.insert(
            header::HOST,
            HeaderValue::from_static("edge.example.com:8443"),
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &h2_alt_port,
                &alt_port_host,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            ),
            Ok(Some("edge.example.com".to_owned()))
        );

        // HTTP/2 rejections: wrong :scheme, non-origin :path, invalid :authority, conflicting Host/:authority.
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &"http://edge.example.com/a".parse().unwrap(),
                &HeaderMap::new(),
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "invalid_scheme"
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &Uri::builder()
                    .scheme("https")
                    .authority("edge.example.com")
                    .path_and_query("*")
                    .build()
                    .unwrap(),
                &HeaderMap::new(),
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "invalid_target"
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &"https://user@edge.example.com/a".parse().unwrap(),
                &HeaderMap::new(),
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "invalid_authority"
        );
        let mut conflict_host = HeaderMap::new();
        conflict_host.insert(header::HOST, HeaderValue::from_static("alt.example.com"));
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &h2_uri,
                &conflict_host,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "conflicting_host_authority"
        );
        // Port conflict between :authority (:8443) and Host (default :443).
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &h2_alt_port,
                &matching_host,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "conflicting_host_authority"
        );

        // Duplicate Host, missing Host, invalid Host.
        let mut dup_host = HeaderMap::new();
        dup_host.append(header::HOST, HeaderValue::from_static("edge.example.com"));
        dup_host.append(header::HOST, HeaderValue::from_static("edge.example.com"));
        assert_eq!(
            resolve_request_host(
                Version::HTTP_11,
                &ok_uri,
                &dup_host,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "duplicate_host"
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_11,
                &ok_uri,
                &HeaderMap::new(),
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "missing_host"
        );
        let mut bad_host = HeaderMap::new();
        bad_host.insert(header::HOST, HeaderValue::from_static("bad..host"));
        assert_eq!(
            resolve_request_host(
                Version::HTTP_11,
                &ok_uri,
                &bad_host,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "invalid_host"
        );
        // Leading '+' port syntax is rejected on both HTTP/1.1 Host and HTTP/2 :authority.
        let mut plus_port = HeaderMap::new();
        plus_port.insert(
            header::HOST,
            HeaderValue::from_static("edge.example.com:+443"),
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_11,
                &ok_uri,
                &plus_port,
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "invalid_host"
        );
        assert_eq!(
            resolve_request_host(
                Version::HTTP_2,
                &"https://edge.example.com:+443/a".parse().unwrap(),
                &HeaderMap::new(),
                "https",
                Some("edge.example.com"),
                Some(&allowed),
            )
            .unwrap_err()
            .reason,
            "invalid_authority"
        );

        // Strict SNI failures: missing SNI, invalid SNI (IP), SNI not allowed, Host != SNI, IP Host.
        for (sni, req_host, expected_reason) in [
            (None, "edge.example.com", "missing_sni"),
            (Some("198.51.100.1"), "edge.example.com", "invalid_sni"),
            (
                Some("unknown.example.com"),
                "unknown.example.com",
                "sni_not_allowed",
            ),
            (
                Some("edge.example.com"),
                "alt.example.com",
                "host_sni_mismatch",
            ),
            (
                Some("edge.example.com"),
                "198.51.100.1",
                "host_sni_mismatch",
            ),
        ] {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(header::HOST, HeaderValue::from_str(req_host).unwrap());
            let rej = resolve_request_host(
                Version::HTTP_11,
                &ok_uri,
                &hdrs,
                "https",
                sni,
                Some(&allowed),
            )
            .unwrap_err();
            assert_eq!(rej.status, StatusCode::MISDIRECTED_REQUEST);
            assert_eq!(rej.reason, expected_reason);
        }
    }

    #[tokio::test]
    async fn https_only_strict_tls_http2_and_client_ip_forwarding_end_to_end() {
        // Authorized media backend (different port => cross-origin from primary origin).
        let media_router = Router::new().route(
            "/media",
            any(|headers: HeaderMap| async move {
                let payload = serde_json::json!({
                    "client_ip": headers.get("x-client-ip").and_then(|v| v.to_str().ok()),
                    "client_ip_count": headers.get_all("x-client-ip").iter().count(),
                    "has_token": headers.contains_key("x-emby-token"),
                    "has_auth": headers.contains_key("authorization"),
                    "has_origin_auth": headers.contains_key("x-origin-auth"),
                    "has_origin_auth_us": headers.contains_key("x_origin_auth"),
                    "has_client_proxy": headers.contains_key("x-client-proxy"),
                    "has_xff": headers.contains_key("x-forwarded-for"),
                    "range": headers.get("range").and_then(|v| v.to_str().ok()),
                });
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::SET_COOKIE, "media_cookie=1")
                    .body(Body::from(payload.to_string()))
                    .unwrap()
            }),
        );
        let (media_addr, _mh) = spawn_axum(media_router).await;
        let media_port = media_addr.port();

        let origin_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let origin_router = Router::new()
            .route(
                "/echo",
                any({
                    let origin_hits = origin_hits.clone();
                    move |headers: HeaderMap| {
                        let origin_hits = origin_hits.clone();
                        async move {
                            origin_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let payload = serde_json::json!({
                                "client_ip": headers.get("x-client-ip").and_then(|v| v.to_str().ok()),
                                "client_ip_count": headers.get_all("x-client-ip").iter().count(),
                                "has_xff": headers.contains_key("x-forwarded-for"),
                                "has_client_ip_us": headers.contains_key("x_client_ip"),
                                "has_origin_auth": headers.contains_key("x-origin-auth"),
                                "has_origin_auth_us": headers.contains_key("x_origin_auth"),
                                "has_client_proxy": headers.contains_key("x-client-proxy"),
                                "has_client_proxy_us": headers.contains_key("x_client_proxy"),
                                "has_xf_server": headers.contains_key("x-forwarded-server"),
                                "has_cf_v6": headers.contains_key("cf-connecting-ipv6"),
                                "has_cluster_ip": headers.contains_key("x-cluster-client-ip"),
                                "has_custom_hop_us": headers.contains_key("x_custom_hop"),
                                "has_proxy_auth_us": headers.contains_key("proxy_authorization"),
                                "has_proxy_conn_us": headers.contains_key("proxy_connection"),
                                "has_keep_alive_us": headers.contains_key("keep_alive"),
                                "has_te_us": headers.contains_key("transfer_encoding"),
                                "has_cl_us": headers.contains_key("content_length"),
                                "cookie": headers.get("cookie").and_then(|v| v.to_str().ok()),
                                "cookie_count": headers.get_all("cookie").iter().count(),
                                "xfp": headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()),
                                "xfh": headers.get("x-forwarded-host").and_then(|v| v.to_str().ok()),
                                "token": headers.get("x-emby-token").and_then(|v| v.to_str().ok()),
                            });
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(payload.to_string()))
                                .unwrap()
                        }
                    }
                }),
            )
            .route("/no-content", get(|| async { StatusCode::NO_CONTENT }))
            .route("/not-modified", get(|| async { StatusCode::NOT_MODIFIED }))
            .route(
                "/range-bad",
                get(|| async { StatusCode::RANGE_NOT_SATISFIABLE }),
            )
            .route(
                "/slow-h2",
                get(|| async {
                    let stream = async_stream::stream! {
                        yield Ok::<_, std::io::Error>(Bytes::from_static(b"part1-"));
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        yield Ok(Bytes::from_static(b"part2"));
                    };
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from_stream(stream))
                        .unwrap()
                }),
            )
            .route("/Videos/42/stream", get(|| async { "h2-stream-ok" }))
            .route(
                "/upload",
                post(|body: Bytes| async move { format!("len={}", body.len()) }),
            )
            .route(
                "/to-media",
                get(move || async move {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(
                            header::LOCATION,
                            format!("http://localhost:{media_port}/media?sig=abc"),
                        )
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/to-unauth",
                get(move || async move {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(
                            header::LOCATION,
                            format!("http://127.0.0.1:{media_port}/media?sig=abc"),
                        )
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/to-external",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "https://cdn.example.net/video?sig=a%2Bb")
                        .body(Body::empty())
                        .unwrap()
                }),
            );
        let (origin_addr, _oh) = spawn_axum(origin_router).await;

        let auth_router = Router::new().route(
            "/check",
            post(|headers: HeaderMap| async move {
                let token = headers
                    .get("x-emby-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let status = if token == "h2-allow" {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::FORBIDDEN
                };
                Response::builder()
                    .status(status)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::empty())
                    .unwrap()
            }),
        );
        let (auth_addr, _ah) = spawn_axum(auth_router).await;

        let cert = tls::tests::pair(&["edge.example.com", "alt.example.com"]);
        let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https.local_addr().unwrap();
        let config_path = cert.dir.join("proxy.toml");
        std::fs::write(
            &config_path,
            format!(
                "listen = \"\"\n\
                 tls_listen = \"{https_addr}\"\n\
                 tls_certificate = \"{}\"\n\
                 tls_private_key = \"{}\"\n\
                 tls_allowed_hosts = [\"edge.example.com\"]\n\
                 tls_http2 = true\n\
                 default_upstream = \"http://localhost:{}\"\n\
                 playback_auth_url = \"http://{auth_addr}/check\"\n\
                 redirect_follow_domains = [\"localhost\"]\n\
                 client_ip_header = \"X-Client-IP\"\n\
                 client_ip_forward_hosts = [\"localhost\"]\n\
                 strip_request_headers = [\"X-Origin-Auth\", \"X-Client-Proxy\"]\n\
                 max_request_body_bytes = 64\n\
                 max_buffered_request_bytes = 64\n\
                 allow_private_upstreams = true\n",
                cert.certificate.display(),
                cert.private_key.display(),
                origin_addr.port(),
            ),
        )
        .unwrap();
        let config = Config::load(Some(&config_path)).unwrap();
        let (certificate, private_key) = config.tls_files().unwrap();
        let tls_key = Some(tls::load_key(certificate, private_key).unwrap());
        let budget = Arc::new(tokio::sync::Semaphore::new(
            config.max_buffered_request_bytes as usize,
        ));
        let tls_http2 = config.tls_http2;
        let shared = Arc::new(Shared {
            current: RwLock::new(Arc::new(
                build_app(config, budget, playback_auth::Limits::new(), tls_key).unwrap(),
            )),
            path: Some(config_path.clone()),
            reload_lock: tokio::sync::Mutex::new(()),
        });
        let tls_listener = tls::TlsListener::new(
            https,
            tls::server_config(shared.clone(), tls_http2),
            Duration::from_secs(5),
            tls::MAX_HANDSHAKES,
        )
        .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        // Serve HTTPS only (listener = None).
        let server = tokio::spawn(serve(
            shared.clone(),
            None,
            Some(tls_listener),
            async move {
                let _ = stopped.await;
            },
        ));

        // HTTP/2 client (reqwest negotiates h2 via ALPN).
        let h2_client = tls::tests::https_client(&cert, "edge.example.com", https_addr);
        let resp = h2_client
            .get("https://edge.example.com/echo")
            .header("x-client-ip", "198.51.100.1")
            .header("x_client_ip", "198.51.100.2")
            .header("x-origin-auth", "forged-auth")
            .header("x_origin_auth", "forged-auth-2")
            .header("x-client-proxy", "forged-proxy")
            .header("x_client_proxy", "forged-proxy-2")
            .header("x-forwarded-server", "forged-srv")
            .header("cf-connecting-ipv6", "2001:db8::9")
            .header("x-cluster-client-ip", "198.51.100.9")
            .header("proxy_authorization", "Basic Zm9yZ2Vk")
            .header("proxy_connection", "keep-alive")
            .header("keep_alive", "timeout=5")
            .header("transfer_encoding", "chunked")
            .header("content_length", "999")
            .header("x-emby-token", "tok-1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.status(), StatusCode::OK);
        let info: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(info["client_ip"], "127.0.0.1");
        assert_eq!(info["client_ip_count"], 1);
        // When client_ip_header is configured, X-Forwarded-For is NOT emitted.
        assert_eq!(info["has_xff"], false);
        assert_eq!(info["has_client_ip_us"], false);
        assert_eq!(info["has_origin_auth"], false);
        assert_eq!(info["has_origin_auth_us"], false);
        assert_eq!(info["has_client_proxy"], false);
        assert_eq!(info["has_client_proxy_us"], false);
        assert_eq!(info["has_xf_server"], false);
        assert_eq!(info["has_cf_v6"], false);
        assert_eq!(info["has_cluster_ip"], false);
        assert_eq!(info["has_proxy_auth_us"], false);
        assert_eq!(info["has_proxy_conn_us"], false);
        assert_eq!(info["has_keep_alive_us"], false);
        assert_eq!(info["has_te_us"], false);
        assert_eq!(info["has_cl_us"], false);
        assert_eq!(info["xfp"], "https");
        assert_eq!(info["xfh"], "edge.example.com");
        assert_eq!(info["token"], "tok-1");

        // HTTP/2 status parity (204, 304, 416), playback auth, body limit, and concurrent streams.
        assert_eq!(
            h2_client
                .get("https://edge.example.com/no-content")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            h2_client
                .get("https://edge.example.com/not-modified")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(
            h2_client
                .get("https://edge.example.com/range-bad")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::RANGE_NOT_SATISFIABLE
        );
        assert_eq!(
            h2_client
                .get("https://edge.example.com/Videos/42/stream?api_key=h2-allow")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "h2-stream-ok"
        );
        assert_eq!(
            h2_client
                .get("https://edge.example.com/Videos/42/stream?api_key=h2-deny")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            h2_client
                .post("https://edge.example.com/upload")
                .body(vec![b'a'; 100])
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let held = shared
            .snapshot()
            .body_budget
            .clone()
            .try_acquire_many_owned(64)
            .unwrap();
        assert_eq!(
            h2_client
                .post("https://edge.example.com/upload")
                .body("hi")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(held);
        // Concurrent multiplexed HTTP/2 streams on one connection.
        let (r1, r2) = tokio::join!(
            h2_client.get("https://edge.example.com/slow-h2").send(),
            h2_client.get("https://edge.example.com/echo").send(),
        );
        assert_eq!(r2.unwrap().status(), StatusCode::OK);
        assert_eq!(r1.unwrap().text().await.unwrap(), "part1-part2");

        // Raw HTTP/2 client over TLS (ALPN h2): test split Cookies coalescing, conflicting
        // :authority + Host -> exact 400, and ALPN protocol binding.
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(cert.ca_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let make_tls_connector = |alpn: Vec<Vec<u8>>| {
            let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
            cfg.alpn_protocols = alpn;
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        };

        // ALPN binding: h2 ALPN rejects raw HTTP/1.1 bytes (zero upstream hits, connection closes),
        // and http/1.1 ALPN rejects a real HTTP/2 client handshake/request (zero upstream hits).
        let hits_before = origin_hits.load(std::sync::atomic::Ordering::SeqCst);
        let mut h2_raw = make_tls_connector(vec![b"h2".to_vec()])
            .connect(
                rustls::pki_types::ServerName::try_from("edge.example.com").unwrap(),
                TcpStream::connect(https_addr).await.unwrap(),
            )
            .await
            .unwrap();
        h2_raw
            .write_all(b"GET /echo HTTP/1.1\r\nHost: edge.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut closed_buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), h2_raw.read_to_end(&mut closed_buf))
            .await
            .unwrap();
        assert!(!closed_buf.starts_with(b"HTTP/1.1"));
        assert_eq!(
            origin_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits_before
        );

        let h1_tls_for_h2 = make_tls_connector(vec![b"http/1.1".to_vec()])
            .connect(
                rustls::pki_types::ServerName::try_from("edge.example.com").unwrap(),
                TcpStream::connect(https_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let h1_h2_failed = match hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(h1_tls_for_h2),
        )
        .await
        {
            Err(_) => true,
            Ok((mut bad_sender, bad_conn)) => {
                tokio::spawn(async move {
                    let _ = bad_conn.await;
                });
                bad_sender
                    .send_request(
                        Request::builder()
                            .method(Method::GET)
                            .uri("https://edge.example.com/echo")
                            .version(Version::HTTP_2)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .is_err()
            }
        };
        assert!(h1_h2_failed, "http/1.1 ALPN must reject HTTP/2 requests");
        assert_eq!(
            origin_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits_before
        );

        // Raw hyper HTTP/2 client connection for exact :authority + Host and split Cookies.
        let h2_tls = make_tls_connector(vec![b"h2".to_vec()])
            .connect(
                rustls::pki_types::ServerName::try_from("edge.example.com").unwrap(),
                TcpStream::connect(https_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let (mut sender, h2_conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(h2_tls),
        )
        .await
        .unwrap();
        let h2_driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // Split HTTP/2 Cookie fields are coalesced into one "; "-separated header for HTTP/1.1 upstream.
        let mut cookie_req = Request::builder()
            .method(Method::GET)
            .uri("https://edge.example.com/echo")
            .version(Version::HTTP_2)
            .body(Body::empty())
            .unwrap();
        cookie_req
            .headers_mut()
            .append(header::COOKIE, HeaderValue::from_static("a=1"));
        cookie_req
            .headers_mut()
            .append(header::COOKIE, HeaderValue::from_static("b=2"));
        let cookie_resp = sender.send_request(cookie_req).await.unwrap();
        assert_eq!(cookie_resp.status(), StatusCode::OK);
        let cookie_body = to_bytes(Body::new(cookie_resp.into_body()), 4096)
            .await
            .unwrap();
        let cookie_info: serde_json::Value = serde_json::from_slice(&cookie_body).unwrap();
        assert_eq!(cookie_info["cookie"], "a=1; b=2");
        assert_eq!(cookie_info["cookie_count"], 1);

        // Conflicting :authority and Host header -> exact 400 Bad Request.
        let conflict_req = Request::builder()
            .method(Method::GET)
            .uri("https://edge.example.com/echo")
            .version(Version::HTTP_2)
            .header(header::HOST, "alt.example.com")
            .body(Body::empty())
            .unwrap();
        let conflict_resp = sender.send_request(conflict_req).await.unwrap();
        assert_eq!(conflict_resp.status(), StatusCode::BAD_REQUEST);

        // Connection header with underscore alias strips hyphenated/underscored nominated header.
        let h1_client = tls::tests::https_client_http1(&cert, "edge.example.com", https_addr);
        let hop_resp = h1_client
            .get("https://edge.example.com/echo")
            .header(header::CONNECTION, "x-custom-hop")
            .header("x_custom_hop", "drop-alias")
            .send()
            .await
            .unwrap();
        let hop_info: serde_json::Value =
            serde_json::from_slice(&hop_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(hop_info["has_custom_hop_us"], false);

        // Cross-origin redirect to authorized media host regenerates X-Client-IP and strips auth.
        let media_resp = h2_client
            .get("https://edge.example.com/to-media")
            .header("x-emby-token", "tok-1")
            .header("authorization", "Bearer tok-1")
            .header("x-origin-auth", "forged-auth")
            .header("x-client-proxy", "forged-proxy")
            .header("range", "bytes=0-127")
            .send()
            .await
            .unwrap();
        assert_eq!(media_resp.version(), Version::HTTP_2);
        assert_eq!(media_resp.status(), StatusCode::PARTIAL_CONTENT);
        assert!(!media_resp.headers().contains_key(header::SET_COOKIE));
        let media_info: serde_json::Value =
            serde_json::from_slice(&media_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(media_info["client_ip"], "127.0.0.1");
        assert_eq!(media_info["client_ip_count"], 1);
        assert_eq!(media_info["has_token"], false);
        assert_eq!(media_info["has_auth"], false);
        assert_eq!(media_info["has_origin_auth"], false);
        assert_eq!(media_info["has_client_proxy"], false);
        assert_eq!(media_info["has_xff"], false);
        assert_eq!(media_info["range"], "bytes=0-127");

        // External CDN redirect passes straight through to client.
        let ext_resp = h2_client
            .get("https://edge.example.com/to-external")
            .send()
            .await
            .unwrap();
        assert_eq!(ext_resp.status(), StatusCode::FOUND);
        assert_eq!(
            ext_resp.headers().get(header::LOCATION).unwrap(),
            "https://cdn.example.net/video?sig=a%2Bb"
        );

        // Mismatched Host over HTTP/1.1 returns 421.
        let mismatch = h1_client
            .get("https://edge.example.com/echo")
            .header(header::HOST, "alt.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(mismatch.status(), StatusCode::MISDIRECTED_REQUEST);

        // Unauthorized SNI rejected at TLS handshake.
        let bad_sni_client = tls::tests::https_client(&cert, "alt.example.com", https_addr);
        assert!(
            bad_sni_client
                .get("https://alt.example.com/echo")
                .send()
                .await
                .is_err()
        );

        // Reload to an unauthorized initial upstream (127.0.0.1 is NOT in client_ip_forward_hosts):
        // initial hop must receive NEITHER X-Client-IP NOR X-Forwarded-For!
        let unauth_initial = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("redirect_follow_domains = [\"localhost\"]\n", "")
            .replace(
                &format!("http://localhost:{}", origin_addr.port()),
                &format!("http://127.0.0.1:{}", origin_addr.port()),
            );
        std::fs::write(&config_path, unauth_initial).unwrap();
        shared.reload().await.unwrap();
        let unauth_hop0 = h2_client
            .get("https://edge.example.com/echo")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_hop0.status(), StatusCode::OK);
        let hop0_info: serde_json::Value =
            serde_json::from_slice(&unauth_hop0.bytes().await.unwrap()).unwrap();
        assert!(hop0_info["client_ip"].is_null());
        assert_eq!(hop0_info["has_xff"], false);

        // Unauthorized redirect hop also receives neither X-Client-IP nor credentials.
        let unauth_resp = h2_client
            .get("https://edge.example.com/to-unauth")
            .header("x-emby-token", "tok-1")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::PARTIAL_CONTENT);
        let unauth_info: serde_json::Value =
            serde_json::from_slice(&unauth_resp.bytes().await.unwrap()).unwrap();
        assert!(unauth_info["client_ip"].is_null());
        assert_eq!(unauth_info["has_xff"], false);
        assert_eq!(unauth_info["has_token"], false);

        // Reuse existing HTTP/2 connection after reload removes edge.example.com -> 421.
        let removed_sni = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("[\"edge.example.com\"]", "[\"alt.example.com\"]");
        std::fs::write(&config_path, removed_sni).unwrap();
        shared.reload().await.unwrap();
        let after_reload = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("https://edge.example.com/echo")
                    .version(Version::HTTP_2)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_reload.status(), StatusCode::MISDIRECTED_REQUEST);
        drop(sender);
        h2_driver.abort();

        // Restore edge.example.com and verify graceful shutdown drains an active HTTP/2 stream.
        let restored = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("[\"alt.example.com\"]", "[\"edge.example.com\"]");
        std::fs::write(&config_path, restored).unwrap();
        shared.reload().await.unwrap();
        let slow_fut = tokio::spawn({
            let client = tls::tests::https_client(&cert, "edge.example.com", https_addr);
            async move {
                client
                    .get("https://edge.example.com/slow-h2")
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
            }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        stop.send(()).unwrap();
        assert_eq!(slow_fut.await.unwrap(), "part1-part2");
        server.await.unwrap().unwrap();

        // Plain HTTP listener rejects a real HTTP/2 client (h2c disabled) with zero upstream hits.
        let (plain_addr, _, plain_handle) =
            spawn_proxy(test_config(format!("http://{origin_addr}")), None).await;
        let hits_before = origin_hits.load(std::sync::atomic::Ordering::SeqCst);
        let h2c_tcp = TcpStream::connect(plain_addr).await.unwrap();
        let h2c_rejected = match hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(h2c_tcp),
        )
        .await
        {
            Err(_) => true,
            Ok((mut bad_sender, bad_conn)) => {
                tokio::spawn(async move {
                    let _ = bad_conn.await;
                });
                bad_sender
                    .send_request(
                        Request::builder()
                            .method(Method::GET)
                            .uri("http://localhost/echo")
                            .version(Version::HTTP_2)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .is_err()
            }
        };
        assert!(h2c_rejected, "plain HTTP must reject h2c prior knowledge");
        assert_eq!(
            origin_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits_before
        );
        plain_handle.abort();

        // Bounded shutdown drain timeout: an incomplete HTTP/2 handshake or unresponsive
        // HTTP/2 peer cannot block shutdown past the drain deadline.
        let https2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https2_addr = https2.local_addr().unwrap();
        let tls_listener2 = tls::TlsListener::new(
            https2,
            tls::server_config(shared.clone(), true),
            Duration::from_secs(5),
            tls::MAX_HANDSHAKES,
        )
        .unwrap();
        let (stop2, stopped2) = tokio::sync::oneshot::channel::<()>();
        let server2 = tokio::spawn(serve_with_drain_timeout(
            shared.clone(),
            None,
            Some(tls_listener2),
            async move {
                let _ = stopped2.await;
            },
            Duration::from_millis(200),
        ));
        // Complete TLS with ALPN h2, then stall without sending the HTTP/2 connection preface.
        let _stalled_h2 = make_tls_connector(vec![b"h2".to_vec()])
            .connect(
                rustls::pki_types::ServerName::try_from("edge.example.com").unwrap(),
                TcpStream::connect(https2_addr).await.unwrap(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let started_shutdown = Instant::now();
        stop2.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server2)
            .await
            .expect("shutdown hung on incomplete HTTP/2 handshake")
            .unwrap()
            .unwrap();
        assert!(started_shutdown.elapsed() >= Duration::from_millis(150));
    }
}

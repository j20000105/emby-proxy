mod cli;
mod config;
mod control;
mod logging;
mod network;
mod playback_auth;

use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version, header},
};
use config::{Config, normalize_host};
use futures_util::StreamExt;
use logging::Access;
use reqwest::{Client, Url};
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

struct App {
    config: Config,
    client: Client,
    body_budget: Arc<tokio::sync::Semaphore>,
    auth_limits: Arc<playback_auth::Limits>,
    playback_auth: Option<playback_auth::Gate>,
}

struct Shared {
    current: RwLock<Arc<App>>,
    path: Option<PathBuf>,
    reload_lock: tokio::sync::Mutex<()>,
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
        // Fully construct the replacement before touching the active snapshot.
        // In-flight requests keep their snapshot and the shared body budget.
        let next = Arc::new(build_app(
            config,
            previous.body_budget.clone(),
            previous.auth_limits.clone(),
        )?);
        let routes = next.config.routes.len();
        *self.current.write().expect("configuration lock poisoned") = next;
        tracing::info!(routes, "configuration reloaded");
        Ok(())
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for name in nominated {
        headers.remove(name);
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

fn target_url(origin: &str, uri: &axum::http::Uri) -> Result<Url> {
    anyhow::ensure!(
        uri.path().starts_with('/') && uri.authority().is_none(),
        "request target must use origin form"
    );
    // Concatenation keeps a client path beginning // from replacing the origin.
    Ok(Url::parse(&format!(
        "{}{}",
        origin.trim_end_matches('/'),
        uri.path_and_query().map_or("/", |v| v.as_str())
    ))?)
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

fn gate_failure(denial: playback_auth::Denial, access: &mut Access) -> Response<Body> {
    access.gate = denial.kind;
    let mut response = failure(denial.status, access);
    response
        .headers_mut()
        .insert("x-emby-proxy-gate", HeaderValue::from_static(denial.kind));
    response
}

async fn proxy(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request<Body>,
) -> Response<Body> {
    let app = shared.snapshot();
    let path = request.uri().path().to_ascii_lowercase();
    let websocket = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let mut access = Access {
        id: uuid::Uuid::new_v4().to_string(),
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
    };
    if request.method() == Method::CONNECT || request.uri().scheme().is_some() {
        return failure(StatusCode::BAD_REQUEST, &mut access);
    }
    if websocket && (request.method() != Method::GET || !connection_upgrade(request.headers())) {
        return failure(StatusCode::BAD_REQUEST, &mut access);
    }
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(normalize_host);
    let origin = host
        .as_ref()
        .and_then(|h| app.config.routes.get(h))
        .unwrap_or(&app.config.default_upstream);
    let mut url = match target_url(origin, request.uri()) {
        Ok(url) => url,
        Err(_) => return failure(StatusCode::BAD_REQUEST, &mut access),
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
    strip_hop_headers(&mut headers);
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
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&peer.ip().to_string()).unwrap(),
    );
    headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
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
        if !visited.insert(url.as_str().to_owned()) {
            return failure(StatusCode::BAD_GATEWAY, &mut access);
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
                    headers.remove(header::CONTENT_TYPE);
                    headers.remove(header::CONTENT_ENCODING);
                }
                if next.origin() != url.origin() {
                    if !data.is_empty() {
                        return failure(StatusCode::BAD_GATEWAY, &mut access);
                    }
                    headers = cross_origin_headers(&headers);
                }
                access.redirects += 1;
                tracing::info!(request_id=%access.id, hop=access.redirects, status=status.as_u16(), upstream_host=next.host_str().unwrap_or(""), "following upstream redirect");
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
) -> Result<App> {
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
    if command == ["--check-config-json"] {
        println!(
            "{}",
            serde_json::json!({"valid": true, "playback_auth_enabled": config.playback_auth_endpoint()?.is_some()})
        );
        return Ok(());
    }
    if command == ["--check-config"] {
        println!("configuration valid");
        return Ok(());
    }
    let _logs = logging::init(&config.log_directory, config.log_retention_days)?;
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let socket = config.control_socket.clone();
    let body_budget = Arc::new(tokio::sync::Semaphore::new(
        config.max_buffered_request_bytes as usize,
    ));
    let shared = Arc::new(Shared {
        current: RwLock::new(Arc::new(build_app(
            config,
            body_budget,
            playback_auth::Limits::new(),
        )?)),
        path,
        reload_lock: tokio::sync::Mutex::new(()),
    });
    let _control = control::start(&socket, shared.clone()).await?;
    tracing::info!(listen=%listener.local_addr()?, version=env!("CARGO_PKG_VERSION"), "proxy started");
    let app = Router::new().fallback(proxy).with_state(shared);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        tracing::info!("proxy shutting down");
    })
    .await?;
    Ok(())
}

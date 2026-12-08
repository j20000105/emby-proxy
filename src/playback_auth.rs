mod cache;
mod credentials;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use reqwest::{Client, Url};
use std::sync::Arc;

pub use cache::Limits;
pub use credentials::token;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    pub status: StatusCode,
    pub kind: &'static str,
}

impl Denial {
    pub fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            kind: "unavailable",
        }
    }
    pub fn conflict() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            kind: "conflict",
        }
    }
    pub fn missing() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            kind: "deny",
        }
    }
}

pub struct Gate {
    url: Url,
    client: Client,
    cache: Arc<cache::SuccessCache>,
}

impl Gate {
    pub fn new(url: Url, client: Client, limits: Arc<Limits>) -> Self {
        Self {
            url,
            client,
            cache: cache::SuccessCache::new(limits),
        }
    }

    pub async fn authorize(
        &self,
        url: &Url,
        headers: &mut HeaderMap,
    ) -> Result<Option<&'static str>, Denial> {
        if !protected_path(url.path())? {
            return Ok(None);
        }
        let value = token(url, headers)?.ok_or_else(Denial::missing)?;
        // All credential carriers have been checked. Pin the actual forwarded
        // identity even when a native Emby fallback uses a different precedence.
        headers.insert(
            "x-emby-token",
            HeaderValue::from_str(&value).map_err(|_| Denial::conflict())?,
        );
        let client = self.client.clone();
        let endpoint = self.url.clone();
        let credential = value.clone();
        let outcome = self
            .cache
            .verify(&value, move || async move {
                let mut response = client
                    .post(endpoint)
                    .header(
                        "User-Agent",
                        concat!("emby-proxy/", env!("CARGO_PKG_VERSION"), " playback-auth"),
                    )
                    .header("X-Emby-Token", credential)
                    .timeout(cache::TIMEOUT)
                    .send()
                    .await
                    .map_err(|_| Denial::unavailable())?;
                // The contract is an empty, non-cacheable response. Distinguish
                // edge challenges and login pages from a real authorization denial.
                let no_store = response
                    .headers()
                    .get_all("cache-control")
                    .iter()
                    .any(|value| {
                        value.to_str().is_ok_and(|value| {
                            value
                                .split(',')
                                .any(|v| v.trim().eq_ignore_ascii_case("no-store"))
                        })
                    });
                if !no_store
                    || response
                        .chunk()
                        .await
                        .map_err(|_| Denial::unavailable())?
                        .is_some()
                {
                    return Err(Denial::unavailable());
                }
                match response.status() {
                    StatusCode::NO_CONTENT => Ok(()),
                    StatusCode::UNAUTHORIZED => Err(Denial {
                        status: StatusCode::UNAUTHORIZED,
                        kind: "deny",
                    }),
                    StatusCode::FORBIDDEN => Err(Denial::missing()),
                    _ => Err(Denial::unavailable()),
                }
            })
            .await?;
        Ok(Some(outcome))
    }
}

// This is a conservative matching view, never a rewrite of a signed URL. Check
// every decoding layer so normalizations at different proxies cannot hide a
// stream entry. Independent HLS, audio and item-download routes stay untouched.
pub fn protected_path(path: &str) -> Result<bool, Denial> {
    let mut view = path.to_owned();
    for _ in 0..=8 {
        let slashes = view.replace('\\', "/");
        let mut segments = Vec::new();
        for segment in slashes.split('/') {
            let segment = segment.split(';').next().unwrap_or("").trim();
            match segment {
                "" | "." => (),
                ".." => {
                    segments.pop();
                }
                _ => segments.push(segment),
            }
        }
        let start = segments
            .iter()
            .take_while(|s| {
                s.eq_ignore_ascii_case("emby") || s.eq_ignore_ascii_case("mediabrowser")
            })
            .count();
        let parts = &segments[start..];
        if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("videos") {
            let action = parts[2].to_ascii_lowercase();
            if action.starts_with("stream") || action.starts_with("original") {
                return Ok(true);
            }
        }
        let decoded = percent_encoding::percent_decode_str(&view).decode_utf8_lossy();
        if decoded == view {
            return Ok(false);
        }
        view = decoded.into_owned();
    }
    Err(Denial::conflict())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_equivalent_stream_entries_without_changing_other_routes() {
        for path in [
            "/Videos/id/stream",
            "/videos/id/ORIGINAL.mkv",
            "/EMBY/ViDeOs/id/stream/",
            "//emby//mediabrowser/Videos/id%2Fstream",
            "/%56ideos/id/%2573tream.mp4",
            "/x/../Videos/id/stream",
            "/Videos/id/stream%20",
            "/Videos/id/stream;foo",
            "/emby;fmt/Videos/id/original/extra",
            "/Videos\\id\\stream",
            "/Videos/id/streaming",
        ] {
            assert!(protected_path(path).unwrap(), "{path}");
        }
        for path in [
            "/System/Info/Public",
            "/Items/id/PlaybackInfo",
            "/Items/id/Download",
            "/Videos/id/hls/segment.ts",
            "/Videos/id/master.m3u8",
            "/Audio/id/stream",
            "/stream/signed/file%25name.mkv",
            "/Videos/id/Subtitles/0/Stream.srt",
            "/embywebsocket",
        ] {
            assert!(!protected_path(path).unwrap(), "{path}");
        }
    }

    #[test]
    fn all_credential_aliases_and_duplicates_must_agree() {
        let base = "https://origin.example.com/Videos/id/stream";
        let mut headers = HeaderMap::new();
        headers.insert("x-emby-token", HeaderValue::from_static("white"));
        for name in [
            "api_key",
            "api%5Fkey",
            "APIKEY",
            "access_token",
            "X-Emby-Token",
            "X-MediaBrowser-Token",
            "token",
        ] {
            assert_eq!(
                token(
                    &Url::parse(&format!("{base}?{name}=white&{name}=white")).unwrap(),
                    &headers
                )
                .unwrap()
                .as_deref(),
                Some("white")
            );
            assert!(
                token(
                    &Url::parse(&format!("{base}?{name}=white&{name}=ordinary")).unwrap(),
                    &headers
                )
                .is_err()
            );
        }
        let url = Url::parse(base).unwrap();
        for name in [
            "x-emby-token",
            "x-mediabrowser-token",
            "token",
            "authorization",
            "x-emby-authorization",
        ] {
            let mut candidate = headers.clone();
            candidate.append(name, HeaderValue::from_static("ordinary"));
            assert!(token(&url, &candidate).is_err(), "{name}");
        }
        for value in [
            "token=ordinary",
            "Authorization=ordinary",
            "token=white; TOKEN=ordinary",
        ] {
            let mut candidate = headers.clone();
            candidate.insert("cookie", HeaderValue::from_str(value).unwrap());
            assert!(token(&url, &candidate).is_err());
        }
    }

    #[test]
    fn emby_metadata_is_not_a_credential_and_token_parameters_are_complete() {
        let url = Url::parse("https://origin.example.com/Videos/id/stream?api_key=white").unwrap();
        for header in ["authorization", "x-emby-authorization"] {
            for value in [
                "MediaBrowser Client=\"Player, edition\", Device=\"TV\", DeviceId=\"device\"",
                "Emby Client=\"Player\", Token=\"white\", Token=\"white\"",
                "Emby Client=\"Player\", Emby Token=\"white\", MediaBrowser Token=\"white\"",
                "Bearer white",
                "Emby white",
                "white",
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(header, HeaderValue::from_str(value).unwrap());
                assert_eq!(
                    token(&url, &headers).unwrap().as_deref(),
                    Some("white"),
                    "{value}"
                );
            }
            for value in [
                "Emby Token=\"white\", Token=\"ordinary\"",
                "Emby Client=\"Player\", Emby Token=\"ordinary\"",
                "MediaBrowser Client=\"Player\", MediaBrowser Token=\"ordinary\"",
                "Emby Token=\"white\", MediaBrowser Token=\"ordinary\"",
                "MediaBrowser Token=\"white\", Emby Token=\"ordinary\"",
                "Emby Token=\"white\", Client=\"x, Token=ordinary\"",
                "Emby Token=\"white\", Token=ordinary",
                "Emby Token=\"white",
                "Emby Token=\"two words\"",
                "Basic dGVzdA==",
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(header, HeaderValue::from_str(value).unwrap());
                assert!(token(&url, &headers).is_err(), "{value}");
            }
        }
    }

    #[test]
    fn rejects_excessive_percent_encoding_layers() {
        let mut encoded = "/Videos/id/stream".to_owned();
        for _ in 0..10 {
            encoded =
                percent_encoding::utf8_percent_encode(&encoded, percent_encoding::NON_ALPHANUMERIC)
                    .to_string();
        }
        assert_eq!(protected_path(&encoded), Err(Denial::conflict()));
    }

    #[tokio::test]
    async fn gate_enforces_response_contract_caches_success_and_fails_closed() {
        let app = axum::Router::new().route(
            "/check",
            axum::routing::post(|headers: HeaderMap| async move {
                let ua = headers
                    .get("user-agent")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(
                    ua,
                    concat!("emby-proxy/", env!("CARGO_PKG_VERSION"), " playback-auth")
                );
                let submitted = headers
                    .get("x-emby-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                match submitted {
                    "allow-token" => (
                        StatusCode::NO_CONTENT,
                        [("cache-control", "private, no-store")],
                        "",
                    ),
                    "unauth-token" => (
                        StatusCode::UNAUTHORIZED,
                        [("cache-control", "no-store")],
                        "",
                    ),
                    "forbid-token" => (StatusCode::FORBIDDEN, [("cache-control", "no-store")], ""),
                    "server-err" => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        [("cache-control", "no-store")],
                        "",
                    ),
                    "missing-nostore" => (
                        StatusCode::NO_CONTENT,
                        [("cache-control", "private, max-age=60")],
                        "",
                    ),
                    _ => (StatusCode::OK, [("cache-control", "no-store")], "hello"),
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        crate::tls::ensure_crypto_provider();
        let client = Client::builder().no_proxy().build().unwrap();
        let gate = Gate::new(
            Url::parse(&format!("http://{addr}/check")).unwrap(),
            client.clone(),
            Limits::new(),
        );

        let mut headers = HeaderMap::new();
        assert_eq!(
            gate.authorize(
                &Url::parse("https://origin.example.com/System/Info/Public").unwrap(),
                &mut headers
            )
            .await,
            Ok(None)
        );

        let protected = Url::parse("https://origin.example.com/Videos/1/stream").unwrap();
        assert_eq!(
            gate.authorize(&protected, &mut headers).await,
            Err(Denial::missing())
        );

        let mut conflicting = HeaderMap::new();
        conflicting.insert("x-emby-token", HeaderValue::from_static("two"));
        assert_eq!(
            gate.authorize(
                &Url::parse("https://origin.example.com/Videos/1/stream?api_key=one").unwrap(),
                &mut conflicting
            )
            .await,
            Err(Denial::conflict())
        );

        let allow_url =
            Url::parse("https://origin.example.com/Videos/1/stream?api_key=allow-token").unwrap();
        let mut allow_headers = HeaderMap::new();
        assert_eq!(
            gate.authorize(&allow_url, &mut allow_headers).await,
            Ok(Some("allow"))
        );
        assert_eq!(allow_headers.get("x-emby-token").unwrap(), "allow-token");
        assert_eq!(
            gate.authorize(&allow_url, &mut allow_headers).await,
            Ok(Some("hit"))
        );

        for (tok, expected) in [
            (
                "unauth-token",
                Denial {
                    status: StatusCode::UNAUTHORIZED,
                    kind: "deny",
                },
            ),
            ("forbid-token", Denial::missing()),
            ("server-err", Denial::unavailable()),
            ("missing-nostore", Denial::unavailable()),
            ("body-present", Denial::unavailable()),
        ] {
            let mut h = HeaderMap::new();
            h.insert("x-emby-token", HeaderValue::from_static(tok));
            assert_eq!(
                gate.authorize(&protected, &mut h).await,
                Err(expected),
                "{tok}"
            );
        }

        server.abort();

        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let dead_gate = Gate::new(
            Url::parse(&format!("http://{closed_addr}/check")).unwrap(),
            client,
            Limits::new(),
        );
        let mut dead_headers = HeaderMap::new();
        dead_headers.insert("x-emby-token", HeaderValue::from_static("fresh-token"));
        assert_eq!(
            dead_gate.authorize(&protected, &mut dead_headers).await,
            Err(Denial::unavailable())
        );
    }
}

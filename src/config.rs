use anyhow::{Context, Result, bail};
use axum::http::header::HeaderName;
use reqwest::Url;
use serde::Deserialize;
use std::{
    collections::HashMap,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
};

fn deserialize_listen<'de, D>(deserializer: D) -> std::result::Result<Option<SocketAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse::<SocketAddr>()
        .map(Some)
        .map_err(serde::de::Error::custom)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    #[serde(deserialize_with = "deserialize_listen")]
    pub listen: Option<SocketAddr>,
    // Optional HTTPS listener; all three fields are set together or omitted.
    pub tls_listen: Option<SocketAddr>,
    pub tls_certificate: Option<PathBuf>,
    pub tls_private_key: Option<PathBuf>,
    // Optional exact DNS hostnames admitted on the HTTPS listener (SNI + Host/:authority).
    pub tls_allowed_hosts: Option<Vec<String>>,
    // Optional explicit opt-in for HTTP/2 (ALPN h2) on the HTTPS listener.
    pub tls_http2: bool,
    pub default_upstream: String,
    pub playback_auth_url: String,
    pub routes: HashMap<String, String>,
    pub log_directory: String,
    pub log_retention_days: u16,
    pub max_redirects: u8,
    pub redirect_follow_domains: Option<Vec<String>>,
    // Compatibility with v0.3 configurations; cannot be combined with a follow list.
    pub redirect_passthrough_domains: Vec<String>,
    // Optional single-value canonical client IP forwarding header and authorized exact target hosts.
    pub client_ip_header: Option<String>,
    pub client_ip_forward_hosts: Option<Vec<String>>,
    // Optional additional inbound request headers (and hyphen/underscore aliases) to strip.
    pub strip_request_headers: Vec<String>,
    pub connect_timeout_seconds: u64,
    pub read_timeout_seconds: u64,
    pub max_request_body_bytes: usize,
    pub max_buffered_request_bytes: u32,
    pub allow_private_upstreams: bool,
    pub control_socket: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: Some("0.0.0.0:80".parse().unwrap()),
            tls_listen: None,
            tls_certificate: None,
            tls_private_key: None,
            tls_allowed_hosts: None,
            tls_http2: false,
            // An unset upstream is invalid; parse() requires an explicit origin.
            default_upstream: String::new(),
            playback_auth_url: String::new(),
            routes: HashMap::new(),
            log_directory: "logs".into(),
            log_retention_days: 30,
            max_redirects: 10,
            redirect_follow_domains: None,
            redirect_passthrough_domains: Vec::new(),
            client_ip_header: None,
            client_ip_forward_hosts: None,
            strip_request_headers: Vec::new(),
            connect_timeout_seconds: 10,
            read_timeout_seconds: 120,
            max_request_body_bytes: 16 * 1024 * 1024,
            max_buffered_request_bytes: 64 * 1024 * 1024,
            allow_private_upstreams: false,
            control_socket: "/run/emby-proxy/control.sock".into(),
        }
    }
}

pub fn origin(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("invalid upstream URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        bail!("upstream must be an HTTP(S) origin without credentials, path, query or fragment");
    }
    Ok(url)
}

pub fn parse_authority_host_port(value: &str) -> Option<(String, Option<u16>)> {
    if value.contains('@') || value.is_empty() {
        return None;
    }
    let authority = value.parse::<axum::http::uri::Authority>().ok()?;
    let raw_host = authority.host();
    let suffix = value.strip_prefix(raw_host)?;
    let port = if suffix.is_empty() {
        None
    } else {
        let port_str = suffix.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(port_str.parse::<u16>().ok()?)
    };
    let host = raw_host
        .strip_suffix('.')
        .unwrap_or(raw_host)
        .to_ascii_lowercase();
    if host.starts_with('[') {
        host.strip_prefix('[')?
            .strip_suffix(']')?
            .parse::<std::net::Ipv6Addr>()
            .ok()?;
    } else if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some((host, port))
}

pub fn normalize_host(value: &str) -> Option<String> {
    parse_authority_host_port(value).map(|(host, _)| host)
}

pub fn normalize_strict_domain(value: &str) -> Option<String> {
    if value.contains(':') {
        return None;
    }
    let normalized = normalize_host(value)?;
    if !matches!(url::Host::parse(&normalized), Ok(url::Host::Domain(_))) {
        return None;
    }
    Some(normalized)
}

pub fn canonical_header_key(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b == b'_' {
                '-'
            } else {
                b.to_ascii_lowercase() as char
            }
        })
        .collect()
}

impl Config {
    pub fn read(path: &Path) -> Result<String> {
        anyhow::ensure!(
            std::fs::metadata(path)?.is_file(),
            "configuration must be a regular file"
        );
        let file = std::fs::File::open(path)?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "configuration must be a regular file"
        );
        let mut contents = String::new();
        file.take(1024 * 1024 + 1).read_to_string(&mut contents)?;
        anyhow::ensure!(contents.len() <= 1024 * 1024, "configuration exceeds 1 MiB");
        Ok(contents)
    }

    pub fn load(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(path) => Self::parse(&Self::read(path)?),
            None => bail!("missing configuration file; create it and pass --config FILE"),
        }
    }

    pub fn parse(contents: &str) -> Result<Self> {
        anyhow::ensure!(contents.len() <= 1024 * 1024, "configuration exceeds 1 MiB");
        // TOML errors can include source lines containing credentials or URLs.
        let mut config: Self = toml::from_str(contents).map_err(|_| {
            anyhow::anyhow!("invalid configuration: check TOML syntax, fields and value types")
        })?;
        anyhow::ensure!(
            !config.default_upstream.trim().is_empty(),
            "missing required configuration: default_upstream; set it to an HTTP(S) origin"
        );
        origin(&config.default_upstream)?;
        config.playback_auth_url = config.playback_auth_url.trim().to_owned();
        config.playback_auth_endpoint()?;
        let mut routes = HashMap::new();
        for (host, upstream) in &config.routes {
            let host = normalize_host(host).context("invalid route host")?;
            origin(upstream)?;
            if routes.insert(host, upstream.clone()).is_some() {
                bail!("duplicate normalized route host");
            }
        }
        config.routes = routes;
        anyhow::ensure!(
            config.redirect_follow_domains.is_none()
                || config.redirect_passthrough_domains.is_empty(),
            "redirect_follow_domains cannot be combined with nonempty redirect_passthrough_domains"
        );
        if let Some(domains) = &mut config.redirect_follow_domains {
            normalize_redirect_domains(domains)?;
        }
        normalize_redirect_domains(&mut config.redirect_passthrough_domains)?;
        anyhow::ensure!(
            config.control_socket.is_absolute()
                && config.control_socket.file_name().is_some()
                && config.control_socket.as_os_str().len() < 108
                && !config
                    .control_socket
                    .as_os_str()
                    .as_encoded_bytes()
                    .contains(&0),
            "control_socket must be an absolute Unix socket filename shorter than 108 bytes"
        );
        match (
            config.tls_listen,
            &config.tls_certificate,
            &config.tls_private_key,
        ) {
            (None, None, None) => (),
            (Some(tls_listen), Some(certificate), Some(private_key)) => {
                if let Some(listen) = config.listen {
                    anyhow::ensure!(tls_listen != listen, "tls_listen must differ from listen");
                }
                anyhow::ensure!(
                    certificate.is_absolute() && private_key.is_absolute(),
                    "tls_certificate and tls_private_key must be absolute paths"
                );
            }
            _ => bail!("tls_listen, tls_certificate and tls_private_key must be set together"),
        }
        anyhow::ensure!(
            config.listen.is_some() || config.tls_listen.is_some(),
            "at least one of listen or tls_listen must be configured"
        );
        if let Some(hosts) = &mut config.tls_allowed_hosts {
            anyhow::ensure!(
                config.tls_listen.is_some(),
                "tls_allowed_hosts requires tls_listen, tls_certificate and tls_private_key"
            );
            anyhow::ensure!(!hosts.is_empty(), "tls_allowed_hosts must not be empty");
            normalize_strict_domains(hosts, "tls_allowed_hosts")?;
        }
        anyhow::ensure!(
            !config.tls_http2 || config.tls_listen.is_some(),
            "tls_http2 requires tls_listen, tls_certificate and tls_private_key"
        );
        let client_ip_canonical = match (
            &mut config.client_ip_header,
            &mut config.client_ip_forward_hosts,
        ) {
            (None, None) => None,
            (Some(header), Some(hosts)) => {
                let parsed = validate_client_ip_header(header)?;
                *header = parsed.as_str().to_owned();
                anyhow::ensure!(
                    !hosts.is_empty(),
                    "client_ip_forward_hosts must not be empty"
                );
                normalize_strict_domains(hosts, "client_ip_forward_hosts")?;
                Some(canonical_header_key(parsed.as_str()))
            }
            _ => bail!("client_ip_header and client_ip_forward_hosts must be set together"),
        };
        if !config.strip_request_headers.is_empty() {
            let mut normalized = Vec::with_capacity(config.strip_request_headers.len());
            for raw in &config.strip_request_headers {
                let parsed = validate_strip_request_header(raw)?;
                let canonical = canonical_header_key(parsed.as_str());
                anyhow::ensure!(
                    client_ip_canonical.as_deref() != Some(canonical.as_str()),
                    "strip_request_headers must not include client_ip_header"
                );
                normalized.push(canonical);
            }
            normalized.sort_unstable();
            normalized.dedup();
            config.strip_request_headers = normalized;
        }
        anyhow::ensure!(
            !config.log_directory.is_empty() && !config.log_directory.contains('\0'),
            "invalid log_directory"
        );
        if !(1..=30).contains(&config.log_retention_days)
            || !(1..=20).contains(&config.max_redirects)
            || !(1..=86400).contains(&config.connect_timeout_seconds)
            || !(1..=86400).contains(&config.read_timeout_seconds)
            || config.max_request_body_bytes == 0
            || config.max_request_body_bytes > 64 * 1024 * 1024
            || config.max_buffered_request_bytes < config.max_request_body_bytes as u32
            || config.max_buffered_request_bytes > 512 * 1024 * 1024
        {
            bail!("invalid retention, redirect, timeout or request body limit");
        }
        Ok(config)
    }

    pub fn passthrough_redirect(&self, target: &Url) -> bool {
        match &self.redirect_follow_domains {
            Some(domains) => !matches_redirect_domain(target, domains),
            None => matches_redirect_domain(target, &self.redirect_passthrough_domains),
        }
    }

    pub fn playback_auth_endpoint(&self) -> Result<Option<Url>> {
        if self.playback_auth_url.is_empty() {
            return Ok(None);
        }
        let url = Url::parse(&self.playback_auth_url)
            .map_err(|_| anyhow::anyhow!("invalid playback_auth_url"))?;
        anyhow::ensure!(
            (url.scheme() == "https" || (self.allow_private_upstreams && url.scheme() == "http"))
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && crate::network::allowed_url(&url, self.allow_private_upstreams),
            "playback_auth_url must be an allowed HTTPS URL without credentials, query or fragment"
        );
        Ok(Some(url))
    }

    /// Certificate and private key paths when the HTTPS listener is configured.
    pub fn tls_files(&self) -> Option<(&Path, &Path)> {
        Some((
            self.tls_certificate.as_deref()?,
            self.tls_private_key.as_deref()?,
        ))
    }

    pub fn client_ip_header_name(&self) -> Option<HeaderName> {
        self.client_ip_header
            .as_deref()
            .and_then(|name| HeaderName::from_str(name).ok())
    }

    pub fn should_forward_client_ip(&self, target: &Url) -> bool {
        let (Some(_), Some(hosts)) = (&self.client_ip_header, &self.client_ip_forward_hosts) else {
            return false;
        };
        let scheme_ok = target.scheme() == "https"
            || (self.allow_private_upstreams && target.scheme() == "http");
        if !scheme_ok {
            return false;
        }
        let Some(host) = target.host_str().and_then(normalize_strict_domain) else {
            return false;
        };
        hosts.binary_search(&host).is_ok()
    }

    pub fn should_strip_inbound_header(&self, header_name: &str) -> bool {
        let canonical = canonical_header_key(header_name);
        if (self.client_ip_header.is_some() || !self.strip_request_headers.is_empty())
            && (canonical.starts_with("x-forwarded-")
                || matches!(
                    canonical.as_str(),
                    "forwarded"
                        | "x-real-ip"
                        | "x-client-ip"
                        | "client-ip"
                        | "true-client-ip"
                        | "cf-connecting-ip"
                        | "cf-connecting-ipv6"
                        | "cf-pseudo-ipv4"
                        | "x-original-forwarded-for"
                        | "x-cluster-client-ip"
                        | "fastly-client-ip"
                        | "fly-client-ip"
                        | "x-envoy-external-address"
                        | "x-original-host"
                        | "host"
                        | "connection"
                        | "keep-alive"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "proxy-connection"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "upgrade"
                        | "content-length"
                ))
        {
            return true;
        }
        if let Some(ip_header) = &self.client_ip_header
            && canonical == canonical_header_key(ip_header)
        {
            return true;
        }
        self.strip_request_headers.binary_search(&canonical).is_ok()
    }

    pub fn validate_reload(&self, next: &Self) -> Result<()> {
        for (same, name) in [
            (self.listen == next.listen, "listen"),
            (self.tls_listen == next.tls_listen, "tls_listen"),
            (self.tls_http2 == next.tls_http2, "tls_http2"),
            (self.log_directory == next.log_directory, "log_directory"),
            (
                self.log_retention_days == next.log_retention_days,
                "log_retention_days",
            ),
            (
                self.max_buffered_request_bytes == next.max_buffered_request_bytes,
                "max_buffered_request_bytes",
            ),
            (self.control_socket == next.control_socket, "control_socket"),
        ] {
            anyhow::ensure!(
                same,
                "{name} requires a service restart; running configuration unchanged"
            );
        }
        Ok(())
    }
}

fn normalize_redirect_domains(domains: &mut Vec<String>) -> Result<()> {
    normalize_strict_domains(domains, "redirect")
}

fn normalize_strict_domains(domains: &mut Vec<String>, context: &str) -> Result<()> {
    for domain in domains.iter_mut() {
        // DNS domain allowlists never accept URLs, ports, wildcards or IP literals.
        let normalized =
            normalize_strict_domain(domain).with_context(|| format!("invalid {context} domain"))?;
        *domain = normalized;
    }
    domains.sort_unstable();
    domains.dedup();
    Ok(())
}

fn validate_header_token(raw: &str, field: &str) -> Result<HeaderName> {
    anyhow::ensure!(
        !raw.is_empty() && raw.len() <= 64 && raw.trim() == raw,
        "invalid {field}: must be a non-empty ASCII HTTP header name"
    );
    HeaderName::from_str(raw)
        .map_err(|_| anyhow::anyhow!("invalid {field}: must be a valid HTTP header name"))
}

fn validate_client_ip_header(raw: &str) -> Result<HeaderName> {
    let parsed = validate_header_token(raw, "client_ip_header")?;
    let canonical = canonical_header_key(parsed.as_str());
    anyhow::ensure!(
        !matches!(
            canonical.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "content-type"
                | "content-encoding"
                | "location"
                | "range"
                | "if-range"
                | "user-agent"
                | "accept"
                | "accept-encoding"
                | "accept-language"
                | "authorization"
                | "cookie"
                | "set-cookie"
                | "x-emby-token"
                | "x-mediabrowser-token"
                | "x-emby-authorization"
                | "token"
                | "forwarded"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-forwarded-proto"
                | "x-forwarded-port"
                | "x-real-ip"
                | "cf-connecting-ip"
                | "true-client-ip"
                | "cf-worker"
                | "cf-ray"
                | "cf-visitor"
                | "cdn-loop"
        ) && !canonical.starts_with("x-emby-proxy-"),
        "client_ip_header cannot use a reserved protocol, authentication or forwarding header"
    );
    Ok(parsed)
}

fn validate_strip_request_header(raw: &str) -> Result<HeaderName> {
    let parsed = validate_header_token(raw, "strip_request_headers")?;
    let canonical = canonical_header_key(parsed.as_str());
    anyhow::ensure!(
        !matches!(
            canonical.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-forwarded-proto"
                | "x-emby-token"
        ),
        "strip_request_headers cannot include HTTP framing, hop-by-hop or proxy-generated headers"
    );
    Ok(parsed)
}

fn matches_redirect_domain(target: &Url, domains: &[String]) -> bool {
    let Some(host) = target.host_str().and_then(normalize_host) else {
        return false;
    };
    domains.iter().any(|domain| {
        host == *domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_with_upstream(contents: &str) -> Result<Config> {
        Config::parse(&format!(
            "default_upstream='https://origin.example.com'\n{contents}"
        ))
    }

    #[test]
    fn requires_explicit_upstream_and_configuration_file() {
        for contents in [
            "",
            "# configuration pending",
            "default_upstream=''",
            "default_upstream='   '",
            "[routes]\n'example.com'='https://origin.example.com'",
        ] {
            let error = Config::parse(contents).unwrap_err().to_string();
            assert!(
                error.contains("missing required configuration: default_upstream"),
                "{error}"
            );
        }
        assert!(
            Config::load(None)
                .unwrap_err()
                .to_string()
                .contains("missing configuration file")
        );
        assert!(Config::parse(include_str!("../examples/proxy.toml")).is_err());
        assert_eq!(
            parse_with_upstream("").unwrap().default_upstream,
            "https://origin.example.com"
        );
    }

    #[test]
    fn routes_require_unambiguous_hosts_and_origins() {
        assert_eq!(
            normalize_host("EXAMPLE.COM.:80").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_host("[2001:db8::1]:443").as_deref(),
            Some("[2001:db8::1]")
        );
        for host in [
            "",
            ".",
            "user@example.com",
            "example.com:bad",
            "example.com:+443",
            "example.com:-1",
            "example.com:",
            "example.com:99999",
            "*.example.com",
            "a..example",
            "-bad.example",
        ] {
            assert!(normalize_host(host).is_none(), "{host}");
        }
        assert!(parse_with_upstream("[routes]\n'EXAMPLE.com'='https://one.example'\n'example.COM:80'='https://two.example'").is_err());
        assert!(Config::parse("default_upstream='https://user:password@example.com'").is_err());
        assert!(parse_with_upstream("[routes]\n'example.com'='https://example.com/path'").is_err());
    }

    #[test]
    fn rejects_unknown_keys_invalid_runtime_paths_and_resource_limits() {
        for text in [
            "typo=true",
            "control_socket='relative.sock'",
            "control_socket='/'",
            "log_directory=''",
            "read_timeout_seconds=18446744073709551615",
            "max_buffered_request_bytes=1",
            "log_retention_days=31",
        ] {
            assert!(parse_with_upstream(text).is_err(), "{text}");
        }
    }

    #[test]
    fn redirect_domains_match_only_complete_dns_labels() {
        let config = parse_with_upstream(
            "redirect_passthrough_domains=['CDN.EXAMPLE.NET.', 'cdn.example.net']",
        )
        .unwrap();
        assert_eq!(config.redirect_passthrough_domains, ["cdn.example.net"]);
        for host in [
            "cdn.example.net",
            "a.cdn.example.net",
            "A.B.CDN.EXAMPLE.NET.",
            "a.cdn.example.net:8443",
        ] {
            let url = Url::parse(&format!("https://{host}/video?sig=a%2Fb")).unwrap();
            assert!(config.passthrough_redirect(&url), "{host}");
            assert!(!parse_with_upstream("").unwrap().passthrough_redirect(&url));
        }
        for host in [
            "notcdn.example.net",
            "cdn.example.net.evil.example",
            "cdn.example.net.evil",
            "other.example",
        ] {
            assert!(
                !config.passthrough_redirect(
                    &Url::parse(&format!("https://{host}/cdn.example.net")).unwrap()
                ),
                "{host}"
            );
        }
        for domain in [
            "",
            "https://cdn.example.net",
            "*.cdn.example.net",
            ".cdn.example.net",
            "cdn.example.net:443",
            "cdn.example.net/path",
            "cdn.example.net?x=1",
            "user@cdn.example.net",
            "a..cdn.example.net",
            "127.0.0.1",
            "2130706433",
            "0x7f000001",
            "[::1]",
        ] {
            assert!(
                parse_with_upstream(&format!("redirect_passthrough_domains=['{domain}']")).is_err(),
                "{domain}"
            );
        }
        parse_with_upstream("")
            .unwrap()
            .validate_reload(&config)
            .unwrap();
    }

    #[test]
    fn follow_list_proxies_only_listed_domains_and_preserves_legacy_configs() {
        let config =
            parse_with_upstream("redirect_follow_domains=['EXAMPLE.COM.', 'example.com']").unwrap();
        assert_eq!(
            config.redirect_follow_domains.as_deref().unwrap(),
            ["example.com"]
        );
        for host in [
            "example.com",
            "media.example.com",
            "A.B.EXAMPLE.COM.",
            "example.com:8443",
        ] {
            assert!(
                !config
                    .passthrough_redirect(&Url::parse(&format!("https://{host}/media")).unwrap()),
                "{host}"
            );
        }
        for host in [
            "notexample.com",
            "example.com.evil.example",
            "edge.cdn.example.net",
            "storage.alias.example.net",
            "127.0.0.1",
        ] {
            assert!(
                config.passthrough_redirect(
                    &Url::parse(&format!("https://{host}/example.com")).unwrap()
                ),
                "{host}"
            );
        }
        for text in [
            "redirect_follow_domains=['https://example.com']",
            "redirect_follow_domains=['*.example.com']",
            "redirect_follow_domains=['example.com:443']",
            "redirect_follow_domains=['127.0.0.1']",
            "redirect_follow_domains=['example.com']\nredirect_passthrough_domains=['cdn.example.net']",
        ] {
            assert!(parse_with_upstream(text).is_err(), "{text}");
        }
        let target = Url::parse("https://example.com/media").unwrap();
        assert!(
            parse_with_upstream("redirect_follow_domains=[]")
                .unwrap()
                .passthrough_redirect(&target)
        );
        assert!(
            !parse_with_upstream("")
                .unwrap()
                .passthrough_redirect(&target)
        );
        assert!(
            !parse_with_upstream("redirect_passthrough_domains=['cdn.example.net']")
                .unwrap()
                .passthrough_redirect(&target)
        );
        parse_with_upstream("")
            .unwrap()
            .validate_reload(&config)
            .unwrap();
    }
}

#[cfg(test)]
mod playback_auth_tests {
    use super::*;

    #[test]
    fn optional_auth_url_is_explicit_and_rejects_unsafe_or_credential_bearing_values() {
        let base = "default_upstream=\"https://origin.example.com\"\n";
        assert!(
            Config::parse(base)
                .unwrap()
                .playback_auth_endpoint()
                .unwrap()
                .is_none()
        );
        assert!(
            Config::parse(&format!("{base}playback_auth_url=\" \"\n"))
                .unwrap()
                .playback_auth_endpoint()
                .unwrap()
                .is_none()
        );
        for url in [
            "http://auth.example.com/check",
            "https://127.0.0.1/check",
            "https://user:private-marker@auth.example.com/check",
            "https://auth.example.com/check?token=private-marker",
            "https://auth.example.com/check#private-marker",
            "file:///private-marker",
        ] {
            let err = Config::parse(&format!("{base}playback_auth_url={url:?}\n")).unwrap_err();
            assert!(!err.to_string().contains("private-marker"));
        }
        let enabled = Config::parse(&format!(
            "{base}playback_auth_url=\"https://auth.example.com/check\"\n"
        ))
        .unwrap();
        assert!(enabled.playback_auth_endpoint().unwrap().is_some());
        assert!(
            Config::parse(base)
                .unwrap()
                .validate_reload(&enabled)
                .is_ok()
        );
        assert!(
            Config::parse(&format!(
                "{base}allow_private_upstreams=true\nplayback_auth_url=\"http://127.0.0.1/check\"\n"
            ))
            .is_ok()
        );
        let syntax_err = Config::parse(&format!("{base}playback_auth_url=\"://bad\"\n"))
            .unwrap_err()
            .to_string();
        assert!(
            syntax_err.contains("invalid playback_auth_url"),
            "{syntax_err}"
        );
    }

    #[test]
    fn reads_regular_files_within_size_limit_and_validates_reload_boundaries() {
        let dir = std::env::temp_dir().join(format!("emby-proxy-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let dir_err = Config::load(Some(&dir)).unwrap_err().to_string();
        assert!(
            dir_err.contains("configuration must be a regular file"),
            "{dir_err}"
        );

        let valid_path = dir.join("proxy.toml");
        std::fs::write(
            &valid_path,
            "default_upstream = \"https://origin.example.com\"\n",
        )
        .unwrap();
        let loaded = Config::load(Some(&valid_path)).unwrap();
        assert_eq!(loaded.default_upstream, "https://origin.example.com");

        let large_path = dir.join("oversized.toml");
        let oversized = "#".repeat(1024 * 1024 + 10);
        std::fs::write(&large_path, &oversized).unwrap();
        let large_err = Config::read(&large_path).unwrap_err().to_string();
        assert!(
            large_err.contains("configuration exceeds 1 MiB"),
            "{large_err}"
        );
        assert!(
            Config::parse(&oversized)
                .unwrap_err()
                .to_string()
                .contains("configuration exceeds 1 MiB")
        );

        std::fs::remove_dir_all(&dir).unwrap();

        for host in [
            "[not-an-ipv6]:443",
            "[::gggg]",
            "[1:2:3]:443",
            "[v1.fe80::1]",
            "bad-.example",
            "bad_host.example",
        ] {
            assert!(normalize_host(host).is_none(), "{host}");
        }
        assert!(origin("://bad").is_err());

        let mut listen_changed = loaded.clone();
        listen_changed.listen = Some("127.0.0.1:8080".parse().unwrap());
        let mut log_dir_changed = loaded.clone();
        log_dir_changed.log_directory = "other-logs".into();
        let mut retention_changed = loaded.clone();
        retention_changed.log_retention_days = 15;
        let mut budget_changed = loaded.clone();
        budget_changed.max_buffered_request_bytes = 32 * 1024 * 1024;
        let mut socket_changed = loaded.clone();
        socket_changed.control_socket = "/tmp/other-emby-proxy.sock".into();

        for (candidate, field) in [
            (&listen_changed, "listen"),
            (&log_dir_changed, "log_directory"),
            (&retention_changed, "log_retention_days"),
            (&budget_changed, "max_buffered_request_bytes"),
            (&socket_changed, "control_socket"),
        ] {
            let err = loaded.validate_reload(candidate).unwrap_err().to_string();
            assert!(
                err.contains(&format!("{field} requires a service restart")),
                "{err}"
            );
        }

        let follow_cfg = Config::parse(
            "default_upstream='https://origin.example.com'\nredirect_follow_domains=['example.com']",
        )
        .unwrap();
        let passthrough_cfg = Config::parse(
            "default_upstream='https://origin.example.com'\nredirect_passthrough_domains=['example.com']",
        )
        .unwrap();
        for raw in ["unix:/tmp/sock", "data:text/plain,hello"] {
            let target = Url::parse(raw).unwrap();
            assert!(follow_cfg.passthrough_redirect(&target), "{raw}");
            assert!(!passthrough_cfg.passthrough_redirect(&target), "{raw}");
        }
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    #[test]
    fn tls_settings_are_all_or_nothing_absolute_and_restart_only() {
        let base = "default_upstream=\"https://origin.example.com\"\n";
        let plain = Config::parse(base).unwrap();
        assert!(plain.tls_listen.is_none() && plain.tls_files().is_none());

        let tls = "tls_listen=\"0.0.0.0:443\"\ntls_certificate=\"/etc/tls/fullchain.pem\"\ntls_private_key=\"/etc/tls/privkey.pem\"\n";
        let enabled = Config::parse(&format!("{base}{tls}")).unwrap();
        assert_eq!(enabled.tls_listen, Some("0.0.0.0:443".parse().unwrap()));
        assert_eq!(
            enabled.tls_files(),
            Some((
                Path::new("/etc/tls/fullchain.pem"),
                Path::new("/etc/tls/privkey.pem")
            ))
        );

        for (contents, message) in [
            ("tls_listen=\"0.0.0.0:443\"\n", "must be set together"),
            (
                "tls_certificate=\"/a.pem\"\ntls_private_key=\"/b.pem\"\n",
                "must be set together",
            ),
            (
                "tls_listen=\"0.0.0.0:80\"\ntls_certificate=\"/a.pem\"\ntls_private_key=\"/b.pem\"\n",
                "must differ from listen",
            ),
            (
                "tls_listen=\"0.0.0.0:443\"\ntls_certificate=\"a.pem\"\ntls_private_key=\"/b.pem\"\n",
                "must be absolute paths",
            ),
            (
                "tls_listen=\"0.0.0.0:443\"\ntls_certificate=\"/a.pem\"\ntls_private_key=\"b.pem\"\n",
                "must be absolute paths",
            ),
        ] {
            let err = Config::parse(&format!("{base}{contents}")).unwrap_err();
            assert!(err.to_string().contains(message), "{contents}: {err}");
        }

        // Enabling, disabling or moving the HTTPS listener requires a restart;
        // renewed certificate files (even at new paths) reload in place.
        for (from, to) in [(&plain, &enabled), (&enabled, &plain)] {
            let err = from.validate_reload(to).unwrap_err().to_string();
            assert!(
                err.contains("tls_listen requires a service restart"),
                "{err}"
            );
        }
        let mut moved = enabled.clone();
        moved.tls_listen = Some("0.0.0.0:8443".parse().unwrap());
        assert!(enabled.validate_reload(&moved).is_err());
        let mut renewed = enabled.clone();
        renewed.tls_certificate = Some("/etc/tls/next.pem".into());
        enabled.validate_reload(&renewed).unwrap();
    }

    #[test]
    fn strict_tls_http_disable_client_ip_and_strip_header_configs_validate_strictly() {
        let base = "default_upstream=\"https://origin.example.com\"\n";
        let plain = Config::parse(base).unwrap();
        let tls = "tls_listen=\"0.0.0.0:443\"\ntls_certificate=\"/etc/tls/fullchain.pem\"\ntls_private_key=\"/etc/tls/privkey.pem\"\n";

        // Disabling HTTP works with TLS enabled, and fails when no listener remains.
        let https_only = Config::parse(&format!("{base}listen=\"\"\n{tls}")).unwrap();
        assert!(https_only.listen.is_none());
        assert_eq!(https_only.tls_listen, Some("0.0.0.0:443".parse().unwrap()));
        let err = Config::parse(&format!("{base}listen=\"\"\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("at least one of listen or tls_listen"),
            "{err}"
        );
        assert!(Config::parse(&format!("{base}listen=\"   \"\n{tls}")).is_err());

        // Switching HTTP listener on/off requires a restart.
        let both = Config::parse(&format!("{base}{tls}")).unwrap();
        assert!(both.validate_reload(&https_only).is_err());
        assert!(https_only.validate_reload(&both).is_err());

        // tls_http2 requires TLS and is restart-only on reload.
        assert!(
            Config::parse(&format!("{base}tls_http2=true\n"))
                .unwrap_err()
                .to_string()
                .contains("tls_http2 requires tls_listen")
        );
        let h2_enabled =
            Config::parse(&format!("{base}listen=\"\"\n{tls}tls_http2=true\n")).unwrap();
        assert!(h2_enabled.tls_http2);
        assert!(
            https_only
                .validate_reload(&h2_enabled)
                .unwrap_err()
                .to_string()
                .contains("tls_http2 requires a service restart")
        );

        // tls_allowed_hosts requires TLS, must be non-empty, exact DNS domains, and is reloadable.
        assert!(
            Config::parse(&format!("{base}tls_allowed_hosts=[\"edge.example.com\"]\n"))
                .unwrap_err()
                .to_string()
                .contains("requires tls_listen")
        );
        for bad in [
            "tls_allowed_hosts=[]\n",
            "tls_allowed_hosts=[\"*.example.com\"]\n",
            "tls_allowed_hosts=[\"127.0.0.1\"]\n",
            "tls_allowed_hosts=[\"[::1]\"]\n",
            "tls_allowed_hosts=[\"edge.example.com:443\"]\n",
            "tls_allowed_hosts=[\"https://edge.example.com\"]\n",
        ] {
            assert!(
                Config::parse(&format!("{base}{tls}{bad}")).is_err(),
                "{bad}"
            );
        }
        let strict = Config::parse(&format!(
            "{base}listen=\"\"\n{tls}tls_allowed_hosts=[\"EDGE.EXAMPLE.COM.\", \"edge.example.com\", \"alt.example.com\"]\n"
        ))
        .unwrap();
        assert_eq!(
            strict.tls_allowed_hosts.as_deref().unwrap(),
            ["alt.example.com", "edge.example.com"]
        );
        https_only.validate_reload(&strict).unwrap();

        // client_ip_header + client_ip_forward_hosts are all-or-nothing, reject reserved headers/IPs/wildcards.
        for bad in [
            "client_ip_header=\"X-Client-IP\"\n",
            "client_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\" X-Client-IP \"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"Bad Header\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"Host\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"X-Forwarded-For\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"CF_Connecting_IP\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"Cookie\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"X-Emby-Token\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"X-Emby-Proxy-Custom\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\n",
            "client_ip_header=\"X-Client-IP\"\nclient_ip_forward_hosts=[]\n",
            "client_ip_header=\"X-Client-IP\"\nclient_ip_forward_hosts=[\"*.example.com\"]\n",
            "client_ip_header=\"X-Client-IP\"\nclient_ip_forward_hosts=[\"198.51.100.1\"]\n",
            "client_ip_header=\"X-Client-IP\"\nclient_ip_forward_hosts=[\"origin.example.com:443\"]\n",
        ] {
            assert!(Config::parse(&format!("{base}{bad}")).is_err(), "{bad}");
        }

        // strip_request_headers rejects framing, proxy-generated, invalid tokens, and overlap with client_ip_header.
        for bad in [
            "strip_request_headers=[\"\"]\n",
            "strip_request_headers=[\"Bad Header\"]\n",
            "strip_request_headers=[\"Host\"]\n",
            "strip_request_headers=[\"Content-Length\"]\n",
            "strip_request_headers=[\"Transfer_Encoding\"]\n",
            "strip_request_headers=[\"X-Forwarded-For\"]\n",
            "strip_request_headers=[\"X_Forwarded_Host\"]\n",
            "strip_request_headers=[\"X-Forwarded-Proto\"]\n",
            "strip_request_headers=[\"X-Emby-Token\"]\n",
            "client_ip_header=\"X-Client-IP\"\nclient_ip_forward_hosts=[\"origin.example.com\"]\nstrip_request_headers=[\"X_Client_IP\"]\n",
        ] {
            assert!(Config::parse(&format!("{base}{bad}")).is_err(), "{bad}");
        }

        let forwarding = Config::parse(&format!(
            "{base}client_ip_header=\"X-Client-IP\"\nclient_ip_forward_hosts=[\"ORIGIN.EXAMPLE.COM.\", \"media.example.com\"]\nstrip_request_headers=[\"X-Origin-Auth\", \"X_Client_Proxy\", \"x-origin-auth\"]\n"
        ))
        .unwrap();
        assert_eq!(
            forwarding.client_ip_header_name().unwrap().as_str(),
            "x-client-ip"
        );
        assert_eq!(
            forwarding.client_ip_forward_hosts.as_deref().unwrap(),
            ["media.example.com", "origin.example.com"]
        );
        assert_eq!(
            forwarding.strip_request_headers,
            ["x-client-proxy", "x-origin-auth"]
        );
        // Production mode (allow_private_upstreams = false): HTTPS exact host only; HTTP never allowed.
        assert!(
            forwarding
                .should_forward_client_ip(&Url::parse("https://origin.example.com/a").unwrap())
        );
        assert!(
            forwarding
                .should_forward_client_ip(&Url::parse("https://MEDIA.EXAMPLE.COM.:443/b").unwrap())
        );
        assert!(
            !forwarding
                .should_forward_client_ip(&Url::parse("http://origin.example.com/a").unwrap())
        );
        assert!(
            !forwarding
                .should_forward_client_ip(&Url::parse("https://sub.origin.example.com/a").unwrap())
        );
        assert!(
            !forwarding
                .should_forward_client_ip(&Url::parse("https://other.example.net/a").unwrap())
        );
        assert!(
            !forwarding.should_forward_client_ip(&Url::parse("https://198.51.100.1/a").unwrap())
        );
        assert!(
            !plain.should_forward_client_ip(&Url::parse("https://origin.example.com/a").unwrap())
        );
        // Header stripping matches hyphen and underscore variants across forwarding header families.
        for name in [
            "x-client-ip",
            "x_client_ip",
            "X-Client_IP",
            "x-origin-auth",
            "x_origin_auth",
            "x-client-proxy",
            "x_client_proxy",
            "x_forwarded_for",
            "x-forwarded-server",
            "x_forwarded_client_ip",
            "x-original-forwarded-for",
            "x_cluster_client_ip",
            "cf_connecting_ip",
            "cf-connecting-ipv6",
            "cf_pseudo_ipv4",
            "x-forwarded-port",
            "client-ip",
            "proxy_authorization",
            "proxy_connection",
            "keep_alive",
            "transfer_encoding",
            "content_length",
        ] {
            assert!(forwarding.should_strip_inbound_header(name), "{name}");
        }
        assert!(!forwarding.should_strip_inbound_header("x-emby-token"));
        assert!(!plain.should_strip_inbound_header("x-origin-auth"));

        // Local test mode (allow_private_upstreams = true) allows HTTP to listed hosts.
        let mut local_fwd = forwarding.clone();
        local_fwd.allow_private_upstreams = true;
        assert!(
            local_fwd
                .should_forward_client_ip(&Url::parse("http://origin.example.com:8080/a").unwrap())
        );
        assert!(
            !local_fwd.should_forward_client_ip(&Url::parse("http://127.0.0.1:8080/a").unwrap())
        );
        plain.validate_reload(&forwarding).unwrap();
    }
}

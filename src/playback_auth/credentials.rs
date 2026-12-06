use super::Denial;
use axum::http::{HeaderMap, header};
use reqwest::Url;

fn query_name(name: &str) -> bool {
    [
        "api_key",
        "apikey",
        "access_token",
        "x-emby-token",
        "x-mediabrowser-token",
        "token",
    ]
    .iter()
    .any(|v| name.eq_ignore_ascii_case(v))
}

fn collect(current: &mut Option<String>, value: &str) -> Result<(), Denial> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(());
    }
    if value.len() > 256 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denial::conflict());
    }
    if current.as_deref().is_some_and(|existing| existing != value) {
        return Err(Denial::conflict());
    }
    *current = Some(value.to_owned());
    Ok(())
}

// Split a structured Emby authorization list without mistaking commas in
// quoted device metadata for delimiters. Metadata-only lists have no token.
fn authorization(value: &str, current: &mut Option<String>) -> Result<(), Denial> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(());
    }
    let (scheme, remainder) = value.split_once(char::is_whitespace).unwrap_or(("", value));
    if scheme.eq_ignore_ascii_case("bearer") {
        return collect(current, remainder);
    }
    let params =
        if scheme.eq_ignore_ascii_case("emby") || scheme.eq_ignore_ascii_case("mediabrowser") {
            remainder.trim()
        } else if scheme.is_empty()
            || value
                .split_once('=')
                .is_some_and(|(name, _)| !name.trim().contains(char::is_whitespace))
        {
            value
        } else {
            return Err(Denial::conflict());
        };
    if !params.contains(['=', ',', '"']) {
        return collect(current, params);
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    let mut fields = Vec::new();
    for (i, ch) in params.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            quoted = !quoted;
        }
        if ch == ',' && !quoted {
            fields.push(&params[start..i]);
            start = i + 1;
        }
    }
    fields.push(&params[start..]);
    // An unclosed metadata quote could hide a later Token parameter; reject it
    // rather than guessing where another parser resumes credential parsing.
    if quoted || escaped {
        return Err(Denial::conflict());
    }
    // Native Emby variants may split on every comma. Check both views so a
    // token-looking field embedded in metadata cannot select another identity.
    for field in fields.into_iter().chain(params.split(',')) {
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        let name = name.trim();
        // The origin accepts a scheme prefix on each individual parameter.
        let name = match name.split_once(char::is_whitespace) {
            Some((scheme, rest))
                if scheme.eq_ignore_ascii_case("emby")
                    || scheme.eq_ignore_ascii_case("mediabrowser") =>
            {
                rest.trim()
            }
            _ => name,
        };
        if !name.eq_ignore_ascii_case("token") {
            continue;
        }
        let value = value.trim();
        if value.starts_with('"') {
            let inner = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .ok_or_else(Denial::conflict)?;
            // Tokens need no quoting escapes. Different unescape rules across
            // intermediaries would otherwise bind different identities.
            if inner.contains(['"', '\\']) {
                return Err(Denial::conflict());
            }
            collect(current, inner)?;
        } else {
            if value.contains(['"', '\\']) {
                return Err(Denial::conflict());
            }
            collect(current, value)?;
        }
    }
    Ok(())
}

pub fn token(url: &Url, headers: &HeaderMap) -> Result<Option<String>, Denial> {
    let mut current = None;
    // query_pairs decodes names as well as values and retains every duplicate.
    for (name, value) in url.query_pairs() {
        if query_name(&name) {
            collect(&mut current, &value)?;
        }
    }
    for name in ["x-emby-token", "x-mediabrowser-token", "token"] {
        for value in headers.get_all(name) {
            collect(
                &mut current,
                value.to_str().map_err(|_| Denial::conflict())?,
            )?;
        }
    }
    for name in ["authorization", "x-emby-authorization"] {
        for value in headers.get_all(name) {
            authorization(
                value.to_str().map_err(|_| Denial::conflict())?,
                &mut current,
            )?;
        }
    }
    for value in headers.get_all(header::COOKIE) {
        for pair in value.to_str().map_err(|_| Denial::conflict())?.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name.eq_ignore_ascii_case("token") || name.eq_ignore_ascii_case("authorization") {
                let value = value.trim();
                let value = if value.starts_with('"') {
                    value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .ok_or_else(Denial::conflict)?
                } else {
                    value
                };
                collect(&mut current, value)?;
            }
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn handles_empty_values_escapes_invalid_bytes_and_cookie_variants() {
        let empty_query =
            Url::parse("https://origin.example.com/Videos/id/stream?api_key=%20%20&other=1")
                .unwrap();
        let mut blank_headers = HeaderMap::new();
        blank_headers.insert("x-emby-token", HeaderValue::from_static("   "));
        blank_headers.insert("authorization", HeaderValue::from_static("   "));
        assert_eq!(token(&empty_query, &blank_headers), Ok(None));

        let base = Url::parse("https://origin.example.com/Videos/id/stream").unwrap();

        let mut escaped_meta = HeaderMap::new();
        escaped_meta.insert(
            "authorization",
            HeaderValue::from_static("Emby Client=\"TV \\\"Pro\\\"\", Token=\"white\""),
        );
        assert_eq!(
            token(&base, &escaped_meta).unwrap().as_deref(),
            Some("white")
        );

        for bad_auth in [
            "Emby Client=\"TV\\",
            "Emby Token=\"wh\\\\ite\"",
            "Emby Token=\"wh\\\"ite\"",
            "Emby Token=\"white\"extra",
            "Emby Token=wh\\ite",
            "Emby Token=wh\"\"ite",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", HeaderValue::from_str(bad_auth).unwrap());
            assert_eq!(
                token(&base, &headers),
                Err(Denial::conflict()),
                "{bad_auth}"
            );
        }

        let long_token = "a".repeat(257);
        for bad_query in [
            "https://origin.example.com/Videos/id/stream?api_key=bad%20space".to_owned(),
            format!("https://origin.example.com/Videos/id/stream?api_key={long_token}"),
        ] {
            let bad_url = Url::parse(&bad_query).unwrap();
            assert_eq!(token(&bad_url, &HeaderMap::new()), Err(Denial::conflict()));
        }

        for header_name in ["x-emby-token", "authorization", "cookie"] {
            let mut headers = HeaderMap::new();
            headers.insert(header_name, HeaderValue::from_bytes(b"\xff").unwrap());
            assert_eq!(
                token(&base, &headers),
                Err(Denial::conflict()),
                "{header_name}"
            );
        }

        let mut cookie_ok = HeaderMap::new();
        cookie_ok.insert(
            header::COOKIE,
            HeaderValue::from_static("flagonly; theme=dark; token=\"white\""),
        );
        assert_eq!(token(&base, &cookie_ok).unwrap().as_deref(), Some("white"));

        for bad_cookie in [
            "token=\"white",
            "token=\"",
            "token=\"bad space\"",
            "token=white; authorization=ordinary",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, HeaderValue::from_str(bad_cookie).unwrap());
            assert_eq!(
                token(&base, &headers),
                Err(Denial::conflict()),
                "{bad_cookie}"
            );
        }
    }
}

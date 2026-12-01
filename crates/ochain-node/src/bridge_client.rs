//! Credentials are attached only to explicitly configured local bridge requests.
use std::sync::LazyLock;
use std::time::Duration;

use eyre::{Result, ensure, eyre};
use reqwest::{Client, RequestBuilder, Url, redirect::Policy};

const TOKEN_HEADER: &str = "x-ochain-bridge-token";
const READ_TOKEN_HEADER: &str = "x-ochain-bridge-read-token";

static BRIDGE_HTTP_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("bridge http client")
});

fn check_bridge_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| eyre!("invalid bridge URL"))?;
    ensure!(url.scheme() == "http", "bridge URL must use local HTTP");
    ensure!(
        matches!(
            url.host_str(),
            Some("127.0.0.1" | "::1" | "[::1]" | "localhost")
        ),
        "bridge URL must use loopback"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "bridge URL must not contain credentials"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "bridge URL must not contain query or fragment"
    );
    Ok(url)
}

pub fn base_url(raw: &str) -> Result<Url> {
    check_bridge_url(raw.trim())
}

pub fn endpoint(base: &str, path: &str, query: &[(&str, String)]) -> Result<Url> {
    let mut url = base_url(base)?;
    let prefix = url.path().trim_end_matches('/');
    let suffix = path.trim_start_matches('/');
    let combined = if suffix.is_empty() {
        if prefix.is_empty() {
            "/".to_string()
        } else {
            prefix.to_string()
        }
    } else if prefix.is_empty() {
        format!("/{suffix}")
    } else {
        format!("{prefix}/{suffix}")
    };
    url.set_path(&combined);
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    Ok(url)
}

fn is_safe_local_bridge_target(url: &Url) -> bool {
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("127.0.0.1" | "::1" | "[::1]" | "localhost")
        )
        && url.username().is_empty()
        && url.password().is_none()
}

fn is_valid_read_token(tok: &str) -> bool {
    crate::http_util::validate_ascii_secret(tok, "BRIDGE_READ_TOKEN").is_ok()
}

pub fn get_with_tokens(
    url: Url,
    read_token: Option<&str>,
    mutation_token: Option<&str>,
) -> RequestBuilder {
    let safe_local = is_safe_local_bridge_target(&url);
    let mut req = BRIDGE_HTTP_CLIENT.get(url);
    if !safe_local {
        return req;
    }
    if let Some(rtok) = read_token.filter(|t| is_valid_read_token(t)) {
        req = req.header(READ_TOKEN_HEADER, rtok);
    } else if let Some(mtok) = mutation_token
        .filter(|t| crate::http_util::validate_ascii_secret(t, "BRIDGE_MUTATION_TOKEN").is_ok())
    {
        req = req.header(TOKEN_HEADER, mtok);
    }
    req
}

pub fn get(url: Url) -> RequestBuilder {
    let read_tok = std::env::var("BRIDGE_READ_TOKEN").ok();
    let mut_tok = std::env::var("BRIDGE_MUTATION_TOKEN").ok();
    get_with_tokens(url, read_tok.as_deref(), mut_tok.as_deref())
}

pub fn post(raw: &str) -> Result<RequestBuilder> {
    let url = base_url(raw)?;
    let token = std::env::var("BRIDGE_MUTATION_TOKEN")
        .map_err(|_| eyre!("BRIDGE_MUTATION_TOKEN is not configured"))?;
    crate::http_util::validate_ascii_secret(&token, "BRIDGE_MUTATION_TOKEN")?;
    // Never send the credential to a proxy or follow a redirect to another origin.
    Ok(BRIDGE_HTTP_CLIENT.post(url).header(TOKEN_HEADER, token))
}

fn post_verify_with_tokens(
    raw: &str,
    read_token: Option<&str>,
    mutation_token: Option<&str>,
) -> Result<RequestBuilder> {
    let url = base_url(raw)?;
    if let Some(rtok) = read_token.filter(|t| is_valid_read_token(t)) {
        return Ok(BRIDGE_HTTP_CLIENT.post(url).header(READ_TOKEN_HEADER, rtok));
    }
    if let Some(mtok) = mutation_token
        .filter(|t| crate::http_util::validate_ascii_secret(t, "BRIDGE_MUTATION_TOKEN").is_ok())
    {
        return Ok(BRIDGE_HTTP_CLIENT.post(url).header(TOKEN_HEADER, mtok));
    }
    Err(eyre!(
        "BRIDGE_READ_TOKEN or BRIDGE_MUTATION_TOKEN is not configured"
    ))
}

pub fn post_verify(raw: &str) -> Result<RequestBuilder> {
    let read_tok = std::env::var("BRIDGE_READ_TOKEN").ok();
    let mut_tok = std::env::var("BRIDGE_MUTATION_TOKEN").ok();
    post_verify_with_tokens(raw, read_tok.as_deref(), mut_tok.as_deref())
}

#[cfg(test)]
mod tests {
    use super::{
        READ_TOKEN_HEADER, TOKEN_HEADER, check_bridge_url, get_with_tokens,
        post_verify_with_tokens,
    };
    use reqwest::Url;

    #[test]
    fn mutation_credentials_only_target_local_bridge() {
        for url in [
            "http://127.0.0.1:8651/batch/publish",
            "http://[::1]:8651/force/publish",
            "http://localhost:8651/aa/trigger",
        ] {
            assert!(check_bridge_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://example.com/force/publish",
            "http://127.0.0.2:8651/force/publish",
            "https://localhost:8651/force/publish",
            "http://user:pass@localhost:8651/force/publish",
            "http://localhost:8651/force/publish?token=x",
        ] {
            assert!(check_bridge_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn get_attaches_read_or_mutation_token_only_on_loopback() {
        let local = Url::parse("http://127.0.0.1:8651/events?chain_id=1").unwrap();
        let read_tok = "r".repeat(32);
        let req_read = get_with_tokens(local.clone(), Some(&read_tok), None)
            .build()
            .unwrap();
        assert_eq!(
            req_read.headers().get(READ_TOKEN_HEADER).unwrap(),
            &read_tok
        );
        assert!(req_read.headers().get(TOKEN_HEADER).is_none());

        // Short read tokens (< 32 chars) are rejected by validate_ascii_secret.
        let req_short = get_with_tokens(local.clone(), Some("read-secret-123"), None)
            .build()
            .unwrap();
        assert!(req_short.headers().get(READ_TOKEN_HEADER).is_none());
        assert!(req_short.headers().get(TOKEN_HEADER).is_none());

        let mut_tok = "m".repeat(32);
        let req_mut = get_with_tokens(local, None, Some(&mut_tok))
            .build()
            .unwrap();
        assert_eq!(req_mut.headers().get(TOKEN_HEADER).unwrap(), &mut_tok);

        let remote = Url::parse("http://example.com:8651/events").unwrap();
        let req_remote = get_with_tokens(remote, Some(&read_tok), Some(&mut_tok))
            .build()
            .unwrap();
        assert!(req_remote.headers().get(READ_TOKEN_HEADER).is_none());
        assert!(req_remote.headers().get(TOKEN_HEADER).is_none());
    }

    #[test]
    fn post_verify_prefers_read_token_then_falls_back_to_mutation_token() {
        let url = "http://127.0.0.1:8651/blob/verify";
        let read_tok = "r".repeat(32);
        let mut_tok = "m".repeat(32);

        let req_read = post_verify_with_tokens(url, Some(&read_tok), Some(&mut_tok))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            req_read.headers().get(READ_TOKEN_HEADER).unwrap(),
            &read_tok
        );
        assert!(req_read.headers().get(TOKEN_HEADER).is_none());

        let req_fallback = post_verify_with_tokens(url, Some("too-short"), Some(&mut_tok))
            .unwrap()
            .build()
            .unwrap();
        assert!(req_fallback.headers().get(READ_TOKEN_HEADER).is_none());
        assert_eq!(req_fallback.headers().get(TOKEN_HEADER).unwrap(), &mut_tok);

        assert!(post_verify_with_tokens(url, Some("too-short"), None).is_err());
        assert!(post_verify_with_tokens(url, None, None).is_err());
        assert!(
            post_verify_with_tokens("http://example.com:8651/blob/verify", Some(&read_tok), None)
                .is_err()
        );
    }
}

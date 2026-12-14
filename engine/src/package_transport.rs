//! Bounded, credential-free-by-default HTTPS transport for public feed metadata.

use crate::package_intelligence::{sanitize_etag, MAX_BYTES};
use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone)]
pub struct DownloadResponse {
    pub body: Vec<u8>,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub enum ConditionalDownload {
    NotModified { etag: Option<String> },
    Modified(DownloadResponse),
}

pub fn download(
    url_str: &str,
    token: Option<&str>,
    limit: usize,
    params: &[(&str, &str)],
) -> Result<DownloadResponse, String> {
    let mut last_err = String::new();
    for attempt in 0..3 {
        match download_once(url_str, token, limit, params) {
            Ok(resp) => return Ok(resp),
            Err((retryable, msg)) => {
                last_err = msg;
                if !retryable || attempt == 2 {
                    return Err(last_err);
                }
                std::thread::sleep(Duration::from_secs(1u64 << attempt));
            }
        }
    }
    Err(last_err)
}

pub fn download_conditional(
    url_str: &str,
    limit: usize,
    if_none_match: Option<&str>,
) -> Result<ConditionalDownload, String> {
    download_conditional_impl(url_str, limit, if_none_match, false)
}

#[cfg(test)]
pub(crate) fn download_conditional_loopback_for_test(
    url_str: &str,
    limit: usize,
    if_none_match: Option<&str>,
) -> Result<ConditionalDownload, String> {
    download_conditional_impl(url_str, limit, if_none_match, true)
}

fn download_conditional_impl(
    url_str: &str,
    limit: usize,
    if_none_match: Option<&str>,
    allow_loopback_http: bool,
) -> Result<ConditionalDownload, String> {
    let mut last_err = String::new();
    for attempt in 0..3 {
        match download_conditional_once(url_str, limit, if_none_match, allow_loopback_http) {
            Ok(resp) => return Ok(resp),
            Err((retryable, msg)) => {
                last_err = msg;
                if !retryable || attempt == 2 {
                    return Err(last_err);
                }
                std::thread::sleep(Duration::from_secs(1u64 << attempt));
            }
        }
    }
    Err(last_err)
}

pub fn download_bytes(url_str: &str, limit: usize) -> Result<Vec<u8>, String> {
    download(url_str, None, limit, &[]).map(|r| r.body)
}

pub fn download_default(url_str: &str) -> Result<Vec<u8>, String> {
    download_bytes(url_str, MAX_BYTES)
}

fn download_conditional_once(
    url_str: &str,
    limit: usize,
    if_none_match: Option<&str>,
    allow_loopback_http: bool,
) -> Result<ConditionalDownload, (bool, String)> {
    let parsed = Url::parse(url_str).map_err(|_| {
        (
            false,
            "Feeds require HTTPS without URL credentials".to_string(),
        )
    })?;
    let scheme_ok = if allow_loopback_http {
        parsed.scheme() == "https"
            || (parsed.scheme() == "http" && parsed.host_str() == Some("127.0.0.1"))
    } else {
        parsed.scheme() == "https"
    };
    if !scheme_ok
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err((
            false,
            "Feeds require HTTPS without URL credentials".to_string(),
        ));
    }
    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(60));
    if allow_loopback_http {
        builder = builder.try_proxy_from_env(false);
    }
    let agent = builder.build();
    let mut req = agent
        .get(url_str)
        .set("User-Agent", "BoxCop-Package-Intelligence/1")
        .set("Accept", "application/json");
    let clean_etag = if_none_match.and_then(sanitize_etag);
    if let Some(ref etag) = clean_etag {
        req = req.set("If-None-Match", etag);
    }
    let response = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => {
            let retryable = matches!(code, 429 | 500 | 502 | 503 | 504);
            return Err((retryable, format!("HTTP status {code}")));
        }
        Err(ureq::Error::Transport(t)) => {
            return Err((true, format!("Transport error: {t}")));
        }
    };
    if response.status() == 304 {
        if clean_etag.is_none() {
            return Err((false, "HTTP status 304".to_string()));
        }
        let etag = response.header("etag").and_then(sanitize_etag);
        return Ok(ConditionalDownload::NotModified { etag });
    }
    if response.status() != 200 {
        return Err((false, format!("HTTP status {}", response.status())));
    }
    let mut headers = HashMap::new();
    for name in response.headers_names() {
        if let Some(val) = response.header(&name) {
            headers.insert(name.to_ascii_lowercase(), val.to_string());
        }
    }
    let mut data = Vec::new();
    response
        .into_reader()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| (true, format!("Read error: {e}")))?;
    if data.len() > limit {
        return Err((false, "Feed download exceeds limit".to_string()));
    }
    Ok(ConditionalDownload::Modified(DownloadResponse {
        body: data,
        headers,
    }))
}

fn download_once(
    url_str: &str,
    token: Option<&str>,
    limit: usize,
    params: &[(&str, &str)],
) -> Result<DownloadResponse, (bool, String)> {
    let parsed = Url::parse(url_str).map_err(|_| {
        (
            false,
            "Feeds require HTTPS without URL credentials".to_string(),
        )
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err((
            false,
            "Feeds require HTTPS without URL credentials".to_string(),
        ));
    }
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(60))
        .build();
    let mut req = agent
        .get(url_str)
        .set("User-Agent", "BoxCop-Package-Intelligence/1")
        .set("Accept", "application/json");
    for (k, v) in params {
        req = req.query(k, v);
    }
    if let Some(tok) = token {
        if !tok.is_empty() {
            let netloc = match parsed.port() {
                Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
                None => parsed.host_str().unwrap_or("").to_string(),
            };
            if netloc != "api.github.com" {
                return Err((
                    false,
                    "Refusing to send GitHub credentials to another origin".to_string(),
                ));
            }
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
    }
    let response = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => {
            let retryable = matches!(code, 429 | 500 | 502 | 503 | 504);
            return Err((retryable, format!("HTTP status {code}")));
        }
        Err(ureq::Error::Transport(t)) => {
            return Err((true, format!("Transport error: {t}")));
        }
    };
    if response.status() != 200 {
        return Err((false, format!("HTTP status {}", response.status())));
    }
    let mut headers = HashMap::new();
    for name in response.headers_names() {
        if let Some(val) = response.header(&name) {
            headers.insert(name.to_ascii_lowercase(), val.to_string());
        }
    }
    let mut data = Vec::new();
    response
        .into_reader()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| (true, format!("Read error: {e}")))?;
    if data.len() > limit {
        return Err((false, "Feed download exceeds limit".to_string()));
    }
    Ok(DownloadResponse {
        body: data,
        headers,
    })
}

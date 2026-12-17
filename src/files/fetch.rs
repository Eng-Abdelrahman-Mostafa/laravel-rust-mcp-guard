//! Fetching a file from a URL without letting the model reach internal services.
//!
//! Only `https` (and `http` when allowed), only public addresses: the host is resolved once, every
//! address is checked, and the connection is pinned to the checked address so a second DNS answer
//! can't point elsewhere. Redirects are not followed. The body is read in chunks and abandoned
//! as soon as it passes the size limit.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures::StreamExt;

use crate::error::ToolError;

/// What URL fetches may reach.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct FetchPolicy {
    /// Allow plain `http` URLs.
    pub allow_http: bool,
    /// Allow private, loopback and link-local addresses (for tests and closed networks only).
    pub allow_private: bool,
    /// Allow ports other than 80 and 443.
    pub allow_any_port: bool,
    /// The whole fetch's timeout, in seconds.
    pub timeout_seconds: u64,
}

impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            allow_http: false,
            allow_private: false,
            allow_any_port: false,
            timeout_seconds: 20,
        }
    }
}

impl FetchPolicy {
    /// Allow plain `http`.
    #[must_use]
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Allow private addresses.
    #[must_use]
    pub fn allow_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }

    /// Allow ports other than 80 and 443.
    #[must_use]
    pub fn allow_any_port(mut self, allow: bool) -> Self {
        self.allow_any_port = allow;
        self
    }

    /// The whole fetch's timeout, in seconds.
    #[must_use]
    pub fn timeout_seconds(mut self, seconds: u64) -> Self {
        self.timeout_seconds = seconds;
        self
    }
}

/// Whether an address is reachable on the public internet.
#[must_use]
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first == 0x2001 && v6.segments()[1] == 0x0db8)
                || v6 == Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0))
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

/// A fetched file.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Fetched {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// The `Content-Type` the server sent.
    pub content_type: Option<String>,
    /// The last path segment of the URL.
    pub filename: Option<String>,
}

/// Check a URL against the policy and resolve it to the address to connect to.
///
/// # Errors
///
/// A refusal the model can read.
pub async fn check(url: &str, policy: &FetchPolicy) -> Result<(url::Url, SocketAddr), ToolError> {
    let parsed =
        url::Url::parse(url).map_err(|_| ToolError::invalid("The file URL isn't a valid URL."))?;
    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_http => {}
        _ => return Err(ToolError::invalid("Only https file URLs are accepted.")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ToolError::invalid(
            "File URLs with credentials aren't accepted.",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ToolError::invalid("The file URL has no host."))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = parsed.port_or_known_default().unwrap_or(443);
    if !policy.allow_any_port && !matches!(port, 80 | 443) {
        return Err(ToolError::invalid(
            "File URLs must use the standard port (443 for https).",
        ));
    }
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(address) => vec![SocketAddr::new(address, port)],
        Err(_) => tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|_| ToolError::invalid("The file URL's host can't be resolved."))?
            .collect(),
    };
    let Some(first) = addresses.first().copied() else {
        return Err(ToolError::invalid("The file URL's host can't be resolved."));
    };
    if !policy.allow_private && addresses.iter().any(|address| !is_public(address.ip())) {
        return Err(ToolError::denied(
            "File URLs must point to a public address.",
        ));
    }
    Ok((parsed, first))
}

/// Fetch a URL, refusing anything larger than `max_bytes`.
///
/// # Errors
///
/// A refusal or failure the model can read.
pub async fn fetch(url: &str, max_bytes: u64, policy: &FetchPolicy) -> Result<Fetched, ToolError> {
    let (parsed, address) = check(url, policy).await?;
    let host = parsed.host_str().unwrap_or_default().to_owned();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(policy.timeout_seconds.clamp(1, 10)))
        .timeout(Duration::from_secs(policy.timeout_seconds.max(1)))
        .resolve(&host, address)
        .build()
        .map_err(|error| ToolError::internal(error.to_string()))?;
    let response = client
        .get(parsed.clone())
        .send()
        .await
        .map_err(|_| ToolError::message("The file URL couldn't be downloaded."))?;
    if !response.status().is_success() {
        return Err(ToolError::message(format!(
            "The file URL answered with HTTP {}.",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes)
    {
        return Err(ToolError::invalid(format!(
            "The file is larger than {max_bytes} bytes."
        )));
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or(value)
                .trim()
                .to_ascii_lowercase()
        });
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ToolError::message("The download was interrupted."))?;
        if (bytes.len() + chunk.len()) as u64 > max_bytes {
            return Err(ToolError::invalid(format!(
                "The file is larger than {max_bytes} bytes."
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    let filename = parsed
        .path_segments()
        .and_then(|mut segments| segments.next_back().map(str::to_owned))
        .filter(|name| !name.is_empty());
    Ok(Fetched {
        bytes,
        content_type,
        filename,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_addresses() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[tokio::test]
    async fn refuses_bad_urls_before_connecting() {
        let policy = FetchPolicy::default();
        assert!(check("ftp://example.com/x", &policy).await.is_err());
        assert!(check("http://example.com/x", &policy).await.is_err());
        assert!(
            check("https://user:pass@example.com/x", &policy)
                .await
                .is_err()
        );
        assert!(check("https://127.0.0.1/x", &policy).await.is_err());
        assert!(check("https://[::1]/x", &policy).await.is_err());
        assert!(
            check("https://169.254.169.254/latest", &policy)
                .await
                .is_err()
        );
        assert!(check("not a url", &policy).await.is_err());
        assert!(check("https://example.com:8443/x", &policy).await.is_err());
        let open = FetchPolicy::default().allow_private(true).allow_http(true);
        assert!(check("http://127.0.0.1:9/x", &open).await.is_err());
        let open = open.allow_any_port(true);
        assert!(check("http://127.0.0.1:9/x", &open).await.is_ok());
    }
}

//! HTTP transport for Lados Sync, plus a [`Remote`] implementation.
//!
//! Uses blocking `reqwest`; the caller runs it off the UI thread (see the commands).

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::Method;
use reqwest::blocking::Client;
use serde_json::Value;

use crate::error::{Error, Result};

use super::remote::{PutOutcome, Remote, RemoteVault};

/// One HTTP exchange, decoded enough for callers to react to the status.
pub struct Response {
    pub status: u16,
    pub value: Option<Value>,
}

/// Sends one request. `if_match` maps to the `If-Match` header (0 when unknown),
/// `json` sends a JSON body, `body` sends raw bytes.
/// Builds the HTTP client with bundled Mozilla roots (`webpki-roots`) rather than the
/// platform verifier: on Android that one panics until the JVM/Context are wired in,
/// which is what made every sync call fail there.
fn build_client() -> Result<Client> {
    // The rustls crypto provider must be set process-wide before a config is built.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Client::builder()
        .timeout(Duration::from_secs(30))
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|error| Error::System(error.to_string()))
}

pub fn send(
    method: Method,
    url: &str,
    bearer: Option<&str>,
    if_match: Option<u64>,
    json: Option<&Value>,
    body: Option<&[u8]>,
) -> Result<Response> {
    let client = build_client()?;

    let mut request = client.request(method, url);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    if let Some(version) = if_match {
        request = request.header("If-Match", version.to_string());
    }
    if let Some(value) = json {
        request = request.json(value);
    }
    if let Some(bytes) = body {
        request = request
            .header("content-type", "application/octet-stream")
            .body(bytes.to_vec());
    }

    let response = request.send().map_err(|error| Error::System(error.to_string()))?;
    let status = response.status().as_u16();
    let bytes = response.bytes().map_err(|error| Error::System(error.to_string()))?;
    let value = serde_json::from_slice(&bytes).ok();
    Ok(Response { status, value })
}

/// The sync backend for the vault engine: talks to one vault on the server.
pub struct HttpRemote {
    base: String,
    token: String,
}

impl HttpRemote {
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Self {
        HttpRemote {
            base: base.into().trim_end_matches('/').to_string(),
            token: token.into(),
        }
    }
}

impl Remote for HttpRemote {
    fn get(&self, vault_id: &str) -> Result<Option<RemoteVault>> {
        let url = format!("{}/vaults/{}", self.base, vault_id);
        let response = send(Method::GET, &url, Some(&self.token), None, None, None)?;
        match response.status {
            200 => {
                let value = response.value.ok_or_else(|| Error::invalid("unexpected response"))?;
                let version = value.get("version").and_then(Value::as_u64).unwrap_or(0);
                if version == 0 {
                    return Ok(None);
                }
                let blob = value.get("blob").and_then(Value::as_str).unwrap_or("");
                let bytes = BASE64.decode(blob).map_err(|_| Error::Corrupted)?;
                Ok(Some(RemoteVault { version, bytes }))
            }
            404 => Ok(None),
            401 => Err(Error::SessionExpired),
            _ => Err(Error::System(format!("sync get failed ({})", response.status))),
        }
    }

    fn put(&self, vault_id: &str, base: Option<u64>, bytes: &[u8]) -> Result<PutOutcome> {
        let url = format!("{}/vaults/{}", self.base, vault_id);
        let response = send(Method::PUT, &url, Some(&self.token), Some(base.unwrap_or(0)), None, Some(bytes))?;
        match response.status {
            200 => {
                let version = response
                    .value
                    .as_ref()
                    .and_then(|value| value.get("version"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                Ok(PutOutcome::Stored { version })
            }
            409 => match self.get(vault_id)? {
                Some(current) => Ok(PutOutcome::Conflict { current }),
                None => Err(Error::System("sync conflict without a current copy".into())),
            },
            401 => Err(Error::SessionExpired),
            402 => Err(Error::invalid("Syncing is paused — your trial or subscription is not active")),
            413 => Err(Error::invalid("The cloud storage for this account is full")),
            _ => Err(Error::System(format!("sync put failed ({})", response.status))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// End-to-end TLS check: it uses the same rustls provider the app installs at startup
    /// (ring, not aws-lc), against the real server. Ignored by default; run with
    /// `cargo test --profile release-fast --features sync https_round_trip -- --ignored`.
    #[test]
    #[ignore = "needs the network"]
    fn https_round_trip_uses_the_configured_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        for _ in 0..3 {
            let response = send(
                Method::GET,
                "https://lados-sync.ladospwm.workers.dev/health",
                None,
                None,
                None,
                None,
            )
            .expect("the real client path must reach the server");
            assert_eq!(response.status, 200);
        }
    }
}

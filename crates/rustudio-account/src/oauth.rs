//! Cookie-free Roblox authentication via official OAuth 2.0 Authorization Code
//! Flow with Proof Key for Code Exchange (PKCE, RFC 7636) and Open Cloud APIs.
//!
//! No `.ROBLOSECURITY` cookie is ever read, pasted, or stored:
//! 1. Generates a high-entropy PKCE `code_verifier`, its S256 `code_challenge`,
//!    and a CSRF `state` token using OS cryptographic randomness (`getrandom`).
//! 2. Binds a temporary localhost loopback HTTP listener (`127.0.0.1:<port>`)
//!    and opens the system browser to `https://apis.roblox.com/oauth/v1/authorize`.
//! 3. Receives the authorization `code`, validates `state`, and exchanges the
//!    code + `code_verifier` at `https://apis.roblox.com/oauth/v1/token` for
//!    `access_token` + `refresh_token`.
//! 4. Fetches the user profile from `https://apis.roblox.com/oauth/v1/userinfo`
//!    and stores the token bundle in the system login keyring (redacted in all
//!    logs and error messages).
//! 5. Automatically refreshes expired access tokens and revokes tokens on
//!    sign-out (`https://apis.roblox.com/oauth/v1/token/revoke`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::api::VersionType;
use crate::config::{OAuthConfig, CALLBACK_PATH};
use crate::session::{unix_now_secs, CookieSource, Profile, SIGNED_OUT};
use crate::{Error, Result};

pub const AUTHORIZE_URL: &str = "https://apis.roblox.com/oauth/v1/authorize";
pub const TOKEN_URL: &str = "https://apis.roblox.com/oauth/v1/token";
pub const REVOKE_URL: &str = "https://apis.roblox.com/oauth/v1/token/revoke";
pub const USERINFO_URL: &str = "https://apis.roblox.com/oauth/v1/userinfo";
pub const OPEN_CLOUD_APIS_BASE: &str = "https://apis.roblox.com";

/// Keyring user entry for the active OAuth 2.0 token bundle.
pub const OAUTH_ACTIVE_KEY: &str = "roblox-oauth-tokens";
/// Keyring user prefix for saved accounts (`roblox-oauth-account-<user_id>`).
const OAUTH_ACCOUNT_PREFIX: &str = "roblox-oauth-account";

/// Refresh tokens proactively when within this many seconds of expiry.
pub const REFRESH_MARGIN_SECS: u64 = 60;

/// Default timeout waiting for the browser OAuth callback.
pub const CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

static OAUTH_STORAGE: Mutex<()> = Mutex::new(());

/// OAuth 2.0 & Open Cloud endpoint URLs (overridable in tests with a local mock server).
#[derive(Debug, Clone)]
pub struct OAuthEndpoints {
    pub authorize: String,
    pub token: String,
    pub revoke: String,
    pub userinfo: String,
    pub apis_base: String,
}

impl Default for OAuthEndpoints {
    fn default() -> Self {
        Self {
            authorize: AUTHORIZE_URL.to_string(),
            token: TOKEN_URL.to_string(),
            revoke: REVOKE_URL.to_string(),
            userinfo: USERINFO_URL.to_string(),
            apis_base: OPEN_CLOUD_APIS_BASE.to_string(),
        }
    }
}

impl OAuthEndpoints {
    /// Builds endpoints pointing at a local HTTP mock server (`http://127.0.0.1:PORT`).
    pub fn for_base(base: &str) -> Self {
        let base = base.trim_end_matches('/');
        Self {
            authorize: format!("{base}/oauth/v1/authorize"),
            token: format!("{base}/oauth/v1/token"),
            revoke: format!("{base}/oauth/v1/token/revoke"),
            userinfo: format!("{base}/oauth/v1/userinfo"),
            apis_base: base.to_string(),
        }
    }
}

/// OAuth 2.0 token bundle stored in the system keyring. All secret fields are
/// redacted in `Debug` and `Display`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthTokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    /// Unix timestamp (seconds) when `access_token` expires.
    pub expires_at: u64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub id_token: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

impl std::fmt::Debug for OAuthTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokens")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl std::fmt::Display for OAuthTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl OAuthTokens {
    /// Returns true when the access token is expired or within `margin_secs` of expiring.
    pub fn is_expired_or_expiring(&self, margin_secs: u64) -> bool {
        unix_now_secs().saturating_add(margin_secs) >= self.expires_at
    }

    /// Returns the `Authorization` header value (`Bearer <access_token>`).
    pub fn bearer_header(&self) -> String {
        format!("Bearer {}", self.access_token)
    }

    /// One-way SHA-256 key for `ProfileCache` tied to this OAuth session.
    pub fn cache_key(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"rustudio-oauth-cache-v1\0");
        let seed = self.refresh_token.as_deref().unwrap_or(&self.access_token);
        h.update(seed.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// True if any secret token appears verbatim inside `text`.
    pub fn appears_in(&self, text: &str) -> bool {
        let contains = |s: &str| s.len() >= 8 && text.contains(s);
        contains(&self.access_token)
            || self.refresh_token.as_deref().is_some_and(contains)
            || self.id_token.as_deref().is_some_and(contains)
    }
}

/// PKCE S256 verifier + challenge pair (RFC 7636).
#[derive(Clone)]
pub struct PkceChallenge {
    pub verifier: String,
    pub challenge: String,
}

impl std::fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("verifier", &"<redacted>")
            .field("challenge", &self.challenge)
            .finish()
    }
}

impl PkceChallenge {
    /// Generates a fresh cryptographically random 64-byte verifier (86 base64url chars)
    /// and its SHA-256 base64url challenge.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 64];
        getrandom::getrandom(&mut bytes)
            .map_err(|e| Error::new(format!("OS random generator failed: {e}")))?;
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        Ok(Self::from_verifier(verifier))
    }

    /// Derives the S256 challenge for a given `verifier`.
    pub fn from_verifier(verifier: String) -> Self {
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            verifier,
            challenge,
        }
    }
}

/// Generates a cryptographically random CSRF `state` token (32 bytes -> 43 base64url chars).
pub fn random_state() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Error::new(format!("OS random generator failed: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// RFC 3986 percent-encoding for URL query & form-urlencoded parameters.
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_form(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Builds the Roblox OAuth 2.0 PKCE authorization URL.
pub fn build_authorize_url(
    endpoints: &OAuthEndpoints,
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    pkce: &PkceChallenge,
    state: &str,
) -> String {
    let query = encode_form(&[
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", scopes),
        ("response_type", "code"),
        ("code_challenge", &pkce.challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
    ]);
    format!("{}?{query}", endpoints.authorize)
}

/// An in-flight OAuth 2.0 PKCE login bound to a local loopback callback port.
pub struct OAuthFlow {
    pub authorize_url: String,
    pub redirect_uri: String,
    listener: TcpListener,
    pkce: PkceChallenge,
    state: String,
    client_id: String,
    endpoints: OAuthEndpoints,
}

impl std::fmt::Debug for OAuthFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthFlow")
            .field("redirect_uri", &self.redirect_uri)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl OAuthFlow {
    /// Starts a new OAuth 2.0 PKCE login flow using the production Roblox endpoints.
    pub fn start(config: &OAuthConfig) -> Result<Self> {
        Self::start_on_port(
            config,
            config.effective_redirect_port(),
            OAuthEndpoints::default(),
        )
    }

    /// Starts a new OAuth 2.0 PKCE login flow against custom `endpoints` (for tests;
    /// `config.redirect_port == 0` binds an ephemeral OS port).
    pub fn start_with_endpoints(config: &OAuthConfig, endpoints: OAuthEndpoints) -> Result<Self> {
        Self::start_on_port(config, config.redirect_port, endpoints)
    }

    fn start_on_port(
        config: &OAuthConfig,
        port: u16,
        endpoints: OAuthEndpoints,
    ) -> Result<Self> {
        let client_id = config.effective_client_id().ok_or_else(|| {
            Error::new(
                "OAuth 2.0 Client ID is not configured. Enter your Roblox OAuth 2.0 Client ID \
                 in the Account panel (or set RUSTUDIO_OAUTH_CLIENT_ID).",
            )
        })?;
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
            Error::new(format!(
                "Could not start local OAuth callback listener on 127.0.0.1:{port}: {e}"
            ))
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|e| Error::new(format!("Could not configure OAuth listener: {e}")))?;

        let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        let redirect_uri = format!("http://localhost:{actual_port}{CALLBACK_PATH}");
        let scopes = config.effective_scopes();
        let pkce = PkceChallenge::generate()?;
        let state = random_state()?;
        let authorize_url =
            build_authorize_url(&endpoints, &client_id, &redirect_uri, &scopes, &pkce, &state);

        Ok(Self {
            authorize_url,
            redirect_uri,
            listener,
            pkce,
            state,
            client_id,
            endpoints,
        })
    }

    /// The bound local loopback port (useful when port 0 is used in tests).
    pub fn local_port(&self) -> u16 {
        self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Waits for the browser to hit `/callback`, validates CSRF `state`, and returns
    /// the authorization `code`. Returns `Ok(None)` if cancelled via `stop`.
    pub fn wait_for_callback(
        &self,
        stop: &dyn Fn() -> bool,
        timeout: Duration,
    ) -> Result<Option<String>> {
        let started = Instant::now();
        loop {
            if stop() {
                return Ok(None);
            }
            if started.elapsed() >= timeout {
                return Err(Error::new(
                    "Timed out waiting for Roblox OAuth sign-in in your browser",
                ));
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 8192];
                    let n = match stream.read(&mut buf) {
                        Ok(n) if n > 0 => n,
                        _ => continue,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let target = first_line.split_whitespace().nth(1).unwrap_or("");
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    if path != CALLBACK_PATH {
                        let _ = write_http_response(
                            &mut stream,
                            "404 Not Found",
                            "<h1>Not Found</h1>",
                        );
                        continue;
                    }
                    let params = parse_query(query);
                    if let Some(err_code) = params.get("error") {
                        let desc = params
                            .get("error_description")
                            .map(|d| format!(": {d}"))
                            .unwrap_or_default();
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "<h1>Sign-in cancelled or refused</h1><p>You can close this tab and return to Rustudio.</p>",
                        );
                        return Err(Error::new(format!(
                            "Roblox OAuth sign-in failed ({err_code}{desc})"
                        )));
                    }
                    let got_state = params.get("state").map(String::as_str).unwrap_or("");
                    if got_state != self.state {
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "<h1>Invalid sign-in state</h1><p>CSRF check failed. Please try signing in again from Rustudio.</p>",
                        );
                        return Err(Error::new(
                            "OAuth callback rejected: state mismatch (CSRF protection)",
                        ));
                    }
                    let Some(code) = params.get("code").filter(|c| !c.is_empty()) else {
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "<h1>Missing authorization code</h1><p>Please try signing in again from Rustudio.</p>",
                        );
                        return Err(Error::new("OAuth callback did not contain an authorization code"));
                    };
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "<h1>Signed in to Rustudio</h1><p>You can close this browser tab and return to Rustudio.</p>",
                    );
                    return Ok(Some(code.clone()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    return Err(Error::new(format!("OAuth callback listener error: {e}")));
                }
            }
        }
    }

    /// Runs the full callback wait + PKCE authorization code exchange.
    pub fn finish(
        self,
        stop: &dyn Fn() -> bool,
        on_status: &mut dyn FnMut(&str),
    ) -> Result<Option<OAuthTokens>> {
        self.finish_with_timeout(stop, CALLBACK_TIMEOUT, on_status)
    }

    pub fn finish_with_timeout(
        self,
        stop: &dyn Fn() -> bool,
        timeout: Duration,
        on_status: &mut dyn FnMut(&str),
    ) -> Result<Option<OAuthTokens>> {
        on_status("Waiting for you to authorize Rustudio in your browser…");
        let Some(code) = self.wait_for_callback(stop, timeout)? else {
            return Ok(None);
        };
        on_status("Authorized! Exchanging code for OAuth tokens…");
        let tokens = exchange_code(
            &self.endpoints,
            &self.client_id,
            &self.redirect_uri,
            &code,
            &self.pkce.verifier,
        )?;
        Ok(Some(tokens))
    }
}

fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn write_http_response(stream: &mut std::net::TcpStream, status: &str, body_html: &str) -> std::io::Result<()> {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Rustudio Sign-in</title>\
         <style>body{{font-family:system-ui,-apple-system,sans-serif;background:#121318;color:#e8eaf0;\
         display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}}\
         .card{{background:#1c1e26;border:1px solid #2e3240;border-radius:12px;padding:28px 32px;max-width:420px;text-align:center;}}\
         h1{{font-size:18px;margin:0 0 8px;}}p{{font-size:14px;color:#9aa1b2;margin:0;}}</style>\
         </head><body><div class=\"card\">{body_html}</div></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn oauth_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_resolve(Some(Duration::from_secs(15)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_send_request(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .user_agent(concat!("rustudio/", env!("CARGO_PKG_VERSION")))
        .build();
    crate::http::agent_with_config(config)
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

fn oauth_error_detail(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    let desc = v
        .get("error_description")
        .or_else(|| v.get("message"))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    match (err.is_empty(), desc.is_empty()) {
        (false, false) => Some(format!("{err}: {desc}")),
        (false, true) => Some(err.to_string()),
        (true, false) => Some(desc.to_string()),
        (true, true) => None,
    }
}

/// Exchanges an OAuth 2.0 authorization code + PKCE `code_verifier` for tokens.
pub fn exchange_code(
    endpoints: &OAuthEndpoints,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<OAuthTokens> {
    let body = encode_form(&[
        ("client_id", client_id),
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ]);
    post_token_form(&endpoints.token, &body, None)
}

/// Refreshes an expired OAuth 2.0 access token using `refresh_token`.
pub fn refresh_tokens(
    endpoints: &OAuthEndpoints,
    client_id: &str,
    refresh_token: &str,
) -> Result<OAuthTokens> {
    let body = encode_form(&[
        ("client_id", client_id),
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ]);
    post_token_form(&endpoints.token, &body, Some(refresh_token))
}

fn post_token_form(
    token_url: &str,
    form_body: &str,
    fallback_refresh: Option<&str>,
) -> Result<OAuthTokens> {
    let mut r = oauth_agent()
        .post(token_url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .send(form_body.as_bytes())
        .map_err(|e| Error::new(format!("Could not reach Roblox OAuth token endpoint: {e}")))?;
    let status = r.status().as_u16();
    let text = r
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_string()
        .unwrap_or_default();
    if status != 200 {
        let detail = oauth_error_detail(&text)
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        return Err(Error::new(format!(
            "{SIGNED_OUT} (Roblox OAuth token request failed: HTTP {status}{detail})"
        )));
    }
    let parsed: TokenEndpointResponse = serde_json::from_str(&text)
        .map_err(|_| Error::new(format!("{SIGNED_OUT} (unexpected OAuth token reply from Roblox)")))?;
    if parsed.access_token.trim().is_empty() {
        return Err(Error::new(format!(
            "{SIGNED_OUT} (Roblox OAuth reply contained an empty access token)"
        )));
    }
    let expires_in = parsed.expires_in.unwrap_or(900);
    Ok(OAuthTokens {
        access_token: parsed.access_token,
        refresh_token: parsed
            .refresh_token
            .filter(|s| !s.is_empty())
            .or_else(|| fallback_refresh.map(str::to_string)),
        token_type: parsed
            .token_type
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_token_type),
        expires_at: unix_now_secs().saturating_add(expires_in),
        scope: parsed.scope.unwrap_or_default(),
        id_token: parsed.id_token.filter(|s| !s.is_empty()),
    })
}

/// Revokes a refresh or access token with Roblox (`POST /oauth/v1/token/revoke`).
pub fn revoke_token(endpoints: &OAuthEndpoints, client_id: &str, token: &str) -> Result<()> {
    if client_id.trim().is_empty() || token.trim().is_empty() {
        return Ok(());
    }
    let body = encode_form(&[("client_id", client_id), ("token", token)]);
    let mut r = oauth_agent()
        .post(&endpoints.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(body.as_bytes())
        .map_err(|e| Error::new(format!("Could not reach Roblox OAuth revoke endpoint: {e}")))?;
    let status = r.status().as_u16();
    let _ = r.body_mut().with_config().limit(64 << 10).read_to_string();
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(Error::new(format!(
            "Roblox OAuth token revocation returned HTTP {status}"
        )))
    }
}

/// Fetches the authenticated Roblox user's profile via `GET /oauth/v1/userinfo`.
pub fn fetch_userinfo(endpoints: &OAuthEndpoints, access_token: &str) -> Result<Profile> {
    let mut r = oauth_agent()
        .get(&endpoints.userinfo)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .call()
        .map_err(|e| Error::new(format!("{SIGNED_OUT} (could not reach Roblox: {e})")))?;
    let status = r.status().as_u16();
    let text = r
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_string()
        .unwrap_or_default();
    if status != 200 {
        return Err(Error::new(format!(
            "{SIGNED_OUT} (Roblox did not accept the OAuth session: HTTP {status})"
        )));
    }
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| Error::new(format!("{SIGNED_OUT} (unexpected userinfo reply from Roblox)")))?;
    let id = v
        .get("sub")
        .and_then(|s| s.as_str().and_then(|x| x.parse::<u64>().ok()).or_else(|| s.as_u64()))
        .ok_or_else(|| Error::new(format!("{SIGNED_OUT} (Roblox userinfo reply had no user id)")))?;
    let name = v
        .get("preferred_username")
        .or_else(|| v.get("name"))
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let display_name = v
        .get("nickname")
        .or_else(|| v.get("name"))
        .and_then(|s| s.as_str())
        .unwrap_or(&name)
        .to_string();
    Ok(Profile {
        id,
        name,
        display_name,
    })
}

/// Publishes or saves a place `.rbxl` / `.rbxlx` via Roblox Open Cloud Place Publishing API
/// using an OAuth 2.0 Bearer token (`universe-places:write` scope).
pub fn publish_place_open_cloud(
    endpoints: &OAuthEndpoints,
    access_token: &str,
    universe_id: u64,
    place_id: u64,
    version_type: VersionType,
    rbxl: &[u8],
    is_xml: bool,
) -> Result<u64> {
    let url = format!(
        "{}/universes/v1/{universe_id}/places/{place_id}/versions?versionType={}",
        endpoints.apis_base.trim_end_matches('/'),
        version_type.as_str()
    );
    let content_type = if is_xml {
        "application/xml"
    } else {
        "application/octet-stream"
    };
    let mut r = oauth_agent()
        .post(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Content-Type", content_type)
        .header("Accept", "application/json")
        .send(rbxl)
        .map_err(|e| Error::new(format!("Open Cloud place publish failed: {e}")))?;
    let status = r.status().as_u16();
    let text = r
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_string()
        .unwrap_or_default();
    if !(200..300).contains(&status) {
        let detail = oauth_error_detail(&text)
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        return Err(Error::new(format!(
            "Open Cloud place publish returned HTTP {status}{detail}"
        )));
    }
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| Error::new("Open Cloud place publish returned invalid JSON"))?;
    v.get("versionNumber")
        .and_then(|n| n.as_u64())
        .ok_or_else(|| Error::new("Open Cloud place publish reply had no versionNumber"))
}

// --- Keyring persistence for OAuth 2.0 tokens ---

fn keyring_disabled() -> bool {
    std::env::var_os("RUSTUDIO_NO_KEYRING").is_some()
}

fn backend_source(backend: crate::store::StorageBackend) -> CookieSource {
    match backend {
        crate::store::StorageBackend::Keyring => CookieSource::Keyring,
        crate::store::StorageBackend::LocalFile => CookieSource::LocalFile,
    }
}

fn account_key(user_id: u64) -> String {
    format!("{OAUTH_ACCOUNT_PREFIX}-{user_id}")
}

fn load_tokens_from_store(key: &str) -> Option<(OAuthTokens, CookieSource)> {
    if keyring_disabled() {
        return None;
    }
    match crate::store::load_outcome(key) {
        Ok(crate::store::LoadOutcome::Found(bytes, backend)) => {
            serde_json::from_slice::<OAuthTokens>(&bytes)
                .ok()
                .map(|t| (t, backend_source(backend)))
        }
        _ => None,
    }
}

fn save_tokens_to_store(key: &str, tokens: &OAuthTokens) -> Result<CookieSource> {
    if keyring_disabled() {
        return Err(Error::new("keyring disabled (RUSTUDIO_NO_KEYRING)"));
    }
    let bytes = serde_json::to_vec(tokens)?;
    crate::store::save(key, &bytes)
        .map(backend_source)
        .map_err(|e| {
            let detail = if tokens.appears_in(&e.0) {
                "storage error".to_string()
            } else {
                e.0
            };
            Error::new(format!(
                "the login keyring refused to store the OAuth session: {detail}"
            ))
        })
}

/// Loads the active OAuth 2.0 token bundle from the system keyring.
pub fn load_tokens_with_source() -> Option<(OAuthTokens, CookieSource)> {
    if let Some(uid) = std::env::var("RUSTUDIO_ACCOUNT_ID")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if let Some(found) = load_tokens_from_store(&account_key(uid)) {
            return Some(found);
        }
    }
    load_tokens_from_store(OAUTH_ACTIVE_KEY)
}

/// Loads the active OAuth 2.0 token bundle from the system keyring.
pub fn load_tokens() -> Option<OAuthTokens> {
    load_tokens_with_source().map(|(t, _)| t)
}

/// Stores the active OAuth 2.0 token bundle in the system keyring.
pub fn store_tokens_with_source(tokens: &OAuthTokens) -> Result<CookieSource> {
    let _guard = OAUTH_STORAGE.lock().unwrap_or_else(|e| e.into_inner());
    save_tokens_to_store(OAUTH_ACTIVE_KEY, tokens)
}

/// Removes the active OAuth 2.0 token bundle from the system keyring.
pub fn clear_tokens() -> Result<()> {
    let _guard = OAUTH_STORAGE.lock().unwrap_or_else(|e| e.into_inner());
    if keyring_disabled() {
        return Ok(());
    }
    let _ = crate::store::delete(OAUTH_ACTIVE_KEY);
    Ok(())
}

/// Loads a saved account's OAuth 2.0 tokens for account switching.
pub fn account_tokens(user_id: u64) -> Option<OAuthTokens> {
    load_tokens_from_store(&account_key(user_id)).map(|(t, _)| t)
}

/// Saves an account's OAuth 2.0 tokens for account switching.
pub fn account_store_tokens(user_id: u64, tokens: &OAuthTokens) -> Result<()> {
    let _guard = OAUTH_STORAGE.lock().unwrap_or_else(|e| e.into_inner());
    save_tokens_to_store(&account_key(user_id), tokens).map(|_| ())
}

/// Forgets a saved account's OAuth 2.0 tokens.
pub fn account_forget_tokens(user_id: u64) {
    let _guard = OAUTH_STORAGE.lock().unwrap_or_else(|e| e.into_inner());
    if keyring_disabled() {
        return;
    }
    let _ = crate::store::delete(&account_key(user_id));
}

/// Persists refreshed OAuth tokens into both the active slot (if matching) and
/// the saved-account slot.
pub(crate) fn persist_refreshed_tokens(new: &OAuthTokens, old_cache_key: &str, user_id: u64) {
    let _guard = OAUTH_STORAGE.lock().unwrap_or_else(|e| e.into_inner());
    if keyring_disabled() {
        return;
    }
    if load_tokens_from_store(OAUTH_ACTIVE_KEY)
        .is_some_and(|(cur, _)| cur.cache_key() == old_cache_key)
    {
        let _ = save_tokens_to_store(OAUTH_ACTIVE_KEY, new);
    }
    if load_tokens_from_store(&account_key(user_id))
        .is_some_and(|(cur, _)| cur.cache_key() == old_cache_key)
    {
        let _ = save_tokens_to_store(&account_key(user_id), new);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn pkce_s256_matches_rfc7636_test_vector() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string();
        let pkce = PkceChallenge::from_verifier(verifier);
        assert_eq!(
            pkce.challenge,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn pkce_generate_meets_rfc7636_length_and_charset() {
        let a = PkceChallenge::generate().unwrap();
        let b = PkceChallenge::generate().unwrap();
        assert_ne!(a.verifier, b.verifier);
        assert!((43..=128).contains(&a.verifier.len()));
        assert!(a
            .verifier
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')));
        assert_eq!(a.challenge.len(), 43);
    }

    #[test]
    fn tokens_are_redacted_in_debug_and_display() {
        let tokens = OAuthTokens {
            access_token: "super-secret-access-token-12345".into(),
            refresh_token: Some("super-secret-refresh-token-67890".into()),
            token_type: "Bearer".into(),
            expires_at: unix_now_secs() + 900,
            scope: "openid profile".into(),
            id_token: Some("super-secret-id-token-abcde".into()),
        };
        let dbg = format!("{tokens:?}");
        let disp = format!("{tokens}");
        assert!(!tokens.appears_in(&dbg));
        assert!(!tokens.appears_in(&disp));
        assert!(dbg.contains("<redacted>"));
        assert_eq!(disp, "<redacted>");
    }

    #[test]
    fn authorize_url_contains_pkce_and_state() {
        let pkce = PkceChallenge::from_verifier("test-verifier-1234567890".into());
        let url = build_authorize_url(
            &OAuthEndpoints::default(),
            "987654321",
            "http://localhost:51917/callback",
            "openid profile",
            &pkce,
            "csrf-state-xyz",
        );
        assert!(url.starts_with(AUTHORIZE_URL));
        assert!(url.contains("client_id=987654321"));
        assert!(url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A51917%2Fcallback"));
        assert!(url.contains("scope=openid%20profile"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=csrf-state-xyz"));
    }

    /// Spawns a single-use or multi-request local HTTP mock server for OAuth tests.
    fn spawn_mock_oauth_server(
        handler: impl Fn(&str, &str, &str) -> (u16, String) + Send + 'static,
        max_requests: usize,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut tmp) else {
                        break None;
                    };
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(header_end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = stream.read(&mut tmp) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_len)]).into_owned();
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let (status, resp_body) = handler(method, path, &body);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn full_pkce_loopback_exchange_userinfo_refresh_revoke_and_publish() {
        let base = spawn_mock_oauth_server(
            |method, path, body| match (method, path) {
                ("POST", "/oauth/v1/token") if body.contains("grant_type=authorization_code") => {
                    assert!(body.contains("code=auth-code-42"));
                    assert!(body.contains("code_verifier="));
                    (
                        200,
                        r#"{"access_token":"tok_access_1","refresh_token":"tok_refresh_1","token_type":"Bearer","expires_in":900,"scope":"openid profile"}"#.into(),
                    )
                }
                ("POST", "/oauth/v1/token") if body.contains("grant_type=refresh_token") => {
                    assert!(body.contains("refresh_token=tok_refresh_1"));
                    (
                        200,
                        r#"{"access_token":"tok_access_2","refresh_token":"tok_refresh_2","token_type":"Bearer","expires_in":900,"scope":"openid profile"}"#.into(),
                    )
                }
                ("GET", "/oauth/v1/userinfo") => (
                    200,
                    r#"{"sub":"424242","preferred_username":"rustacean","nickname":"Rusty"}"#.into(),
                ),
                ("POST", "/universes/v1/100/places/200/versions?versionType=Published") => {
                    (200, r#"{"versionNumber":17}"#.into())
                }
                ("POST", "/oauth/v1/token/revoke") => (200, "{}".into()),
                _ => (404, r#"{"error":"not_found"}"#.into()),
            },
            5,
        );

        let endpoints = OAuthEndpoints::for_base(&base);
        let cfg = OAuthConfig {
            client_id: "test-client-id".into(),
            redirect_port: 0, // OS picks an ephemeral free port
            scopes: "openid profile".into(),
        };
        let flow = OAuthFlow::start_with_endpoints(&cfg, endpoints.clone()).unwrap();
        let port = flow.local_port();
        let state = flow.state.clone();

        // Simulate browser redirect hitting the loopback callback.
        std::thread::spawn(move || {
            let url = format!("http://127.0.0.1:{port}/callback?code=auth-code-42&state={state}");
            let _ = oauth_agent().get(&url).call();
        });

        let stop = Arc::new(AtomicBool::new(false));
        let tokens = flow
            .finish_with_timeout(
                &|| stop.load(Ordering::Relaxed),
                Duration::from_secs(5),
                &mut |_| {},
            )
            .unwrap()
            .expect("tokens");
        assert_eq!(tokens.access_token, "tok_access_1");
        assert_eq!(tokens.refresh_token.as_deref(), Some("tok_refresh_1"));

        let profile = fetch_userinfo(&endpoints, &tokens.access_token).unwrap();
        assert_eq!(profile.id, 424242);
        assert_eq!(profile.name, "rustacean");
        assert_eq!(profile.display_name, "Rusty");

        let refreshed =
            refresh_tokens(&endpoints, "test-client-id", tokens.refresh_token.as_deref().unwrap())
                .unwrap();
        assert_eq!(refreshed.access_token, "tok_access_2");
        assert_eq!(refreshed.refresh_token.as_deref(), Some("tok_refresh_2"));

        let version = publish_place_open_cloud(
            &endpoints,
            &refreshed.access_token,
            100,
            200,
            VersionType::Published,
            b"<roblox/>",
            true,
        )
        .unwrap();
        assert_eq!(version, 17);

        revoke_token(
            &endpoints,
            "test-client-id",
            refreshed.refresh_token.as_deref().unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn loopback_rejects_csrf_state_mismatch() {
        let cfg = OAuthConfig {
            client_id: "test-client-id".into(),
            redirect_port: 0,
            scopes: "openid".into(),
        };
        let flow = OAuthFlow::start_with_endpoints(&cfg, OAuthEndpoints::default()).unwrap();
        let port = flow.local_port();

        std::thread::spawn(move || {
            let url = format!("http://127.0.0.1:{port}/callback?code=stolen&state=wrong-state");
            let _ = oauth_agent().get(&url).call();
        });

        let err = flow
            .wait_for_callback(&|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(err.0.contains("state mismatch"));
    }
}

//! `~/.config/rustudio/account.toml`: OAuth 2.0 app configuration, saved
//! experience/place bookmarks, and whether the person signed out. No secret
//! (access token, refresh token, or cookie) ever lives here: OAuth tokens are
//! stored in the system login keyring (see [`crate::oauth`] and [`crate::store`]).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::Result;

/// Default localhost loopback port for OAuth 2.0 PKCE redirect callback.
pub const DEFAULT_REDIRECT_PORT: u16 = 51917;

/// Callback path registered with the Roblox OAuth 2.0 app.
pub const CALLBACK_PATH: &str = "/callback";

/// Default Roblox OAuth 2.0 scopes requested by rustudio.
pub const DEFAULT_SCOPES: &str = "openid profile asset:read asset:write universe-places:write";

/// OAuth 2.0 (PKCE) public client settings stored in `account.toml`.
/// Public desktop clients use PKCE and do not require a client secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OAuthConfig {
    /// Roblox Creator Dashboard OAuth 2.0 Client ID (can also be overridden
    /// with the `RUSTUDIO_OAUTH_CLIENT_ID` environment variable).
    pub client_id: String,
    /// Localhost callback port for `http://localhost:<port>/callback`
    /// (can also be overridden with `RUSTUDIO_OAUTH_REDIRECT_PORT`).
    pub redirect_port: u16,
    /// Space-delimited OAuth 2.0 scopes (can also be overridden with
    /// `RUSTUDIO_OAUTH_SCOPES`).
    pub scopes: String,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            redirect_port: DEFAULT_REDIRECT_PORT,
            scopes: DEFAULT_SCOPES.to_string(),
        }
    }
}

impl OAuthConfig {
    /// Returns the active OAuth Client ID (`RUSTUDIO_OAUTH_CLIENT_ID` env var
    /// takes precedence over `account.toml`).
    pub fn effective_client_id(&self) -> Option<String> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(env_id) = std::env::var("RUSTUDIO_OAUTH_CLIENT_ID") {
            let trimmed = env_id.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        let trimmed = self.client_id.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    /// Returns true if an OAuth Client ID is configured via env var or config.
    pub fn is_configured(&self) -> bool {
        self.effective_client_id().is_some()
    }

    /// Returns the localhost callback port (`RUSTUDIO_OAUTH_REDIRECT_PORT`
    /// overrides `account.toml`).
    pub fn effective_redirect_port(&self) -> u16 {
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(env_port) = std::env::var("RUSTUDIO_OAUTH_REDIRECT_PORT") {
            if let Ok(port) = env_port.trim().parse::<u16>() {
                if port != 0 {
                    return port;
                }
            }
        }
        if self.redirect_port != 0 {
            self.redirect_port
        } else {
            DEFAULT_REDIRECT_PORT
        }
    }

    /// Returns the space-delimited OAuth scopes (`RUSTUDIO_OAUTH_SCOPES`
    /// overrides `account.toml`).
    pub fn effective_scopes(&self) -> String {
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(env_scopes) = std::env::var("RUSTUDIO_OAUTH_SCOPES") {
            let trimmed = env_scopes.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let trimmed = self.scopes.trim();
        if trimmed.is_empty() {
            DEFAULT_SCOPES.to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// The exact loopback redirect URI to register in the Roblox Creator Dashboard.
    pub fn redirect_uri(&self) -> String {
        format!("http://localhost:{}{CALLBACK_PATH}", self.effective_redirect_port())
    }
}

/// A universe/place pair to show even when the account's own list doesn't
/// have it (places of groups, places shared with the account).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Bookmark {
    pub universe_id: u64,
    pub place_id: u64,
    #[serde(default)]
    pub name: String,
}

/// An account signed in on this computer before (account switching). Only
/// the public profile is here; its session is in the login keyring.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SavedAccount {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountConfig {
    /// OAuth 2.0 (PKCE) public client configuration.
    pub oauth: OAuthConfig,
    pub bookmarks: Vec<Bookmark>,
    /// Set by Sign out: prevents automatic session restore until the person
    /// signs in again.
    pub signed_out: bool,
    /// Accounts to switch between, most recently used first.
    pub accounts: Vec<SavedAccount>,
}

impl AccountConfig {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn path() -> PathBuf {
        if let Ok(p) = std::env::var("RUSTUDIO_ACCOUNT_CONFIG") {
            return PathBuf::from(p);
        }
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("rustudio")
            .join("account.toml")
    }

    #[cfg(target_arch = "wasm32")]
    pub fn path() -> PathBuf {
        PathBuf::from("account.toml")
    }

    /// Loads the config from `account.toml` (creating a default file if absent).
    pub fn load() -> Result<Self> {
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
                if let Ok(Some(text)) = storage.get_item("rustudio_account_config_v1") {
                    if let Ok(cfg) = toml::from_str::<AccountConfig>(&text) {
                        return Ok(cfg);
                    }
                }
            }
            return Ok(AccountConfig::default());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let path = Self::path();
            if !path.exists() {
                let cfg = AccountConfig::default();
                cfg.save()?;
                return Ok(cfg);
            }
            let text = std::fs::read_to_string(&path)?;
            let cfg: AccountConfig = toml::from_str(&text)?;
            if text.contains("avatar_username") {
                cfg.save()?;
            }
            Ok(cfg)
        }
    }

    /// Puts the profile first in the account list.
    pub fn remember(&mut self, p: &crate::Profile) {
        self.accounts.retain(|a| a.id != p.id);
        self.accounts.insert(
            0,
            SavedAccount {
                id: p.id,
                name: p.name.clone(),
                display_name: p.display_name.clone(),
            },
        );
    }

    pub fn save(&self) -> Result<()> {
        let body = toml::to_string_pretty(self)?;
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
                let _ = storage.set_item("rustudio_account_config_v1", &body);
            }
            return Ok(());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let path = Self::path();
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let text = format!(
                "# rustudio account settings. See docs/AUTH.md. OAuth 2.0 tokens are stored\n\
                 # in the login keyring (service rustudio, user roblox-oauth-tokens), never here.\n\n{body}"
            );
            std::fs::write(path, text)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_settings_round_trip() {
        let raw = "[oauth]\nclient_id = \"123456789\"\nredirect_port = 51917\nscopes = \"openid profile\"\n\n[[bookmarks]]\nuniverse_id = 1\nplace_id = 2\n";
        let cfg: AccountConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.bookmarks.len(), 1);
        assert_eq!(cfg.oauth.client_id, "123456789");
        assert_eq!(cfg.oauth.redirect_port, 51917);
        assert_eq!(cfg.oauth.scopes, "openid profile");
        assert_eq!(cfg.oauth.redirect_uri(), "http://localhost:51917/callback");
        let back = toml::to_string_pretty(&cfg).unwrap();
        assert!(back.contains("[oauth]") && back.contains("123456789"));
    }
}

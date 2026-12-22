//! Roblox account layer for rustudio (docs/AUTH.md).
//!
//! Cookie-free sign-in via Roblox OAuth 2.0 (PKCE) and Open Cloud APIs:
//! tokens are stored in the system login keyring (`roblox-oauth-tokens`),
//! validated against `apis.roblox.com/oauth/v1/userinfo`, refreshed
//! automatically, and revoked on sign-out. Public assets download anonymously
//! ([`public_asset`]) and place publishing uses Roblox Open Cloud.

pub mod config;
mod delivery;
pub mod permissions;

#[cfg(not(target_arch = "wasm32"))]
pub mod api;
pub mod assistant;
pub mod code_assist;
pub mod generation;
#[cfg(not(target_arch = "wasm32"))]
mod asset_upload;
#[cfg(not(target_arch = "wasm32"))]
pub mod assets_cloud;
pub mod avatar;
#[cfg(not(target_arch = "wasm32"))]
pub mod badges;
#[cfg(not(target_arch = "wasm32"))]
pub mod characters;
#[cfg(not(target_arch = "wasm32"))]
pub mod cloud;
pub mod collaborators;
#[cfg(not(target_arch = "wasm32"))]
pub mod data;
pub mod game_settings;
pub mod monetization;
pub mod questionnaire;
#[cfg(not(target_arch = "wasm32"))]
pub mod http;
#[cfg(not(target_arch = "wasm32"))]
pub mod mock;
#[cfg(not(target_arch = "wasm32"))]
pub mod oauth;
#[cfg(not(target_arch = "wasm32"))]
pub mod plugins;
#[cfg(not(target_arch = "wasm32"))]
pub mod quick_login;
#[cfg(not(target_arch = "wasm32"))]
pub mod session;
#[cfg(not(target_arch = "wasm32"))]
pub mod store;
#[cfg(not(target_arch = "wasm32"))]
pub mod web_social;

#[cfg(target_arch = "wasm32")]
pub mod web;
#[cfg(target_arch = "wasm32")]
pub use web::{api, cloud, data, oauth, plugins, quick_login, session, store};

pub use api::{
    Client, SignedOut, VersionType,
};
#[cfg(not(target_arch = "wasm32"))]
pub use api::{headshots, public_asset, PlaceInfo, PublishResult, UniverseInfo};
#[cfg(target_arch = "wasm32")]
pub use web::api::{headshots_async, public_asset_async};

pub use cloud::{
    parse_place_ref, CloudApi, CloudOrigin, CreatorKind, Endpoints, Experience, ExperienceSource, PlaceCache,
    SaveOutcome, TeamCreateStatus,
};
#[cfg(not(target_arch = "wasm32"))]
pub use cloud::{open_mode, OpenMode};

pub use config::{
    AccountConfig, Bookmark, OAuthConfig, SavedAccount, CALLBACK_PATH, DEFAULT_REDIRECT_PORT,
    DEFAULT_SCOPES,
};
#[cfg(not(target_arch = "wasm32"))]
pub use oauth::{OAuthEndpoints, OAuthFlow, OAuthTokens};
pub use session::{CookieSource, Profile, ProfileCache, Session};
#[cfg(not(target_arch = "wasm32"))]
pub use session::{is_roblox_https_url, AuthMethod, AuthenticatedHttpResponse, Cookie};
pub use store::PublishKeyStore;

/// Errors produced by the account layer. Kept as plain strings so they can be
/// shown directly in the editor's Output panel; they never hold the cookie.
#[derive(Debug, Clone)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Error(msg.into())
    }
}

macro_rules! impl_from {
    ($($t:ty),*) => {$(
        impl From<$t> for Error {
            fn from(e: $t) -> Self { Error(e.to_string()) }
        }
    )*};
}
impl_from!(
    std::io::Error,
    serde_json::Error,
    toml::de::Error,
    toml::ser::Error
);
#[cfg(not(target_arch = "wasm32"))]
impl_from!(ureq::Error);
#[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
impl_from!(keyring::Error);

pub type Result<T> = std::result::Result<T, Error>;

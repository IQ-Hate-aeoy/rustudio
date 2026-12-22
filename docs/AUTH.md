# Account and sign-in

Rustudio signs in to Roblox **without `.ROBLOSECURITY` cookies**, using
Roblox's official **OAuth 2.0 Authorization Code Flow with PKCE (RFC 7636)**
and **Open Cloud** APIs.

## How sign-in works

1. **Public client (PKCE, no client secret):**
   - Configure your Roblox Creator Dashboard OAuth 2.0 **Client ID** in the
     Account popover, First-Run Setup Wizard, `~/.config/rustudio/account.toml`
     (`[oauth]`), or via the `RUSTUDIO_OAUTH_CLIENT_ID` environment variable.
   - Register the loopback redirect URI in your Roblox OAuth 2.0 app:
     ```
     http://localhost:51917/callback
     ```
     (Override port with `redirect_port` in `account.toml` or
     `RUSTUDIO_OAUTH_REDIRECT_PORT`.)
   - Default scopes:
     `openid profile asset:read asset:write universe-places:write`
     (Override with `scopes` in `account.toml` or `RUSTUDIO_OAUTH_SCOPES`.)
2. **Browser authorization + loopback listener:**
   - Rustudio generates a cryptographically random PKCE `code_verifier` (64
     random bytes via OS CSPRNG), its SHA-256 `code_challenge` (`S256`), and a
     32-byte CSRF `state` token.
   - It binds `127.0.0.1:<port>` locally and opens
     `https://apis.roblox.com/oauth/v1/authorize` in the system browser.
   - After the user confirms permissions in the browser, Roblox redirects to
     `http://localhost:<port>/callback?code=...&state=...`.
   - Rustudio verifies `state` strictly (CSRF protection) and exchanges `code`
     + `code_verifier` at `POST https://apis.roblox.com/oauth/v1/token`.
3. **Profile, avatar, and Open Cloud publishing:**
   - Identity is validated via `GET https://apis.roblox.com/oauth/v1/userinfo`
     using `Authorization: Bearer <access_token>`.
   - The user's avatar description is fetched from the public endpoint
     `https://avatar.roblox.com/v1/users/{userId}/avatar` (no cookie needed).
   - Place saves and publishes use the Roblox Open Cloud Place Publishing API:
     `POST https://apis.roblox.com/universes/v1/{universeId}/places/{placeId}/versions?versionType=Saved|Published`
     with the OAuth 2.0 Bearer token.
4. **Automatic token refresh & revocation:**
   - Access tokens are refreshed automatically before expiry (within 60s) via
     `POST https://apis.roblox.com/oauth/v1/token` (`grant_type=refresh_token`),
     and updated tokens are persisted back to the login keyring.
   - **Sign out** revokes the active token via
     `POST https://apis.roblox.com/oauth/v1/token/revoke`, clears the keyring
     entry and display cache, and sets `signed_out = true`.

## Where tokens live

- **Runtime storage:** System login keyring via the `keyring` crate (Secret
  Service on Linux with a `0o600` local fallback when no Secret Service daemon
  is running, Credential Manager on Windows, Login Keychain on macOS):
  - Active session: service `rustudio`, user `roblox-oauth-tokens`
  - Saved accounts (switching): service `rustudio`, user
    `roblox-oauth-account-<user_id>`
- **Config (`~/.config/rustudio/account.toml`):** Stores only non-secret data
  (`[oauth]` client ID / port / scopes, `bookmarks`, `signed_out`, and saved
  account display names/IDs).
- **Redaction:** `OAuthTokens` implements `Debug` and `Display` as
  `<redacted>` and tokens are scrubbed from error messages and logs.
- **Display cache:** `~/.cache/rustudio/session.json` caches profile + avatar
  under a one-way SHA-256 hash of the token bundle.

## Environment variables

| Variable | Purpose |
|---|---|
| `RUSTUDIO_OAUTH_CLIENT_ID` | Overrides `[oauth].client_id` from `account.toml` |
| `RUSTUDIO_OAUTH_REDIRECT_PORT` | Overrides `[oauth].redirect_port` (default `51917`) |
| `RUSTUDIO_OAUTH_SCOPES` | Overrides `[oauth].scopes` |
| `RUSTUDIO_ACCOUNT_ID` | Pins a specific saved account ID for one run |
| `RUSTUDIO_NO_KEYRING` | Disables system keyring access |

## Code map

| Where | What |
|---|---|
| `crates/rustudio-account/src/oauth.rs` | PKCE (`S256`), loopback callback listener, token exchange/refresh/revoke, `userinfo`, Open Cloud place publish, keyring token persistence |
| `crates/rustudio-account/src/config.rs` | `OAuthConfig` and `AccountConfig` (`account.toml`) |
| `crates/rustudio-account/src/session.rs` | `Session` (`AuthMethod::OAuth` with Bearer auto-refresh + public avatar fetch, plus internal mock support) |
| `crates/rustudio-account/src/api.rs` | `Client::open`, `Client::sign_in_oauth`, `Client::switch_to`, `Client::sign_out`, `Client::publish_place` |
| `crates/rustudio-account/src/store.rs` | System keyring + Linux `0o600` fallback storage |
| `crates/rustudio-player/src/account.rs` | Background OAuth login worker, account switching, and session state |
| `src/account_ui.rs` | Account popover with OAuth 2.0 App setup and browser sign-in |
| `src/setup_screen.rs` | First-run setup wizard Step 3 (OAuth 2.0 browser sign-in) |

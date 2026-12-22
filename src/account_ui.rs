//! Roblox account window (docs/AUTH.md): cookie-free OAuth 2.0 (PKCE)
//! sign-in via the system browser and Open Cloud APIs, with tokens stored in
//! the system login keyring. Network and keyring work runs asynchronously;
//! tokens never reach this module.

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

use egui::RichText;
use rustudio_account::{CookieSource, SavedAccount};
use rustudio_engine::theme;

use crate::app::Editor;
use crate::account::client_snapshot;
pub use crate::account::SessionState;

#[path = "account_destination.rs"]
mod destination;
pub(crate) use destination::Picker;

#[derive(Copy, Clone, PartialEq, Eq)]
enum AuthHostMode {
    /// Static web build with no `/__rbx/` proxy reachable.
    StaticUnavailable,
    /// Publicly hosted web build with `/__rbx/` proxy (e.g. web.rustudio.org):
    /// `.ROBLOSECURITY` cookie sign-in only (Roblox Quick Sign-in requires same network).
    HostedCookieOnly,
    /// Desktop, Android, or locally hosted web (`localhost` / LAN / Tailscale with proxy):
    /// full sign-in (cookie + Quick Sign-in).
    Full,
}

fn auth_host_mode() -> AuthHostMode {
    #[cfg(not(target_arch = "wasm32"))]
    {
        AuthHostMode::Full
    }
    #[cfg(target_arch = "wasm32")]
    {
        let code = web_sys::window()
            .and_then(|w| js_sys::Reflect::get(&w, &"__rswAuthMode".into()).ok())
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .and_then(|f| f.call0(&wasm_bindgen::JsValue::NULL).ok())
            .and_then(|v| v.as_f64())
            .map(|n| n as i32)
            .unwrap_or(1);
        match code {
            0 => AuthHostMode::StaticUnavailable,
            2 => AuthHostMode::Full,
            _ => AuthHostMode::HostedCookieOnly,
        }
    }
}

impl Editor {
    pub fn account_window(&mut self, ctx: &egui::Context) {
        let uploading = self.cloud_upload_mode().is_some();

        if (self.game.account.open || uploading || cfg!(target_arch = "wasm32"))
            && auth_host_mode() != AuthHostMode::StaticUnavailable
        {
            self.game.account.restore();
        }
        if self.game.account.take_changed() {
            self.cloud.forget_lists();
            self.start.forget_lists();
        }
        if self.game.account.open || self.game.account.active_id().is_some() || self.game.account.signed_in() {
            self.game.account.heads(ctx);
        }
        if self.game.account.open {
            self.account_popover(ctx);
        }
        self.roblox_destination_window(ctx);
    }

    /// The account dropdown under the top-right account button.
    fn account_popover(&mut self, ctx: &egui::Context) {
        let touch = cfg!(any(target_os = "android", target_os = "ios")) || rustudio_core::rustudio_settings::mobile_ui();
        let screen = ctx.content_rect();
        let w: f32 = 300.0_f32.min((screen.width() - 16.0).max(220.0));
        let button = self.ui_rects.get("account").copied();
        let pos = match button {
            Some(r) => egui::pos2(
                (r.max.x - w).clamp(screen.min.x + 8.0, (screen.max.x - w - 8.0).max(screen.min.x + 8.0)),
                (r.max.y + 6.0).min((screen.max.y - 180.0).max(screen.min.y + 8.0)),
            ),
            None => egui::pos2((screen.max.x - w - 8.0).max(screen.min.x + 8.0), screen.min.y + 44.0),
        };
        let frame = egui::Frame::new()
            .fill(theme::panel_dark())
            .stroke(egui::Stroke::new(1.0, theme::divider()))
            .corner_radius(6.0)
            .shadow(egui::epaint::Shadow {
                offset: [0, 6],
                blur: 18,
                spread: 0,
                color: egui::Color32::from_black_alpha(110),
            });
        let shown = egui::Popup::new(
            egui::Id::new("account_popover"), ctx.clone(), pos, egui::LayerId::background(),
        )
        .kind(egui::PopupKind::Menu)
        .align_alternatives(&[])
        .frame(frame)
        .show(|ui| {
            ui.set_width(w);
            ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
            egui::ScrollArea::vertical()
                .max_height((screen.height() - pos.y - 16.0).max(160.0))
                .show(ui, |ui| self.account_contents(ui));
        })
        .expect("account popup is open");
        // Click outside (not on the button, which toggles) or Esc closes it.
        let outside = ctx.input(|i| {
            i.pointer.any_pressed()
                && i.pointer.interact_pos().is_some_and(|p| {
                    !shown.response.rect.contains(p) && !button.is_some_and(|b| b.contains(p))
                })
        });
        let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        if outside || esc {
            self.game.account.open = false;
            // On mobile/web, keep an in-flight OAuth sign-in alive when tapping
            // outside or switching to the Roblox tab; only Cancel or Esc aborts it.
            if (!touch && !cfg!(target_arch = "wasm32")) || esc {
                if let Some(flow) = &self.game.account.oauth_flow {
                    flow.cancel();
                }
                self.game.account.adding = false;
                self.game.account.add_error = None;
            }
        }
    }

    fn account_contents(&mut self, ui: &mut egui::Ui) {
        enum Do {
            Switch(u64),
            Remove(u64),
            RefreshAvatar,
            SignOut,
            Retry,
            BrowserSignIn,
        }
        let touch = cfg!(any(target_os = "android", target_os = "ios")) || rustudio_core::rustudio_settings::mobile_ui();
        let web_or_touch = touch || cfg!(target_arch = "wasm32");
        let auth_mode = auth_host_mode();
        let mut todo: Option<Do> = None;
        let a = &mut self.game.account;
        let accounts = a.accounts();
        let signed = a.signed_in();
        let checking = matches!(a.state, SessionState::Checking(_));
        let active = a.active_id();
        let me = active.and_then(|id| accounts.iter().find(|x| x.id == id).cloned());

        // Who is signed in.
        pad(ui, 14.0, 14.0, |ui| {
            ui.horizontal(|ui| {
                match (&me, signed || checking) {
                    (Some(m), true) => a.head_widget(ui, m.id, &m.name, 44.0),
                    _ => icon_plate(ui, "user", 44.0),
                }
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.add_space(3.0);
                    match (&me, signed, checking) {
                        (Some(m), true, _) => {
                            ui.label(RichText::new(disp(m)).size(15.0).strong().color(theme::text()));
                            ui.add_space(2.0);
                            ui.label(RichText::new(format!("@{}", m.name)).size(12.0).color(theme::text_dim()));
                        }
                        (_, _, true) => {
                            let who = match &a.state {
                                SessionState::Checking(Some(w)) => w.clone(),
                                _ => "Signing in".into(),
                            };
                            ui.label(RichText::new(who).size(15.0).strong().color(theme::text()));
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new().size(11.0).color(theme::text_dim()));
                                ui.add_space(6.0);
                                ui.label(RichText::new("Checking with Roblox…").size(12.0).color(theme::text_dim()));
                            });
                        }
                        _ => {
                            ui.label(RichText::new("Not signed in").size(15.0).strong().color(theme::text()));
                            ui.add_space(2.0);
                            let sub = if auth_mode == AuthHostMode::StaticUnavailable {
                                "Sign-in is not available here"
                            } else {
                                "Sign in to open your places"
                            };
                            ui.label(RichText::new(sub).size(12.0).color(theme::text_dim()));
                        }
                    }
                });
            });
            if let SessionState::SignedOut(why) = &a.state {
                if why != "signed out"
                    && !why.starts_with("signed out (not signed in")
                    && !why.starts_with("signed out (no session:")
                    && why != "signed out (session closed for this run)"
                {
                    let detail = why
                        .strip_prefix("signed out (")
                        .and_then(|s| s.strip_suffix(')'))
                        .unwrap_or(why);
                    ui.add_space(10.0);
                    ui.label(RichText::new(detail).size(12.0).color(theme::warn()));
                }
            }
        });
        divider(ui);

        if auth_mode == AuthHostMode::StaticUnavailable {
            pad(ui, 14.0, 12.0, |ui| {
                ui.label(RichText::new("Sign-in unavailable").size(13.0).strong().color(theme::text()));
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Roblox sign-in isn't available on static hosting without a proxy service. \
                         You can still open local .rbxl/.rbxlx files here, or use web.rustudio.org / self-host locally to sign in.",
                    )
                    .size(12.0)
                    .color(theme::text_dim()),
                );
            });
            return;
        }

        if a.adding || (!signed && !checking && accounts.is_empty()) {
            a.sync_oauth_inputs();
            let configured = a.oauth_configured();
            let redirect_uri = a.oauth_redirect_uri();

            pad(ui, 14.0, 12.0, |ui| {
                ui.label(
                    RichText::new("Sign in with Roblox (OAuth 2.0)")
                        .size(13.0)
                        .strong()
                        .color(theme::text()),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Cookie-free browser login with PKCE and automatic token refresh.")
                        .size(11.5)
                        .color(theme::text_dim()),
                );
                ui.add_space(10.0);

                if let Some(flow) = &mut a.oauth_flow {
                    let auth_url = flow.authorize_url.lock().unwrap().clone();
                    let note = flow.note.lock().unwrap().clone();
                    egui::Frame::new()
                        .fill(theme::panel_alt())
                        .stroke(egui::Stroke::new(1.0, theme::divider()))
                        .corner_radius(6.0)
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical_centered(|ui| {
                                ui.add(egui::Spinner::new().size(16.0).color(theme::accent()));
                                ui.add_space(6.0);
                                ui.label(RichText::new(note).size(11.5).color(theme::text()));
                                if let Some(url) = &auth_url {
                                    ui.add_space(8.0);
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Copy link")
                                                        .size(12.0)
                                                        .color(theme::text()),
                                                )
                                                .fill(theme::panel_dark())
                                                .min_size(egui::vec2(96.0, 26.0)),
                                            )
                                            .clicked()
                                        {
                                            crate::android_bridge::clipboard_set(url);
                                            ui.ctx().copy_text(url.clone());
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Open Roblox ↗")
                                                        .size(12.0)
                                                        .color(theme::text_on(theme::accent())),
                                                )
                                                .fill(theme::accent())
                                                .min_size(egui::vec2(118.0, 26.0)),
                                            )
                                            .clicked()
                                        {
                                            if web_or_touch {
                                                crate::android_bridge::open_url(url);
                                            } else {
                                                ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                                            }
                                        }
                                    });
                                }
                            });
                        });
                    if let Some(url) = &auth_url {
                        if !flow.opened {
                            flow.opened = true;
                            if web_or_touch {
                                crate::android_bridge::open_url(url);
                            } else {
                                ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                            }
                        }
                    }
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(250));
                } else {
                    if !configured || a.show_oauth_settings {
                        ui.label(
                            RichText::new("OAuth 2.0 Client ID")
                                .size(11.5)
                                .color(theme::text_dim()),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let paste_w = if touch { 52.0 } else { 0.0 };
                            ui.add(
                                egui::TextEdit::singleline(&mut a.oauth_client_id)
                                    .hint_text("Roblox Creator Dashboard Client ID")
                                    .margin(egui::vec2(8.0, 6.0))
                                    .desired_width(
                                        (ui.available_width()
                                            - paste_w
                                            - if paste_w > 0.0 { 6.0 } else { 0.0 })
                                        .max(120.0),
                                    ),
                            );
                            if touch
                                && ui
                                    .add_sized([48.0, 26.0], egui::Button::new("Paste"))
                                    .clicked()
                            {
                                if let Some(clip) = crate::android_bridge::clipboard_get() {
                                    if !clip.trim().is_empty() {
                                        a.oauth_client_id = clip.trim().to_string();
                                    }
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("Redirect URI: {redirect_uri}"))
                                    .size(11.0)
                                    .monospace()
                                    .color(theme::text_dim()),
                            );
                            if ui
                                .small_button("Copy")
                                .on_hover_text("Copy redirect URI for Roblox Creator Dashboard")
                                .clicked()
                            {
                                crate::android_bridge::clipboard_set(&redirect_uri);
                                ui.ctx().copy_text(redirect_uri.clone());
                            }
                        });
                        ui.add_space(4.0);
                        let adv_label = if a.show_advanced_oauth {
                            "Hide advanced OAuth settings"
                        } else if cfg!(target_arch = "wasm32") {
                            "Advanced (scopes)…"
                        } else {
                            "Advanced (port & scopes)…"
                        };
                        if ui
                            .link(RichText::new(adv_label).size(11.5))
                            .clicked()
                        {
                            a.show_advanced_oauth = !a.show_advanced_oauth;
                        }
                        if a.show_advanced_oauth {
                            if !cfg!(target_arch = "wasm32") {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new("Callback port")
                                        .size(11.0)
                                        .color(theme::text_dim()),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut a.oauth_redirect_port)
                                        .hint_text("51917")
                                        .margin(egui::vec2(6.0, 4.0))
                                        .desired_width(ui.available_width()),
                                );
                            }
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Scopes")
                                    .size(11.0)
                                    .color(theme::text_dim()),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut a.oauth_scopes)
                                    .hint_text(rustudio_account::DEFAULT_SCOPES)
                                    .margin(egui::vec2(6.0, 4.0))
                                    .desired_width(ui.available_width()),
                            );
                        }
                        ui.add_space(8.0);
                    } else if ui
                        .link(RichText::new("Configure OAuth 2.0 App…").size(11.5))
                        .clicked()
                    {
                        a.show_oauth_settings = true;
                    }

                    if let Some(e) = &a.add_error {
                        ui.add_space(4.0);
                        ui.label(RichText::new(e).size(12.0).color(theme::error()));
                        ui.add_space(6.0);
                    }

                    if auth_mode == AuthHostMode::Full {
                        let ready = !a.busy() && a.oauth_configured();
                        let label = if a.busy() {
                            "Signing in…"
                        } else {
                            "Sign in with Roblox ↗"
                        };
                        let browser = ui.add_enabled(
                            ready,
                            egui::Button::new(
                                RichText::new(label).color(theme::text_on(theme::accent())),
                            )
                            .fill(theme::accent())
                            .min_size(egui::vec2(ui.available_width(), 28.0)),
                        );
                        if browser.clicked() {
                            todo = Some(Do::BrowserSignIn);
                        }
                    }
                }

                ui.add_space(8.0);
                let row = egui::vec2(ui.available_width(), 26.0);
                ui.allocate_ui_with_layout(
                    row,
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if (signed || !accounts.is_empty() || a.oauth_flow.is_some())
                            && ui
                                .add(
                                    egui::Button::new("Cancel")
                                        .fill(egui::Color32::TRANSPARENT)
                                        .min_size(egui::vec2(64.0, 26.0)),
                                )
                                .clicked()
                        {
                            if let Some(flow) = &a.oauth_flow {
                                flow.cancel();
                            }
                            a.adding = false;
                            a.add_error = None;
                        }
                    },
                );
            });
        } else {
            // Other accounts: click to switch.
            let others: Vec<&SavedAccount> =
                accounts.iter().filter(|x| Some(x.id) != active || !(signed || checking)).collect();
            if !others.is_empty() {
                ui.add_space(6.0);
                for x in &others {
                    let busy = a.busy();
                    let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 42.0), egui::Sense::click());
                    let hover = resp.hovered() && !busy;
                    if hover {
                        ui.painter().rect_filled(r.shrink2(egui::vec2(6.0, 1.0)), 4.0, theme::hover_bg());
                    }
                    let head = egui::Rect::from_min_size(egui::pos2(r.min.x + 16.0, r.center().y - 14.0), egui::vec2(28.0, 28.0));
                    a.paint_head(ui, head, x.id, &x.name);
                    let tx = head.max.x + 12.0;
                    ui.painter().text(egui::pos2(tx, r.center().y - 7.0), egui::Align2::LEFT_CENTER, disp(x), egui::FontId::proportional(13.0), theme::text());
                    ui.painter().text(egui::pos2(tx, r.center().y + 8.0), egui::Align2::LEFT_CENTER, format!("@{}", x.name), egui::FontId::proportional(11.5), theme::text_dim());
                    let xr = egui::Rect::from_center_size(egui::pos2(r.max.x - 26.0, r.center().y), egui::vec2(22.0, 22.0));
                    let mut on_x = false;
                    if a.confirm_remove == Some(x.id) {
                        let rr = egui::Rect::from_min_max(egui::pos2(r.max.x - 92.0, r.center().y - 12.0), egui::pos2(r.max.x - 14.0, r.center().y + 12.0));
                        let b = ui.put(rr, egui::Button::new(RichText::new("Remove").size(12.0).color(theme::text_on(theme::error().gamma_multiply(0.8)))).fill(theme::error().gamma_multiply(0.8)));
                        if b.clicked() {
                            todo = Some(Do::Remove(x.id));
                        }
                        on_x = true;
                    } else if hover || resp.hovered() {
                        let xh = ui.interact(xr, ui.id().with(("remove", x.id)), egui::Sense::click());
                        if xh.hovered() {
                            ui.painter().rect_filled(xr, 4.0, theme::active_tab());
                        }
                        rustudio_engine::ti::paint(ui.painter(), xr.shrink(4.0), "x", if xh.hovered() { theme::text() } else { theme::text_dim() });
                        if xh.clicked() {
                            a.confirm_remove = Some(x.id);
                        }
                        on_x = xh.hovered();
                        xh.on_hover_text("Remove from this computer");
                    }
                    if resp.clicked() && !on_x && !busy {
                        todo = Some(Do::Switch(x.id));
                    }
                }
                if let Some(e) = &a.add_error {
                    pad(ui, 16.0, 4.0, |ui| {
                        ui.label(RichText::new(e).size(12.0).color(theme::error()));
                    });
                }
                ui.add_space(2.0);
            } else {
                ui.add_space(6.0);
            }
            if pop_row(ui, "user-plus", "Add account", !a.busy()).clicked() {
                a.adding = true;
                a.add_error = None;
                a.confirm_remove = None;
            }
            ui.add_space(6.0);
            divider(ui);
            ui.add_space(6.0);
            if signed {
                let refreshing = a.avatar_loading();
                let refresh_label = if refreshing { "Refreshing avatar…" } else { "Refresh Avatar" };
                if pop_row(ui, "refresh", refresh_label, !refreshing && !a.busy()).clicked() {
                    todo = Some(Do::RefreshAvatar);
                }
                if pop_row(ui, "logout", "Sign out", !a.busy()).clicked() {
                    todo = Some(Do::SignOut);
                }
            } else if pop_row(ui, "refresh", "Check the session again", !a.busy()).clicked() {
                todo = Some(Do::Retry);
            }
            ui.add_space(6.0);
        }

        // Footer: the account's facts in one quiet line.
        if signed {
            divider(ui);
            pad(ui, 14.0, 8.0, |ui| {
                let avatar = match a.avatar() {
                    Some(l) => if l.r15 { "R15 avatar" } else { "R6 avatar" },
                    None => "default body",
                };
                let id = active.map(|i| format!("ID {i}")).unwrap_or_default();
                let place = if cfg!(target_arch = "wasm32") {
                    "OAuth 2.0 · browser storage"
                } else {
                    match a.source {
                        Some(CookieSource::Keyring) | Some(CookieSource::File { imported: true }) => "OAuth 2.0 · login keyring",
                        Some(CookieSource::LocalFile) => "OAuth 2.0 · local file",
                        _ => "OAuth 2.0",
                    }
                };
                ui.label(RichText::new(format!("{id}  ·  {avatar}  ·  {place}")).size(11.0).color(theme::text_dim()));
            });
        }

        match todo {
            Some(Do::Switch(id)) => {
                a.confirm_remove = None;
                a.switch_to(id);
            }
            Some(Do::Remove(id)) => {
                a.confirm_remove = None;
                a.remove_account(id);
            }
            Some(Do::RefreshAvatar) => a.force_refresh_avatar(),
            Some(Do::SignOut) => a.sign_out(),
            Some(Do::Retry) => a.sign_in(),
            Some(Do::BrowserSignIn) => a.browser_sign_in(),
            None => {}
        }
    }
}

fn disp(a: &SavedAccount) -> &str {
    if a.display_name.is_empty() { &a.name } else { &a.display_name }
}

/// A section with side and vertical padding.
fn pad(ui: &mut egui::Ui, x: f32, y: f32, f: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().inner_margin(egui::Margin::symmetric(x as i8, y as i8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
        f(ui);
    });
}

fn divider(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(r, 0.0, theme::divider());
}

/// A round plate with an icon (no headshot).
fn icon_plate(ui: &mut egui::Ui, icon: &str, size: f32) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    ui.painter().circle_filled(r.center(), size * 0.5, theme::panel_alt());
    rustudio_engine::ti::paint(ui.painter(), r.shrink(size * 0.25), icon, theme::text_dim());
}

/// A full-width menu row: icon and label, hover highlight.
fn pop_row(ui: &mut egui::Ui, icon: &str, label: &str, enabled: bool) -> egui::Response {
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), sense);
    if enabled && resp.hovered() {
        ui.painter().rect_filled(r.shrink2(egui::vec2(6.0, 1.0)), 4.0, theme::hover_bg());
    }
    let c = if enabled { theme::text() } else { theme::text_dim() };
    let ir = egui::Rect::from_center_size(egui::pos2(r.min.x + 30.0, r.center().y), egui::vec2(17.0, 17.0));
    rustudio_engine::ti::paint(ui.painter(), ir, icon, if enabled { theme::text_dim() } else { theme::divider() });
    ui.painter().text(egui::pos2(r.min.x + 52.0, r.center().y), egui::Align2::LEFT_CENTER, label, egui::FontId::proportional(13.0), c);
    resp.on_hover_cursor(if enabled { egui::CursorIcon::PointingHand } else { egui::CursorIcon::Default })
}

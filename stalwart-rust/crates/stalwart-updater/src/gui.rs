use crate::tray::{
    is_windows_startup_enabled, restore_main_window, set_windows_startup_enabled, start_tray,
    TrayController, TrayEvent, MAIN_WINDOW_TITLE,
};
use crate::{
    launch_installed_corset, probe_environment, run_reinstall_pipeline, run_unified_pipeline,
    run_uninstall, AppUiState, ComponentInventoryItem, InstallMode, RunOptions, SharedState,
    UninstallMode, EMBLEM_PNG, GITHUB_RELEASES_URL,
};
use eframe::egui;
use egui::{
    Align2, Color32, ColorImage, CornerRadius, FontId, Pos2, Rect, ResizeDirection, RichText,
    Sense, Stroke, TextureHandle, TextureOptions, Vec2,
};
use stalwart_core::configure_hidden_std;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BG_OBSIDIAN: Color32 = Color32::from_rgb(11, 8, 13);
const BG_HEADER: Color32 = Color32::from_rgb(16, 11, 20);
const BG_CARD: Color32 = Color32::from_rgb(22, 16, 28);
const BG_SURFACE: Color32 = Color32::from_rgb(17, 13, 22);
const BG_ROW: Color32 = Color32::from_rgb(27, 21, 34);
const BG_BUTTON: Color32 = Color32::from_rgb(31, 25, 39);
const BORDER_HAIRLINE: Color32 = Color32::from_rgb(52, 41, 63);
const BORDER_GOLD: Color32 = Color32::from_rgb(110, 82, 48);
const ACCENT_GOLD: Color32 = Color32::from_rgb(241, 180, 103);
const ACCENT_GOLD_DARK: Color32 = Color32::from_rgb(217, 130, 59);
const ACCENT_PURPLE: Color32 = Color32::from_rgb(168, 85, 247);
const ACCENT_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
const ACCENT_GREEN_SOFT: Color32 = Color32::from_rgb(134, 239, 172);
const ACCENT_RED: Color32 = Color32::from_rgb(248, 113, 113);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(246, 239, 233);
const TEXT_MUTED: Color32 = Color32::from_rgb(166, 149, 158);
const TEXT_DIM: Color32 = Color32::from_rgb(122, 108, 118);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfirmAction {
    ReinstallKeepData,
    ReinstallFresh,
    Uninstall,
}

struct UpdaterGuiApp {
    shared: Arc<SharedState>,
    rt: tokio::runtime::Runtime,
    emblem: Option<TextureHandle>,
    feed_input: String,
    feed_edited: bool,
    opt_core: bool,
    opt_prereqs: bool,
    opt_tor: bool,
    opt_shortcuts: bool,
    pending_confirm: Option<ConfirmAction>,
    uninstall_wipe_data: bool,
    started_at: Instant,
    tray: Option<TrayController>,
    start_in_tray: bool,
    applied_initial_tray_hide: bool,
    hid_to_tray_once: bool,
    explicit_exit: bool,
    screenshot_out: Option<PathBuf>,
    screenshot_frames: usize,
    screenshot_requested: bool,
}

impl UpdaterGuiApp {
    fn new(
        shared: Arc<SharedState>,
        rt: tokio::runtime::Runtime,
        start_in_tray: bool,
        screenshot_out: Option<PathBuf>,
    ) -> Self {
        let initial_feed = shared.ui_state.lock().unwrap().feed_url.clone();
        Self {
            shared,
            rt,
            emblem: None,
            feed_input: initial_feed,
            feed_edited: false,
            opt_core: true,
            opt_prereqs: true,
            opt_tor: true,
            opt_shortcuts: true,
            pending_confirm: None,
            uninstall_wipe_data: false,
            started_at: Instant::now(),
            tray: None,
            start_in_tray,
            applied_initial_tray_hide: false,
            hid_to_tray_once: false,
            explicit_exit: false,
            screenshot_out,
            screenshot_frames: 0,
            screenshot_requested: false,
        }
    }

    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        if let Some(t) = &self.tray {
            if !self.hid_to_tray_once {
                self.hid_to_tray_once = true;
                t.notify_balloon(
                    "Stalwart Corset Launcher in Tray",
                    "Still running in your system tray to launch Corset and alert on new releases.",
                );
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        } else {
            self.explicit_exit = true;
            std::process::exit(0);
        }
    }

    fn current_run_options(&self) -> RunOptions {
        RunOptions {
            install_core: self.opt_core,
            install_prereqs: self.opt_prereqs,
            install_tor_cve: self.opt_tor,
            register_shortcuts: self.opt_shortcuts,
            feed_url: self.feed_input.trim().to_string(),
            launch_after: true,
        }
    }

    fn draw_confirm_modal(&mut self, ctx: &egui::Context, snap: &AppUiState) {
        let Some(action) = self.pending_confirm else {
            return;
        };
        let (title, body, confirm_label, confirm_fill, confirm_stroke, confirm_ink) = match action {
            ConfirmAction::ReinstallKeepData => (
                "Confirm Reinstall (Keep Data)",
                "Stops Stalwart Corset, removes core binaries, corset-ui/, skills/, config/, tor/, and shortcuts while keeping state/ (chats, profile, CVE DB) and backups/, then downloads and installs cleanly.",
                "Reinstall (Keep Data)",
                ACCENT_GOLD,
                ACCENT_GOLD_DARK,
                Color32::from_rgb(20, 12, 8),
            ),
            ConfirmAction::ReinstallFresh => (
                "Confirm Start Fresh Reinstall",
                "Stops Stalwart Corset and deletes ALL installed binaries, shortcuts, chats, profile, state/, and backups/, then downloads and installs a brand-new setup from scratch.",
                "Wipe & Start Fresh",
                Color32::from_rgb(234, 88, 12),
                Color32::from_rgb(251, 146, 60),
                Color32::WHITE,
            ),
            ConfirmAction::Uninstall => (
                "Confirm Uninstall",
                "Stops Stalwart Corset, unregisters tasks and shortcuts, and removes core binaries and UI from your install directory.",
                "Confirm Uninstall",
                Color32::from_rgb(185, 28, 28),
                ACCENT_RED,
                Color32::WHITE,
            ),
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(450.0)
            .max_width(460.0)
            .frame(
                egui::Frame::NONE
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.5_f32, confirm_stroke))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 10.0;
                ui.label(RichText::new(body).size(12.0).color(TEXT_PRIMARY));
                ui.label(
                    RichText::new(format!("Target: {}", snap.install_dir))
                        .monospace()
                        .size(10.0)
                        .color(TEXT_MUTED),
                );
                if action == ConfirmAction::Uninstall {
                    ui.checkbox(
                        &mut self.uninstall_wipe_data,
                        RichText::new("Also delete local chats, profile, and state/ data")
                            .size(11.5)
                            .color(ACCENT_RED),
                    );
                }
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let go_btn = egui::Button::new(
                            RichText::new(confirm_label)
                                .strong()
                                .size(12.0)
                                .color(confirm_ink),
                        )
                        .fill(confirm_fill)
                        .stroke(Stroke::new(1.0_f32, confirm_stroke))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(142.0, 28.0));
                        if ui.add_enabled(!snap.running, go_btn).clicked() {
                            self.pending_confirm = None;
                            let sh = Arc::clone(&self.shared);
                            let opts = self.current_run_options();
                            let wipe = self.uninstall_wipe_data;
                            self.rt.spawn(async move {
                                match action {
                                    ConfirmAction::ReinstallKeepData => {
                                        let _ = run_reinstall_pipeline(sh, false, opts).await;
                                    }
                                    ConfirmAction::ReinstallFresh => {
                                        let _ = run_reinstall_pipeline(sh, true, opts).await;
                                    }
                                    ConfirmAction::Uninstall => {
                                        let m = if wipe {
                                            UninstallMode::WipeAll
                                        } else {
                                            UninstallMode::KeepData
                                        };
                                        let feed = if opts.feed_url.is_empty() {
                                            None
                                        } else {
                                            Some(opts.feed_url)
                                        };
                                        let _ = run_uninstall(sh, m, feed, false).await;
                                    }
                                }
                            });
                        }

                        let cancel_btn = egui::Button::new(
                            RichText::new("Cancel").size(12.0).color(TEXT_PRIMARY),
                        )
                        .fill(BG_BUTTON)
                        .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(78.0, 28.0));
                        if ui.add(cancel_btn).clicked() {
                            self.pending_confirm = None;
                        }
                    });
                });
            });
    }

    fn apply_theme(ctx: &egui::Context) {
        let mut vis = egui::Visuals::dark();
        vis.panel_fill = BG_OBSIDIAN;
        vis.window_fill = BG_CARD;
        vis.extreme_bg_color = Color32::from_rgb(8, 6, 10);
        vis.widgets.noninteractive.bg_fill = BG_CARD;
        vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        vis.widgets.inactive.bg_fill = BG_BUTTON;
        vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
        vis.widgets.inactive.corner_radius = CornerRadius::same(6);
        vis.widgets.hovered.bg_fill = Color32::from_rgb(42, 34, 52);
        vis.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_GOLD);
        vis.widgets.hovered.corner_radius = CornerRadius::same(6);
        vis.widgets.active.bg_fill = Color32::from_rgb(52, 42, 64);
        vis.widgets.active.corner_radius = CornerRadius::same(6);
        ctx.set_visuals(vis);
    }

    fn handle_edge_resize(&self, ctx: &egui::Context) {
        let screen = ctx.screen_rect();
        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        if is_max {
            return;
        }
        let pointer = ctx.input(|i| i.pointer.hover_pos());
        let pressed = ctx.input(|i| i.pointer.primary_pressed());
        if let Some(pos) = pointer {
            let m = 5.0;
            let left = pos.x <= screen.min.x + m;
            let right = pos.x >= screen.max.x - m;
            let top = pos.y <= screen.min.y + m;
            let bottom = pos.y >= screen.max.y - m;
            let dir = match (left, right, top, bottom) {
                (true, _, true, _) => Some(ResizeDirection::NorthWest),
                (_, true, true, _) => Some(ResizeDirection::NorthEast),
                (true, _, _, true) => Some(ResizeDirection::SouthWest),
                (_, true, _, true) => Some(ResizeDirection::SouthEast),
                (true, _, _, _) => Some(ResizeDirection::West),
                (_, true, _, _) => Some(ResizeDirection::East),
                (_, _, true, _) => Some(ResizeDirection::North),
                (_, _, _, true) => Some(ResizeDirection::South),
                _ => None,
            };
            if let Some(d) = dir {
                ctx.set_cursor_icon(match d {
                    ResizeDirection::NorthWest | ResizeDirection::SouthEast => {
                        egui::CursorIcon::ResizeNwSe
                    }
                    ResizeDirection::NorthEast | ResizeDirection::SouthWest => {
                        egui::CursorIcon::ResizeNeSw
                    }
                    ResizeDirection::East | ResizeDirection::West => {
                        egui::CursorIcon::ResizeHorizontal
                    }
                    ResizeDirection::North | ResizeDirection::South => {
                        egui::CursorIcon::ResizeVertical
                    }
                });
                if pressed {
                    ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(d));
                }
            }
        }
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(out_path) = &self.screenshot_out else {
            return;
        };
        let mut captured = None;
        ctx.input(|i| {
            for ev in &i.events {
                if let egui::Event::Screenshot { image, .. } = ev {
                    captured = Some(image.clone());
                }
            }
        });
        if let Some(img) = captured {
            if let Some(p) = out_path.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let [w, h] = img.size;
            let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
            let _ = image::save_buffer(
                out_path,
                &bytes,
                w as u32,
                h as u32,
                image::ColorType::Rgba8,
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.screenshot_frames += 1;
        let ready = self.shared.probe_done.load(Ordering::Acquire)
            || self.started_at.elapsed() > Duration::from_secs(6);
        if !self.screenshot_requested && ready && self.screenshot_frames >= 10 {
            self.screenshot_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        ctx.request_repaint_after(Duration::from_millis(40));
    }

    fn draw_header(&mut self, ctx: &egui::Context, snap: &AppUiState) {
        egui::TopBottomPanel::top("updater_header")
            .exact_height(58.0)
            .frame(
                egui::Frame::NONE
                    .fill(BG_HEADER)
                    .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::symmetric(14, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    // Spinning dual ring + Stalwart Corset emblem
                    let (ring_rect, _) =
                        ui.allocate_exact_size(Vec2::new(42.0, 42.0), Sense::hover());
                    let center = ring_rect.center();
                    let t = self.started_at.elapsed().as_secs_f32();
                    draw_arc(ui.painter(), center, 19.5, t * 1.6, 2.2, ACCENT_GOLD, 1.8);
                    draw_arc(
                        ui.painter(),
                        center,
                        15.5,
                        -t * 2.3,
                        2.1,
                        ACCENT_PURPLE,
                        1.5,
                    );
                    if let Some(tex) = &self.emblem {
                        let img_rect = Rect::from_center_size(center, Vec2::new(26.0, 26.0));
                        ui.painter().image(
                            tex.id(),
                            img_rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }

                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("FALCON TECHNIX · GNU AGPL-3.0")
                                    .monospace()
                                    .size(9.5)
                                    .color(ACCENT_GOLD),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Stalwart Corset")
                                    .strong()
                                    .size(16.5)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new("Installer & Updater")
                                    .size(15.5)
                                    .color(ACCENT_GOLD),
                            );
                        });
                        ui.label(
                            RichText::new(truncate_str(&snap.install_dir, 68))
                                .size(10.0)
                                .color(TEXT_MUTED),
                        )
                        .on_hover_text(&snap.install_dir);
                    });

                    // Click-and-drag region across empty header space
                    let right_controls_w = 248.0;
                    let drag_w = (ui.available_width() - right_controls_w).max(20.0);
                    let (_dr, drag_resp) =
                        ui.allocate_exact_size(Vec2::new(drag_w, 42.0), Sense::click_and_drag());
                    if drag_resp.drag_started() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }
                    if drag_resp.double_clicked() {
                        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if win_chrome_btn(ui, WinBtn::Close).clicked() {
                            self.hide_to_tray(ctx);
                        }
                        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                        if win_chrome_btn(ui, WinBtn::Maximize).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
                        }
                        if win_chrome_btn(ui, WinBtn::Minimize).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }

                        ui.add_space(6.0);
                        let (pill_fg, pill_bg, pill_border) = match (snap.mode, snap.done_ok) {
                            (_, true) => (
                                ACCENT_GREEN_SOFT,
                                Color32::from_rgba_unmultiplied(16, 185, 129, 32),
                                Color32::from_rgba_unmultiplied(16, 185, 129, 140),
                            ),
                            (InstallMode::UpdateAvailable, false) => (
                                ACCENT_GOLD,
                                Color32::from_rgba_unmultiplied(241, 180, 103, 28),
                                Color32::from_rgba_unmultiplied(241, 180, 103, 140),
                            ),
                            (InstallMode::FreshInstall, false) => (
                                Color32::from_rgb(216, 180, 254),
                                Color32::from_rgba_unmultiplied(168, 85, 247, 28),
                                Color32::from_rgba_unmultiplied(168, 85, 247, 130),
                            ),
                            _ => (
                                ACCENT_GREEN_SOFT,
                                Color32::from_rgba_unmultiplied(16, 185, 129, 24),
                                Color32::from_rgba_unmultiplied(16, 185, 129, 120),
                            ),
                        };
                        let pill_w = (snap.mode_label.len() as f32 * 6.5 + 22.0).max(92.0);
                        let (pill_rect, _) =
                            ui.allocate_exact_size(Vec2::new(pill_w, 22.0), Sense::hover());
                        ui.painter().rect_filled(pill_rect, CornerRadius::same(11), pill_bg);
                        ui.painter().rect_stroke(
                            pill_rect,
                            CornerRadius::same(11),
                            Stroke::new(1.0_f32, pill_border),
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().text(
                            pill_rect.center(),
                            Align2::CENTER_CENTER,
                            &snap.mode_label,
                            FontId::monospace(10.0),
                            pill_fg,
                        );
                    });
                });
            });
    }

    fn draw_footer(&mut self, ctx: &egui::Context, snap: &AppUiState) {
        egui::TopBottomPanel::bottom("updater_footer")
            .exact_height(78.0)
            .frame(
                egui::Frame::NONE
                    .fill(BG_HEADER)
                    .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 7.0;
                    // Stage + pct row
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(truncate_str(&snap.stage_message, 84))
                                .monospace()
                                .size(10.5)
                                .color(TEXT_MUTED),
                        )
                        .on_hover_text(&snap.stage_message);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}%", snap.pct))
                                    .monospace()
                                    .size(10.5)
                                    .strong()
                                    .color(if snap.done_ok {
                                        ACCENT_GREEN_SOFT
                                    } else {
                                        ACCENT_GOLD
                                    }),
                            );
                        });
                    });

                    // Custom gold -> purple progress track
                    let track_w = ui.available_width();
                    let (track_rect, _) =
                        ui.allocate_exact_size(Vec2::new(track_w, 7.0), Sense::hover());
                    ui.painter().rect_filled(
                        track_rect,
                        CornerRadius::same(4),
                        Color32::from_rgb(34, 28, 42),
                    );
                    let frac = (snap.pct.min(100) as f32) / 100.0;
                    if frac > 0.0 {
                        let fill_w = (track_rect.width() * frac).max(6.0);
                        let fill_rect = Rect::from_min_size(
                            track_rect.min,
                            Vec2::new(fill_w, track_rect.height()),
                        );
                        draw_gradient_bar(ui.painter(), fill_rect, ACCENT_GOLD, ACCENT_PURPLE);
                    }

                    // Bottom action bar
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("GITHUB RELEASES")
                                        .monospace()
                                        .size(10.0)
                                        .color(TEXT_MUTED),
                                )
                                .frame(false),
                            )
                            .on_hover_text(GITHUB_RELEASES_URL)
                            .clicked()
                        {
                            open_url_in_shell(GITHUB_RELEASES_URL);
                        }
                        if !snap.latest_sha256.is_empty() {
                            let short = &snap.latest_sha256[..snap.latest_sha256.len().min(12)];
                            ui.label(
                                RichText::new(format!("SHA256 {short}.."))
                                    .monospace()
                                    .size(10.0)
                                    .color(TEXT_DIM),
                            )
                            .on_hover_text(&snap.latest_sha256);
                        }
                        if self.tray.is_some() {
                            ui.label(
                                RichText::new("TRAY ACTIVE")
                                    .monospace()
                                    .size(9.5)
                                    .color(ACCENT_GREEN_SOFT),
                            )
                            .on_hover_text("Sitting in system tray to launch Corset and alert on new releases");
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let inst_label = match snap.installed_version.as_deref() {
                                Some("installed") => "Existing".to_string(),
                                Some(v) if !v.is_empty() => format!("v{v}"),
                                _ => "None".to_string(),
                            };
                            let run_label = if snap.running {
                                "Working...".to_string()
                            } else if snap.mode == InstallMode::FreshInstall {
                                "Install Stalwart Corset".to_string()
                            } else if snap.mode == InstallMode::UpdateAvailable {
                                if let Some(lat) = &snap.latest_version {
                                    format!("Update {inst_label} -> v{lat}")
                                } else {
                                    "Install / Update Now".to_string()
                                }
                            } else {
                                "Repair / Sync Prereqs & Core".to_string()
                            };

                            let run_btn = egui::Button::new(
                                RichText::new(run_label)
                                    .strong()
                                    .size(12.0)
                                    .color(Color32::from_rgb(20, 12, 8)),
                            )
                            .fill(if snap.running {
                                Color32::from_rgb(138, 102, 58)
                            } else {
                                ACCENT_GOLD
                            })
                            .stroke(Stroke::new(1.0_f32, ACCENT_GOLD_DARK))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(160.0, 28.0));

                            if ui.add_enabled(!snap.running, run_btn).clicked() {
                                let opts = RunOptions {
                                    install_core: self.opt_core,
                                    install_prereqs: self.opt_prereqs,
                                    install_tor_cve: self.opt_tor,
                                    register_shortcuts: self.opt_shortcuts,
                                    feed_url: self.feed_input.trim().to_string(),
                                    launch_after: true,
                                };
                                let sh = Arc::clone(&self.shared);
                                self.rt.spawn(async move {
                                    let _ = run_unified_pipeline(sh, opts).await;
                                });
                            }

                            if snap.done_ok || snap.installed_version.is_some() {
                                let launch_btn = egui::Button::new(
                                    RichText::new("Launch Stalwart Corset")
                                        .strong()
                                        .size(12.0)
                                        .color(Color32::from_rgb(5, 22, 16)),
                                )
                                .fill(ACCENT_GREEN)
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(52, 211, 153)))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(152.0, 28.0));
                                if ui.add(launch_btn).clicked() {
                                    launch_installed_corset(
                                        &self.shared.install_dir,
                                        self.shared.port,
                                    );
                                }
                            }

                            let close_label = if self.tray.is_some() {
                                "Hide to Tray"
                            } else {
                                "Close"
                            };
                            let close_btn = egui::Button::new(
                                RichText::new(close_label).size(12.0).color(TEXT_PRIMARY),
                            )
                            .fill(BG_BUTTON)
                            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(
                                if self.tray.is_some() { 94.0 } else { 68.0 },
                                28.0,
                            ));
                            if ui.add(close_btn).clicked() {
                                self.hide_to_tray(ctx);
                            }
                        });
                    });
                });
            });
    }

    fn draw_body(&mut self, ctx: &egui::Context, snap: &AppUiState) {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(BG_OBSIDIAN)
                    .inner_margin(egui::Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;

                        if snap.state_preserved {
                            egui::Frame::NONE
                                .fill(Color32::from_rgba_unmultiplied(16, 185, 129, 22))
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    Color32::from_rgba_unmultiplied(16, 185, 129, 95),
                                ))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new(
                                            "Existing installation detected: your chats, local profile, and state/ directory are backed up and preserved during upgrades.",
                                        )
                                        .size(11.5)
                                        .color(Color32::from_rgb(167, 243, 208)),
                                    );
                                });
                        }

                        // Detected Environment & Versions table
                        egui::Frame::NONE
                            .fill(BG_CARD)
                            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("DETECTED ENVIRONMENT & VERSIONS")
                                            .monospace()
                                            .size(10.0)
                                            .color(ACCENT_GOLD),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let count = snap.components.len();
                                            ui.label(
                                                RichText::new(format!("{count} COMPONENTS"))
                                                    .monospace()
                                                    .size(9.5)
                                                    .color(TEXT_DIM),
                                            );
                                        },
                                    );
                                });
                                ui.add_space(4.0);

                                if snap.components.is_empty() {
                                    draw_inventory_row(
                                        ui,
                                        &ComponentInventoryItem {
                                            id: "scan".into(),
                                            name: "Scanning hardware & release feed...".into(),
                                            status: "WAIT".into(),
                                            version: "-".into(),
                                            detail: "Probing local binaries, GPU VRAM, Ollama, Tor, PowerShell 7, and CVE DB".into(),
                                        },
                                    );
                                } else {
                                    for comp in &snap.components {
                                        draw_inventory_row(ui, comp);
                                    }
                                }
                            });

                        // 2x2 Checkbox Options
                        let inst_label = match snap.installed_version.as_deref() {
                            Some("installed") => "Existing".to_string(),
                            Some(v) if !v.is_empty() => format!("v{v}"),
                            _ => "None".to_string(),
                        };
                        let core_meta = if let Some(lat) = &snap.latest_version {
                            format!("{inst_label} -> v{lat}")
                        } else {
                            inst_label
                        };
                        let ol_meta = if !snap.ollama_version.is_empty() {
                            format!("v{} · {} models", snap.ollama_version, snap.installed_models.len())
                        } else if snap.ollama_installed {
                            "READY".to_string()
                        } else {
                            "INSTALL".to_string()
                        };
                        let tor_meta = if !snap.tor_version.is_empty() {
                            format!("v{} · {} CVEs", snap.tor_version, snap.cve_count)
                        } else if snap.tor_installed {
                            format!("READY · {} CVEs", snap.cve_count)
                        } else {
                            "INSTALL".to_string()
                        };

                        let col_w = ((ui.available_width() - 8.0) * 0.5).max(200.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            option_card(
                                ui,
                                col_w,
                                &mut self.opt_core,
                                "Core & UI (SHA-256 verified)",
                                &core_meta,
                            );
                            option_card(
                                ui,
                                col_w,
                                &mut self.opt_prereqs,
                                "Ollama (16K), Models & pwsh 7",
                                &ol_meta,
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            option_card(
                                ui,
                                col_w,
                                &mut self.opt_tor,
                                "Tor SOCKS5h + CVE DB",
                                &tor_meta,
                            );
                            option_card(
                                ui,
                                col_w,
                                &mut self.opt_shortcuts,
                                "Autostart & Shortcuts",
                                "WIN10/11",
                            );
                        });

                        // Feed URL + Refresh Probe button
                        ui.horizontal(|ui| {
                            let btn_w = 112.0;
                            let edit_w = (ui.available_width() - btn_w - 8.0).max(160.0);
                            let te = egui::TextEdit::singleline(&mut self.feed_input)
                                .font(FontId::monospace(10.5))
                                .desired_width(edit_w)
                                .hint_text("Release feed URL (releases.json or local path)");
                            if ui.add(te).changed() {
                                self.feed_edited = true;
                            }
                            let probe_btn = egui::Button::new(
                                RichText::new("Refresh Probe").size(11.5).color(TEXT_PRIMARY),
                            )
                            .fill(BG_BUTTON)
                            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                            .min_size(Vec2::new(btn_w, 24.0));
                            if ui.add_enabled(!snap.running, probe_btn).clicked() {
                                let sh = Arc::clone(&self.shared);
                                let feed_arg = self.feed_input.trim().to_string();
                                self.rt.spawn(async move {
                                    let opt = if feed_arg.is_empty() {
                                        None
                                    } else {
                                        Some(feed_arg)
                                    };
                                    probe_environment(&sh, opt.as_deref()).await;
                                });
                            }
                        });

                        // Maintenance & Reset Actions
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                RichText::new("MAINTENANCE")
                                    .monospace()
                                    .size(9.5)
                                    .color(TEXT_DIM),
                            );
                            let keep_btn = egui::Button::new(
                                RichText::new("Uninstall & Reinstall (Keep Data)")
                                    .size(11.0)
                                    .color(ACCENT_GOLD),
                            )
                            .fill(Color32::from_rgba_unmultiplied(241, 180, 103, 18))
                            .stroke(Stroke::new(1.0_f32, BORDER_GOLD))
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(205.0, 24.0));
                            if ui.add_enabled(!snap.running, keep_btn).clicked() {
                                self.pending_confirm = Some(ConfirmAction::ReinstallKeepData);
                            }

                            let fresh_btn = egui::Button::new(
                                RichText::new("Uninstall & Start Fresh")
                                    .size(11.0)
                                    .color(Color32::from_rgb(253, 186, 116)),
                            )
                            .fill(Color32::from_rgba_unmultiplied(234, 88, 12, 22))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(234, 88, 12, 130),
                            ))
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(160.0, 24.0));
                            if ui.add_enabled(!snap.running, fresh_btn).clicked() {
                                self.pending_confirm = Some(ConfirmAction::ReinstallFresh);
                            }

                            let uninst_btn = egui::Button::new(
                                RichText::new("Uninstall").size(11.0).color(ACCENT_RED),
                            )
                            .fill(Color32::from_rgba_unmultiplied(248, 113, 113, 18))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(248, 113, 113, 120),
                            ))
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(84.0, 24.0));
                            if ui.add_enabled(!snap.running, uninst_btn).clicked() {
                                self.uninstall_wipe_data = false;
                                self.pending_confirm = Some(ConfirmAction::Uninstall);
                            }
                        });

                        // 5-Step Pipeline Strip
                        egui::Frame::NONE
                            .fill(BG_SURFACE)
                            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 3.0;
                                for step in &snap.steps {
                                    let (dot_col, text_col, border_col) =
                                        match step.status.as_str() {
                                            "done" => (
                                                ACCENT_GREEN,
                                                Color32::from_rgb(167, 243, 208),
                                                Color32::TRANSPARENT,
                                            ),
                                            "active" => (
                                                ACCENT_GOLD,
                                                TEXT_PRIMARY,
                                                Color32::from_rgba_unmultiplied(241, 180, 103, 120),
                                            ),
                                            "error" => (
                                                ACCENT_RED,
                                                ACCENT_RED,
                                                Color32::from_rgba_unmultiplied(248, 113, 113, 120),
                                            ),
                                            _ => (
                                                Color32::from_rgb(90, 80, 96),
                                                TEXT_MUTED,
                                                Color32::TRANSPARENT,
                                            ),
                                        };
                                    egui::Frame::NONE
                                        .fill(BG_ROW)
                                        .stroke(Stroke::new(1.0_f32, border_col))
                                        .corner_radius(CornerRadius::same(5))
                                        .inner_margin(egui::Margin::symmetric(8, 4))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.horizontal(|ui| {
                                                let (dr, _) = ui.allocate_exact_size(
                                                    Vec2::new(8.0, 8.0),
                                                    Sense::hover(),
                                                );
                                                ui.painter().circle_filled(dr.center(), 3.5, dot_col);
                                                ui.label(
                                                    RichText::new(&step.label)
                                                        .size(11.0)
                                                        .color(text_col),
                                                );
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(egui::Align::Center),
                                                    |ui| {
                                                        let tag = if step.detail.is_empty() {
                                                            step.status.to_ascii_uppercase()
                                                        } else {
                                                            step.detail.clone()
                                                        };
                                                        ui.label(
                                                            RichText::new(tag)
                                                                .monospace()
                                                                .size(9.5)
                                                                .color(text_col),
                                                        );
                                                    },
                                                );
                                            });
                                        });
                                }
                            });

                        // Monospace Log Pane
                        egui::Frame::NONE
                            .fill(Color32::from_rgb(8, 6, 10))
                            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                egui::ScrollArea::vertical()
                                    .max_height(64.0)
                                    .min_scrolled_height(48.0)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        if snap.logs.is_empty() {
                                            ui.label(
                                                RichText::new("Ready.")
                                                    .monospace()
                                                    .size(10.0)
                                                    .color(TEXT_DIM),
                                            );
                                        } else {
                                            for line in &snap.logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .monospace()
                                                        .size(10.0)
                                                        .color(Color32::from_rgb(216, 207, 214)),
                                                );
                                            }
                                        }
                                    });
                            });
                    });
            });
    }
}

impl eframe::App for UpdaterGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.emblem.is_none() {
            Self::apply_theme(ctx);
            self.emblem = load_texture(ctx, "corset-emblem", EMBLEM_PNG);
            *self.shared.repaint_ctx.lock().unwrap() = Some(ctx.clone());
            if self.screenshot_out.is_none() && self.tray.is_none() {
                let ctrl = start_tray(
                    ctx.clone(),
                    self.shared.install_dir.clone(),
                    self.shared.port,
                );
                let info = ctrl.info();
                self.shared.tray_hwnd.store(ctrl.hwnd(), Ordering::Relaxed);
                if info.nim_add_ok {
                    self.shared.log(format!(
                        "System tray launcher armed (HWND 0x{:x}, HICON 0x{:x}).",
                        info.hwnd, info.hicon
                    ));
                } else if !info.shell_tray_found {
                    self.shared
                        .log("Tray controller ready (Explorer host absent).");
                } else {
                    self.shared.log(format!(
                        "System tray registration warning (err={}).",
                        info.last_error
                    ));
                }
                self.tray = Some(ctrl);
            }
        }

        if self.start_in_tray && !self.applied_initial_tray_hide {
            if let Some(t) = &self.tray {
                self.applied_initial_tray_hide = true;
                self.hid_to_tray_once = true;
                t.notify_balloon(
                    "Stalwart Corset Launcher active in tray",
                    "Watching GitHub Releases for updates. Click or right-click this icon anytime.",
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }

        if self.tray.is_some()
            && !self.explicit_exit
            && self.screenshot_out.is_none()
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_tray(ctx);
        }

        let tray_events = self.tray.as_ref().map(|t| t.poll()).unwrap_or_default();
        for ev in tray_events {
            match ev {
                TrayEvent::OpenWindow => {
                    restore_main_window();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayEvent::LaunchCorset => {
                    self.shared.log("Launched Stalwart Corset from system tray.");
                }
                TrayEvent::CheckUpdates => {
                    let sh = Arc::clone(&self.shared);
                    let feed = self.feed_input.trim().to_string();
                    self.shared.log("Tray requested GitHub release check...");
                    self.rt.spawn(async move {
                        let feed_opt = if feed.is_empty() {
                            None
                        } else {
                            Some(feed.as_str())
                        };
                        probe_environment(&sh, feed_opt).await;
                        let (mode, latest) = {
                            let st = sh.ui_state.lock().unwrap();
                            (st.mode, st.latest_version.clone())
                        };
                        let hwnd = sh.tray_hwnd.load(Ordering::Relaxed);
                        if mode == InstallMode::UpdateAvailable {
                            if let Some(ver) = latest {
                                sh.maybe_toast_update_available(&ver);
                            }
                        } else if hwnd != 0 {
                            let msg = match latest {
                                Some(v) => format!("You are up to date on v{v}."),
                                None => "Local release probe complete.".into(),
                            };
                            crate::tray::notify_balloon_hwnd(
                                hwnd,
                                "Stalwart Corset Up to Date",
                                &msg,
                            );
                        }
                    });
                }
                TrayEvent::ToggleWindowsStartup => {
                    let next = !is_windows_startup_enabled();
                    match set_windows_startup_enabled(next, &self.shared.install_dir) {
                        Ok(msg) => {
                            self.shared.log(msg.clone());
                            if let Some(t) = &self.tray {
                                t.notify_balloon("Stalwart Corset Startup", &msg);
                            }
                        }
                        Err(e) => {
                            self.shared.log(format!("Startup toggle failed: {e}"));
                        }
                    }
                }
                TrayEvent::ExitApp => {
                    self.explicit_exit = true;
                    if let Some(t) = &self.tray {
                        t.shutdown();
                    }
                    std::process::exit(0);
                }
            }
        }

        self.handle_edge_resize(ctx);
        let snap = self.shared.ui_state.lock().unwrap().clone();
        if !snap.running && snap.mode == InstallMode::UpdateAvailable {
            if let Some(ver) = &snap.latest_version {
                self.shared.maybe_toast_update_available(ver);
            }
        }
        if !self.feed_edited && !snap.feed_url.is_empty() && self.feed_input != snap.feed_url {
            self.feed_input = snap.feed_url.clone();
        }

        // Order matters in egui: Top/Bottom panels before CentralPanel.
        self.draw_header(ctx, &snap);
        self.draw_footer(ctx, &snap);
        self.draw_body(ctx, &snap);
        self.draw_confirm_modal(ctx, &snap);

        // Crisp 1px outer border over frameless viewport
        let screen = ctx.screen_rect();
        ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("window_border"),
        ))
        .rect_stroke(
            screen,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, BORDER_GOLD),
            egui::StrokeKind::Inside,
        );

        self.handle_screenshot(ctx);
        // Gentle repaint cadence for the spinning emblem ring and active status animation
        ctx.request_repaint_after(Duration::from_millis(if snap.running { 33 } else { 80 }));
    }
}

pub fn run_native_gui(
    shared: Arc<SharedState>,
    rt: tokio::runtime::Runtime,
    start_in_tray: bool,
    screenshot_out: Option<PathBuf>,
) -> i32 {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(MAIN_WINDOW_TITLE)
        .with_decorations(false)
        .with_inner_size([940.0, 770.0])
        .with_min_inner_size([760.0, 580.0]);
    if let Some(ico) = load_viewport_icon() {
        viewport = viewport.with_icon(ico);
    }
    let native_opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    match eframe::run_native(
        "Stalwart Corset Installer & Updater",
        native_opts,
        Box::new(move |_cc| {
            Ok(Box::new(UpdaterGuiApp::new(
                shared,
                rt,
                start_in_tray,
                screenshot_out,
            )))
        }),
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Failed to initialize native updater window: {e}");
            1
        }
    }
}

fn load_texture(ctx: &egui::Context, id: &str, bytes: &[u8]) -> Option<TextureHandle> {
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let ci = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture(id, ci, TextureOptions::LINEAR))
}

fn load_viewport_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory(EMBLEM_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }))
}

fn draw_inventory_row(ui: &mut egui::Ui, comp: &ComponentInventoryItem) {
    let total_w = ui.available_width();
    let badge_w = 82.0;
    let name_w = 165.0;
    let ver_w = 185.0;
    let det_w = (total_w - name_w - ver_w - badge_w - 32.0).max(90.0);

    let (fg, bg, border) = match comp.status.to_ascii_lowercase().as_str() {
        "installed" | "ready" | "preserved" => (
            ACCENT_GREEN_SOFT,
            Color32::from_rgba_unmultiplied(16, 185, 129, 26),
            Color32::from_rgba_unmultiplied(16, 185, 129, 115),
        ),
        "update" => (
            ACCENT_GOLD,
            Color32::from_rgba_unmultiplied(241, 180, 103, 30),
            Color32::from_rgba_unmultiplied(241, 180, 103, 130),
        ),
        "missing" | "fallback" => (
            Color32::from_rgb(216, 180, 254),
            Color32::from_rgba_unmultiplied(168, 85, 247, 24),
            Color32::from_rgba_unmultiplied(168, 85, 247, 110),
        ),
        _ => (TEXT_MUTED, BG_BUTTON, BORDER_HAIRLINE),
    };

    egui::Frame::NONE
        .fill(BG_ROW)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(name_w, 16.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(truncate_str(&comp.name, 26))
                                    .strong()
                                    .size(11.0)
                                    .color(TEXT_PRIMARY),
                            )
                            .truncate(),
                        );
                    },
                );
                ui.allocate_ui_with_layout(
                    Vec2::new(ver_w, 16.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(truncate_str(&comp.version, 28))
                                    .monospace()
                                    .size(10.5)
                                    .color(Color32::from_rgb(226, 217, 224)),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&comp.version);
                    },
                );
                ui.allocate_ui_with_layout(
                    Vec2::new(det_w, 16.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(truncate_str(&comp.detail, 54))
                                    .size(10.5)
                                    .color(TEXT_MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&comp.detail);
                    },
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let b_w = (comp.status.len() as f32 * 6.0 + 14.0).max(58.0);
                    let (b_rect, _) = ui.allocate_exact_size(Vec2::new(b_w, 16.0), Sense::hover());
                    ui.painter().rect_filled(b_rect, CornerRadius::same(4), bg);
                    ui.painter().rect_stroke(
                        b_rect,
                        CornerRadius::same(4),
                        Stroke::new(1.0_f32, border),
                        egui::StrokeKind::Inside,
                    );
                    ui.painter().text(
                        b_rect.center(),
                        Align2::CENTER_CENTER,
                        comp.status.to_ascii_uppercase(),
                        FontId::monospace(9.0),
                        fg,
                    );
                });
            });
        });
}

fn option_card(
    ui: &mut egui::Ui,
    width: f32,
    checked: &mut bool,
    label: &str,
    meta: &str,
) {
    egui::Frame::NONE
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(width - 18.0);
            ui.horizontal(|ui| {
                ui.checkbox(checked, RichText::new(label).size(11.0).color(TEXT_PRIMARY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(truncate_str(meta, 22))
                            .monospace()
                            .size(9.5)
                            .color(TEXT_MUTED),
                    );
                });
            });
        });
}

enum WinBtn {
    Minimize,
    Maximize,
    Close,
}

fn win_chrome_btn(ui: &mut egui::Ui, kind: WinBtn) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(30.0, 26.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        let fill = match kind {
            WinBtn::Close => Color32::from_rgb(185, 28, 28),
            _ => Color32::from_rgb(44, 34, 54),
        };
        ui.painter().rect_filled(rect, CornerRadius::same(4), fill);
    }
    let c = rect.center();
    let col = if resp.hovered() {
        Color32::WHITE
    } else {
        TEXT_MUTED
    };
    let st = Stroke::new(1.3_f32, col);
    match kind {
        WinBtn::Minimize => {
            ui.painter()
                .line_segment([Pos2::new(c.x - 5.0, c.y + 3.0), Pos2::new(c.x + 5.0, c.y + 3.0)], st);
        }
        WinBtn::Maximize => {
            ui.painter().rect_stroke(
                Rect::from_center_size(c, Vec2::new(9.0, 9.0)),
                CornerRadius::ZERO,
                st,
                egui::StrokeKind::Inside,
            );
        }
        WinBtn::Close => {
            ui.painter()
                .line_segment([Pos2::new(c.x - 4.5, c.y - 4.5), Pos2::new(c.x + 4.5, c.y + 4.5)], st);
            ui.painter()
                .line_segment([Pos2::new(c.x + 4.5, c.y - 4.5), Pos2::new(c.x - 4.5, c.y + 4.5)], st);
        }
    }
    resp
}

fn draw_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    start_angle: f32,
    span_rad: f32,
    color: Color32,
    width: f32,
) {
    let segs = 16;
    let pts: Vec<Pos2> = (0..=segs)
        .map(|k| {
            let a = start_angle + (k as f32 / segs as f32) * span_rad;
            Pos2::new(center.x + a.cos() * radius, center.y + a.sin() * radius)
        })
        .collect();
    for w in pts.windows(2) {
        painter.line_segment([w[0], w[1]], Stroke::new(width, color));
    }
}

fn draw_gradient_bar(painter: &egui::Painter, rect: Rect, left: Color32, right: Color32) {
    let steps = 20;
    let slice_w = rect.width() / steps as f32;
    for i in 0..steps {
        let t = i as f32 / (steps - 1) as f32;
        let r = (left.r() as f32 + (right.r() as f32 - left.r() as f32) * t) as u8;
        let g = (left.g() as f32 + (right.g() as f32 - left.g() as f32) * t) as u8;
        let b = (left.b() as f32 + (right.b() as f32 - left.b() as f32) * t) as u8;
        let x0 = rect.min.x + i as f32 * slice_w;
        let x1 = if i + 1 == steps {
            rect.max.x
        } else {
            x0 + slice_w + 0.5
        };
        painter.rect_filled(
            Rect::from_min_max(Pos2::new(x0, rect.min.y), Pos2::new(x1, rect.max.y)),
            if i == 0 || i + 1 == steps {
                CornerRadius::same(3)
            } else {
                CornerRadius::ZERO
            },
            Color32::from_rgb(r, g, b),
        );
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars < 4 {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 2).collect();
    out.push_str("..");
    out
}

fn open_url_in_shell(url: &str) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/C", "start", "", url]);
        configure_hidden_std(&mut cmd);
        let _ = cmd.spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

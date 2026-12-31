//! About dialog: app name, version, license, repository link, and credits.

use egui::{RichText, Ui};

use crate::xray::BASELINE_XRAY_CORE;

fn core_version_line() -> String {
    format!("Developed against Xray-core: {BASELINE_XRAY_CORE}")
}

fn version_info() -> String {
    format!(
        "Feldjäger {}\n{}\nLicense: {}\nPlatform: {} / {}",
        env!("CARGO_PKG_VERSION"),
        core_version_line(),
        env!("CARGO_PKG_LICENSE"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

fn about_open_id() -> egui::Id {
    egui::Id::unique("about_dialog_open")
}

/// Status-bar entry that opens the About dialog.
pub fn trigger(ui: &mut Ui) {
    if ui.link("About Feldjäger").clicked() {
        ui.ctx().data_mut(|d| d.insert_temp(about_open_id(), true));
    }
}

/// Renders the About dialog if open. Call once per frame.
pub fn show(ui: &mut Ui) {
    let is_open = ui
        .ctx()
        .data(|d| d.get_temp(about_open_id()))
        .unwrap_or(false);
    if !is_open {
        return;
    }

    let mut open = true;
    let mut close_clicked = false;
    egui::Window::new("About Feldjäger")
        .collapsible(false)
        .resizable(false)
        .default_width(360.0)
        .open(&mut open)
        .show(ui.ctx(), |ui| {
            ui.heading("Feldjäger");
            ui.add_space(4.0);
            ui.label(env!("CARGO_PKG_DESCRIPTION"));
            ui.separator();

            ui.label(format!("Version: {}", env!("CARGO_PKG_VERSION")));
            ui.label(core_version_line());
            ui.label(format!("License: {}", env!("CARGO_PKG_LICENSE")));
            ui.label(format!(
                "Platform: {} / {}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ));
            ui.separator();

            ui.label(RichText::new("Repository").strong());
            if ui.button("Open Repository").clicked() {
                ui.ctx()
                    .open_url(egui::OpenUrl::same_tab(env!("CARGO_PKG_REPOSITORY")));
            }
            ui.separator();

            ui.label(RichText::new("Technologies").strong());
            ui.label("Rust, egui + eframe");
            ui.collapsing("Font licenses", |ui| {
                egui::ScrollArea::vertical()
                    .max_height(200.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (title, notice) in FONT_LICENSES {
                            ui.label(RichText::new(*title).strong());
                            ui.add(egui::Label::new(*notice).wrap().selectable(true));
                            ui.add_space(8.0);
                        }
                    });
            });
            ui.separator();

            ui.label(RichText::new("AI-assisted development").strong());
            ui.label("Developed with the help of OpenAI Codex.");
            ui.separator();

            ui.horizontal(|ui| {
                if ui.button("Copy Version Info").clicked() {
                    ui.ctx().copy_text(version_info());
                }
                if ui.button("Close").clicked() {
                    close_clicked = true;
                }
            });
        });

    if !open || close_clicked {
        ui.ctx().data_mut(|d| d.remove::<bool>(about_open_id()));
    }
}

// License files are verbatim copies from epaint_default_fonts 0.37.0.
// The Ubuntu and Noto copyright lines come from their TTF name tables.
const FONT_LICENSES: &[(&str, &str)] = &[
    (
        "Ubuntu Light — Ubuntu-font-1.0",
        concat!(
            "Copyright 2011 Canonical Ltd.  Licensed under the Ubuntu Font Licence 1.0\n\n",
            include_str!("../../assets/font-licenses/UFL.txt")
        ),
    ),
    (
        "Hack Regular — MIT and Bitstream Vera",
        include_str!("../../assets/font-licenses/Hack-Regular.txt"),
    ),
    (
        "egui icons — MIT (emoji-icon-font subset)",
        include_str!("../../assets/font-licenses/emoji-icon-font-mit-license.txt"),
    ),
    (
        "Noto Emoji — OFL-1.1 (optional monochrome font)",
        concat!(
            "Copyright 2013 Google Inc. All Rights Reserved.\n\n",
            include_str!("../../assets/font-licenses/OFL.txt")
        ),
    ),
];

#[test]
fn copied_version_includes_about_baseline() {
    assert_eq!(
        core_version_line(),
        "Developed against Xray-core: v26.12.31"
    );
    assert_eq!(
        version_info().lines().nth(1),
        Some(core_version_line().as_str())
    );
    assert!(version_info().contains(env!("CARGO_PKG_VERSION")));
}

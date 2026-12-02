// =============================================================================
// PinnacleCyPat GUI - the app
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

use eframe::egui;
use pinnacle_core::platform::Platform;

mod app;
mod backend;
mod screens;
mod screenshot;
mod state;
mod theme;

#[cfg(target_os = "linux")]
use pinnacle_linux::Linux as Host;
#[cfg(windows)]
use pinnacle_windows::Windows as Host;

#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("PinnacleCyPat has no task set for this operating system.");

/// Start the app. `main.rs` calls this and nothing else; the code lives in
/// the library so the bin can be `test = false` (see build.rs).
pub fn run() -> eframe::Result {
    // Before anything can create the private temp directory (README download, secedit).
    pinnacle_core::private_temp::install(Host::PRIVATE_DIR);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PinnacleCyPat")
            .with_inner_size([1240.0, 820.0])
            .with_min_inner_size([960.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "PinnacleCyPat",
        options,
        Box::new(|cc| {
            let app = app::App::<Host>::new(&cc.egui_ctx)?;
            Ok(Box::new(app))
        }),
    )
}

#[cfg(test)]
mod tests {
    /// `signature`'s body, cut from the source `src`, without comments. Only the
    /// body is searched: the tests name the calls too, so a whole-file search
    /// always finds them. Comments are dropped because commenting the install
    /// out is the likeliest way it gets switched off.
    fn fn_body(src: &str, signature: &str) -> String {
        let start = src.find(signature).expect("the file defines the function");
        let end = start
            + src[start..]
                .find("\n}")
                .expect("the function has a closing brace");
        let mut body = src[start..end].to_string();
        while let Some(open) = body.find("/*") {
            let close = body[open..].find("*/").map_or(body.len(), |c| open + c + 2);
            body.replace_range(open..close, "");
        }
        body.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Without the install, `private_temp` silently falls back to
    /// `DirGuard::STD`: on Windows an unprotected directory in
    /// C:\Windows\Temp (P5b review).
    #[test]
    fn the_gui_installs_the_platform_dir_guard_before_starting_the_app() {
        let body = fn_body(include_str!("lib.rs"), "pub fn run()");
        let install = body
            .find("private_temp::install(Host::PRIVATE_DIR)")
            .expect("run must install the platform DirGuard");
        let run = body
            .find("eframe::run_native(")
            .expect("run starts the app");
        assert!(
            install < run,
            "the DirGuard is installed after the app starts"
        );
    }

    #[test]
    fn the_gui_binary_starts_the_app_only_through_run() {
        let body = fn_body(include_str!("main.rs"), "fn main()");
        assert!(
            body.contains("pinnacle_cypat_gui::run()")
                && !body.contains("run_native")
                && !body.contains("private_temp"),
            "main.rs must only call pinnacle_cypat_gui::run(); the DirGuard test checks run()"
        );
    }
}

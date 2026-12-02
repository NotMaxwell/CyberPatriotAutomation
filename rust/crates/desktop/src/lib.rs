// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! PinnacleCyPat's GPUI desktop app. A thin client: everything it shows is a
//! `pinnacle_frontend::Snapshot`, and everything it does is a `WebAction` sent
//! to the controller, in process or in the root helper (`backend.rs`).

use gpui_kit::*;

mod app;
mod backend;
mod hooks;
mod motion;
mod overlays;
mod session;
mod status;
mod tabs;
mod theme;

#[cfg(target_os = "linux")]
pub(crate) use pinnacle_linux::Linux as Host;
#[cfg(windows)]
pub(crate) use pinnacle_windows::Windows as Host;

#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("PinnacleCyPat has no task set for this operating system.");

pub(crate) type HostClient = pinnacle_frontend::Client<Host>;

/// Start the app. `main.rs` calls this and nothing else; the code lives in
/// the library so the bin can be `test = false` (see build.rs).
pub fn run() {
    // Before anything can create the private temp directory (README download,
    // secedit). On Windows the controller runs in this process; on Linux the
    // pkexec helper is the CLI, which installs its own.
    pinnacle_core::private_temp::install(<Host as pinnacle_core::platform::Platform>::PRIVATE_DIR);
    // The components draw their icons (a checkbox's tick, a select's chevron)
    // from these assets; without them every checkbox renders as a filled
    // square with no mark, ticked or not.
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(|cx| {
            gpui_kit::init(cx);
            theme::install(cx);
            motion::install(cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1240.), px(820.)),
                    cx,
                ))),
                window_min_size: Some(size(px(960.), px(600.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("PinnacleCyPat".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            if let Err(e) = gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| app::DesktopApp::new(window, cx))
            }) {
                eprintln!("PinnacleCyPat: could not open a window: {e}");
                cx.quit();
                return;
            }
            cx.activate(true);
        });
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
    /// C:\Windows\Temp (P5b review). The controller runs in this process on
    /// Windows, so this binary needs it as much as the CLI and the egui app.
    #[test]
    fn the_desktop_app_installs_the_platform_dir_guard_before_starting_the_app() {
        let body = fn_body(include_str!("lib.rs"), "pub fn run()");
        let install = body
            .find("private_temp::install(<Host as pinnacle_core::platform::Platform>::PRIVATE_DIR)")
            .expect("run must install the platform DirGuard");
        let run = body.find(".run(").expect("run starts the app");
        assert!(
            install < run,
            "the DirGuard is installed after the app starts"
        );
    }

    #[test]
    fn the_desktop_binary_starts_the_app_only_through_run() {
        let body = fn_body(include_str!("main.rs"), "fn main()");
        assert!(
            body.contains("pinnacle_cypat_desktop::run()")
                && !body.contains("application()")
                && !body.contains("private_temp"),
            "main.rs must only call pinnacle_cypat_desktop::run(); the DirGuard test checks run()"
        );
    }
}

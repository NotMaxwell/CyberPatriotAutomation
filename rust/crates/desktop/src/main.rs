// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! PinnacleCyPat's GPUI desktop app. A thin client: everything it shows is a
//! `pinnacle_frontend::Snapshot`, and everything it does is a `WebAction` sent
//! to the controller, in process or in the root helper (`backend.rs`).

// No console window. The CLI keeps its console; this is why the desktop app
// is a separate binary rather than a mode of it.
#![cfg_attr(windows, windows_subsystem = "windows")]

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

fn main() {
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
    /// `main`'s body, cut from this file's source, without comments. Only the
    /// body is searched: this test names the call too, so a whole-file search
    /// always finds it. Comments are dropped because commenting the install
    /// out is the likeliest way it gets switched off.
    fn main_body(src: &str) -> String {
        let start = src.find("fn main()").expect("main.rs defines main");
        let end = start + src[start..].find("\n}").expect("main has a closing brace");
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
        let body = main_body(include_str!("main.rs"));
        let install = body
            .find("private_temp::install(<Host as pinnacle_core::platform::Platform>::PRIVATE_DIR)")
            .expect("main must install the platform DirGuard");
        let run = body.find(".run(").expect("main starts the app");
        assert!(
            install < run,
            "the DirGuard is installed after the app starts"
        );
    }
}

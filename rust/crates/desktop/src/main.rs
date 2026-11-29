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

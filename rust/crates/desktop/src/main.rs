// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The `pinnacle-desktop` binary. The app is in lib.rs so this bin can be
//! `test = false`: its manifest (requireAdministrator, build.rs) would
//! otherwise reach a test harness too.

// No console window. The CLI keeps its console; this is why the desktop app
// is a separate binary rather than a mode of it.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    pinnacle_cypat_desktop::run()
}

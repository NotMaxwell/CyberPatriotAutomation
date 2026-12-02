// =============================================================================
// PinnacleCyPat GUI - Entry point
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

// No console window. The CLI keeps its console; this is why the GUI is a
// separate binary rather than a mode of it.
#![cfg_attr(windows, windows_subsystem = "windows")]

// The app is in lib.rs so this bin can be `test = false`: its manifest
// (requireAdministrator, build.rs) would otherwise reach a test harness too.
fn main() -> eframe::Result {
    pinnacle_cypat_gui::run()
}

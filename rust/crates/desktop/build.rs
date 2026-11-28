// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

use embed_manifest::manifest::{ActiveCodePage, DpiAwareness, ExecutionLevel, HeapType};
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // CARGO_CFG_TARGET_OS, not cfg!(windows): build.rs runs on the host, and we
    // are usually cross-compiling from Linux.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // requireAdministrator makes Windows raise the UAC prompt at launch;
        // the controller runs in this process and changes nothing useful
        // without it.
        let manifest = new_manifest("PinnacleCyPat.Desktop")
            .requested_execution_level(ExecutionLevel::RequireAdministrator)
            .dpi_awareness(DpiAwareness::PerMonitorV2)
            .active_code_page(ActiveCodePage::Utf8)
            // What gpui's own manifest asks for, which this one replaces (see
            // below); it also keeps embed-manifest's Common-Controls v6
            // dependency, which gpui's TaskDialogIndirect prompts need.
            .heap_type(HeapType::SegmentHeap);
        embed_manifest(manifest).expect("unable to embed manifest");
        shadow_gpui_manifest();
    }
}

/// Keep gpui's own manifest out of the exe.
///
/// gpui-pre-platform turns on gpui-pre's `windows-manifest` feature for every
/// Windows build (there is no opt-out in gpui-kit 0.11.0 short of the
/// gpui-fast engine), and gpui-pre's build script then links an `asInvoker`
/// manifest through `-lgpui`. With ours that made two manifests with the same
/// id and language - GNU ld warns ".rsrc merge failure: multiple non-default
/// manifests" and keeps both, gpui's first - so Windows was free to ignore
/// requireAdministrator and start the app unelevated.
///
/// The linker takes the first `gpui` library it finds on its search path, and
/// this crate's search path comes before its dependencies', so an empty
/// archive by that name here is the one linked. gpui's library holds nothing
/// but the resource, so nothing else is lost. Checked on the 1.23.0 cross
/// build: the exe carries exactly one RT_MANIFEST, requireAdministrator.
/// Only the GNU target (the Linux cross build) is covered: MSVC's link.exe
/// would look for `gpui.lib`.
fn shadow_gpui_manifest() {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let dir = out.join("shadow");
    std::fs::create_dir_all(&dir).expect("create shadow dir");
    // An archive with no members: just the magic.
    std::fs::write(dir.join("libgpui.a"), b"!<arch>\n").expect("write empty libgpui.a");
    println!("cargo:rustc-link-search=native={}", dir.display());
}

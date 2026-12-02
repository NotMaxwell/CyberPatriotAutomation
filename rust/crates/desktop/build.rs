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
        // embed-manifest passes the manifest with `cargo:rustc-link-arg-bins`, and
        // cargo applies that to a bin's test harness as well: `cargo test` then
        // failed with OS error 740 (elevation required) on an unelevated shell. So
        // the code and its tests are in src/lib.rs, whose harness gets no `-bins`
        // args, and the bin is `test = false` (Cargo.toml).
        //
        // The shadow below is a `rustc-link-search`, which reaches every target in
        // this package, so the lib's test harness has no manifest at all (neither
        // ours nor gpui's asInvoker one). It starts because no test reaches gpui's
        // window code, so the linker drops gpui's TaskDialogIndirect import, which
        // exists only in Common-Controls v6 (checked in G02b: the harness imports
        // nothing from comctl32.dll). If a test ever pulls it in, the harness fails
        // to start with 0xc0000139 (STATUS_ENTRYPOINT_NOT_FOUND); then move the
        // library into its own package with no build script, so its harness links
        // gpui's own manifest.
        embed_manifest(manifest).expect("unable to embed manifest");
        let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
        shadow_gpui_manifest(msvc);
    }
}

/// Keep gpui's own manifest out of the exe.
///
/// gpui-pre-platform turns on gpui-pre's `windows-manifest` feature for every
/// Windows build (there is no opt-out in gpui-kit 0.11.0 short of the
/// gpui-fast engine), and gpui-pre's build script then links an `asInvoker`
/// manifest through `-lgpui`. With ours that made two manifests with the same
/// id and language. GNU ld warns ".rsrc merge failure: multiple non-default
/// manifests" and keeps both, gpui's first, so Windows was free to ignore
/// requireAdministrator and start the app unelevated. MSVC's link.exe refuses
/// outright: CVT1100 "duplicate resource. type:MANIFEST, name:1".
///
/// The linker takes the first `gpui` library it finds on its search path, and
/// this crate's search path comes before its dependencies', so an empty one by
/// that name here is the one linked. gpui's library holds nothing but the
/// resource, so nothing else is lost.
///
/// - GNU (the Linux cross build): `libgpui.a`, an archive with no members.
///   Checked on the 1.23.0 cross build: the exe carries exactly one
///   RT_MANIFEST, requireAdministrator.
/// - MSVC (a native Windows build): embed-resource's `gpui.lib` is really a
///   compiled `.res` file, which link.exe recognises by content. The shadow is
///   a `.res` holding only the 32-byte null entry every `.res` starts with:
///   valid, and no resources. An empty archive does not work here: link.exe
///   also finds `libgpui.a` and fails on it with LNK1107.
fn shadow_gpui_manifest(msvc: bool) {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let dir = out.join("shadow");
    std::fs::create_dir_all(&dir).expect("create shadow dir");
    if msvc {
        // DataSize 0, HeaderSize 32, type and name both ordinal 0, the rest zero.
        let mut null_entry = [0u8; 32];
        null_entry[4] = 0x20;
        null_entry[8..10].copy_from_slice(&[0xFF, 0xFF]);
        null_entry[12..14].copy_from_slice(&[0xFF, 0xFF]);
        std::fs::write(dir.join("gpui.lib"), null_entry).expect("write empty gpui.lib");
    } else {
        std::fs::write(dir.join("libgpui.a"), b"!<arch>\n").expect("write empty libgpui.a");
    }
    println!("cargo:rustc-link-search=native={}", dir.display());
}

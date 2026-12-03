// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! Guards the vendored gpui against ICU imports. The ICU functions in windows-rs
//! (`u_strlen` and friends) link from icuuc.dll, which ships only with Windows 10
//! 1903+, so an exe that imports one does not start on Windows Server 2019
//! (1809). `vendor/` is outside `--workspace`, so its own unit tests never run in
//! the gate; re-vendoring (VENDORED.md "How to update") would silently bring the
//! call back without this scan.

use std::path::Path;

fn vendored_sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/gpui-pre-windows/src");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("vendored gpui src directory") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|ext| ext == "rs") {
            let text = std::fs::read_to_string(&path).expect("readable source");
            files.push((path.display().to_string(), text));
        }
    }
    files
}

fn globalization_items(source: &str) -> Vec<String> {
    const MARK: &str = "Globalization::";
    let mut items = Vec::new();
    for (at, _) in source.match_indices(MARK) {
        let rest = &source[at + MARK.len()..];
        if let Some(braced) = rest.strip_prefix('{') {
            let body = braced.split('}').next().unwrap_or("");
            for piece in body.split(',') {
                let piece = piece.trim();
                if piece.is_empty() {
                    continue;
                }
                items.push(piece.rsplit("::").next().unwrap_or(piece).to_string());
            }
        } else {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '*')
                .collect();
            if !name.is_empty() {
                items.push(name);
            }
        }
    }
    items
}

fn is_icu(item: &str) -> bool {
    item == "*" || (item != "self" && item.starts_with(|c: char| c.is_ascii_lowercase()))
}

#[test]
fn globalization_items_reads_single_and_braced_imports() {
    assert_eq!(
        globalization_items("Globalization::u_strlen,"),
        ["u_strlen"]
    );
    assert_eq!(
        globalization_items("Globalization::{GetUserDefaultLocaleName, u_strlen}"),
        ["GetUserDefaultLocaleName", "u_strlen"]
    );
    assert_eq!(
        globalization_items("windows::Win32::Globalization::*;"),
        ["*"]
    );
    let items = globalization_items("Globalization::{self, CompareStringW}");
    assert_eq!(items, ["self", "CompareStringW"]);
    assert!(items.iter().all(|item| !is_icu(item)));
}

#[test]
fn the_scan_sees_the_vendored_gpui_sources() {
    let files = vendored_sources();
    assert!(files.len() >= 10, "found only {} files", files.len());
    let found = files
        .iter()
        .flat_map(|(_, text)| globalization_items(text))
        .any(|item| item == "GetUserDefaultLocaleName");
    assert!(
        found,
        "the scan no longer finds a known Globalization import"
    );
}

#[test]
fn the_vendored_gpui_calls_no_icu_function() {
    for (file, text) in vendored_sources() {
        for item in globalization_items(&text) {
            assert!(
                !is_icu(&item),
                "{file} uses Globalization::{item}: ICU links from icuuc.dll, which is \
                 Windows 10 1903+, and the exe must start on Windows Server 2019"
            );
        }
    }
}

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The real `pinnacle-cypat --helper`, driven through the client a native GUI
//! uses - without pkexec, which needs a person at a password prompt. A dry run
//! only: a real run is never started from a test.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use pinnacle_frontend::{Client, KindName, Snapshot, WebAction};
use pinnacle_linux::Linux;

fn until(rx: &Receiver<Snapshot>, what: &str, done: impl Fn(&Snapshot) -> bool) -> Snapshot {
    // A dry run of one task reads a few files; a minute is room for a loaded
    // CI machine, not an expectation.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let snap = rx
            .recv_timeout(left)
            .unwrap_or_else(|e| panic!("no snapshot with {what}: {e}"));
        if done(&snap) {
            return snap;
        }
    }
}

#[test]
fn the_helper_binary_drives_a_dry_run_through_the_client() {
    // Run logs go to $HOME/Desktop: point HOME at the target dir so the test
    // leaves nothing on the Desktop of whoever runs it.
    let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("helper_client_home");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let readme = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ReferenceMaterial/README-Linux.html")
        .canonicalize()
        .expect("the reference README");

    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_pinnacle-cypat"));
    command.arg("--helper").env("HOME", &home);
    let client = Client::<Linux>::spawn(command).expect("the helper starts");
    let rx = client.snapshots().unwrap();

    let first = until(&rx, "a platform", |_| true);
    assert_eq!(first.platform, "Linux");

    client
        .block_on(client.act(WebAction::UseReadme {
            path: readme.to_string_lossy().into_owned(),
        }))
        .unwrap();
    let loaded = until(&rx, "the README parsed", |s| {
        !s.inspecting && s.readme.as_ref().is_some_and(|r| r.parsed.is_some())
    });
    let index = loaded
        .tasks
        .iter()
        .find(|t| t.flag == "--password-policy")
        .expect("the password policy task")
        .index;

    client.block_on(async {
        client
            .act(WebAction::SelectAll { on: false })
            .await
            .unwrap();
        client
            .act(WebAction::SetSelected { index, on: true })
            .await
            .unwrap();
        // Refused, and stays refused: no finished dry run yet.
        assert!(client.act(WebAction::StartReal).await.is_err());
        client.act(WebAction::StartPreview).await.unwrap();
    });
    let done = until(&rx, "the dry run finished", |s| {
        s.preview.as_ref().is_some_and(|r| r.finished)
    });
    let run = done.preview.unwrap();
    let summary = run.summary.expect("a summary");
    assert!(!summary.cancelled);
    assert_eq!(summary.results.len(), 1);
    assert!(
        Path::new(&summary.log_path).starts_with(&home),
        "{}",
        summary.log_path
    );
    assert!(done.real.is_none(), "no real run");

    let log = client.block_on(client.log(KindName::Preview)).unwrap();
    assert!(log.contains("DRY RUN") || log.contains("dry run"), "{log}");
    let listing = client
        .block_on(client.ls(Some(home.to_string_lossy().into_owned()), false))
        .unwrap();
    assert!(listing.listing.entries.iter().any(|e| e.name == "Desktop"));

    client.block_on(client.quit()).unwrap();
    assert!(client.closed().unwrap().contains("exited"));
    assert_eq!(client.malformed_lines(), 0, "stdout carried only protocol");
    drop(client);
    std::fs::remove_dir_all(&home).unwrap();
}

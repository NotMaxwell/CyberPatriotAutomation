// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The session behind PinnacleCyPat's graphical front ends, apart from how
//! any of them draws or connects.
//!
//! - [`controller`] owns `pinnacle_core::session::AppState`, carries out
//!   actions and tells watchers when the state changed;
//! - [`api`] is the JSON: the actions a front end sends, the snapshot it is
//!   sent;
//! - [`helper`] serves the controller over stdio as `pinnacle-cypat --helper`,
//!   in the format [`protocol`] defines;
//! - [`client`] is what a native GUI holds, the same API whether the
//!   controller is in process or in a root helper behind `pkexec`.
//!
//! The web UI (`pinnacle-cypat --web`) keeps only its HTTP server and its
//! security checks and uses the controller from here, so the browser, the
//! helper and an in-process GUI see one session with one set of rules.

use std::sync::Arc;
use std::time::{Duration, Instant};

use pinnacle_core::platform::Platform;

pub mod api;
pub mod client;
pub mod controller;
pub mod helper;
pub mod protocol;

#[cfg(test)]
pub(crate) mod test_support;

pub use api::{DirListing, KindName, Snapshot, TabName, WebAction};
pub use client::{Backend, Client, SpawnError};
pub use controller::Controller;

/// At most five snapshots a second per watcher: a run emits lines far faster
/// than anyone reads them, and every snapshot carries 400 lines of output.
pub const MIN_PUSH_GAP: Duration = Duration::from_millis(200);

/// Hand `deliver` a snapshot now and after every change, coalesced to
/// [`MIN_PUSH_GAP`], until it returns false or the controller is gone.
pub(crate) async fn watch_snapshots<P: Platform + 'static>(
    ctl: Arc<Controller<P>>,
    mut deliver: impl FnMut(Snapshot) -> bool,
) {
    let mut version = ctl.subscribe();
    loop {
        version.mark_unchanged();
        if !deliver(ctl.snapshot()) {
            return;
        }
        let sent = Instant::now();
        if version.changed().await.is_err() {
            return;
        }
        tokio::time::sleep(MIN_PUSH_GAP.saturating_sub(sent.elapsed())).await;
    }
}

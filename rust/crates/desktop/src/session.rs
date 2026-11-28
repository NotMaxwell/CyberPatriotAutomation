// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The app's one connection to the controller, as a GPUI entity every view
//! can read: the client, the latest snapshot, and the UI state that more than
//! one view touches (an action's error, the file browser).
//!
//! The client hands snapshots out on a `std::sync::mpsc` receiver. A foreground
//! task drains it on a short timer and keeps only the newest; the controller
//! already coalesces to five a second, so nothing a person could see is lost,
//! and the UI thread never blocks on the receiver. When the receiver
//! disconnects the helper has gone, and the whole window becomes an error with
//! a Retry button: nothing in the app works without it.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use gpui_kit::*;
use pinnacle_frontend::{Snapshot, WebAction};

use crate::HostClient;

/// How often the bridge looks for a snapshot. Well under the controller's
/// 200 ms coalescing, so a push is on screen within a frame or two of it.
const POLL: Duration = Duration::from_millis(40);

pub enum Connection {
    Connecting,
    Ready(Arc<HostClient>),
    /// The reason, for the person: pkexec refused, the helper was not found,
    /// the helper exited.
    Failed(String),
}

/// What the file browser is choosing, when it is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowseFor {
    /// A README file; choosing one sends `use_readme`.
    Readme,
}

pub struct Session {
    connection: Connection,
    snapshot: Option<Arc<Snapshot>>,
    /// The last action the controller refused, until dismissed. Separate from
    /// `snapshot.error`, which is the session's own error and is dismissed
    /// with `dismiss_error`.
    action_error: Option<String>,
    browsing: Option<BrowseFor>,
    bridge: Option<Task<()>>,
    quitting: bool,
}

impl Session {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let mut session = Self {
            connection: Connection::Connecting,
            snapshot: None,
            action_error: None,
            browsing: None,
            bridge: None,
            quitting: false,
        };
        session.connect(cx);
        session
    }

    /// Start (or restart) the backend. Dropping the old client closes a
    /// helper's stdin, which it treats as quit.
    pub fn connect(&mut self, cx: &mut Context<Self>) {
        self.bridge = None;
        self.connection = Connection::Connecting;
        self.snapshot = None;
        self.action_error = None;
        self.browsing = None;
        match crate::backend::connect() {
            Ok(client) => match client.snapshots() {
                Some(rx) => {
                    self.connection = Connection::Ready(Arc::new(client));
                    self.bridge = Some(Self::bridge(rx, cx));
                }
                None => {
                    self.connection =
                        Connection::Failed("The client gave out no snapshots.".to_string());
                }
            },
            Err(why) => self.connection = Connection::Failed(why),
        }
        cx.notify();
    }

    fn bridge(rx: Receiver<Snapshot>, cx: &mut Context<Self>) -> Task<()> {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(POLL).await;
                let mut latest = None;
                let gone = loop {
                    match rx.try_recv() {
                        Ok(s) => latest = Some(s),
                        Err(TryRecvError::Empty) => break false,
                        Err(TryRecvError::Disconnected) => break true,
                    }
                };
                if latest.is_none() && !gone {
                    continue;
                }
                let alive = this.update(cx, |session, cx| {
                    if let Some(s) = latest {
                        session.snapshot = Some(Arc::new(s));
                    }
                    if gone && !session.quitting {
                        let reason = match &session.connection {
                            Connection::Ready(client) => client.closed(),
                            _ => None,
                        };
                        session.connection = Connection::Failed(
                            reason.unwrap_or_else(|| "The helper has gone.".to_string()),
                        );
                    }
                    cx.notify();
                });
                if alive.is_err() || gone {
                    return;
                }
            }
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// The latest snapshot; `None` until the first arrives (with pkexec,
    /// until the password prompt is answered).
    pub fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.snapshot.clone()
    }

    /// For `ls` and `log`, which answer the caller rather than changing the
    /// snapshot. Await them in `cx.spawn`; they work from GPUI's executor.
    pub fn client(&self) -> Option<Arc<HostClient>> {
        match &self.connection {
            Connection::Ready(c) => Some(c.clone()),
            _ => None,
        }
    }

    /// Send an action. Its effect arrives as a later snapshot; a refusal is
    /// shown in the error banner.
    pub fn act(&mut self, action: WebAction, cx: &mut Context<Self>) {
        let Some(client) = self.client() else {
            self.action_error = Some("Not connected to PinnacleCyPat.".to_string());
            cx.notify();
            return;
        };
        cx.spawn(async move |this, cx| {
            if let Err(why) = client.act(action).await {
                let _ = this.update(cx, |session, cx| {
                    session.action_error = Some(why);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn action_error(&self) -> Option<&str> {
        self.action_error.as_deref()
    }

    pub fn dismiss_action_error(&mut self, cx: &mut Context<Self>) {
        self.action_error = None;
        cx.notify();
    }

    pub fn browsing(&self) -> Option<BrowseFor> {
        self.browsing
    }

    pub fn open_browser(&mut self, purpose: BrowseFor, cx: &mut Context<Self>) {
        self.browsing = Some(purpose);
        cx.notify();
    }

    pub fn close_browser(&mut self, cx: &mut Context<Self>) {
        self.browsing = None;
        cx.notify();
    }

    /// Stop the backend (cancel a run, let its current task finish, wait for
    /// a helper to exit), then quit the app. The window stays up meanwhile so
    /// a run's last task is not cut off with nothing on screen.
    pub fn quit(&mut self, cx: &mut Context<Self>) {
        if self.quitting {
            return;
        }
        self.quitting = true;
        cx.notify();
        let client = self.client();
        cx.spawn(async move |_, cx| {
            if let Some(client) = client {
                let _ = client.quit().await;
            }
            cx.update(|cx| cx.quit());
        })
        .detach();
    }

    pub fn quitting(&self) -> bool {
        self.quitting
    }
}

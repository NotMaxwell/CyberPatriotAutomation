// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The Results tab: the summary, per-task results and the remediation ledger,
//! and the run log. Stub: the next pass builds it against the web page's
//! `resultsTab`.

use gpui_kit::*;

use super::{observe_session, page};
use crate::session::Session;
use crate::status;
use crate::theme::{self, Tone};

pub struct ResultsTab {
    session: Entity<Session>,
    _session_changed: Subscription,
}

impl ResultsTab {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
        }
    }
}

impl Render for ResultsTab {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return page("results-page");
        };
        let summary = status::run_of(&snap, snap.results_kind).and_then(|r| r.summary.as_ref());
        let tiles = summary.map(|s| {
            let failed = s.results.iter().filter(|r| !r.success).count();
            div()
                .flex()
                .gap(px(theme::GAP))
                .child(theme::stat_tile(
                    "tasks",
                    s.results.len().to_string(),
                    Tone::Accent,
                ))
                .child(theme::stat_tile(
                    "failed",
                    failed.to_string(),
                    if failed > 0 {
                        Tone::Danger
                    } else {
                        Tone::Success
                    },
                ))
                .child(theme::stat_tile(
                    "changes recorded",
                    s.fixes.len().to_string(),
                    Tone::Neutral,
                ))
        });
        page("results-page")
            .child(theme::page_title(
                "Results",
                Some(status::kind_title(snap.results_kind).into()),
            ))
            .children(tiles)
            .child(
                theme::card()
                    .child(theme::section_title("Stub"))
                    .child(theme::muted("The Results tab is not built yet.")),
            )
    }
}

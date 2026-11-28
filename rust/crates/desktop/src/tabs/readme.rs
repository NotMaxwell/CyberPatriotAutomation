// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The README tab: what was parsed, the editable roster and lists, the
//! directives, Save / Revert. Stub: the next pass builds it against the web
//! page's `readmeTab`.

use gpui_kit::*;
use pinnacle_frontend::WebAction;

use super::{act, observe_session, page};
use crate::session::{BrowseFor, Session};
use crate::theme::{self, Tone};

pub struct ReadmeTab {
    session: Entity<Session>,
    _session_changed: Subscription,
}

impl ReadmeTab {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
        }
    }
}

impl Render for ReadmeTab {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return page("readme-page");
        };
        let source = snap.readme.as_ref().and_then(|r| r.source.clone());
        let directives = snap.readme.as_ref().map_or(0, |r| r.directives.len());
        let session = self.session.clone();
        let browse = self.session.clone();
        page("readme-page")
            .child(theme::page_title(
                "README",
                Some(
                    source
                        .clone()
                        .unwrap_or_else(|| "No README loaded".to_string())
                        .into(),
                ),
            ))
            .child(
                theme::card()
                    .child(theme::section_title("Stub"))
                    .child(theme::muted(format!(
                        "The README tab is not built yet. {directives} directives parsed."
                    )))
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .child(
                                theme::secondary_button("readme-locations", "README locations")
                                    .on_click(move |_, _, cx| {
                                        act(&session, WebAction::Discover, cx)
                                    }),
                            )
                            .child(
                                theme::secondary_button("readme-browse", "Browse...").on_click(
                                    move |_, _, cx| {
                                        browse.update(cx, |s, cx| {
                                            s.open_browser(BrowseFor::Readme, cx)
                                        })
                                    },
                                ),
                            ),
                    ),
            )
            .children(
                source
                    .is_none()
                    .then(|| theme::callout(Tone::Warning).child("Load a README to see it here.")),
            )
    }
}

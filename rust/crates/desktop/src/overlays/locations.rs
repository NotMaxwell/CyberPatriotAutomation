// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The README locations picker, shown at start-up while the session asks
//! where the README is. Stub: lists what discovery found and offers the ways
//! out; the next pass adds the path field and the web page's detail.

use gpui_kit::base::Disableable as _;
use gpui_kit::*;
use pinnacle_frontend::WebAction;

use crate::session::{BrowseFor, Session};
use crate::tabs::{act, observe_session};
use crate::theme::{self, Tone};

pub struct LocationsPicker {
    session: Entity<Session>,
    _session_changed: Subscription,
}

impl LocationsPicker {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
        }
    }
}

impl Render for LocationsPicker {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let snap = self.session.read(cx).snapshot();
        let discovering = snap.as_ref().is_some_and(|s| s.discovering);
        let candidates = snap
            .as_ref()
            .and_then(|s| s.candidates.clone())
            .unwrap_or_default();
        let empty = candidates.is_empty();

        let list =
            div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .children(candidates.into_iter().enumerate().map(|(i, c)| {
                    let usable = c.resolved.clone();
                    let session = self.session.clone();
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .px(px(12.))
                        .py(px(8.))
                        .border_1()
                        .border_color(theme::c(theme::BORDER))
                        .rounded(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(div().text_sm().child(c.location.clone()))
                                .children(c.note.map(|n| theme::muted(n).text_xs())),
                        )
                        .child(
                            theme::primary_button(("use-candidate", i), "Use")
                                .disabled(usable.is_none())
                                .on_click(move |_, _, cx| {
                                    if let Some(path) = usable.clone() {
                                        act(&session, WebAction::UseReadme { path }, cx);
                                    }
                                }),
                        )
                }));

        let (browse, skip) = (self.session.clone(), self.session.clone());
        theme::dialog(620.)
            .child(theme::page_title(
                "Where is the README?",
                Some("Every place a CyberPatriot README usually is, checked now.".into()),
            ))
            .child(if discovering {
                theme::callout(Tone::Accent).child("Looking for the README...")
            } else if empty {
                theme::callout(Tone::Warning)
                    .child("No README in the usual places. Browse for it, or continue without one.")
            } else {
                list
            })
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        theme::secondary_button("locations-browse", "Browse...").on_click(
                            move |_, _, cx| {
                                browse.update(cx, |s, cx| s.open_browser(BrowseFor::Readme, cx))
                            },
                        ),
                    )
                    .child(
                        theme::secondary_button("locations-skip", "Continue without README")
                            .on_click(move |_, _, cx| {
                                act(&skip, WebAction::ContinueWithoutReadme, cx)
                            }),
                    ),
            )
    }
}

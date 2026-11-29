// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The real-run confirmation. The session refuses `start_real` unless its
//! gate allows it and the confirmation is ticked, so this dialog is the
//! person's chance to read what will change, not the safety check itself;
//! the button is still disabled until both hold so it never invites a click
//! that would be refused. Mirrors `applyModal` in the web page.
//!
//! Motion is deliberate here: the app's scrim brings the panel in on the slow
//! standard curve with no spring, and the danger callout fades in just after
//! it, so the warning is the second thing the eye lands on rather than lost
//! in the panel's own arrival. The danger button does not lift on hover; only
//! its colour deepens, keeping anything playful away from machine changes.

use gpui_kit::base::Disableable as _;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::*;
use pinnacle_frontend::WebAction;

use crate::motion;
use crate::session::Session;
use crate::tabs::run::{apply_enabled, selected_labels};
use crate::tabs::{act, observe_session};
use crate::theme::{self, Tone, c};

pub struct ApplyDialog {
    session: Entity<Session>,
    _session_changed: Subscription,
}

impl ApplyDialog {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
        }
    }
}

impl Render for ApplyDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return theme::dialog(560.);
        };
        let can = apply_enabled(snap.gate.ok, snap.apply_confirmed);
        let confirmed = snap.apply_confirmed;
        let tasks = selected_labels(&snap).join(", ");
        let readme = snap
            .readme
            .as_ref()
            .and_then(|r| r.source.clone())
            .unwrap_or_else(|| "none".to_string());
        let (tick, cancel, start) = (
            self.session.clone(),
            self.session.clone(),
            self.session.clone(),
        );
        theme::dialog(560.)
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(c(theme::DANGER))
                    .child("Run for real?"),
            )
            // A callout is a flex row, so the text needs its own shrinkable
            // box to wrap instead of running off the card.
            .child(motion::fade_in_after(
                theme::callout(Tone::Danger).child(div().flex_1().min_w_0().child(
                    "This changes the machine and most changes cannot be undone: accounts are \
                     deleted, passwords reset, packages purged, services masked, files deleted.",
                )),
                "apply-danger-callout",
                motion::INSTANT,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Tasks that will run"),
                    )
                    .child(div().child(tasks)),
            )
            .child(theme::muted(format!("README in use: {readme}")).text_xs())
            .child(if snap.gate.ok {
                theme::muted("Matches the dry run you just reviewed.").text_xs()
            } else {
                div()
                    .text_xs()
                    .text_color(c(theme::DANGER))
                    .child(snap.gate.reason.clone().unwrap_or_default())
            })
            .child(
                Checkbox::new("apply-confirm")
                    .label(
                        "I have answered the forensics questions and I want to change this machine",
                    )
                    .checked(confirmed)
                    .on_click(move |on: &bool, _, cx| {
                        act(&tick, WebAction::SetApplyConfirmed { on: *on }, cx)
                    }),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.))
                    .child(motion::pressable(
                        "apply-cancel-lift",
                        theme::secondary_button("apply-cancel", "Cancel")
                            .on_click(move |_, _, cx| act(&cancel, WebAction::CloseApply, cx)),
                        true,
                    ))
                    .child(
                        theme::danger_button("apply-start", "Apply changes")
                            .disabled(!can)
                            .on_click(move |_, _, cx| act(&start, WebAction::StartReal, cx)),
                    ),
            )
    }
}

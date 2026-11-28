// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The real-run confirmation. The session refuses `start_real` unless its
//! gate allows it and the confirmation is ticked, so this dialog is the
//! person's chance to read what will change, not the safety check itself.
//! Stub: the next pass adds the summary of the dry run being applied.

use gpui_kit::base::Disableable as _;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::*;
use pinnacle_frontend::WebAction;

use crate::session::Session;
use crate::tabs::{act, observe_session};
use crate::theme::{self, Tone};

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
        let snap = self.session.read(cx).snapshot();
        let confirmed = snap.as_ref().is_some_and(|s| s.apply_confirmed);
        let command = snap
            .as_ref()
            .map(|s| s.command_line.real.clone())
            .unwrap_or_default();
        let (tick, cancel, start) = (
            self.session.clone(),
            self.session.clone(),
            self.session.clone(),
        );
        theme::dialog(560.)
            .child(theme::page_title(
                "Apply changes to this machine?",
                Some("The tasks the dry run previewed will now change the system.".into()),
            ))
            .child(
                theme::callout(Tone::Neutral)
                    .overflow_hidden()
                    .font_family("monospace")
                    .text_xs()
                    .child(div().min_w_0().flex_1().child(command)),
            )
            .child(
                Checkbox::new("apply-confirm")
                    .label("I have read the dry run and want to apply it")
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
                    .child(
                        theme::secondary_button("apply-cancel", "Cancel")
                            .on_click(move |_, _, cx| act(&cancel, WebAction::CloseApply, cx)),
                    )
                    .child(
                        theme::danger_button("apply-start", "Apply changes")
                            .disabled(!confirmed)
                            .on_click(move |_, _, cx| act(&start, WebAction::StartReal, cx)),
                    ),
            )
    }
}

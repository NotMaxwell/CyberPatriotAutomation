// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The Run tab: the task list, dry run / apply, live rows and output. Stub:
//! the next pass builds it against the web page's `runTab`.

use gpui_kit::base::Disableable as _;
use gpui_kit::*;
use pinnacle_frontend::WebAction;

use super::{act, observe_session, page};
use crate::session::Session;
use crate::status;
use crate::theme::{self, Tone};

pub struct RunTab {
    session: Entity<Session>,
    _session_changed: Subscription,
}

impl RunTab {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
        }
    }
}

impl Render for RunTab {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return page("run-page");
        };
        let selected = snap.tasks.iter().filter(|t| t.selected).count();
        let idle = snap.active.is_none();
        let (preview, apply, cancel) = (
            self.session.clone(),
            self.session.clone(),
            self.session.clone(),
        );
        page("run-page")
            .child(theme::page_title(
                "Run",
                Some(format!("{selected} of {} tasks selected", snap.tasks.len()).into()),
            ))
            .child(
                div()
                    .flex()
                    .gap(px(8.))
                    .child(
                        theme::primary_button("run-preview", "Start dry run")
                            .disabled(!idle || selected == 0)
                            .on_click(move |_, _, cx| act(&preview, WebAction::StartPreview, cx)),
                    )
                    .child(
                        theme::danger_button("run-apply", "Apply changes...")
                            .disabled(!idle || !snap.gate.ok)
                            .on_click(move |_, _, cx| act(&apply, WebAction::OpenApply, cx)),
                    )
                    .children((!idle).then(|| {
                        theme::secondary_button("run-cancel", "Cancel")
                            .on_click(move |_, _, cx| act(&cancel, WebAction::Cancel, cx))
                    })),
            )
            .children(
                snap.gate
                    .reason
                    .clone()
                    .map(|r| theme::callout(Tone::Neutral).child(r)),
            )
            .child(
                theme::card()
                    .child(theme::section_title("Stub"))
                    .child(theme::muted(match status::active_run(&snap) {
                        Some(run) => {
                            format!("{} of {} tasks done.", run.progress.0, run.progress.1)
                        }
                        None => "The Run tab is not built yet.".to_string(),
                    })),
            )
    }
}

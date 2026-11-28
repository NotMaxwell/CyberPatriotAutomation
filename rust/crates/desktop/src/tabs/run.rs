// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The Run tab. With no run active it is the setup page (workflow, task list,
//! start buttons, equivalent command); while a run is active it is the monitor
//! (progress, task rows, live output). Mirrors `runTab` in
//! crates/cli/src/web/index.html, which renders the same snapshot.
//!
//! Everything the tab decides is a pure function of the snapshot at the top of
//! this file, so the rules (what is enabled, which step is current, how a
//! status reads) are tested without a window.

use std::time::Duration;

use gpui_kit::base::Disableable as _;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use pinnacle_frontend::api::{RowView, RunView, TaskView};
use pinnacle_frontend::{KindName, Snapshot, TabName, WebAction};

use super::{act, observe_session, page};
use crate::session::Session;
use crate::status;
use crate::theme::{self, Tone, c};

/// How long "Copied" stays on a copy button.
const COPIED_FOR: Duration = Duration::from_millis(1500);

/// Within this many pixels of the end, the live output counts as "at the
/// bottom" and keeps following new lines; scrolling further up pins it.
const STICK_SLACK: f32 = 20.;

const STEPS: [&str; 4] = ["Select tasks", "Dry run", "Real run", "Results"];

// ---- pure rules ----------------------------------------------------------

/// The workflow step to highlight, 1-based. The web page's rule: a finished
/// real run is step 4, a dry run that ran to the end (not cancelled) puts the
/// person at step 3, and otherwise they are still choosing. A running dry run
/// swaps the page for the monitor, so step 2 is never the resting state.
pub fn step_number(s: &Snapshot) -> usize {
    if s.real.as_ref().is_some_and(|r| r.finished) {
        4
    } else if s
        .preview
        .as_ref()
        .is_some_and(|r| r.finished && r.summary.as_ref().is_some_and(|sum| !sum.cancelled))
    {
        3
    } else {
        1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Done,
    Current,
    Todo,
}

/// State of step `n` (1-based) when `current` is the one highlighted.
pub fn step_state(n: usize, current: usize) -> StepState {
    match n.cmp(&current) {
        std::cmp::Ordering::Less => StepState::Done,
        std::cmp::Ordering::Equal => StepState::Current,
        std::cmp::Ordering::Greater => StepState::Todo,
    }
}

/// A task row's status as a pill: the same words and tones as the web page.
pub fn status_pill(status: &str) -> (String, Tone) {
    match status {
        "waiting" => ("Waiting".into(), Tone::Neutral),
        "reading" => ("Reading".into(), Tone::Accent),
        "executing" => ("Applying".into(), Tone::Accent),
        "verifying" => ("Verifying".into(), Tone::Accent),
        "done" => ("Done".into(), Tone::Success),
        "failed" => ("Failed".into(), Tone::Danger),
        other => (other.to_string(), Tone::Neutral),
    }
}

/// Fraction of the bar to fill; an empty plan is an empty bar, not NaN.
pub fn progress_fraction(done: usize, total: usize) -> f32 {
    if total == 0 {
        0.
    } else {
        (done as f32 / total as f32).clamp(0., 1.)
    }
}

/// Why a dry run cannot start, if it cannot.
pub fn start_blocked(selected: usize) -> Option<&'static str> {
    (selected == 0).then_some("Select at least one task.")
}

/// The real run needs the gate; a person still confirms on the next screen.
pub fn open_apply_enabled(gate_ok: bool) -> bool {
    gate_ok
}

/// The dialog's second lock: the gate AND the person's tick.
pub fn apply_enabled(gate_ok: bool, confirmed: bool) -> bool {
    gate_ok && confirmed
}

/// What a finished dry run would do, from its recorded outcomes. A dry run
/// attempts nothing, so everything it would change is recorded as skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreviewCounts {
    pub would_change: usize,
    pub already_ok: usize,
    /// Failed and unverified findings both need a person's eyes.
    pub failed: usize,
}

pub fn preview_counts(run: &RunView) -> Option<PreviewCounts> {
    let summary = run.summary.as_ref().filter(|s| !s.cancelled)?;
    let mut n = PreviewCounts::default();
    for fix in &summary.fixes {
        match &*fix.outcome {
            "already_ok" => n.already_ok += 1,
            "failed" | "unverified" => n.failed += 1,
            "fixed" => {}
            _ => n.would_change += 1,
        }
    }
    Some(n)
}

/// Rows split into the sequential tasks and the audits that run alongside
/// them, in the order the engine reported them.
pub fn split_rows(run: &RunView) -> (Vec<&RowView>, Vec<&RowView>) {
    run.rows.iter().partition(|r| !r.concurrent)
}

/// The tasks a real run would execute, in table order.
pub fn selected_labels(s: &Snapshot) -> Vec<&str> {
    s.tasks
        .iter()
        .filter(|t| t.selected)
        .map(|t| &*t.label)
        .collect()
}

// ---- the tab -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Copied {
    Preview,
    Real,
}

pub struct RunTab {
    session: Entity<Session>,
    _session_changed: Subscription,
    output_scroll: ScrollHandle,
    /// Whether the live output follows new lines. Starts true each run.
    output_follows: bool,
    was_monitoring: bool,
    copied: Option<Copied>,
}

impl RunTab {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
            output_scroll: ScrollHandle::new(),
            output_follows: true,
            was_monitoring: false,
            copied: None,
        }
    }

    fn copy(&mut self, which: Copied, text: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.copied = Some(which);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED_FOR).await;
            let _ = this.update(cx, |this, cx| {
                this.copied = None;
                cx.notify();
            });
        })
        .detach();
    }

    // -- setup --

    fn workflow_card(&self, snap: &Snapshot) -> Div {
        let current = step_number(snap);
        let mut row = div().flex().flex_wrap().items_center().gap(px(10.));
        for (i, title) in STEPS.iter().enumerate() {
            let n = i + 1;
            let state = step_state(n, current);
            let (dot_bg, dot_fg) = match state {
                StepState::Done => (c(theme::SUCCESS), c(theme::SURFACE)),
                StepState::Current => (c(theme::ACCENT), c(theme::SURFACE)),
                StepState::Todo => (c(theme::NEUTRAL_SOFT), c(theme::MUTED)),
            };
            row = row.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .text_color(c(if state == StepState::Todo {
                        theme::MUTED
                    } else {
                        theme::TEXT
                    }))
                    .when(state == StepState::Current, |d| {
                        d.font_weight(FontWeight::SEMIBOLD)
                    })
                    .child(
                        div()
                            .size(px(24.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded_full()
                            .bg(dot_bg)
                            .text_color(dot_fg)
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if state == StepState::Done {
                                "\u{2713}".to_string()
                            } else {
                                n.to_string()
                            }),
                    )
                    .child(*title),
            );
            if n < STEPS.len() {
                row = row.child(div().w(px(28.)).h(px(1.)).bg(c(theme::BORDER)));
            }
        }
        theme::card()
            .child(theme::section_title("Workflow"))
            .child(row)
    }

    fn task_item(&self, t: &TaskView) -> Div {
        let session = self.session.clone();
        let index = t.index;
        let reason = (!t.enabled).then(|| t.disabled_reason.clone()).flatten();
        let detail = reason.unwrap_or_else(|| t.detail.clone());
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .p(px(10.))
            .rounded(px(8.))
            .border_1()
            .border_color(c(theme::BORDER))
            .when(!t.enabled, |d| d.bg(c(theme::NEUTRAL_SOFT)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Checkbox::new(("task", index))
                            .label(t.label.to_string())
                            .checked(t.selected)
                            .disabled(!t.enabled)
                            .on_click(move |on: &bool, _, cx| {
                                act(&session, WebAction::SetSelected { index, on: *on }, cx)
                            }),
                    )
                    .children(
                        t.concurrent
                            .then(|| theme::pill("runs alongside", Tone::Neutral)),
                    ),
            )
            .child(
                div()
                    .pl(px(26.))
                    .text_xs()
                    .text_color(c(if t.enabled {
                        theme::MUTED
                    } else {
                        theme::WARNING
                    }))
                    .child(detail.to_string()),
            )
    }

    fn tasks_card(&self, snap: &Snapshot) -> Div {
        let selected = snap.tasks.iter().filter(|t| t.selected).count();
        let (all, none) = (self.session.clone(), self.session.clone());
        theme::card()
            .child(theme::section_title("Tasks"))
            .child(theme::muted(
                "Tasks that need the README are available once one is loaded.",
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        theme::secondary_button("run-select-all", "Select all").on_click(
                            move |_, _, cx| act(&all, WebAction::SelectAll { on: true }, cx),
                        ),
                    )
                    .child(
                        theme::secondary_button("run-select-none", "Select none").on_click(
                            move |_, _, cx| act(&none, WebAction::SelectAll { on: false }, cx),
                        ),
                    )
                    .child(theme::muted(format!(
                        "{selected} of {} selected",
                        snap.tasks.len()
                    ))),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap(px(8.))
                    .children(snap.tasks.iter().map(|t| self.task_item(t))),
            )
    }

    fn command_row(
        &self,
        id: &'static str,
        title: &str,
        command: &str,
        which: Copied,
        cx: &mut Context<Self>,
    ) -> Div {
        let text = command.to_string();
        let label = if self.copied == Some(which) {
            "Copied"
        } else {
            "Copy"
        };
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(theme::muted(title.to_string()).text_xs())
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(10.))
                            .py(px(6.))
                            .bg(c(theme::NEUTRAL_SOFT))
                            .rounded(px(8.))
                            .font_family("monospace")
                            .text_xs()
                            .child(command.to_string()),
                    )
                    .child(theme::secondary_button(id, label).on_click(
                        cx.listener(move |this, _, _, cx| this.copy(which, text.clone(), cx)),
                    )),
            )
    }

    fn go_card(&self, snap: &Snapshot, cx: &mut Context<Self>) -> Div {
        let selected = snap.tasks.iter().filter(|t| t.selected).count();
        let blocked = start_blocked(selected);
        let (preview, apply, results) = (
            self.session.clone(),
            self.session.clone(),
            self.session.clone(),
        );
        let counts = snap.preview.as_ref().and_then(preview_counts);
        let tiles = counts.map(|n| {
            div()
                .flex()
                .items_center()
                .gap(px(theme::GAP))
                .child(theme::stat_tile(
                    "would change",
                    n.would_change.to_string(),
                    Tone::Accent,
                ))
                .child(theme::stat_tile(
                    "already OK",
                    n.already_ok.to_string(),
                    Tone::Success,
                ))
                .child(theme::stat_tile(
                    "failed findings",
                    n.failed.to_string(),
                    if n.failed > 0 {
                        Tone::Danger
                    } else {
                        Tone::Neutral
                    },
                ))
                .child(
                    theme::secondary_button("run-view-results", "View dry-run results").on_click(
                        move |_, _, cx| {
                            act(
                                &results,
                                WebAction::SetResultsKind {
                                    kind: KindName::Preview,
                                },
                                cx,
                            );
                            act(
                                &results,
                                WebAction::SetTab {
                                    tab: TabName::Results,
                                },
                                cx,
                            );
                        },
                    ),
                )
        });
        let gate_note: String = if snap.gate.ok {
            "Changes this machine. You confirm on the next screen.".into()
        } else {
            snap.gate.reason.clone().unwrap_or_default()
        };
        theme::card()
            .child(theme::section_title("Run"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        theme::primary_button("run-preview", "Start dry run")
                            .disabled(blocked.is_some())
                            .on_click(move |_, _, cx| act(&preview, WebAction::StartPreview, cx)),
                    )
                    .child(theme::muted(blocked.unwrap_or(
                        "Changes nothing. Shows exactly what a real run would do.",
                    ))),
            )
            .children(tiles)
            .child(div().h(px(1.)).bg(c(theme::BORDER)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        theme::danger_button("run-apply", "Run for real...")
                            .disabled(!open_apply_enabled(snap.gate.ok))
                            .on_click(move |_, _, cx| act(&apply, WebAction::OpenApply, cx)),
                    )
                    .child(div().flex_1().min_w_0().child(theme::muted(gate_note))),
            )
            .child(self.command_row(
                "run-copy-preview",
                "Equivalent command",
                &snap.command_line.preview,
                Copied::Preview,
                cx,
            ))
            .children(
                (snap.gate.ok && !snap.command_line.real.is_empty()).then(|| {
                    self.command_row(
                        "run-copy-real",
                        "Real run command",
                        &snap.command_line.real,
                        Copied::Real,
                        cx,
                    )
                }),
            )
    }

    // -- monitor --

    fn monitor_card(&self, kind: KindName, run: &RunView) -> Div {
        let tone = if kind == KindName::Real {
            Tone::Danger
        } else {
            Tone::Accent
        };
        let (done, total) = run.progress;
        let cancel = self.session.clone();
        theme::card()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(tone.fg())
                            .child(status::kind_title(kind)),
                    )
                    .child(theme::pill(
                        theme::duration(run.elapsed_secs),
                        Tone::Neutral,
                    ))
                    .child(div().flex_1())
                    .child(
                        theme::secondary_button("run-cancel", "Cancel")
                            .disabled(run.cancel_requested)
                            .on_click(move |_, _, cx| act(&cancel, WebAction::Cancel, cx)),
                    ),
            )
            .child(
                div()
                    .relative()
                    .h(px(24.))
                    .rounded_full()
                    .bg(c(theme::NEUTRAL_SOFT))
                    .overflow_hidden()
                    .child(
                        div()
                            .h_full()
                            .w(relative(progress_fraction(done, total)))
                            .rounded_full()
                            .bg(tone.fg().opacity(0.3)),
                    )
                    .child(
                        div()
                            .absolute()
                            .inset_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            // The label sits across the fill edge, so the fill
                            // is a tint that keeps dark text readable on both.
                            .text_color(c(theme::TEXT))
                            .child(format!("{done} of {total} tasks")),
                    ),
            )
            .children(run.cancel_requested.then(|| {
                div()
                    .text_color(c(theme::WARNING))
                    .child("Stopping after the current task - nothing is interrupted mid-change")
            }))
    }

    fn row_el(r: &RowView) -> Div {
        let (text, tone) = status_pill(&r.status);
        div()
            .flex()
            .items_start()
            .gap(px(10.))
            .py(px(4.))
            .child(
                div()
                    .w(px(84.))
                    .flex_none()
                    .flex()
                    .child(theme::pill(text, tone)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(r.name.clone()),
                            )
                            .children(r.secs.map(|s| theme::muted(theme::duration(s)))),
                    )
                    .children(
                        r.message
                            .clone()
                            .filter(|m| !m.is_empty())
                            .map(|m| theme::muted(m).text_xs()),
                    ),
            )
    }

    fn rows_card(run: &RunView) -> Div {
        let (main, side) = split_rows(run);
        theme::card()
            .child(theme::section_title("Tasks"))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .children(main.into_iter().map(Self::row_el)),
            )
            .children((!side.is_empty()).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .mt(px(6.))
                            .mb(px(2.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Independent audits (run alongside)"),
                    )
                    .children(side.into_iter().map(Self::row_el))
            }))
    }

    fn output_card(&mut self, run: &RunView) -> Div {
        // Decided from where the person was before the new lines are laid
        // out: at the bottom they stay there, scrolled up they are left
        // alone. Before the first layout the handle reports no scroll range,
        // which leaves the default of following.
        let max = self.output_scroll.max_offset().y;
        if max > px(0.) {
            let at = self.output_scroll.offset().y;
            self.output_follows = at <= -(max - px(STICK_SLACK));
        }
        if self.output_follows {
            self.output_scroll.scroll_to_bottom();
        }
        theme::card()
            .child(theme::section_title("Live output"))
            .child(
                div()
                    .id("run-output")
                    .h(px(420.))
                    .overflow_y_scroll()
                    .track_scroll(&self.output_scroll)
                    .p(px(10.))
                    .bg(c(theme::NEUTRAL_SOFT))
                    .rounded(px(8.))
                    .font_family("monospace")
                    .text_xs()
                    .children(run.output.iter().map(|l| {
                        div()
                            .min_h(px(14.))
                            .when(l.section, |d| {
                                d.mt(px(6.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(c(theme::ACCENT))
                            })
                            .child(l.text.clone())
                    })),
            )
    }
}

impl Render for RunTab {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return page("run-page");
        };
        if let (Some(kind), Some(run)) = (snap.active, status::active_run(&snap)) {
            if !self.was_monitoring {
                self.was_monitoring = true;
                self.output_follows = true;
            }
            return page("run-page")
                .child(self.monitor_card(kind, run))
                // Side by side so the live output is on screen without
                // scrolling past the task list; wraps below it when narrow.
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_start()
                        .gap(px(theme::GAP))
                        .child(Self::rows_card(run).flex_1().min_w(px(380.)))
                        .child(self.output_card(run).flex_1().min_w(px(380.))),
                );
        }
        self.was_monitoring = false;
        page("run-page")
            .child(theme::page_title(
                "Run",
                Some(
                    "Choose what to check, preview it, then apply it. Nothing changes until a real run."
                        .into(),
                ),
            ))
            .child(self.workflow_card(&snap))
            .child(self.tasks_card(&snap))
            .child(self.go_card(&snap, cx))
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::{
        PreviewCounts, StepState, apply_enabled, open_apply_enabled, preview_counts,
        progress_fraction, split_rows, start_blocked, status_pill, step_number, step_state,
    };
    use crate::status::tests::{fresh, run};
    use crate::theme::Tone;
    use pinnacle_frontend::KindName;

    #[test]
    fn a_fresh_session_is_at_the_first_step() {
        assert_eq!(step_number(&fresh()), 1);
    }

    #[test]
    fn a_completed_dry_run_moves_to_the_real_run_step() {
        let mut s = fresh();
        s.preview = Some(run(KindName::Preview, true, 0));
        assert_eq!(step_number(&s), 3);
    }

    #[test]
    fn a_cancelled_dry_run_does_not_unlock_the_real_run_step() {
        let mut s = fresh();
        let mut r = run(KindName::Preview, true, 0);
        r.summary.as_mut().unwrap().cancelled = true;
        s.preview = Some(r);
        assert_eq!(step_number(&s), 1);
    }

    #[test]
    fn a_finished_real_run_is_the_results_step() {
        let mut s = fresh();
        s.preview = Some(run(KindName::Preview, true, 0));
        s.real = Some(run(KindName::Real, true, 0));
        assert_eq!(step_number(&s), 4);
    }

    #[test]
    fn steps_before_the_current_are_done_and_after_are_todo() {
        assert_eq!(step_state(1, 3), StepState::Done);
        assert_eq!(step_state(3, 3), StepState::Current);
        assert_eq!(step_state(4, 3), StepState::Todo);
    }

    #[test]
    fn status_pills_use_the_web_pages_words_and_tones() {
        assert_eq!(status_pill("executing"), ("Applying".into(), Tone::Accent));
        assert_eq!(status_pill("waiting"), ("Waiting".into(), Tone::Neutral));
        assert_eq!(status_pill("done"), ("Done".into(), Tone::Success));
        assert_eq!(status_pill("failed"), ("Failed".into(), Tone::Danger));
        assert_eq!(status_pill("odd"), ("odd".into(), Tone::Neutral));
    }

    #[test]
    fn progress_is_a_fraction_and_an_empty_plan_is_empty() {
        assert_eq!(progress_fraction(0, 0), 0.);
        assert_eq!(progress_fraction(2, 4), 0.5);
        assert_eq!(progress_fraction(9, 4), 1.);
    }

    #[test]
    fn a_dry_run_needs_at_least_one_task() {
        assert!(start_blocked(0).is_some());
        assert!(start_blocked(1).is_none());
    }

    #[test]
    fn applying_needs_the_gate_and_the_confirmation() {
        assert!(!apply_enabled(false, true));
        assert!(!apply_enabled(true, false));
        assert!(apply_enabled(true, true));
        assert!(!open_apply_enabled(false));
    }

    #[test]
    fn preview_counts_treat_skipped_as_would_change_and_unverified_as_failed() {
        let mut r = run(KindName::Preview, true, 0);
        let fix = |outcome: &'static str| pinnacle_frontend::api::FixView {
            task: "t".into(),
            target: "x".into(),
            intent: String::new(),
            before: None,
            action: String::new(),
            outcome: outcome.into(),
            evidence: String::new(),
        };
        r.summary.as_mut().unwrap().fixes =
            ["skipped", "skipped", "already_ok", "unverified", "failed"]
                .map(fix)
                .to_vec();
        assert_eq!(
            preview_counts(&r),
            Some(PreviewCounts {
                would_change: 2,
                already_ok: 1,
                failed: 2
            })
        );
        r.summary.as_mut().unwrap().cancelled = true;
        assert_eq!(preview_counts(&r), None);
    }

    #[test]
    fn concurrent_audits_are_split_from_the_main_rows() {
        let mut r = run(KindName::Preview, false, 0);
        r.rows[1].concurrent = true;
        let (main, side) = split_rows(&r);
        assert_eq!((main.len(), side.len()), (1, 1));
        assert_eq!(side[0].name, "Firewall");
    }
}

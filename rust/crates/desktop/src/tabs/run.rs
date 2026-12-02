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

use std::ops::Range;
use std::time::{Duration, Instant};

use gpui_kit::base::Disableable as _;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use pinnacle_frontend::api::{RowView, RunView, TaskView};
use pinnacle_frontend::{KindName, Snapshot, TabName, WebAction};

use super::{act, observe_session, page};
use crate::motion::{self, Changes, Feedback};
use crate::session::Session;
use crate::status;
use crate::theme::{self, Tone, c};

/// Only the newest this many live-output lines fade in. Showing the monitor
/// again replays every animated line's entrance, and 400 lines fading at once
/// is noise, not news.
const FADE_LINES: usize = 40;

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
/// them, in the order the engine reported them, as indices into `run.rows`
/// (a row's index keys its animations).
pub fn split_rows(run: &RunView) -> (Vec<usize>, Vec<usize>) {
    (0..run.rows.len()).partition(|&i| !run.rows[i].concurrent)
}

/// The steps (1-based) that became done when the highlighted step moved from
/// `from` to `to`: the ones the stepper reveals one after another. Moving
/// back (a new README resets the workflow) reveals nothing.
pub fn newly_done(from: usize, to: usize) -> Range<usize> {
    if to > from { from..to } else { 0..0 }
}

/// The running row whose pill breathes: the first sequential task under way.
/// At most one per view (each loop redraws the window), and the audits that
/// run alongside never take it from the main task.
pub fn pulsing_row(run: &RunView) -> Option<usize> {
    run.rows
        .iter()
        .position(|r| !r.concurrent && matches!(&*r.status, "reading" | "executing" | "verifying"))
}

/// The tone a row flashes when its status becomes `status`, if it flashes:
/// only finishing does.
pub fn flash_tone(status: &str) -> Option<Tone> {
    match status {
        "done" => Some(Tone::Success),
        "failed" => Some(Tone::Danger),
        _ => None,
    }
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

/// The stepper moving on: drawn as each newly done step turning green and its
/// connector filling, one after another.
#[derive(Clone, Copy)]
struct StepReveal {
    from: usize,
    to: usize,
    at: Instant,
}

impl StepReveal {
    /// Step `k` of the reveal (0-based) starts this long after it.
    fn delay(k: usize) -> Duration {
        motion::BASE * k as u32
    }

    /// Whether it is still playing. Past this it is drawn as the end state,
    /// so switching back to the tab later does not replay it.
    fn playing(&self) -> bool {
        let steps = newly_done(self.from, self.to).len();
        self.at.elapsed() < Self::delay(steps) + motion::BASE
    }
}

pub struct RunTab {
    session: Entity<Session>,
    _session_changed: Subscription,
    output_scroll: ScrollHandle,
    /// Whether the live output follows new lines. Starts true each run.
    output_follows: bool,
    was_monitoring: bool,
    copied_preview: Feedback,
    copied_real: Feedback,
    /// Each row's status, keyed by (runs alongside, name), so a row flashes
    /// when it finishes and not when it is first shown.
    row_changes: Changes<(bool, String), String>,
    /// The step the setup page last drew, 0 before it ever has.
    step_seen: usize,
    step_reveal: Option<StepReveal>,
}

impl RunTab {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
            output_scroll: ScrollHandle::new(),
            output_follows: true,
            was_monitoring: false,
            copied_preview: Feedback::default(),
            copied_real: Feedback::default(),
            row_changes: Changes::default(),
            step_seen: 0,
            step_reveal: None,
        }
    }

    fn copy(&mut self, which: Copied, text: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        match which {
            Copied::Preview => self.copied_preview.trigger(cx),
            Copied::Real => self.copied_real.trigger(cx),
        }
        cx.notify();
    }

    // -- setup --

    /// The step change to reveal, if one is playing. The step moves while a
    /// run has the monitor on screen (or another tab is open), so the change
    /// is noticed on the first render of the setup page after it.
    fn step_motion(&mut self, current: usize) -> Option<StepReveal> {
        if self.step_seen != 0 && self.step_seen != current {
            self.step_reveal = Some(StepReveal {
                from: self.step_seen,
                to: current,
                at: Instant::now(),
            });
        }
        self.step_seen = current;
        self.step_reveal.filter(StepReveal::playing)
    }

    fn workflow_card(&mut self, snap: &Snapshot) -> Div {
        let current = step_number(snap);
        let reveal = self.step_motion(current);
        let revealing = reveal.map_or(0..0, |r| newly_done(r.from, r.to));
        let key = reveal.map(|r| (r.from, r.to));
        let mut row = div().flex().flex_wrap().items_center().gap(px(10.));
        for (i, title) in STEPS.iter().enumerate() {
            let n = i + 1;
            let state = step_state(n, current);
            // A step turning done is drawn in its old colour with the green
            // fading in over it.
            let reveal_k = revealing.contains(&n).then(|| n - revealing.start);
            let shown_as = match (reveal_k, reveal) {
                (Some(_), Some(r)) => step_state(n, r.from),
                _ => state,
            };
            let (dot_bg, dot_fg) = match (shown_as, state) {
                (StepState::Done, _) => (c(theme::SUCCESS), c(theme::SURFACE)),
                (StepState::Current, _) => (c(theme::ACCENT), c(theme::SURFACE)),
                (StepState::Todo, StepState::Done) => (c(theme::NEUTRAL_SOFT), c(theme::SURFACE)),
                (StepState::Todo, _) => (c(theme::NEUTRAL_SOFT), c(theme::MUTED)),
            };
            let green = div()
                .absolute()
                .inset_0()
                .rounded_full()
                .bg(c(theme::SUCCESS));
            let green = match (reveal_k, key) {
                (Some(k), Some(key)) => green
                    .with_animation(
                        motion::keyed("step-dot", (n, key)),
                        motion::delayed(StepReveal::delay(k), motion::BASE, motion::ease_out),
                        |el, v| el.opacity(v),
                    )
                    .into_any_element(),
                _ => green.opacity(0.).into_any_element(),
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
                            .relative()
                            .size(px(24.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded_full()
                            .bg(dot_bg)
                            .text_color(dot_fg)
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .when(reveal_k.is_some(), |d| d.child(green))
                            .child(div().relative().child(if state == StepState::Done {
                                "\u{2713}".to_string()
                            } else {
                                n.to_string()
                            })),
                    )
                    .child(*title),
            );
            if n < STEPS.len() {
                // The connector after a done step is green; one turning done
                // fills left to right just after its dot.
                let filled = state == StepState::Done;
                let fill = div().h_full().rounded_full().bg(c(theme::SUCCESS));
                let fill = match (reveal_k, key) {
                    (Some(k), Some(key)) => fill
                        .with_animation(
                            motion::keyed("step-link", (n, key)),
                            motion::delayed(
                                StepReveal::delay(k) + motion::INSTANT,
                                motion::BASE,
                                motion::ease_out,
                            ),
                            |el, v| el.w(relative(v)),
                        )
                        .into_any_element(),
                    _ => fill
                        .w(relative(if filled { 1. } else { 0. }))
                        .into_any_element(),
                };
                row = row.child(
                    div()
                        .w(px(28.))
                        .h(px(2.))
                        .rounded_full()
                        .bg(c(theme::BORDER))
                        .overflow_hidden()
                        .child(fill),
                );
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
                    .child(motion::pressable(
                        "run-select-all-lift",
                        theme::secondary_button("run-select-all", "Select all").on_click(
                            move |_, _, cx| act(&all, WebAction::SelectAll { on: true }, cx),
                        ),
                        true,
                    ))
                    .child(motion::pressable(
                        "run-select-none-lift",
                        theme::secondary_button("run-select-none", "Select none").on_click(
                            move |_, _, cx| act(&none, WebAction::SelectAll { on: false }, cx),
                        ),
                        true,
                    ))
                    .child(theme::tabular(theme::muted(format!(
                        "{selected} of {} selected",
                        snap.tasks.len()
                    )))),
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
        let label = match which {
            Copied::Preview => self.copied_preview.label("Copy", "Copied"),
            Copied::Real => self.copied_real.label("Copy", "Copied"),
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
                    .child(motion::pressable(
                        motion::keyed("run-copy-lift", id),
                        theme::secondary_button(id, label).on_click(
                            cx.listener(move |this, _, _, cx| this.copy(which, text.clone(), cx)),
                        ),
                        true,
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
                    motion::count_up("run-would-change", n.would_change as f64, 0),
                    Tone::Accent,
                ))
                .child(theme::stat_tile(
                    "already OK",
                    motion::count_up("run-already-ok", n.already_ok as f64, 0),
                    Tone::Success,
                ))
                .child(theme::stat_tile(
                    "failed findings",
                    motion::count_up("run-failed", n.failed as f64, 0),
                    if n.failed > 0 {
                        Tone::Danger
                    } else {
                        Tone::Neutral
                    },
                ))
                .child(motion::pressable(
                    "run-view-results-lift",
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
                    true,
                ))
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
                    .child(motion::pressable(
                        "run-preview-lift",
                        theme::primary_button("run-preview", "Start dry run")
                            .disabled(blocked.is_some())
                            .on_click(move |_, _, cx| act(&preview, WebAction::StartPreview, cx)),
                        blocked.is_none(),
                    ))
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
                    .child(theme::tabular(theme::pill(
                        theme::duration(run.elapsed_secs),
                        Tone::Neutral,
                    )))
                    .child(div().flex_1())
                    .child(motion::pressable(
                        "run-cancel-lift",
                        theme::secondary_button("run-cancel", "Cancel")
                            .disabled(run.cancel_requested)
                            .on_click(move |_, _, cx| act(&cancel, WebAction::Cancel, cx)),
                        !run.cancel_requested,
                    )),
            )
            .child(
                div()
                    .relative()
                    .h(px(24.))
                    .rounded_full()
                    .bg(c(theme::NEUTRAL_SOFT))
                    .overflow_hidden()
                    .child(motion::ease_width(
                        div().h_full().rounded_full().bg(tone.fg().opacity(0.3)),
                        "run-progress",
                        progress_fraction(done, total),
                    ))
                    .child(
                        theme::tabular(div())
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

    /// One task row. `index` is its place in `run.rows`; `pulsing` says its
    /// pill is the one that breathes.
    fn row_el(&mut self, index: usize, r: &RowView, pulsing: bool) -> AnyElement {
        let (text, tone) = status_pill(&r.status);
        let generation = self
            .row_changes
            .observe((r.concurrent, r.name.clone()), &r.status.to_string());
        let failed = &*r.status == "failed";
        let pill = theme::pill(text.clone(), tone);
        let pill = if pulsing {
            motion::pulse(pill, ("run-row-pulse", index)).into_any_element()
        } else {
            pill.into_any_element()
        };
        let row = div()
            .flex()
            .items_start()
            .gap(px(10.))
            .px(px(6.))
            .py(px(4.))
            .rounded(px(6.))
            // After its flash a failed row keeps a danger tint, so failures
            // stay findable in a long list.
            .when(failed, |d| d.bg(Tone::Danger.bg()))
            .child(div().w(px(84.)).flex_none().flex().child(pill))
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
                            .children(
                                r.secs
                                    .map(|s| theme::tabular(theme::muted(theme::duration(s)))),
                            ),
                    )
                    .children(
                        r.message
                            .clone()
                            .filter(|m| !m.is_empty())
                            .map(|m| theme::muted(m).text_xs()),
                    ),
            );
        match flash_tone(&r.status) {
            Some(tone) => {
                motion::flash(row, ("run-row", index), generation, tone).into_any_element()
            }
            None => row.into_any_element(),
        }
    }

    fn rows_card(&mut self, run: &RunView) -> Div {
        let pulsing = pulsing_row(run);
        let (main, side) = split_rows(run);
        let mut el = |i: usize| self.row_el(i, &run.rows[i], pulsing == Some(i));
        let main: Vec<_> = main.into_iter().map(&mut el).collect();
        let side: Vec<_> = side.into_iter().map(&mut el).collect();
        theme::card()
            .child(theme::section_title("Tasks"))
            .child(div().flex().flex_col().children(main))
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
                    .children(side)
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
                    .children(run.output.iter().enumerate().map(|(i, l)| {
                        let line = div()
                            .min_h(px(14.))
                            .when(l.section, |d| {
                                d.mt(px(6.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(c(theme::ACCENT))
                            })
                            .child(l.text.clone());
                        // Ids by the run's line number, not the position in
                        // the tail, which shifts once the run passes the tail's
                        // length: a line already shown keeps its id and does
                        // not fade again.
                        if i + FADE_LINES >= run.output.len() {
                            motion::fade_in(line, ("run-line", run.output_start + i))
                                .into_any_element()
                        } else {
                            line.into_any_element()
                        }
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
                // A new run: its rows start unseen, so none flashes on show.
                self.row_changes.clear();
            }
            let rows = self.rows_card(run).flex_1().min_w(px(380.));
            let output = self.output_card(run).flex_1().min_w(px(380.));
            return page("run-page")
                .child(motion::enter(
                    self.monitor_card(kind, run),
                    "run-monitor",
                    0,
                ))
                // Side by side so the live output is on screen without
                // scrolling past the task list; wraps below it when narrow.
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_start()
                        .gap(px(theme::GAP))
                        .child(motion::enter(rows, "run-rows", 1))
                        .child(motion::enter(output, "run-output-card", 2)),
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
            .child(motion::enter(self.workflow_card(&snap), "run-workflow", 0))
            .child(motion::enter(self.tasks_card(&snap), "run-tasks", 1))
            .child(motion::enter(self.go_card(&snap, cx), "run-go", 2))
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::{
        PreviewCounts, StepState, apply_enabled, flash_tone, newly_done, open_apply_enabled,
        preview_counts, progress_fraction, pulsing_row, split_rows, start_blocked, status_pill,
        step_number, step_state,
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
        assert_eq!(r.rows[side[0]].name, "Firewall");
    }

    #[test]
    fn the_stepper_reveals_only_steps_that_became_done() {
        assert_eq!(newly_done(1, 3), 1..3, "a finished dry run: steps 1 and 2");
        assert_eq!(newly_done(3, 4), 3..4, "a finished real run: step 3");
        assert!(newly_done(3, 1).is_empty(), "a reset reveals nothing");
        assert!(newly_done(2, 2).is_empty());
    }

    #[test]
    fn only_the_first_running_sequential_task_pulses() {
        // Users is done and Firewall is executing.
        let mut r = run(KindName::Preview, false, 0);
        assert_eq!(pulsing_row(&r), Some(1));
        r.rows[1].concurrent = true;
        assert_eq!(pulsing_row(&r), None, "an audit alongside never pulses");
        r.rows[0].status = "verifying".into();
        assert_eq!(pulsing_row(&r), Some(0));
        r.rows[1].concurrent = false;
        assert_eq!(pulsing_row(&r), Some(0), "one at a time: the first");
    }

    #[test]
    fn rows_flash_only_when_they_finish() {
        assert_eq!(flash_tone("done"), Some(Tone::Success));
        assert_eq!(flash_tone("failed"), Some(Tone::Danger));
        for status in ["waiting", "reading", "executing", "verifying"] {
            assert_eq!(flash_tone(status), None, "{status}");
        }
    }
}

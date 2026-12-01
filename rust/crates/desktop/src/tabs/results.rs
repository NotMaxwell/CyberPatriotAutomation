// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The Results tab: what a run did, task by task, with the proof for every
//! change. Mirrors `resultsTab` in crates/cli/src/web/index.html, and ports the
//! pure ledger logic of crates/gui's results screen: everything that decides
//! what is shown (ordering, filtering, counts, the comparison, the copied
//! summary) is a plain function over the snapshot's types, tested without a
//! window.
//!
//! The run log opens in an overlay inside the tab rather than in the OS's
//! default opener: on Linux the log is root-owned and only the helper can read
//! it, so it arrives as text, and showing that text needs no temp file, no
//! `xdg-open` (absent on a minimal image) and no guess at what the person's
//! system opens `.log` files with.

use std::collections::HashSet;
use std::ops::Range;

use gpui_kit::base::Disableable as _;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::label::Label;
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use pinnacle_frontend::api::{FixView, RunView, SummaryView};
use pinnacle_frontend::{KindName, Snapshot, TabName, WebAction};

use super::{act, observe_session, page};
use crate::motion::{self, Feedback};
use crate::session::Session;
use crate::status;
use crate::theme::{self, Tone, c};

/// Ledger rows past this position appear at once: the first screenful
/// enters, a list someone is already reading does not.
const ENTER_ROWS: usize = motion::STAGGER_CAP;

/// The run a view is showing, for ids that should replay when the person
/// switches between the dry run's results and the real run's.
fn kind_key(kind: KindName) -> u8 {
    match kind {
        KindName::Preview => 0,
        KindName::Real => 1,
    }
}

/// Ledger rows drawn before "Show more": every row is an element, and nobody
/// reads past the first screens of a list sorted worst-first.
const PAGE: usize = 100;
/// The tasks table scrolls inside this many rows rather than growing the page.
const TABLE_MAX_ROWS: usize = 10;
const TABLE_ROW_H: f32 = 32.;

// --- pure logic -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Outcome {
    Failed,
    Unverified,
    Fixed,
    AlreadyOk,
    Skipped,
}

impl Outcome {
    /// The snapshot's key. An unknown key reads as `Skipped` (the least
    /// alarming and last in severity) rather than being dropped, so a future
    /// outcome still shows its row.
    fn parse(key: &str) -> Self {
        match key {
            "failed" => Outcome::Failed,
            "unverified" => Outcome::Unverified,
            "fixed" => Outcome::Fixed,
            "already_ok" => Outcome::AlreadyOk,
            _ => Outcome::Skipped,
        }
    }

    /// In a dry run "skipped" is what a real run would change.
    fn label(self, kind: KindName) -> &'static str {
        match self {
            Outcome::Failed => "Failed",
            Outcome::Unverified => "Unverified",
            Outcome::Fixed => "Fixed",
            Outcome::AlreadyOk => "Already OK",
            Outcome::Skipped if kind == KindName::Preview => "Would change",
            Outcome::Skipped => "Skipped",
        }
    }

    fn tone(self) -> Tone {
        match self {
            Outcome::Failed => Tone::Danger,
            Outcome::Unverified => Tone::Warning,
            Outcome::Fixed => Tone::Success,
            Outcome::AlreadyOk => Tone::Accent,
            Outcome::Skipped => Tone::Neutral,
        }
    }

    /// Lower sorts first: what needs a person's attention leads. Unverified
    /// sits right under Failed because an unconfirmed write may or may not
    /// have worked.
    fn severity(self) -> u8 {
        match self {
            Outcome::Failed => 0,
            Outcome::Unverified => 1,
            Outcome::Fixed => 2,
            Outcome::AlreadyOk => 3,
            Outcome::Skipped => 4,
        }
    }
}

fn outcome_of(f: &FixView) -> Outcome {
    Outcome::parse(&f.outcome)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Only(Outcome),
}

impl Filter {
    const CHOICES: [Filter; 6] = [
        Filter::All,
        Filter::Only(Outcome::Failed),
        Filter::Only(Outcome::Unverified),
        Filter::Only(Outcome::Fixed),
        Filter::Only(Outcome::AlreadyOk),
        Filter::Only(Outcome::Skipped),
    ];

    fn matches(self, outcome: Outcome) -> bool {
        match self {
            Filter::All => true,
            Filter::Only(o) => o == outcome,
        }
    }

    fn label(self, kind: KindName) -> &'static str {
        match self {
            Filter::All => "All",
            Filter::Only(o) => o.label(kind),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counts {
    failed: usize,
    unverified: usize,
    fixed: usize,
    already_ok: usize,
    skipped: usize,
}

impl Counts {
    fn of(fixes: &[FixView]) -> Self {
        let mut counts = Counts::default();
        for f in fixes {
            match outcome_of(f) {
                Outcome::Failed => counts.failed += 1,
                Outcome::Unverified => counts.unverified += 1,
                Outcome::Fixed => counts.fixed += 1,
                Outcome::AlreadyOk => counts.already_ok += 1,
                Outcome::Skipped => counts.skipped += 1,
            }
        }
        counts
    }

    fn get(&self, outcome: Outcome) -> usize {
        match outcome {
            Outcome::Failed => self.failed,
            Outcome::Unverified => self.unverified,
            Outcome::Fixed => self.fixed,
            Outcome::AlreadyOk => self.already_ok,
            Outcome::Skipped => self.skipped,
        }
    }

    fn total(&self) -> usize {
        self.failed + self.unverified + self.fixed + self.already_ok + self.skipped
    }

    fn for_filter(&self, filter: Filter) -> usize {
        match filter {
            Filter::All => self.total(),
            Filter::Only(o) => self.get(o),
        }
    }
}

/// Case-insensitive match on what a person would search a ledger for. Like
/// the web page, it also looks in the action and the before value.
fn matches_query(f: &FixView, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    q.is_empty()
        || [
            Some(&f.target),
            Some(&f.intent),
            Some(&f.evidence),
            Some(&f.task),
            Some(&f.action),
            f.before.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| s.to_lowercase().contains(&q))
}

/// Indexes into `fixes`, most severe first. The sort is stable so records keep
/// the engine's order within an outcome.
fn visible(fixes: &[FixView], filter: Filter, query: &str) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..fixes.len())
        .filter(|&i| filter.matches(outcome_of(&fixes[i])) && matches_query(&fixes[i], query))
        .collect();
    idx.sort_by_key(|&i| outcome_of(&fixes[i]).severity());
    idx
}

/// Tasks that succeeded, out of tasks that reported.
fn tasks_ok(summary: &SummaryView) -> (usize, usize) {
    (
        summary.results.iter().filter(|r| r.success).count(),
        summary.results.len(),
    )
}

/// The headline for a run, and the tone it is shown in.
fn banner(kind: KindName, summary: &SummaryView) -> (Tone, String) {
    let c = Counts::of(&summary.fixes);
    if let Some(error) = &summary.log_error {
        return (
            Tone::Danger,
            format!("The run log could not be written: {error}"),
        );
    }
    if summary.cancelled {
        return (
            Tone::Warning,
            "This run was cancelled: tasks after the stop point did not run.".to_string(),
        );
    }
    match kind {
        KindName::Preview => {
            let would = match c.skipped {
                0 => "No changes would be made.".to_string(),
                1 => "1 change would be made.".to_string(),
                n => format!("{n} changes would be made."),
            };
            (
                Tone::Accent,
                format!("Dry run - nothing was changed. {would}"),
            )
        }
        KindName::Real if c.failed + c.unverified == 0 => (
            Tone::Success,
            format!(
                "Real run complete. {} fixed, {} already correct, nothing failed.",
                c.fixed, c.already_ok
            ),
        ),
        KindName::Real => (
            Tone::Danger,
            format!(
                "Real run finished with {} failed and {} unverified. Check them below.",
                c.failed, c.unverified
            ),
        ),
    }
}

/// Per-outcome counts of the dry run beside the real run. The dry run's
/// "would change" is its prediction, so a gap against the real run is worth a
/// look.
fn comparison(dry: &Counts, real: &Counts) -> Vec<(&'static str, usize, usize)> {
    [
        ("Failed", Outcome::Failed),
        ("Unverified", Outcome::Unverified),
        ("Fixed", Outcome::Fixed),
        ("Already OK", Outcome::AlreadyOk),
        ("Skipped / would change", Outcome::Skipped),
    ]
    .into_iter()
    .map(|(label, o)| (label, dry.get(o), real.get(o)))
    .collect()
}

/// Plain text for the clipboard: the counts, then every failed or unverified
/// item, which is what someone pasting this somewhere needs.
fn summary_text(kind: KindName, run: &RunView, summary: &SummaryView) -> String {
    let c = Counts::of(&summary.fixes);
    let (ok, total) = tasks_ok(summary);
    let mut out = format!(
        "{} summary\nTasks succeeded: {ok}/{total}\nFixed: {}\nAlready OK: {}\n{}: {}\nFailed: {}\nUnverified: {}\nTime: {}\n",
        status::kind_title(kind),
        c.fixed,
        c.already_ok,
        Outcome::Skipped.label(kind),
        c.skipped,
        c.failed,
        c.unverified,
        theme::duration(run.elapsed_secs),
    );
    if summary.cancelled {
        out.push_str("The run was cancelled.\n");
    }
    let mut bad: Vec<&FixView> = summary
        .fixes
        .iter()
        .filter(|f| matches!(outcome_of(f), Outcome::Failed | Outcome::Unverified))
        .collect();
    bad.sort_by_key(|f| outcome_of(f).severity());
    if !bad.is_empty() {
        out.push_str("\nNeeds attention:\n");
        for f in bad {
            let tag = if outcome_of(f) == Outcome::Failed {
                "FAILED"
            } else {
                "UNVERIFIED"
            };
            out.push_str(&format!(
                "- {tag} {} ({}): {}\n",
                f.target, f.task, f.evidence
            ));
        }
    }
    if !summary.log_path.is_empty() {
        out.push_str(&format!("\nRun log: {}\n", summary.log_path));
    }
    out
}

/// The run to show: the one the controller selected if it has finished, else
/// the latest finished one. The controller can select a kind whose run has not
/// finished (a real run just started), and the tab should keep showing the
/// last results rather than going blank.
fn shown_kind(s: &Snapshot) -> Option<KindName> {
    let has = |k| status::run_of(s, k).is_some_and(|r| r.summary.is_some());
    if has(s.results_kind) {
        Some(s.results_kind)
    } else {
        s.latest_finished.filter(|&k| has(k))
    }
}

// --- the tasks table --------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct TaskRow {
    task: String,
    success: bool,
    verified: bool,
    counts: String,
    confidence: i32,
    secs: Option<f64>,
    message: String,
}

fn task_rows(run: &RunView, summary: &SummaryView) -> Vec<TaskRow> {
    summary
        .results
        .iter()
        .map(|r| TaskRow {
            task: r.task.clone(),
            success: r.success,
            verified: r.verified,
            counts: format!("{} / {} / {}", r.attempted, r.succeeded, r.skipped),
            confidence: r.confidence,
            secs: run
                .rows
                .iter()
                .find(|row| row.name == r.task)
                .and_then(|row| row.secs),
            message: match &r.error_details {
                Some(d) if !d.is_empty() => format!("{} ({d})", r.message),
                _ => r.message.clone(),
            },
        })
        .collect()
}

struct TasksDelegate {
    rows: Vec<TaskRow>,
}

const COLUMNS: [(&str, &str, f32); 7] = [
    ("task", "Task", 190.),
    ("result", "Result", 90.),
    ("verified", "Verified", 84.),
    ("counts", "Tried / ok / skip", 130.),
    ("confidence", "Confidence", 96.),
    ("time", "Time", 64.),
    ("message", "Message", 520.),
];

impl TableDelegate for TasksDelegate {
    fn columns_count(&self, _: &App) -> usize {
        COLUMNS.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, ix: usize, _: &App) -> Column {
        let (key, name, width) = COLUMNS[ix];
        Column::new(key, name).width(px(width)).resizable(false)
    }

    fn render_td(
        &mut self,
        row: usize,
        col: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let r = &self.rows[row];
        match col {
            0 => div()
                .font_weight(FontWeight::SEMIBOLD)
                .truncate()
                .child(r.task.clone())
                .into_any_element(),
            1 if r.success => theme::pill("Success", Tone::Success).into_any_element(),
            1 => theme::pill("Failed", Tone::Danger).into_any_element(),
            2 if r.verified => theme::pill("Yes", Tone::Success).into_any_element(),
            2 => theme::pill("No", Tone::Warning).into_any_element(),
            3 => Label::new(r.counts.clone()).into_any_element(),
            4 => Label::new(format!("{}%", r.confidence)).into_any_element(),
            5 => Label::new(r.secs.map_or("-".to_string(), theme::duration)).into_any_element(),
            _ => div()
                .truncate()
                .text_color(c(theme::MUTED))
                .child(r.message.clone())
                .into_any_element(),
        }
    }
}

// --- the tab ----------------------------------------------------------------

enum LogView {
    Closed,
    Loading(KindName),
    Loaded {
        kind: KindName,
        text: String,
        lines: Vec<SharedString>,
    },
    Failed(String),
}

pub struct ResultsTab {
    session: Entity<Session>,
    search: Entity<InputState>,
    table: Entity<TableState<TasksDelegate>>,
    filter: Filter,
    /// Ledger rows opened, by index into the shown run's fixes. Cleared when
    /// the shown run changes, since the indexes mean something else then.
    expanded: HashSet<usize>,
    shown: usize,
    /// The run the expanded set was last built for.
    built_for: Option<KindName>,
    log: LogView,
    copied: Feedback,
    log_copied: Feedback,
    _session_changed: Subscription,
    _search_changed: Subscription,
}

impl ResultsTab {
    pub fn new(session: Entity<Session>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Search target, intent, evidence or task")
        });
        let table = cx.new(|cx| {
            TableState::new(TasksDelegate { rows: Vec::new() }, window, cx)
                .col_resizable(false)
                .col_movable(false)
                .sortable(false)
                .row_selectable(false)
                .col_selectable(false)
                .cell_selectable(false)
        });
        let _search_changed = cx.subscribe(&search, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.shown = PAGE;
                cx.notify();
            }
        });
        Self {
            _session_changed: observe_session(&session, cx),
            session,
            search,
            table,
            filter: Filter::All,
            expanded: HashSet::new(),
            shown: PAGE,
            built_for: None,
            log: LogView::Closed,
            copied: Feedback::default(),
            log_copied: Feedback::default(),
            _search_changed,
        }
    }

    fn open_log(&mut self, kind: KindName, cx: &mut Context<Self>) {
        let Some(client) = self.session.read(cx).client() else {
            self.log = LogView::Failed("Not connected to PinnacleCyPat.".to_string());
            cx.notify();
            return;
        };
        self.log = LogView::Loading(kind);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let answer = client.log(kind).await;
            let _ = this.update(cx, |this, cx| {
                this.log = match answer {
                    Ok(text) => LogView::Loaded {
                        kind,
                        lines: text
                            .lines()
                            .map(|l| SharedString::from(l.to_string()))
                            .collect(),
                        text,
                    },
                    Err(why) => LogView::Failed(why),
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn copy_summary(&mut self, text: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.copied.trigger(cx);
        cx.notify();
    }

    /// Point the per-run state at `kind` (once per change of run) and the
    /// table at its rows (only when they differ, so a snapshot that changes
    /// nothing here does not redraw the table).
    fn sync(&mut self, kind: KindName, rows: Vec<TaskRow>, cx: &mut Context<Self>) {
        if self.built_for != Some(kind) {
            self.built_for = Some(kind);
            self.expanded.clear();
            self.shown = PAGE;
        }
        self.table.update(cx, |t, cx| {
            if t.delegate().rows != rows {
                t.delegate_mut().rows = rows;
                t.refresh(cx);
            }
        });
    }
}

fn go_to_run(session: &Entity<Session>, cx: &mut App) {
    act(session, WebAction::SetTab { tab: TabName::Run }, cx);
}

fn chip(id: impl Into<ElementId>, text: String, on: bool) -> Stateful<Div> {
    div()
        .id(id)
        .cursor_pointer()
        .px(px(12.))
        .py(px(4.))
        .rounded_full()
        .border_1()
        .text_sm()
        .font_weight(FontWeight::MEDIUM)
        .when(on, |d| {
            d.bg(c(theme::ACCENT_SOFT))
                .border_color(c(theme::ACCENT))
                .text_color(c(theme::ACCENT))
        })
        .when(!on, |d| {
            d.bg(c(theme::SURFACE))
                .border_color(c(theme::BORDER))
                .text_color(c(theme::TEXT))
                .hover(|d| d.bg(c(theme::HOVER)))
        })
        .child(text)
}

fn field(name: &'static str, text: String) -> Div {
    div()
        .flex()
        .gap(px(10.))
        .text_sm()
        .child(
            div()
                .w(px(70.))
                .flex_none()
                .text_color(c(theme::MUTED))
                .child(name),
        )
        .child(div().flex_1().min_w_0().child(text))
}

impl Render for ResultsTab {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return page("results-page").into_any_element();
        };
        let shown = shown_kind(&snap).and_then(|k| {
            let run = status::run_of(&snap, k)?;
            Some((k, run, run.summary.as_ref()?))
        });
        let Some((kind, run, summary)) = shown else {
            return self.empty_state().into_any_element();
        };
        self.sync(kind, task_rows(run, summary), cx);

        let session = self.session.clone();
        let counts = Counts::of(&summary.fixes);
        let (ok, total) = tasks_ok(summary);
        let nonzero = |n: usize, tone: Tone| if n == 0 { Tone::Neutral } else { tone };
        let (tone, text) = banner(kind, summary);

        let finished = |k| status::run_of(&snap, k).is_some_and(|r| r.summary.is_some());
        let toggle = div()
            .flex()
            .gap(px(8.))
            .children([KindName::Preview, KindName::Real].map(|k| {
                let session = session.clone();
                let id = match k {
                    KindName::Preview => "results-kind-preview",
                    KindName::Real => "results-kind-real",
                };
                let button = if k == kind {
                    theme::primary_button(id, status::kind_title(k))
                } else {
                    theme::secondary_button(id, status::kind_title(k))
                };
                motion::pressable(
                    motion::keyed("results-kind-lift", id),
                    button.disabled(!finished(k)).on_click(move |_, _, cx| {
                        act(&session, WebAction::SetResultsKind { kind: k }, cx)
                    }),
                    finished(k) && k != kind,
                )
            }));

        // Keyed by the run shown, so switching between the dry run and the
        // real run counts the other run's numbers up.
        let count = |name: &'static str, n: usize| {
            motion::count_up(motion::keyed(name, kind_key(kind)), n as f64, 0)
        };
        let tiles = div()
            .flex()
            .flex_wrap()
            .gap(px(10.))
            .child(theme::stat_tile(
                "Fixed",
                count("results-fixed", counts.fixed),
                nonzero(counts.fixed, Tone::Success),
            ))
            .child(theme::stat_tile(
                "Already OK",
                count("results-already-ok", counts.already_ok),
                Tone::Accent,
            ))
            .child(theme::stat_tile(
                Outcome::Skipped.label(kind),
                count("results-skipped", counts.skipped),
                Tone::Neutral,
            ))
            .child(theme::stat_tile(
                "Failed",
                count("results-failed", counts.failed),
                nonzero(counts.failed, Tone::Danger),
            ))
            .child(theme::stat_tile(
                "Unverified",
                count("results-unverified", counts.unverified),
                nonzero(counts.unverified, Tone::Warning),
            ))
            .child(theme::stat_tile(
                "Tasks succeeded",
                format!("{ok}/{total}"),
                if ok == total {
                    Tone::Success
                } else {
                    Tone::Danger
                },
            ))
            .child(theme::stat_tile(
                "Total time",
                theme::duration(run.elapsed_secs),
                Tone::Neutral,
            ));

        let both = match (&snap.preview, &snap.real) {
            (Some(d), Some(r)) => d.summary.as_ref().zip(r.summary.as_ref()),
            _ => None,
        };
        let comparison_card = both.map(|(d, r)| {
            let rows = comparison(&Counts::of(&d.fixes), &Counts::of(&r.fixes));
            let cell = |text: String, w: f32, head: bool| {
                div()
                    .w(px(w))
                    .text_sm()
                    .when(head, |d| {
                        d.font_weight(FontWeight::SEMIBOLD)
                            .text_color(c(theme::MUTED))
                    })
                    .child(text)
            };
            let line = |a: String, b: String, c3: String, head: bool| {
                div()
                    .flex()
                    .py(px(5.))
                    .child(cell(a, 220., head))
                    .child(cell(b, 100., head))
                    .child(cell(c3, 100., head))
            };
            theme::card()
                .gap(px(6.))
                .child(theme::section_title("Dry run vs real run"))
                .child(theme::muted(
                    "The dry run's prediction beside what the real run did.",
                ))
                .child(line(
                    "Outcome".into(),
                    "Dry run".into(),
                    "Real run".into(),
                    true,
                ))
                .children(rows.into_iter().map(|(label, a, b)| {
                    div()
                        .border_t_1()
                        .border_color(c(theme::BORDER))
                        .child(line(label.into(), a.to_string(), b.to_string(), false))
                }))
        });

        let table_h =
            TABLE_ROW_H * (summary.results.len().clamp(1, TABLE_MAX_ROWS) + 1) as f32 + 2.;
        let tasks_card = theme::card().child(theme::section_title("Tasks")).child(
            div()
                .h(px(table_h))
                .border_1()
                .border_color(c(theme::BORDER))
                .rounded(px(8.))
                .overflow_hidden()
                .child(DataTable::new(&self.table).stripe(true)),
        );

        let ledger = self.ledger_card(kind, summary, cx);

        let summary_for_copy = summary_text(kind, run, summary);
        let log_path = summary.log_path.clone();
        let copy_label = self.copied.label("Copy summary", "Copied");
        let actions = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .children((!log_path.is_empty()).then(|| {
                motion::pressable(
                    "results-open-log-lift",
                    theme::secondary_button("results-open-log", "Open run log")
                        .on_click(cx.listener(move |this, _, _, cx| this.open_log(kind, cx))),
                    true,
                )
            }))
            .child(motion::pressable(
                "results-copy-lift",
                theme::secondary_button("results-copy", copy_label).on_click(cx.listener(
                    move |this, _, _, cx| this.copy_summary(summary_for_copy.clone(), cx),
                )),
                true,
            ))
            .child(motion::pressable(
                "results-new-dry-run-lift",
                theme::primary_button("results-new-dry-run", "New dry run")
                    .on_click(move |_, _, cx| go_to_run(&session, cx)),
                true,
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_xs()
                    .text_color(c(theme::MUTED))
                    .child(log_path),
            );

        div()
            .relative()
            .size_full()
            .child(
                page("results-page")
                    .child(theme::page_title(
                        "Results",
                        Some(
                            "What the run did, task by task, with the proof for every change."
                                .into(),
                        ),
                    ))
                    .child(toggle)
                    .child(motion::enter(
                        theme::callout(tone)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(text),
                        motion::keyed("results-banner", kind_key(kind)),
                        0,
                    ))
                    .child(motion::enter(tiles, "results-tiles", 1))
                    .child(actions)
                    .children(
                        comparison_card.map(|card| motion::enter(card, "results-comparison", 2)),
                    )
                    .child(motion::enter(tasks_card, "results-tasks", 3))
                    .child(motion::enter(ledger, "results-ledger", 4)),
            )
            .children(self.log_overlay(cx))
            .into_any_element()
    }
}

impl ResultsTab {
    fn empty_state(&self) -> impl IntoElement {
        let session = self.session.clone();
        page("results-page")
            .child(theme::page_title(
                "Results",
                Some("Nothing has run yet.".into()),
            ))
            .child(motion::fade_in(
                theme::card()
                    .items_center()
                    .py(px(36.))
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(c(theme::TEXT))
                            .child("Run a dry run to see what would change"),
                    )
                    .child(theme::muted(
                        "A dry run reads this machine and reports every change it would make. It changes nothing.",
                    ))
                    .child(motion::pressable(
                        "results-go-run-lift",
                        theme::primary_button("results-go-run", "Go to Run")
                            .on_click(move |_, _, cx| go_to_run(&session, cx)),
                        true,
                    )),
                "results-empty",
            ))
    }

    fn ledger_card(
        &mut self,
        kind: KindName,
        summary: &SummaryView,
        cx: &mut Context<Self>,
    ) -> Div {
        let fixes = &summary.fixes;
        let head = theme::card()
            .child(theme::section_title("Changes and proof"))
            .child(theme::muted(
                "Each record says what was wanted, what was there, what was done, and how it was checked.",
            ));
        if fixes.is_empty() {
            return head.child(theme::muted("No changes were recorded."));
        }
        let counts = Counts::of(fixes);
        let query = self.search.read(cx).value().to_string();
        let rows = visible(fixes, self.filter, &query);
        let more = rows.len().saturating_sub(self.shown);

        let chips = div().flex().flex_wrap().gap(px(8.)).children(
            Filter::CHOICES.into_iter().enumerate().map(|(i, choice)| {
                chip(
                    ("results-filter", i),
                    format!("{}  {}", choice.label(kind), counts.for_filter(choice)),
                    self.filter == choice,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.filter = choice;
                    this.shown = PAGE;
                    cx.notify();
                }))
            }),
        );

        let list = div().flex().flex_col().gap(px(6.)).children(
            rows.iter().take(self.shown).enumerate().map(|(pos, &i)| {
                let f = &fixes[i];
                let outcome = outcome_of(f);
                let open = self.expanded.contains(&i);
                let row = div()
                    .id(("results-fix", i))
                    .cursor_pointer()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .px(px(12.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(c(theme::BORDER))
                    .bg(c(if open {
                        theme::NEUTRAL_SOFT
                    } else {
                        theme::SURFACE
                    }))
                    .hover(|d| d.bg(c(theme::NEUTRAL_SOFT)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !this.expanded.remove(&i) {
                            this.expanded.insert(i);
                        }
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .child(theme::pill(outcome.label(kind), outcome.tone()))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(f.target.clone()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_sm()
                                    .text_color(c(theme::MUTED))
                                    .child(f.task.clone()),
                            ),
                    )
                    // The details fade in where they open; the list's height
                    // is never animated (it can be hundreds of rows).
                    .when(open, |d| {
                        d.child(motion::fade_in(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .child(field("Wanted", f.intent.clone()))
                                .child(field(
                                    "Before",
                                    f.before
                                        .clone()
                                        .unwrap_or_else(|| "(could not be read)".to_string()),
                                ))
                                .child(field("Did", f.action.clone()))
                                .child(field("Evidence", f.evidence.clone())),
                            ("results-fix-open", i),
                        ))
                    });
                // Keyed by the record and the run, so a row a filter keeps
                // does not enter again, and switching runs enters afresh.
                if pos < ENTER_ROWS {
                    motion::enter(row, motion::keyed("ledger", (i, kind_key(kind))), pos)
                        .into_any_element()
                } else {
                    row.into_any_element()
                }
            }),
        );

        head.child(Input::new(&self.search))
            .child(chips)
            .child(if rows.is_empty() {
                motion::fade_in(theme::muted("Nothing matches."), "results-no-match")
                    .into_any_element()
            } else {
                list.into_any_element()
            })
            .children((more > 0).then(|| {
                div().child(motion::pressable(
                    "results-show-more-lift",
                    theme::secondary_button(
                        "results-show-more",
                        format!("Show more ({more} left)"),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.shown += PAGE;
                        cx.notify();
                    })),
                    true,
                ))
            }))
    }

    fn log_overlay(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (title, body, text) = match &self.log {
            LogView::Closed => return None,
            LogView::Loading(kind) => (
                format!("{} log", status::kind_title(*kind)),
                theme::muted("Loading...").into_any_element(),
                None,
            ),
            LogView::Failed(why) => (
                "Run log".to_string(),
                theme::callout(Tone::Danger)
                    .child(why.clone())
                    .into_any_element(),
                None,
            ),
            LogView::Loaded { kind, text, lines } => {
                let lines = lines.clone();
                let n = lines.len();
                (
                    format!("{} log", status::kind_title(*kind)),
                    div()
                        .flex_1()
                        .min_h_0()
                        .p(px(8.))
                        .bg(c(theme::NEUTRAL_SOFT))
                        .rounded(px(8.))
                        .text_xs()
                        .font_family("monospace")
                        .child(
                            uniform_list(
                                "results-log-lines",
                                n,
                                move |range: Range<usize>, _, _| {
                                    range
                                        .map(|i| div().h(px(16.)).child(lines[i].clone()))
                                        .collect::<Vec<_>>()
                                },
                            )
                            .size_full(),
                        )
                        .into_any_element(),
                    Some(text.clone()),
                )
            }
        };
        let copy_label = self.log_copied.label("Copy", "Copied");
        Some(crate::app::modal(
            "results-log-scrim",
            theme::dialog(900.)
                .h(relative(0.88))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(div().flex_1().child(theme::section_title(title)))
                        .children(text.map(|text| {
                            motion::pressable(
                                "results-log-copy-lift",
                                theme::secondary_button("results-log-copy", copy_label).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            text.clone(),
                                        ));
                                        this.log_copied.trigger(cx);
                                        cx.notify();
                                    }),
                                ),
                                true,
                            )
                        }))
                        .child(motion::pressable(
                            "results-log-close-lift",
                            theme::primary_button("results-log-close", "Close").on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.log = LogView::Closed;
                                    cx.notify();
                                }),
                            ),
                            true,
                        )),
                )
                .child(body),
        ))
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::{
        Counts, Filter, KindName, Outcome, Tone, banner, comparison, outcome_of, summary_text,
        task_rows, visible,
    };
    use pinnacle_frontend::api::{FixView, ResultView, RowView, RunView, SummaryView};

    fn fix(outcome: &str, target: &str) -> FixView {
        FixView {
            task: "Services".to_string(),
            target: target.to_string(),
            intent: "Disable it".to_string(),
            before: None,
            action: String::new(),
            outcome: outcome.to_string().into(),
            evidence: "read back: disabled".to_string(),
        }
    }

    fn summary(outcomes: &[&str]) -> SummaryView {
        SummaryView {
            cancelled: false,
            log_path: "/run.log".into(),
            log_error: None,
            results: Vec::new(),
            fixes: outcomes.iter().map(|o| fix(o, o)).collect(),
        }
    }

    fn run(summary: SummaryView, elapsed: f64) -> RunView {
        RunView {
            kind: KindName::Real,
            finished: true,
            cancel_requested: false,
            elapsed_secs: elapsed,
            progress: (0, 0),
            rows: Vec::new(),
            output: Vec::new(),
            output_start: 0,
            summary: Some(summary),
        }
    }

    fn sample() -> SummaryView {
        summary(&[
            "fixed",
            "already_ok",
            "skipped",
            "failed",
            "unverified",
            "fixed",
        ])
    }

    #[test]
    fn severity_orders_failed_unverified_fixed_ok_skipped() {
        let s = sample();
        let order: Vec<_> = visible(&s.fixes, Filter::All, "")
            .into_iter()
            .map(|i| outcome_of(&s.fixes[i]))
            .collect();
        use Outcome::*;
        assert_eq!(
            order,
            [Failed, Unverified, Fixed, Fixed, AlreadyOk, Skipped]
        );
    }

    #[test]
    fn equal_severity_keeps_the_engines_order() {
        let mut s = sample();
        s.fixes[0].target = "first".into();
        s.fixes[5].target = "second".into();
        let fixed: Vec<_> = visible(&s.fixes, Filter::Only(Outcome::Fixed), "")
            .into_iter()
            .map(|i| s.fixes[i].target.as_str())
            .collect();
        assert_eq!(fixed, ["first", "second"]);
    }

    #[test]
    fn a_filter_shows_only_its_outcome() {
        let s = sample();
        let v = visible(&s.fixes, Filter::Only(Outcome::Fixed), "");
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|&i| s.fixes[i].outcome == "fixed"));
    }

    #[test]
    fn search_is_case_insensitive_across_fields() {
        let mut s = sample();
        s.fixes[0].target = "HKLM\\Software\\Telnet".into();
        s.fixes[1].evidence = "Value is TELNET-off".into();
        s.fixes[2].task = "telnet task".into();
        s.fixes[3].intent = "Turn Telnet off".into();
        s.fixes[4].before = Some("telnet=on".into());
        assert_eq!(visible(&s.fixes, Filter::All, "telnet").len(), 5);
        assert_eq!(visible(&s.fixes, Filter::All, "  ").len(), 6);
        assert!(visible(&s.fixes, Filter::All, "nonesuch").is_empty());
        assert_eq!(
            visible(&s.fixes, Filter::Only(Outcome::Failed), "telnet").len(),
            1
        );
    }

    #[test]
    fn counts_add_up_per_outcome_and_per_filter() {
        let c = Counts::of(&sample().fixes);
        assert_eq!(
            c,
            Counts {
                failed: 1,
                unverified: 1,
                fixed: 2,
                already_ok: 1,
                skipped: 1
            }
        );
        assert_eq!(c.for_filter(Filter::All), 6);
        assert_eq!(c.for_filter(Filter::Only(Outcome::Fixed)), 2);
    }

    #[test]
    fn an_unknown_outcome_still_shows_as_skipped() {
        assert_eq!(Outcome::parse("something_new"), Outcome::Skipped);
    }

    #[test]
    fn skipped_reads_would_change_only_in_a_dry_run() {
        assert_eq!(Outcome::Skipped.label(KindName::Preview), "Would change");
        assert_eq!(Outcome::Skipped.label(KindName::Real), "Skipped");
    }

    #[test]
    fn dry_run_banner_counts_would_be_changes() {
        let (tone, text) = banner(
            KindName::Preview,
            &summary(&["skipped", "skipped", "fixed"]),
        );
        assert_eq!(tone, Tone::Accent);
        assert!(text.contains("nothing was changed"));
        assert!(text.contains("2 changes would be made"));
        let (_, one) = banner(KindName::Preview, &summary(&["skipped"]));
        assert!(one.contains("1 change would be made"));
        let (_, none) = banner(KindName::Preview, &summary(&["fixed"]));
        assert!(none.contains("No changes would be made"));
    }

    #[test]
    fn real_run_banner_follows_failures() {
        assert_eq!(
            banner(KindName::Real, &summary(&["fixed"])).0,
            Tone::Success
        );
        assert_eq!(
            banner(KindName::Real, &summary(&["fixed", "failed"])).0,
            Tone::Danger
        );
        assert_eq!(
            banner(KindName::Real, &summary(&["unverified"])).0,
            Tone::Danger
        );
    }

    #[test]
    fn cancelled_and_log_errors_override_the_headline() {
        let mut s = summary(&["fixed"]);
        s.cancelled = true;
        assert_eq!(banner(KindName::Real, &s).0, Tone::Warning);
        s.log_error = Some("disk full".into());
        let (tone, text) = banner(KindName::Real, &s);
        assert_eq!(tone, Tone::Danger);
        assert!(text.contains("disk full"));
    }

    #[test]
    fn comparison_puts_dry_and_real_counts_side_by_side() {
        let dry = Counts::of(&summary(&["skipped", "skipped", "already_ok"]).fixes);
        let real = Counts::of(&summary(&["fixed", "failed", "already_ok"]).fixes);
        let rows = comparison(&dry, &real);
        assert_eq!(rows.len(), 5);
        assert!(rows.contains(&("Skipped / would change", 2, 0)));
        assert!(rows.contains(&("Fixed", 0, 1)));
        assert!(rows.contains(&("Failed", 0, 1)));
        assert!(rows.contains(&("Already OK", 1, 1)));
    }

    #[test]
    fn summary_text_lists_counts_and_the_failures_only() {
        let mut s = sample();
        s.fixes[3].target = "sshd PermitRootLogin".into();
        let r = run(s.clone(), 75.);
        let text = summary_text(KindName::Real, &r, &s);
        assert!(text.contains("Real run summary"));
        assert!(text.contains("Fixed: 2"));
        assert!(text.contains("Failed: 1"));
        assert!(text.contains("Time: 1:15"));
        assert!(text.contains("- FAILED sshd PermitRootLogin (Services)"));
        assert!(text.contains("- UNVERIFIED"));
        assert!(text.contains("Run log: /run.log"));
        let dry = summary_text(KindName::Preview, &r, &s);
        assert!(dry.contains("Would change: 1"));
    }

    #[test]
    fn task_rows_carry_the_time_and_fold_error_details_into_the_message() {
        let mut s = summary(&[]);
        s.results.push(ResultView {
            task: "Users".into(),
            success: false,
            verified: false,
            attempted: 3,
            succeeded: 1,
            skipped: 2,
            confidence: 80,
            message: "partly".into(),
            error_details: Some("no such user".into()),
        });
        let mut r = run(s.clone(), 1.);
        r.rows.push(RowView {
            name: "Users".into(),
            concurrent: false,
            status: "failed".into(),
            message: None,
            secs: Some(2.5),
            success: Some(false),
        });
        let rows = task_rows(&r, &s);
        assert_eq!(rows[0].counts, "3 / 1 / 2");
        assert_eq!(rows[0].secs, Some(2.5));
        assert_eq!(rows[0].message, "partly (no such user)");
    }
}

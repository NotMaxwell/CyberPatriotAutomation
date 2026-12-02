// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! What the shell says about a snapshot: the top bar's pills, the sidebar's
//! badges, the status line. Pure functions of the snapshot, worded and toned as
//! the web page words them (`renderTop`, `tabBadge`, `renderStatus` in
//! crates/cli/src/web/index.html), so a person moving between the two front
//! ends reads the same thing.

use pinnacle_frontend::api::RunView;
use pinnacle_frontend::{KindName, Snapshot, TabName};

use crate::theme::{self, Tone};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pill {
    pub text: String,
    pub tone: Tone,
    /// Describes something under way right now; the shell gives it the
    /// breathing pulse (`motion::pulse`) so live state reads as live.
    pub live: bool,
}

fn pill(text: impl Into<String>, tone: Tone) -> Pill {
    Pill {
        text: text.into(),
        tone,
        live: false,
    }
}

fn live_pill(text: impl Into<String>, tone: Tone) -> Pill {
    Pill {
        live: true,
        ..pill(text, tone)
    }
}

/// Whether changes can be made at all. Warning rather than danger when not:
/// a dry run still works, so it is a limitation, not a failure.
pub fn privilege_pill(s: &Snapshot) -> Pill {
    if s.privileged {
        pill(format!("Running as {}", s.privileged_role), Tone::Success)
    } else {
        pill(
            format!("Not {} \u{2014} preview only", s.privileged_role),
            Tone::Warning,
        )
    }
}

pub fn readme_pill(s: &Snapshot) -> Pill {
    match &s.readme {
        Some(r) if r.edited => pill("README edited", Tone::Warning),
        Some(_) => pill("README loaded", Tone::Success),
        None if s.inspecting => pill("Parsing README", Tone::Accent),
        None => pill("No README", Tone::Warning),
    }
}

pub fn run_pill(s: &Snapshot) -> Pill {
    match s.active {
        Some(KindName::Real) => live_pill("Real run in progress", Tone::Danger),
        Some(KindName::Preview) => live_pill("Dry run in progress", Tone::Accent),
        None => pill("Idle", Tone::Neutral),
    }
}

pub fn run_of(s: &Snapshot, kind: KindName) -> Option<&RunView> {
    match kind {
        KindName::Preview => s.preview.as_ref(),
        KindName::Real => s.real.as_ref(),
    }
}

pub fn active_run(s: &Snapshot) -> Option<&RunView> {
    run_of(s, s.active?)
}

/// The badge beside a tab in the sidebar, if it has one.
pub fn tab_badge(s: &Snapshot, tab: TabName) -> Option<Pill> {
    match tab {
        TabName::Readme => {
            let r = s.readme.as_ref().filter(|r| r.effective.is_some())?;
            Some(if r.edited {
                pill("edited", Tone::Warning)
            } else {
                pill("ok", Tone::Success)
            })
        }
        TabName::Run => {
            let (done, total) = active_run(s)?.progress;
            Some(pill(format!("{done}/{total}"), Tone::Accent))
        }
        TabName::Results => {
            let run = run_of(s, s.latest_finished?)?;
            let failed = run
                .summary
                .as_ref()
                .map_or(0, |sum| sum.results.iter().filter(|r| !r.success).count());
            Some(if failed > 0 {
                pill(format!("{failed} failed"), Tone::Danger)
            } else {
                pill("done", Tone::Success)
            })
        }
    }
}

/// `done/total` over the README's by-hand items; `None` when there are none.
pub fn checklist_badge(s: &Snapshot) -> Option<Pill> {
    let total = s.manual.len();
    if total == 0 {
        return None;
    }
    let done = (0..total)
        .filter(|&i| s.hand_done.get(i).copied().unwrap_or(false))
        .count();
    Some(pill(
        format!("{done}/{total}"),
        if done == total {
            Tone::Success
        } else {
            Tone::Warning
        },
    ))
}

pub fn kind_title(kind: KindName) -> &'static str {
    match kind {
        KindName::Real => "Real run",
        KindName::Preview => "Dry run",
    }
}

/// The bottom bar's one line.
pub fn status_line(s: &Snapshot) -> String {
    if let (Some(kind), Some(run)) = (s.active, active_run(s)) {
        let (done, total) = run.progress;
        let current = run
            .rows
            .iter()
            .find(|r| !matches!(&*r.status, "waiting" | "done" | "failed"))
            .map(|r| format!(" - {}", r.name))
            .unwrap_or_default();
        format!(
            "{} - {done} of {total} tasks{current} - {}",
            kind_title(kind),
            theme::duration(run.elapsed_secs)
        )
    } else if s.discovering {
        "Looking for the README...".to_string()
    } else if s.inspecting {
        "Parsing the README...".to_string()
    } else if let Some(source) = s.readme.as_ref().and_then(|r| r.source.as_deref()) {
        format!("README: {source}")
    } else {
        "No README loaded".to_string()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pinnacle_core::platform::Platform;
    use pinnacle_core::session::AppState;
    use pinnacle_frontend::api::{ManualItem, ReadmeView, RowView, SummaryView};

    /// A real snapshot of a fresh session, built the way the controller builds
    /// one, so the tests break if the snapshot's shape moves under them.
    pub(crate) fn fresh() -> Snapshot {
        let state = AppState::new(
            crate::Host::tasks(),
            false,
            crate::Host::PRIVILEGED_ROLE,
            "",
        );
        pinnacle_frontend::api::snapshot(&state, "Linux", std::time::Instant::now())
    }

    pub(crate) fn readme(edited: bool) -> ReadmeView {
        ReadmeView {
            source: Some("/home/u/Desktop/README.html".into()),
            parsed: Some(Default::default()),
            effective: Some(Default::default()),
            edited,
            attempts: Vec::new(),
            directives: Vec::new(),
        }
    }

    pub(crate) fn run(kind: KindName, finished: bool, failures: usize) -> RunView {
        let result = |success| pinnacle_frontend::api::ResultView {
            task: "t".into(),
            success,
            verified: true,
            attempted: 1,
            succeeded: 1,
            skipped: 0,
            confidence: 100,
            message: String::new(),
            error_details: None,
        };
        RunView {
            kind,
            finished,
            cancel_requested: false,
            elapsed_secs: 75.0,
            progress: (2, 5),
            rows: vec![
                RowView {
                    name: "Users".into(),
                    concurrent: false,
                    status: "done".into(),
                    message: None,
                    secs: Some(1.0),
                    success: Some(true),
                },
                RowView {
                    name: "Firewall".into(),
                    concurrent: false,
                    status: "executing".into(),
                    message: None,
                    secs: None,
                    success: None,
                },
            ],
            output: Vec::new(),
            output_start: 0,
            summary: finished.then(|| SummaryView {
                cancelled: false,
                log_path: "/tmp/log".into(),
                log_error: None,
                results: (0..3).map(|i| result(i >= failures)).collect(),
                fixes: Vec::new(),
            }),
        }
    }

    #[test]
    fn an_unprivileged_session_is_a_preview_only_warning() {
        let mut s = fresh();
        s.privileged = false;
        let p = privilege_pill(&s);
        assert_eq!(p.tone, Tone::Warning);
        // The role is the host's: root on Linux, Administrator on Windows.
        let role = s.privileged_role.clone();
        assert!(p.text.starts_with(&format!("Not {role}")), "{}", p.text);
        s.privileged = true;
        assert_eq!(
            privilege_pill(&s),
            pill(format!("Running as {role}"), Tone::Success)
        );
    }

    #[test]
    fn the_readme_pill_tracks_parsing_loaded_and_edited() {
        let mut s = fresh();
        assert_eq!(readme_pill(&s), pill("No README", Tone::Warning));
        s.inspecting = true;
        assert_eq!(readme_pill(&s), pill("Parsing README", Tone::Accent));
        s.inspecting = false;
        s.readme = Some(readme(false));
        assert_eq!(readme_pill(&s), pill("README loaded", Tone::Success));
        s.readme = Some(readme(true));
        assert_eq!(readme_pill(&s), pill("README edited", Tone::Warning));
    }

    #[test]
    fn a_real_run_is_the_only_red_pill() {
        let mut s = fresh();
        assert_eq!(run_pill(&s).tone, Tone::Neutral);
        s.active = Some(KindName::Preview);
        assert_eq!(run_pill(&s).tone, Tone::Accent);
        s.active = Some(KindName::Real);
        assert_eq!(run_pill(&s).tone, Tone::Danger);
    }

    #[test]
    fn only_a_run_under_way_is_marked_live() {
        let mut s = fresh();
        assert!(!run_pill(&s).live);
        s.active = Some(KindName::Preview);
        assert!(run_pill(&s).live);
        s.readme = Some(readme(false));
        assert!(!readme_pill(&s).live && !privilege_pill(&s).live);
    }

    #[test]
    fn tab_badges_show_readme_state_live_progress_and_failures() {
        let mut s = fresh();
        for tab in [TabName::Readme, TabName::Run, TabName::Results] {
            assert_eq!(tab_badge(&s, tab), None, "{tab:?}");
        }
        s.readme = Some(readme(false));
        assert_eq!(
            tab_badge(&s, TabName::Readme),
            Some(pill("ok", Tone::Success))
        );
        s.active = Some(KindName::Preview);
        s.preview = Some(run(KindName::Preview, false, 0));
        assert_eq!(tab_badge(&s, TabName::Run), Some(pill("2/5", Tone::Accent)));
        s.active = None;
        s.preview = Some(run(KindName::Preview, true, 2));
        s.latest_finished = Some(KindName::Preview);
        assert_eq!(tab_badge(&s, TabName::Run), None);
        assert_eq!(
            tab_badge(&s, TabName::Results),
            Some(pill("2 failed", Tone::Danger))
        );
        s.preview = Some(run(KindName::Preview, true, 0));
        assert_eq!(
            tab_badge(&s, TabName::Results),
            Some(pill("done", Tone::Success))
        );
    }

    #[test]
    fn the_checklist_badge_turns_green_only_when_every_item_is_ticked() {
        let mut s = fresh();
        assert_eq!(checklist_badge(&s), None);
        s.manual = (0..3)
            .map(|i| ManualItem {
                subject: format!("item {i}").into(),
                detail: "".into(),
            })
            .collect();
        s.hand_done = vec![true, false, false];
        assert_eq!(checklist_badge(&s), Some(pill("1/3", Tone::Warning)));
        // A short hand_done (the session not yet caught up) counts as unticked.
        s.hand_done = vec![true, true];
        assert_eq!(checklist_badge(&s), Some(pill("2/3", Tone::Warning)));
        s.hand_done = vec![true; 3];
        assert_eq!(checklist_badge(&s), Some(pill("3/3", Tone::Success)));
    }

    #[test]
    fn the_status_line_names_the_running_task_and_elapsed_time() {
        let mut s = fresh();
        assert_eq!(status_line(&s), "No README loaded");
        s.readme = Some(readme(false));
        assert_eq!(status_line(&s), "README: /home/u/Desktop/README.html");
        s.active = Some(KindName::Preview);
        s.preview = Some(run(KindName::Preview, false, 0));
        assert_eq!(status_line(&s), "Dry run - 2 of 5 tasks - Firewall - 1:15");
    }
}

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! Test hooks: environment variables that drive the app to a given state with
//! nobody at the keyboard, so a screen can be checked by screenshot
//! (`shoot.sh`). The same set as crates/gui's `app.rs`:
//!
//! | Variable | Effect |
//! |---|---|
//! | `PINNACLE_GUI_README=<path>` | load this README at start-up (`use_readme`) |
//! | `PINNACLE_GUI_SELECT=all` | tick every task once the README is in |
//! | `PINNACLE_GUI_TAB=<readme\|run\|results>` | open that tab once the README is in (ignored with the dry-run hook, which lands where the run does) |
//! | `PINNACLE_GUI_DRY_RUN=1` | start a dry run once the README is in |
//! | `PINNACLE_GUI_STAY=run` | stay on the Run tab when a run finishes |
//! | `PINNACLE_GUI_SHOW=apply` | after the dry run, open the real-run confirmation |
//! | `PINNACLE_GUI_SCREENSHOT=1` | no action; marks the launch as a capture |
//!
//! Any of these turns reduced motion on (`motion::reduced_motion_choice`), so
//! a capture shows every animation's end state; `PINNACLE_GUI_REDUCED_MOTION=0`
//! overrides that to record motion on purpose.
//!
//! When the hooked state is reached and nothing is in flight the app writes
//! [`SETTLED_MARKER`] to stderr once, which is what `shoot.sh` waits for.
//!
//! **No hook can start a real run.** [`next`] is the only place a hook makes
//! an action, and `start_real` is not among the ones it can make; a test pins
//! that.

use pinnacle_frontend::{Snapshot, TabName, WebAction};

pub const SETTLED_MARKER: &str = "PINNACLE_GUI_SETTLED";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub readme: Option<String>,
    pub tab: Option<TabName>,
    pub select_all: bool,
    pub dry_run: bool,
    pub stay_on_run: bool,
    pub show_apply: bool,
    pub screenshot: bool,
}

impl Plan {
    /// `var` reads one variable; the environment in the app, a map in tests.
    pub fn parse(var: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            readme: var("PINNACLE_GUI_README").filter(|p| !p.is_empty()),
            tab: var("PINNACLE_GUI_TAB").and_then(|t| match t.as_str() {
                "readme" => Some(TabName::Readme),
                "run" => Some(TabName::Run),
                "results" => Some(TabName::Results),
                _ => None,
            }),
            select_all: var("PINNACLE_GUI_SELECT").is_some_and(|v| v == "all"),
            dry_run: var("PINNACLE_GUI_DRY_RUN").is_some_and(|v| v == "1"),
            stay_on_run: var("PINNACLE_GUI_STAY").is_some_and(|v| v == "run"),
            show_apply: var("PINNACLE_GUI_SHOW").is_some_and(|v| v == "apply"),
            screenshot: var("PINNACLE_GUI_SCREENSHOT").is_some_and(|v| v == "1"),
        }
    }

    /// Whether any hook is set: the launch is a capture, not a person.
    pub fn any(&self) -> bool {
        *self != Self::default()
    }

    pub fn from_env() -> Self {
        Self::parse(|name| std::env::var(name).ok())
    }
}

/// The parts of a snapshot the hooks wait on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    /// Discovery or README parsing is under way.
    pub busy: bool,
    pub readme_path: String,
    pub readme_loaded: bool,
    pub active: bool,
    pub preview_finished: bool,
    pub apply_open: bool,
    pub error: bool,
}

impl View {
    pub fn of(s: &Snapshot) -> Self {
        Self {
            busy: s.discovering || s.inspecting,
            readme_path: s.readme_path.clone(),
            readme_loaded: s.readme.as_ref().is_some_and(|r| r.effective.is_some()),
            active: s.active.is_some(),
            preview_finished: s.preview.as_ref().is_some_and(|r| r.finished),
            apply_open: s.apply_dialog_open,
            error: s.error.is_some(),
        }
    }
}

/// Which steps have been taken.
#[derive(Debug, Clone, Default)]
pub struct Progress {
    readme_sent: bool,
    selected: bool,
    previewed: bool,
    apply_sent: bool,
    tab_set: bool,
    settled: bool,
}

/// Not `PartialEq`: `WebAction` is not, and it is not ours to change.
#[derive(Debug, Clone)]
pub enum Step {
    Send(WebAction),
    SetTab(TabName),
    /// The hooked state is reached; report it.
    Settled,
    Wait,
}

/// The next thing to do, given the latest snapshot. Called after every
/// snapshot; returns [`Step::Wait`] until there is something to do. Snapshots
/// can lag an action by one push, so each wait is on the state the action
/// leads to rather than on the action having been sent.
pub fn next(plan: &Plan, p: &mut Progress, v: &View) -> Step {
    if let Some(path) = &plan.readme
        && !p.readme_sent
    {
        p.readme_sent = true;
        return Step::Send(WebAction::UseReadme { path: path.clone() });
    }
    if v.busy
        || plan
            .readme
            .as_ref()
            .is_some_and(|path| *path != v.readme_path)
    {
        return Step::Wait;
    }
    // A README that failed to parse still settles, so the screenshot shows why.
    if v.readme_loaded || plan.readme.is_none() {
        if plan.select_all && !p.selected {
            p.selected = true;
            return Step::Send(WebAction::SelectAll { on: true });
        }
        if plan.dry_run {
            if !p.previewed {
                p.previewed = true;
                return Step::Send(WebAction::StartPreview);
            }
            let refused = v.error && !v.active;
            if !refused && (v.active || !v.preview_finished) {
                return Step::Wait;
            }
            if plan.show_apply && !refused {
                if !p.apply_sent {
                    p.apply_sent = true;
                    return Step::Send(WebAction::OpenApply);
                }
                if !v.apply_open && !v.error {
                    return Step::Wait;
                }
            }
        } else if let Some(tab) = plan.tab
            && !p.tab_set
        {
            p.tab_set = true;
            return Step::SetTab(tab);
        }
    }
    if p.settled {
        return Step::Wait;
    }
    p.settled = true;
    Step::Settled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Steps compared by their debug form, `Step` having no `PartialEq`.
    fn assert_steps(got: &[Step], want: &[Step]) {
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }

    fn assert_step(got: Step, want: Step) {
        assert_steps(&[got], &[want]);
    }

    fn plan(vars: &[(&str, &str)]) -> Plan {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Plan::parse(|k| map.get(k).cloned())
    }

    #[test]
    fn hooks_parse_only_their_documented_values() {
        assert_eq!(plan(&[]), Plan::default());
        let p = plan(&[
            ("PINNACLE_GUI_README", "/r.html"),
            ("PINNACLE_GUI_TAB", "results"),
            ("PINNACLE_GUI_SELECT", "all"),
            ("PINNACLE_GUI_DRY_RUN", "1"),
            ("PINNACLE_GUI_STAY", "run"),
            ("PINNACLE_GUI_SHOW", "apply"),
            ("PINNACLE_GUI_SCREENSHOT", "1"),
        ]);
        assert!(p.any());
        assert_eq!(p.readme.as_deref(), Some("/r.html"));
        assert_eq!(p.tab, Some(TabName::Results));
        assert!(p.select_all && p.dry_run && p.stay_on_run && p.show_apply && p.screenshot);
        let off = plan(&[
            ("PINNACLE_GUI_README", ""),
            ("PINNACLE_GUI_TAB", "settings"),
            ("PINNACLE_GUI_SELECT", "some"),
            ("PINNACLE_GUI_DRY_RUN", "yes"),
            ("PINNACLE_GUI_STAY", "results"),
            ("PINNACLE_GUI_SHOW", "real"),
            ("PINNACLE_GUI_SCREENSHOT", "yes"),
        ]);
        assert_eq!(off, Plan::default());
        assert!(!off.any());
    }

    /// Play the hooks against a fake session that does what each action
    /// asks, recording every action the hooks send.
    fn drive(plan: &Plan) -> (Vec<Step>, View) {
        let mut v = View {
            busy: true,
            ..View::default()
        };
        let mut p = Progress::default();
        let mut steps = Vec::new();
        for round in 0..50 {
            if round == 1 {
                v.busy = false; // discovery finished
            }
            let step = next(plan, &mut p, &v);
            match &step {
                Step::Send(WebAction::UseReadme { path }) => {
                    v.readme_path = path.clone();
                    v.readme_loaded = true;
                }
                Step::Send(WebAction::StartPreview) => v.preview_finished = true,
                Step::Send(WebAction::OpenApply) => v.apply_open = true,
                Step::Send(WebAction::StartReal) => panic!("a hook started a real run"),
                _ => {}
            }
            if !matches!(step, Step::Wait) {
                steps.push(step);
            }
        }
        (steps, v)
    }

    #[test]
    fn no_hooks_settle_once_discovery_is_done() {
        assert_steps(&drive(&Plan::default()).0, &[Step::Settled]);
    }

    #[test]
    fn the_full_hook_chain_stops_at_the_confirmation_and_never_starts_a_real_run() {
        let p = plan(&[
            ("PINNACLE_GUI_README", "/r.html"),
            ("PINNACLE_GUI_SELECT", "all"),
            ("PINNACLE_GUI_DRY_RUN", "1"),
            ("PINNACLE_GUI_SHOW", "apply"),
            ("PINNACLE_GUI_TAB", "results"),
        ]);
        let (steps, v) = drive(&p);
        assert_steps(
            &steps,
            &[
                Step::Send(WebAction::UseReadme {
                    path: "/r.html".into(),
                }),
                Step::Send(WebAction::SelectAll { on: true }),
                Step::Send(WebAction::StartPreview),
                Step::Send(WebAction::OpenApply),
                Step::Settled,
            ],
        );
        assert!(v.apply_open);
    }

    #[test]
    fn the_tab_hook_waits_for_the_readme_it_named() {
        let p = plan(&[
            ("PINNACLE_GUI_README", "/r.html"),
            ("PINNACLE_GUI_TAB", "run"),
        ]);
        let mut prog = Progress::default();
        let mut v = View::default();
        assert!(matches!(next(&p, &mut prog, &v), Step::Send(_)));
        // A snapshot from before the action: still the old path.
        assert_step(next(&p, &mut prog, &v), Step::Wait);
        v.readme_path = "/r.html".into();
        v.busy = true;
        assert_step(next(&p, &mut prog, &v), Step::Wait);
        v.busy = false;
        v.readme_loaded = true;
        assert_step(next(&p, &mut prog, &v), Step::SetTab(TabName::Run));
        assert_step(next(&p, &mut prog, &v), Step::Settled);
        assert_step(next(&p, &mut prog, &v), Step::Wait);
    }

    #[test]
    fn a_refused_dry_run_settles_instead_of_waiting_forever() {
        let p = plan(&[
            ("PINNACLE_GUI_DRY_RUN", "1"),
            ("PINNACLE_GUI_SHOW", "apply"),
        ]);
        let mut prog = Progress::default();
        let mut v = View::default();
        assert_step(next(&p, &mut prog, &v), Step::Send(WebAction::StartPreview));
        assert_step(next(&p, &mut prog, &v), Step::Wait);
        v.error = true;
        assert_step(next(&p, &mut prog, &v), Step::Settled);
    }

    #[test]
    fn a_readme_that_fails_to_parse_still_settles() {
        let p = plan(&[
            ("PINNACLE_GUI_README", "/missing.html"),
            ("PINNACLE_GUI_DRY_RUN", "1"),
        ]);
        let mut prog = Progress::default();
        let v = View {
            readme_path: "/missing.html".into(),
            ..View::default()
        };
        assert!(matches!(next(&p, &mut prog, &v), Step::Send(_)));
        assert_step(next(&p, &mut prog, &v), Step::Settled);
    }
}

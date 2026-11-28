// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The window's root view: top bar, sidebar, the current tab, status bar,
//! banners, toast and overlays. Everything it shows comes from the session's
//! latest snapshot; the only state it keeps itself is which tab is open and
//! how far the test hooks have got.
//!
//! The tabs and overlays are entities created once here and owned for the
//! life of the window; their pattern is in `tabs/mod.rs`. Nothing about a tab's
//! content belongs in this file.

use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use pinnacle_frontend::{Snapshot, TabName, WebAction};

use crate::hooks::{self, Step};
use crate::overlays::{apply::ApplyDialog, file_browser::FileBrowser, locations::LocationsPicker};
use crate::session::{Connection, Session};
use crate::status::{self, Pill};
use crate::tabs::{self, readme::ReadmeTab, results::ResultsTab, run::RunTab};
use crate::theme::{self, Tone, c};

const SIDEBAR_WIDTH: f32 = 220.;

/// Long enough after the hooked state is reached for the frame showing it to
/// be on screen, which is what a screenshot needs.
const SETTLE_DELAY: Duration = Duration::from_millis(800);

pub struct DesktopApp {
    session: Entity<Session>,
    readme: Entity<ReadmeTab>,
    run: Entity<RunTab>,
    results: Entity<ResultsTab>,
    locations: Entity<LocationsPicker>,
    browser: Entity<FileBrowser>,
    apply: Entity<ApplyDialog>,
    /// The open tab; `None` until the first snapshot says where to start.
    tab: Option<TabName>,
    /// The snapshot the last update saw, to notice what changed.
    last: Option<Arc<Snapshot>>,
    hooks: hooks::Plan,
    progress: hooks::Progress,
    _session_changed: Subscription,
}

impl DesktopApp {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = cx.new(Session::new);
        let _session_changed =
            cx.observe(&session, |this: &mut Self, _, cx| this.session_changed(cx));
        let close = session.clone();
        window.on_window_should_close(cx, move |_, cx| {
            // Closing waits for the backend: a run's current task finishes
            // and its log is written before the app exits.
            close.update(cx, |s, cx| {
                if s.client().is_none() {
                    cx.quit();
                } else {
                    s.quit(cx);
                }
            });
            false
        });
        Self {
            readme: cx.new(|cx| ReadmeTab::new(session.clone(), window, cx)),
            run: cx.new(|cx| RunTab::new(session.clone(), window, cx)),
            results: cx.new(|cx| ResultsTab::new(session.clone(), window, cx)),
            locations: cx.new(|cx| LocationsPicker::new(session.clone(), window, cx)),
            browser: cx.new(|cx| FileBrowser::new(session.clone(), window, cx)),
            apply: cx.new(|cx| ApplyDialog::new(session.clone(), window, cx)),
            session,
            tab: None,
            last: None,
            hooks: hooks::Plan::from_env(),
            progress: hooks::Progress::default(),
            _session_changed,
        }
    }

    fn session_changed(&mut self, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        if matches!(session.connection(), Connection::Connecting) {
            // A retry: start the tab and the hooks' view over.
            self.last = None;
        }
        let Some(snap) = session.snapshot() else {
            cx.notify();
            return;
        };
        if self.last.as_ref().is_some_and(|l| Arc::ptr_eq(l, &snap)) {
            cx.notify();
            return;
        }
        self.tab = Some(follow_tab(
            self.tab,
            self.last.as_deref(),
            &snap,
            self.hooks.stay_on_run,
        ));
        self.last = Some(snap.clone());
        self.drive_hooks(&snap, cx);
        cx.notify();
    }

    fn drive_hooks(&mut self, snap: &Snapshot, cx: &mut Context<Self>) {
        let view = hooks::View::of(snap);
        loop {
            match hooks::next(&self.hooks, &mut self.progress, &view) {
                Step::Wait => return,
                Step::Send(action) => tabs::act(&self.session, action, cx),
                Step::SetTab(tab) => self.select_tab(tab, cx),
                Step::Settled => {
                    cx.spawn(async move |_, cx| {
                        cx.background_executor().timer(SETTLE_DELAY).await;
                        eprintln!("{}", hooks::SETTLED_MARKER);
                    })
                    .detach();
                    return;
                }
            }
        }
    }

    fn select_tab(&mut self, tab: TabName, cx: &mut Context<Self>) {
        self.tab = Some(tab);
        // The session keeps the tab too, so the helper's other watchers and a
        // reconnect agree with what is on screen.
        tabs::act(&self.session, WebAction::SetTab { tab }, cx);
        cx.notify();
    }

    fn top_bar(&self, snap: &Snapshot) -> impl IntoElement {
        h_bar()
            .border_b_1()
            .py(px(10.))
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::BOLD)
                    .child("PinnacleCyPat"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(c(theme::MUTED))
                    .child(snap.version.clone()),
            )
            .child(div().flex_1())
            .child(pill_el(&status::privilege_pill(snap)))
            .child(pill_el(&status::readme_pill(snap)))
            .child(pill_el(&status::run_pill(snap)))
    }

    fn sidebar(&self, snap: &Snapshot, cx: &mut Context<Self>) -> impl IntoElement {
        let current = self.tab.unwrap_or(snap.tab);
        let nav = [
            (TabName::Readme, "README"),
            (TabName::Run, "Run"),
            (TabName::Results, "Results"),
        ]
        .map(|(tab, title)| {
            let selected = current == tab;
            div()
                .id(SharedString::from(format!("nav-{title}")))
                .flex()
                .items_center()
                .px(px(12.))
                .py(px(8.))
                .rounded(px(8.))
                .cursor_pointer()
                .font_weight(FontWeight::SEMIBOLD)
                .when(selected, |d| {
                    d.bg(c(theme::ACCENT_SOFT)).text_color(c(theme::ACCENT))
                })
                .when(!selected, |d| d.hover(|s| s.bg(c(theme::HOVER))))
                .child(div().flex_1().child(title))
                .children(status::tab_badge(snap, tab).map(|p| pill_el(&p)))
                .on_click(cx.listener(move |this, _, _, cx| this.select_tab(tab, cx)))
        });

        let items = snap.manual.iter().enumerate().map(|(i, m)| {
            let done = snap.hand_done.get(i).copied().unwrap_or(false);
            let session = self.session.clone();
            div()
                .text_color(c(if done { theme::MUTED } else { theme::TEXT }))
                .child(
                    Checkbox::new(("hand-done", i))
                        .label(m.subject.to_string())
                        .tooltip(m.detail.to_string())
                        .checked(done)
                        .on_click(move |on: &bool, _, cx| {
                            tabs::act(&session, WebAction::SetHandDone { index: i, on: *on }, cx)
                        }),
                )
        });

        div()
            .id("sidebar")
            .flex_none()
            .w(px(SIDEBAR_WIDTH))
            .h_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(4.))
            .p(px(12.))
            .bg(c(theme::SIDEBAR))
            .border_r_1()
            .border_color(c(theme::BORDER))
            .children(nav)
            .child(div().my(px(10.)).h(px(1.)).bg(c(theme::BORDER)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Do by hand")
                    .children(status::checklist_badge(snap).map(|p| pill_el(&p))),
            )
            .children(
                snap.manual.is_empty().then(|| {
                    theme::muted("Load a README to see what it asks for by hand.").text_xs()
                }),
            )
            .child(div().flex().flex_col().gap(px(6.)).children(items))
    }

    fn banners(&self, snap: &Snapshot, cx: &mut Context<Self>) -> impl IntoElement {
        let session_error = snap.error.clone().map(|e| {
            let session = self.session.clone();
            banner(e, "dismiss-session-error", move |_, _, cx| {
                tabs::act(&session, WebAction::DismissError, cx)
            })
        });
        let action_error = self.session.read(cx).action_error().map(|e| {
            let session = self.session.clone();
            banner(e.to_string(), "dismiss-action-error", move |_, _, cx| {
                session.update(cx, |s, cx| s.dismiss_action_error(cx))
            })
        });
        let any = session_error.is_some() || action_error.is_some();
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .when(any, |d| {
                d.px(px(tabs::PAGE_PADDING.0)).pt(px(tabs::PAGE_PADDING.1))
            })
            .children(session_error)
            .children(action_error)
    }

    fn current_tab(&self, snap: &Snapshot) -> AnyView {
        match self.tab.unwrap_or(snap.tab) {
            TabName::Readme => self.readme.clone().into(),
            TabName::Run => self.run.clone().into(),
            TabName::Results => self.results.clone().into(),
        }
    }

    fn overlays(&self, snap: &Snapshot, cx: &App) -> Vec<AnyElement> {
        let mut out = Vec::new();
        if snap.locations_open {
            out.push(scrim("scrim-locations", self.locations.clone().into()));
        }
        if self.session.read(cx).browsing().is_some() {
            out.push(scrim("scrim-browser", self.browser.clone().into()));
        }
        if snap.apply_dialog_open {
            out.push(scrim("scrim-apply", self.apply.clone().into()));
        }
        out
    }

    /// Before the first snapshot, and when the backend is gone.
    fn connection_screen(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let session = self.session.read(cx);
        let body = match session.connection() {
            Connection::Failed(why) => {
                theme::card()
                    .w(px(520.))
                    .child(theme::page_title(
                        "PinnacleCyPat could not start",
                        Some(why.clone().into()),
                    ))
                    .child(div().flex().justify_end().child(
                        theme::primary_button("retry", "Retry").on_click(cx.listener(
                            |this, _, _, cx| this.session.update(cx, |s, cx| s.connect(cx)),
                        )),
                    ))
            }
            _ if session.snapshot().is_none() => {
                theme::card().w(px(520.)).child(theme::page_title(
                    "Starting PinnacleCyPat...",
                    Some(
                        if cfg!(windows) {
                            "Connecting to the session."
                        } else {
                            "If a password prompt appears, answer it: the changes need root."
                        }
                        .into(),
                    ),
                ))
            }
            _ if session.quitting() => theme::card().w(px(520.)).child(theme::page_title(
                "Closing...",
                Some("Waiting for the current task to finish and the log to be written.".into()),
            )),
            _ => return None,
        };
        Some(
            div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(c(theme::BG))
                .text_color(c(theme::TEXT))
                .child(body)
                .into_any_element(),
        )
    }
}

impl Render for DesktopApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(screen) = self.connection_screen(cx) {
            return screen;
        }
        let Some(snap) = self.session.read(cx).snapshot() else {
            return div().into_any_element();
        };
        div()
            .size_full()
            .relative()
            .bg(c(theme::BG))
            .text_color(c(theme::TEXT))
            .text_sm()
            .child(
                div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .child(self.top_bar(&snap))
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .flex()
                            .child(self.sidebar(&snap, cx))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .h_full()
                                    .flex()
                                    .flex_col()
                                    .child(self.banners(&snap, cx))
                                    .child(div().flex_1().min_h_0().child(self.current_tab(&snap))),
                            ),
                    )
                    .child(
                        h_bar()
                            .border_t_1()
                            .py(px(6.))
                            .text_xs()
                            .text_color(c(theme::MUTED))
                            .child(status::status_line(&snap)),
                    ),
            )
            .children(snap.toast.as_ref().map(|t| {
                let tone = if t.success {
                    Tone::Success
                } else {
                    Tone::Danger
                };
                div()
                    .absolute()
                    .right(px(20.))
                    .bottom(px(44.))
                    .px(px(16.))
                    .py(px(12.))
                    .bg(c(theme::SURFACE))
                    .border_1()
                    .border_color(tone.fg())
                    .rounded(px(theme::RADIUS))
                    .shadow_md()
                    .text_color(tone.fg())
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(t.text.clone())
            }))
            .children(self.overlays(&snap, cx))
            .into_any_element()
    }
}

/// Which tab to show after `snap`, given the one showing and the snapshot
/// before it. The web page's rule: start where the session is; follow the
/// session when it moves (a README loaded, continuing without one); go to Run
/// when a run starts and to Results when it finishes. Otherwise the person's
/// choice stands.
pub fn follow_tab(
    current: Option<TabName>,
    prev: Option<&Snapshot>,
    snap: &Snapshot,
    stay_on_run: bool,
) -> TabName {
    let mut tab = current.unwrap_or(snap.tab);
    if let Some(prev) = prev {
        if prev.tab != snap.tab {
            tab = snap.tab;
        }
        if prev.active.is_none() && snap.active.is_some() {
            tab = TabName::Run;
        }
        if prev.active.is_some() && snap.active.is_none() && snap.latest_finished.is_some() {
            tab = TabName::Results;
        }
    }
    if stay_on_run && tab == TabName::Results {
        tab = TabName::Run;
    }
    tab
}

/// A full-width bar on the surface colour: the top bar and the status bar.
fn h_bar() -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(8.))
        .px(px(18.))
        .bg(c(theme::SURFACE))
        .border_color(c(theme::BORDER))
}

fn pill_el(p: &Pill) -> AnyElement {
    theme::pill(p.text.clone(), p.tone).into_any_element()
}

fn banner(
    text: String,
    id: &'static str,
    dismiss: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    theme::callout(Tone::Danger)
        .child(div().flex_1().child(text))
        .child(theme::secondary_button(id, "Dismiss").on_click(dismiss))
}

/// A modal's backdrop: covers the window, swallows clicks meant for the page
/// beneath, and centres the overlay's card.
fn scrim(id: &'static str, overlay: AnyView) -> AnyElement {
    div()
        .id(id)
        .absolute()
        .inset_0()
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .bg(theme::ca(theme::SCRIM))
        .child(overlay)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::follow_tab;
    use crate::status::tests::fresh;
    use pinnacle_frontend::{KindName, TabName};

    #[test]
    fn the_first_snapshot_chooses_the_starting_tab() {
        let mut s = fresh();
        s.tab = TabName::Run;
        assert_eq!(follow_tab(None, None, &s, false), TabName::Run);
    }

    #[test]
    fn the_persons_tab_choice_stands_until_the_session_moves() {
        let prev = fresh();
        let mut s = fresh();
        assert_eq!(
            follow_tab(Some(TabName::Results), Some(&prev), &s, false),
            TabName::Results
        );
        s.tab = TabName::Run;
        assert_eq!(
            follow_tab(Some(TabName::Results), Some(&prev), &s, false),
            TabName::Run
        );
    }

    #[test]
    fn a_run_moves_to_run_then_to_results_unless_told_to_stay() {
        let idle = fresh();
        let mut running = fresh();
        running.active = Some(KindName::Preview);
        assert_eq!(
            follow_tab(Some(TabName::Readme), Some(&idle), &running, false),
            TabName::Run
        );
        let mut done = fresh();
        done.latest_finished = Some(KindName::Preview);
        assert_eq!(
            follow_tab(Some(TabName::Run), Some(&running), &done, false),
            TabName::Results
        );
        assert_eq!(
            follow_tab(Some(TabName::Run), Some(&running), &done, true),
            TabName::Run
        );
    }
}

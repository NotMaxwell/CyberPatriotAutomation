// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The window's root view: top bar, sidebar, the current tab, status bar,
//! banners, toast and overlays. Everything it shows comes from the session's
//! latest snapshot; the only state it keeps itself is which tab is open, how
//! far the test hooks have got, and what is mid-animation (the tab fading
//! out, the toast on its way out, the hovered sidebar item).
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
use crate::motion::{self, Exit};
use crate::overlays::{apply::ApplyDialog, file_browser::FileBrowser, locations::LocationsPicker};
use crate::session::{Connection, Session};
use crate::status::{self, Pill};
use crate::tabs::{self, readme::ReadmeTab, results::ResultsTab, run::RunTab};
use crate::theme::{self, Tone, c};

const SIDEBAR_WIDTH: f32 = 220.;
/// Sidebar items have a fixed height so the active indicator, drawn once
/// behind them, can slide to an item by arithmetic instead of measuring.
const NAV_ITEM_HEIGHT: f32 = 36.;
const NAV_GAP: f32 = 4.;
const NAV: [(TabName, &str); 3] = [
    (TabName::Readme, "README"),
    (TabName::Run, "Run"),
    (TabName::Results, "Results"),
];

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
    /// The tab being switched away from, drawn fading out beneath the new
    /// one until its exit ends.
    leaving: Option<(TabName, Exit)>,
    /// The sidebar item under the pointer, for its hover tint.
    nav_hover: Option<TabName>,
    nav_focus: [FocusHandle; 3],
    /// The toast on screen, which can outlive the snapshot's: it stays while
    /// hovered and then plays its exit.
    toast: Option<ShownToast>,
    /// The snapshot the last update saw, to notice what changed.
    last: Option<Arc<Snapshot>>,
    hooks: hooks::Plan,
    progress: hooks::Progress,
    _session_changed: Subscription,
}

struct ShownToast {
    text: String,
    success: bool,
    /// Tells one toast from the next, so each one slides in.
    generation: u64,
    hovered: bool,
    exit: Option<Exit>,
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
            leaving: None,
            nav_hover: None,
            nav_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            toast: None,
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
        let tab = follow_tab(
            self.tab,
            self.last.as_deref(),
            &snap,
            self.hooks.stay_on_run,
        );
        self.show_tab(tab, cx);
        self.sync_toast(&snap, cx);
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

    /// Put `tab` on screen, keeping the one it replaces for its fade-out.
    fn show_tab(&mut self, tab: TabName, cx: &App) {
        if let Some(old) = self.tab
            && old != tab
            && !cx.reduce_motion()
        {
            self.leaving = Some((old, Exit::new(motion::FAST)));
        }
        self.tab = Some(tab);
    }

    fn select_tab(&mut self, tab: TabName, cx: &mut Context<Self>) {
        self.show_tab(tab, cx);
        // The session keeps the tab too, so the helper's other watchers and a
        // reconnect agree with what is on screen.
        tabs::act(&self.session, WebAction::SetTab { tab }, cx);
        cx.notify();
    }

    /// Follow the snapshot's toast. A new one replaces what is shown; when
    /// the snapshot drops it, it leaves, unless the pointer is on it, which
    /// holds it until the pointer moves away.
    fn sync_toast(&mut self, snap: &Snapshot, cx: &App) {
        match (&snap.toast, &mut self.toast) {
            (Some(t), Some(shown)) if shown.text == t.text && shown.success == t.success => {
                shown.exit = None;
            }
            (Some(t), shown) => {
                let generation = shown.as_ref().map_or(0, |s| s.generation + 1);
                self.toast = Some(ShownToast {
                    text: t.text.clone(),
                    success: t.success,
                    generation,
                    hovered: false,
                    exit: None,
                });
            }
            (None, Some(shown)) if !shown.hovered && shown.exit.is_none() => {
                if cx.reduce_motion() {
                    self.toast = None;
                } else {
                    shown.exit = Some(Exit::new(motion::FAST));
                }
            }
            (None, _) => {}
        }
    }

    fn toast_hovered(&mut self, hovered: bool, cx: &mut Context<Self>) {
        if let Some(shown) = &mut self.toast {
            shown.hovered = hovered;
        }
        if !hovered && let Some(snap) = self.session.read(cx).snapshot() {
            self.sync_toast(&snap, cx);
        }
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
            .child(pill_el("pill-privilege", &status::privilege_pill(snap)))
            .child(pill_el("pill-readme", &status::readme_pill(snap)))
            .child(pill_el("pill-run", &status::run_pill(snap)))
    }

    fn sidebar(&self, snap: &Snapshot, cx: &mut Context<Self>) -> impl IntoElement {
        let current = self.tab.unwrap_or(snap.tab);
        let current_ix = NAV.iter().position(|(t, _)| *t == current).unwrap_or(0);
        let nav = NAV.iter().enumerate().map(|(i, &(tab, title))| {
            let selected = current == tab;
            let hovered = self.nav_hover == Some(tab) && !selected;
            let item = div()
                .id(SharedString::from(format!("nav-{title}")))
                .track_focus(&self.nav_focus[i])
                .flex()
                .items_center()
                .h(px(NAV_ITEM_HEIGHT))
                .px(px(12.))
                .rounded(px(theme::CONTROL_RADIUS))
                .cursor_pointer()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(c(if selected { theme::ACCENT } else { theme::TEXT }))
                .focus_visible(|s| s.shadow(theme::focus_ring()))
                .child(div().flex_1().child(title))
                .children(
                    status::tab_badge(snap, tab).map(|p| pill_el(format!("badge-{title}"), &p)),
                )
                .on_hover(cx.listener(move |this, on: &bool, _, cx| {
                    if *on {
                        this.nav_hover = Some(tab);
                    } else if this.nav_hover == Some(tab) {
                        this.nav_hover = None;
                    }
                    cx.notify();
                }))
                .on_key_down(cx.listener(move |this, e: &KeyDownEvent, _, cx| {
                    if matches!(e.keystroke.key.as_str(), "enter" | "space") {
                        this.select_tab(tab, cx);
                    }
                }))
                .on_click(cx.listener(move |this, _, _, cx| this.select_tab(tab, cx)));
            motion::toward(
                item,
                ("nav-hover", i),
                if hovered { 1. } else { 0. },
                motion::FAST,
                |el, v| el.when(v > 0.01, |el| el.bg(c(theme::HOVER).opacity(v.min(1.)))),
            )
        });
        // One indicator for the whole list, drawn first so it sits under the
        // items, gliding to the open tab: it shows where you came from and
        // where you went, which a background per item cannot.
        let indicator = motion::toward(
            div()
                .absolute()
                .left_0()
                .right_0()
                .h(px(NAV_ITEM_HEIGHT))
                .rounded(px(theme::CONTROL_RADIUS))
                .bg(c(theme::ACCENT_SOFT))
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .top(px(9.))
                        .h(px(NAV_ITEM_HEIGHT - 18.))
                        .w(px(3.))
                        .rounded_full()
                        .bg(c(theme::ACCENT)),
                ),
            "nav-indicator",
            current_ix as f32 * (NAV_ITEM_HEIGHT + NAV_GAP),
            motion::BASE,
            |el, y| el.top(px(y)),
        );
        let nav = div()
            .relative()
            .flex()
            .flex_col()
            .gap(px(NAV_GAP))
            .child(indicator)
            .children(nav);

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
            .child(nav)
            .child(div().my(px(10.)).h(px(1.)).bg(c(theme::BORDER)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Do by hand")
                    .children(status::checklist_badge(snap).map(|p| pill_el("badge-hand", &p))),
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

    fn tab_view(&self, tab: TabName) -> AnyView {
        match tab {
            TabName::Readme => self.readme.clone().into(),
            TabName::Run => self.run.clone().into(),
            TabName::Results => self.results.clone().into(),
        }
    }

    /// The open tab rising into place over the one it replaced, which fades
    /// out beneath it. Each sits under its own tab's id, the id it had while
    /// open, so the outgoing tab keeps its element state (its cards do not
    /// replay their entrance while it fades) and the incoming one, not drawn
    /// last frame, starts its entrance fresh.
    fn tab_area(&mut self, snap: &Snapshot, window: &mut Window) -> impl IntoElement {
        let current = self.tab.unwrap_or(snap.tab);
        if self
            .leaving
            .is_some_and(|(t, exit)| t == current || exit.done())
        {
            self.leaving = None;
        }
        let layer = |tab: TabName, view: AnyView| {
            motion::rise(
                div().size_full().child(view),
                ("tab", tab as usize),
                Duration::ZERO,
                motion::BASE,
                motion::TAB_RISE,
            )
        };
        let leaving = self.leaving.map(|(tab, exit)| {
            window.request_animation_frame();
            div()
                .absolute()
                .inset_0()
                .opacity(1. - exit.progress())
                .child(layer(tab, self.tab_view(tab)))
        });
        div()
            .flex_1()
            .min_h_0()
            .relative()
            .children(leaving)
            .child(layer(current, self.tab_view(current)))
    }

    fn toast_el(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.exit.is_some_and(|e| e.done()))
        {
            self.toast = None;
        }
        let shown = self.toast.as_ref()?;
        let tone = if shown.success {
            Tone::Success
        } else {
            Tone::Danger
        };
        let leave = shown.exit.map_or(0., |e| {
            window.request_animation_frame();
            e.progress()
        });
        let card = div()
            .id("toast")
            .flex()
            .items_center()
            .gap(px(10.))
            .px(px(16.))
            .py(px(12.))
            .bg(c(theme::SURFACE))
            .border_1()
            .border_color(tone.fg().opacity(0.5))
            .rounded(px(theme::RADIUS))
            .shadow_lg()
            .text_color(tone.fg())
            .font_weight(FontWeight::SEMIBOLD)
            .child(div().size(px(8.)).rounded_full().bg(tone.fg()))
            .child(shown.text.clone())
            .on_hover(cx.listener(|this, on: &bool, _, cx| this.toast_hovered(*on, cx)));
        // In from the right on the standard curve; out downwards, eased in,
        // from wherever the entrance had got to.
        let card = card.with_animation(
            motion::keyed("toast-in", shown.generation),
            motion::delayed(Duration::ZERO, motion::BASE, motion::ease_out),
            move |el, v| {
                el.opacity(v * (1. - leave))
                    .left(px(24. * (1. - v)))
                    .top(px(12. * leave))
            },
        );
        Some(
            div()
                .absolute()
                .right(px(20.))
                .bottom(px(44.))
                .child(card)
                .into_any_element(),
        )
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
                    .child(div().flex().justify_end().child(motion::pressable(
                        "retry-lift",
                        theme::primary_button("retry", "Retry").on_click(cx.listener(
                            |this, _, _, cx| this.session.update(cx, |s, cx| s.connect(cx)),
                        )),
                        true,
                    )))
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
                .child(motion::rise(
                    body,
                    "connection-card",
                    Duration::ZERO,
                    motion::SLOW,
                    motion::RISE,
                ))
                .into_any_element(),
        )
    }
}

impl Render for DesktopApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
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
            .text_size(px(theme::TEXT_BODY))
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
                                    .child(self.tab_area(&snap, window)),
                            ),
                    )
                    .child(
                        h_bar()
                            .border_t_1()
                            .py(px(6.))
                            .text_xs()
                            .text_color(c(theme::MUTED))
                            .child(theme::tabular(div()).child(status::status_line(&snap))),
                    ),
            )
            .children(self.toast_el(window, cx))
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

/// A status pill that pops when its wording changes, and breathes while it
/// describes something under way.
fn pill_el(name: impl Into<SharedString>, p: &Pill) -> AnyElement {
    let name = name.into();
    let popped = motion::pop(
        theme::pill(p.text.clone(), p.tone),
        motion::keyed("pill", (name.as_ref(), &p.text, p.tone as u8)),
    );
    if p.live {
        motion::pulse(div().flex_none().child(popped), (name, 0usize)).into_any_element()
    } else {
        popped.into_any_element()
    }
}

/// An error across the top of the content area. It slides down into place
/// as it appears, and again when its text changes; it is on screen from the
/// first frame, so the error is eased, never delayed.
fn banner(
    text: String,
    id: &'static str,
    dismiss: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let key = motion::keyed(id, &text);
    motion::rise(
        theme::callout(Tone::Danger)
            .child(div().flex_1().min_w_0().child(text))
            .child(motion::pressable(
                (id, 1usize),
                theme::secondary_button(id, "Dismiss").on_click(dismiss),
                true,
            )),
        key,
        Duration::ZERO,
        motion::BASE,
        -motion::RISE,
    )
}

/// A modal's backdrop: covers the window, swallows clicks meant for the page
/// beneath, and centres the overlay's card. The scrim fades in and the card
/// rises and fades in on the slow standard curve, with no spring: these
/// dialogs gate real changes and should arrive deliberately. The scrim
/// occludes from the first frame, so the page is never clickable mid-fade.
fn scrim(id: &'static str, overlay: AnyView) -> AnyElement {
    modal(id, div().child(overlay))
}

/// [`scrim`] around a card a tab draws over itself (the Results tab's run
/// log), so it arrives the way the shell's overlays do. The card itself
/// rises, with no wrapper, so a height relative to the window still works.
pub(crate) fn modal<E: IntoElement + Styled + 'static>(id: &'static str, card: E) -> AnyElement {
    let scrim = theme::ca(theme::SCRIM);
    div()
        .id(id)
        .absolute()
        .inset_0()
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .child(motion::rise(
            card,
            (id, 1usize),
            Duration::ZERO,
            motion::SLOW,
            motion::RISE,
        ))
        .with_animation(
            (id, 0usize),
            motion::delayed(Duration::ZERO, motion::BASE, motion::ease_out),
            move |el, v| el.bg(scrim.opacity(v)),
        )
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

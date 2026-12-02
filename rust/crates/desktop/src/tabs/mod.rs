// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The three tabs. Each is its own GPUI entity in its own file, so each can be
//! built without touching `app.rs` or another tab.
//!
//! **The pattern every tab (and every overlay in `overlays/`) follows:**
//!
//! ```ignore
//! pub struct RunTab {
//!     session: Entity<Session>,
//!     _session_changed: Subscription,
//!     // tab-local state: Entity<InputState>, drafts, filters, scroll handles...
//! }
//!
//! impl RunTab {
//!     pub fn new(session: Entity<Session>, window: &mut Window, cx: &mut Context<Self>) -> Self;
//! }
//!
//! impl Render for RunTab { /* reads the snapshot, draws the tab */ }
//! ```
//!
//! `app.rs` creates each one once, when the window opens, and keeps it for the
//! life of the window, so tab-local state survives switching tabs.
//!
//! - **Snapshot**: `self.session.read(cx).snapshot()` gives
//!   `Option<Arc<Snapshot>>` (`None` only before the first push, and the app
//!   draws no tab then). Read it at the top of `render`.
//! - **Actions**: [`act`]`(&self.session, WebAction::..., cx)`. The effect
//!   arrives as a later snapshot; a refusal shows in the app's error banner.
//!   Never mirror the session's state locally: render what the snapshot says.
//! - **Client** (`ls`, `log`): `self.session.read(cx).client()` gives
//!   `Option<Arc<HostClient>>`; await its async methods inside
//!   `cx.spawn(async move |this, cx| ...)` and store the answer on `self`
//!   through `this.update(cx, ..)`. `overlays/file_browser.rs` does this.
//! - **Re-rendering**: the `_session_changed` subscription ([`observe_session`])
//!   re-renders the tab on every snapshot.
//! - **Layout**: the app gives a tab the central area as a flex column below
//!   any error banner, with no padding and no scrolling: a tab pads itself
//!   ([`PAGE_PADDING`]) and scrolls what it needs to, so a tab can keep a
//!   header fixed above a scrolling list.
//! - **Shared UI**: `crate::theme` (palette, `card`, `pill`, `stat_tile`,
//!   `page_title`, `section_title`, `callout`, buttons, `tabular`,
//!   `focus_ring`, the `TEXT_*` type scale) and `crate::status`
//!   (snapshot-derived wording).
//!
//! # Motion
//!
//! Every animation goes through `crate::motion`; never call `with_animation`
//! with your own timings. The rule: motion explains a state change or
//! confirms an action, and nothing else moves. The table below is the spec.
//!
//! **What the shell already does — do not repeat it in a tab:** the tab's
//! whole content fades in and rises 6 px when the tab is switched to (and
//! the old tab fades out beneath it); overlays get a scrim fade and a
//! slow rise from `app.rs`'s `scrim`, so an overlay never animates its own
//! card; error banners, toasts, top-bar pills and sidebar badges are handled.
//! A modal a tab draws over itself (the Results tab's run log) goes through
//! `crate::app::modal(id, card)` for the same entrance.
//!
//! **Reduced motion** is decided once (`motion::install`): with
//! `PINNACLE_GUI_REDUCED_MOTION=1`, or any screenshot hook, every helper
//! draws its end state with no frames. Never check it yourself, never make
//! content depend on an animation finishing.
//!
//! **Ids decide when an animation plays.** One-shot animations remember
//! their progress under their element id while the element keeps being
//! drawn: the same id on the next snapshot does not replay. A new id
//! replays, so put the changed value in the id with
//! `motion::keyed(name, value)` to animate on change. Ids must be unique
//! within the tab (`("task-row", index)`, `keyed("ledger", &row.id)`).
//! Content hidden then shown again (a tab switched away and back) replays
//! its entrance; that is intended.
//!
//! | Helper (signature) | One line in a tab | Use for |
//! |---|---|---|
//! | `enter(el, id, index) -> AnimationElement<E>` | `motion::enter(theme::card(), ("card", i), i)` | cards on a page, items of a short list: fade + rise 8 px, staggered 30 ms, capped at 8 |
//! | `fade_in(el, id)` | `motion::fade_in(empty_card, "results-empty")` | empty states, a new live-output line (`("line", n)`) |
//! | `fade_in_after(el, id, delay)` | `motion::fade_in_after(callout, "x", motion::INSTANT)` | something that should land just after its container |
//! | `pop(el, id)` | `motion::pop(theme::pill(t, tone), motion::keyed("row-pill", (i, &t)))` | a pill/badge appearing or changing value (gentle spring, small things only) |
//! | `pulse(el, id)` | `motion::pulse(theme::pill("Running", Tone::Accent), ("running", i))` | the one pill/dot describing work under way now; drop it when the work stops. At most one per view (each loop redraws the window at 15 fps) |
//! | `count_up(id, value, decimals) -> AnimationElement<Div>` | `theme::stat_tile("Fixed", motion::count_up("stat-fixed", n as f64, 0), tone)` | stat tiles: counts up from 0 on first show, then updates in place |
//! | `ease_width(el, id, fraction)` | `motion::ease_width(div().h_full().bg(c(ACCENT)), "run-progress", done as f32 / total as f32)` | a progress bar's fill (inside a track of known width) |
//! | `toward(el, id, target, duration, \|el, v\| ..)` | `motion::toward(bar, ("sel", i), sel as u8 as f32, motion::FAST, \|el, v\| el.w(px(3. * v)))` | any value that should glide (selected-row accent bar, a stepper connector filling) |
//! | `flash(el, id, generation, tone)` | `motion::flash(row, ("row", i), self.changes.observe(i, &status), Tone::Success)` | a row whose state just changed: Done flashes success, Failed flashes danger (then sets its own danger-soft background) |
//! | `shimmer(el, id)` + `skeleton_block(width, height) -> Div` | `motion::shimmer(theme::card().child(motion::skeleton_block(relative(0.7), 14.)), "readme-skel")` | placeholders while parsing a README or discovering, instead of a bare spinner. One `shimmer` around the whole skeleton, never one per block: each loop redraws the window |
//! | `pressable(id, button, enabled) -> Stateful<Div>` | `motion::pressable("save-lift", theme::primary_button("save", "Save"), can_save)` | primary and secondary buttons: 1 px hover lift, deeper shadow, settles on press. **Not** danger buttons |
//! | `hover_lift(card) -> Div` | `motion::hover_lift(theme::card())` | cards that are clickable or invite a look; not every card |
//! | `Feedback` (`trigger(cx)`, `on()`, `label(idle, done)`) | `self.copied.label("Copy", "Copied")`; on click `this.copied.trigger(cx)` | "Copied" / "Saved" for 1.5 s; keep one per button on the view |
//! | `Changes<K, V>` (`observe(key, &value) -> u32`, `clear()`) | `let g = self.row_changes.observe(i, &row.status);` | the generation for `flash`; 0 until the value actually changes, so showing a row never flashes it |
//! | `theme::tabular(el)` | `theme::tabular(div()).child(theme::duration(secs))` | every count, time and `n/m` that changes in place |
//!
//! Tokens, if a helper does not fit: `INSTANT` 80 ms (press), `FAST` 140 ms
//! (hover, toggle), `BASE` 220 ms (enter), `SLOW` 320 ms (dialogs),
//! `EMPHASIS` 450 ms (count-up, progress); `ease_out` entering, `ease_in`
//! leaving, `gentle_spring` small affordances only; `rise(el, id, delay,
//! duration, distance)` and `delayed(delay, duration, easing)` build custom
//! one-shots from them.
//!
//! **Which change gets which effect:**
//!
//! - First show of a tab's cards: `enter`, index = position on the page.
//!   Not on every snapshot (the id stays the same, so it will not).
//! - Run monitor: the progress fill `ease_width`; the running task's status
//!   pill `pulse`; a task becoming Done `flash(.., Success)` and Failed
//!   `flash(.., Danger)` keyed by `Changes::observe(task, &status)`; the
//!   elapsed timer and `n/m` in `tabular`; new live-output lines `fade_in`.
//! - Stepper: completed step colour and the connector fill via `toward`.
//! - Results: stat tiles `count_up`; ledger rows `enter` for the first eight;
//!   a row expanding `fade_in` on its details (never animate a long list's
//!   height).
//! - README parsing / discovery: `shimmer` blocks shaped like the cards to
//!   come; the real cards then `enter`.
//! - Locations picker: candidate cards `hover_lift`, the first eight `enter`.
//!   File browser: the selected row's accent bar `toward`, keyed by path.
//! - Copy buttons: `Feedback` label swap to "Copied"; Save: "Saved", and the
//!   "Edited by hand" callout `fade_in` keyed on it appearing.
//! - Rows: hover background stays GPUI's instant `.hover(..)` (lists are
//!   long); the selected row's left accent bar uses `toward`.
//! - Danger: no `pop`, no spring, no lift; refusals and errors appear at
//!   once (the shell's banner only eases them in).

use gpui_kit::*;
use pinnacle_frontend::WebAction;

use crate::session::Session;

pub mod readme;
pub mod results;
pub mod run;

/// Padding inside the central area, matching the egui app and the web page.
pub const PAGE_PADDING: (f32, f32) = (24., 18.);

/// Send an action through the session.
pub fn act(session: &Entity<Session>, action: WebAction, cx: &mut App) {
    session.update(cx, |s, cx| s.act(action, cx));
}

/// Re-render the calling view whenever the session changes. Keep the returned
/// subscription on the view; dropping it stops the updates.
pub fn observe_session<T: 'static>(session: &Entity<Session>, cx: &mut Context<T>) -> Subscription {
    cx.observe(session, |_, _, cx| cx.notify())
}

/// The scrolling, padded page most tabs want: `page("readme-page")` and add
/// children.
pub fn page(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .size_full()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(PAGE_PADDING.0))
        .py(px(PAGE_PADDING.1))
        .flex()
        .flex_col()
        .gap(px(crate::theme::GAP))
}

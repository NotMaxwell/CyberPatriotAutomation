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
//!   `page_title`, `section_title`, `callout`, buttons) and `crate::status`
//!   (snapshot-derived wording).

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

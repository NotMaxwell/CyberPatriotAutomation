// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The modal overlays, drawn over every tab. Same pattern as the tabs (see
//! `tabs/mod.rs`): an entity with `new(session, window, cx)` and `Render`.
//!
//! `app.rs` decides *when* each is shown and draws the scrim behind it; the
//! overlay draws only its dialog card (`theme::dialog(width)`), and closes
//! itself by sending the action that clears the flag the app reads:
//!
//! | Overlay | Shown while | Closed by |
//! |---|---|---|
//! | [`locations::LocationsPicker`] | `snapshot.locations_open` | `use_readme` / `continue_without_readme` |
//! | [`file_browser::FileBrowser`] | `session.browsing().is_some()` | `session.close_browser(cx)` |
//! | [`apply::ApplyDialog`] | `snapshot.apply_dialog_open` | `close_apply` / `start_real` |
//!
//! They stack in that order, so the browser opened from the picker sits on
//! top of it.
//!
//! An overlay never animates its own card (the app's scrim does), but what
//! is inside follows the motion table in `tabs/mod.rs`: buttons `pressable`,
//! a `shimmer` skeleton while discovering or listing, the first items of a
//! short list `enter`.

pub mod apply;
pub mod file_browser;
pub mod locations;

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The file browser, for choosing a README the picker did not find. It lists
//! directories through the client's `ls`, which on Linux runs in the root
//! helper, so it sees what the run will see rather than what the person's
//! account can read.
//!
//! Choosing a file sends `use_readme` straight away: the session, not the
//! picker's path field, is what a README is chosen in.
//!
//! This is also the reference for calling the client from a view: spawn,
//! await, then store the answer through `this.update`.

use gpui_kit::base::Disableable as _;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use pinnacle_core::files::Entry;
use pinnacle_frontend::{DirListing, WebAction};

use crate::motion;
use crate::session::{BrowseFor, Session};
use crate::tabs::act;
use crate::theme::{self, Tone};

pub struct FileBrowser {
    session: Entity<Session>,
    listing: Option<DirListing>,
    /// Why the last `ls` failed. The previous listing stays on screen, so a
    /// typo in the path field does not lose the folder being browsed.
    error: Option<String>,
    loading: bool,
    readme_only: bool,
    /// Index into `listing.entries`.
    selected: Option<usize>,
    path: Entity<InputState>,
    /// Text for `path` that `render` writes once it has a window.
    path_text: Option<String>,
    /// Answers to older `ls` calls must not overwrite a newer one.
    request: u64,
    /// The purpose it was last opened for; a change reloads the start folder.
    opened_for: Option<BrowseFor>,
    _session_changed: Subscription,
    _path_events: Subscription,
}

/// What opening or double-clicking an entry does.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Activate {
    Enter(String),
    Pick(String),
}

/// A folder is entered, a file is picked.
fn activation(e: &Entry) -> Activate {
    if e.is_dir {
        Activate::Enter(e.path.clone())
    } else {
        Activate::Pick(e.path.clone())
    }
}

/// What the Open button does: the same as a double-click on the selection,
/// and nothing without one.
fn open_target(entries: &[Entry], selected: Option<usize>) -> Option<Activate> {
    selected.and_then(|i| entries.get(i)).map(activation)
}

/// A failed first listing of a typed or remembered path falls back to the
/// usual start folder; a failure after one has loaded keeps what is shown.
fn falls_back_to_start(requested: Option<&str>, have_listing: bool, failed: bool) -> bool {
    failed && !have_listing && requested.is_some_and(|p| !p.is_empty())
}

/// The path field's text as a folder to list: blank means the start folder.
fn typed_folder(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListBody {
    Skeleton,
    NothingLoaded,
    Empty,
    Rows,
}

/// Only the first listing gets a skeleton: a reload keeps the old rows on
/// screen, dimmed, so the folder being browsed is not lost.
fn list_body(have_listing: bool, loading: bool, rows: usize) -> ListBody {
    match (have_listing, loading) {
        (false, true) => ListBody::Skeleton,
        (false, false) => ListBody::NothingLoaded,
        (true, _) if rows == 0 => ListBody::Empty,
        (true, _) => ListBody::Rows,
    }
}

/// A placeholder with the box of a row: glyph and name.
fn row_skeleton(width: f32) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(10.))
        .px(px(10.))
        .py(px(6.))
        .child(motion::skeleton_block(px(14.), 14.))
        .child(motion::skeleton_block(relative(width), 14.))
}

impl FileBrowser {
    pub fn new(session: Entity<Session>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let _session_changed = cx.observe(&session, |this: &mut Self, session, cx| {
            let purpose = session.read(cx).browsing();
            if purpose != this.opened_for {
                this.opened_for = purpose;
                if purpose.is_some() {
                    this.listing = None;
                    this.error = None;
                    this.selected = None;
                    this.load(None, cx);
                }
            }
            cx.notify();
        });
        let path = cx.new(|cx| InputState::new(window, cx).placeholder("Folder path"));
        let _path_events = cx.subscribe(&path, |this: &mut Self, input, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let text = input.read(cx).value().to_string();
                this.load(typed_folder(&text), cx);
            }
        });
        // A development hook for the screenshots: there is no other way to
        // reach this dialog without a pointer (`PINNACLE_GUI_SHOW=browser`).
        if std::env::var("PINNACLE_GUI_SHOW").is_ok_and(|v| v == "browser") {
            let session = session.clone();
            cx.defer(move |cx| session.update(cx, |s, cx| s.open_browser(BrowseFor::Readme, cx)));
        }
        Self {
            session,
            listing: None,
            error: None,
            loading: false,
            readme_only: false,
            selected: None,
            path,
            path_text: None,
            request: 0,
            opened_for: None,
            _session_changed,
            _path_events,
        }
    }

    /// List `path`, or the usual starting folder for `None`.
    fn load(&mut self, path: Option<String>, cx: &mut Context<Self>) {
        let Some(client) = self.session.read(cx).client() else {
            return;
        };
        self.loading = true;
        self.request += 1;
        let request = self.request;
        let readme_only = self.readme_only;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let answer = client.ls(path.clone(), readme_only).await;
            let _ = this.update(cx, |this, cx| {
                if this.request != request {
                    return;
                }
                this.loading = false;
                match answer {
                    Ok(listing) => {
                        this.path_text = Some(listing.listing.path.clone());
                        this.listing = Some(listing);
                        this.error = None;
                        this.selected = None;
                    }
                    Err(why) => {
                        if falls_back_to_start(path.as_deref(), this.listing.is_some(), true) {
                            this.load(None, cx);
                        } else {
                            this.error = Some(why);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Reload what is showing, after a filter change.
    fn reload(&mut self, cx: &mut Context<Self>) {
        let here = self.listing.as_ref().map(|l| l.listing.path.clone());
        self.load(here, cx);
    }

    fn activate(&mut self, what: Activate, cx: &mut Context<Self>) {
        match what {
            Activate::Enter(path) => self.load(Some(path), cx),
            Activate::Pick(path) => {
                act(&self.session, WebAction::UseReadme { path }, cx);
                self.session.update(cx, |s, cx| s.close_browser(cx));
            }
        }
    }

    fn entry_row(&self, i: usize, e: &Entry, cx: &mut Context<Self>) -> Stateful<Div> {
        let selected = self.selected == Some(i);
        let what = activation(e);
        let glyph = if e.is_dir {
            "▸"
        } else if e.readme_like {
            "●"
        } else {
            "·"
        };
        div()
            .id(("fb-entry", i))
            .relative()
            .flex()
            .items_center()
            .gap(px(10.))
            .px(px(10.))
            .py(px(6.))
            .rounded(px(6.))
            .cursor_pointer()
            .when(selected, |d| d.bg(theme::c(theme::ACCENT_SOFT)))
            .when(!selected, |d| d.hover(|s| s.bg(theme::c(theme::HOVER))))
            // Absolute, so the row's gap and glyph do not shift. Keyed by
            // path: a new folder reuses indexes, and a stale bar would glide
            // out of rows that were never selected.
            .child(motion::toward(
                div()
                    .absolute()
                    .left_0()
                    .top(px(6.))
                    .bottom(px(6.))
                    .rounded_full()
                    .bg(theme::c(theme::ACCENT)),
                motion::keyed("fb-sel", &e.path),
                if selected { 1. } else { 0. },
                motion::FAST,
                |el, v| el.w(px(3. * v)),
            ))
            .child(
                div()
                    .w(px(14.))
                    .flex_none()
                    .text_color(theme::c(if e.is_dir || e.readme_like {
                        theme::ACCENT
                    } else {
                        theme::MUTED
                    }))
                    .child(glyph),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .when(e.is_dir, |d| d.font_weight(FontWeight::MEDIUM))
                    .child(if e.is_dir {
                        format!("{}/", e.name)
                    } else {
                        e.name.clone()
                    }),
            )
            .children(e.readme_like.then(|| theme::pill("README", Tone::Accent)))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                this.selected = Some(i);
                if ev.click_count() >= 2 {
                    this.activate(what.clone(), cx);
                }
                cx.notify();
            }))
    }
}

impl Render for FileBrowser {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(text) = self.path_text.take() {
            self.path.update(cx, |s, cx| s.set_value(text, window, cx));
        }
        let parent = self.listing.as_ref().and_then(|l| l.listing.parent.clone());
        let roots = self
            .listing
            .as_ref()
            .map(|l| l.roots.clone())
            .unwrap_or_default();
        let entries: Vec<Entry> = self
            .listing
            .as_ref()
            .map(|l| l.listing.entries.clone())
            .unwrap_or_default();
        let target = open_target(&entries, self.selected);
        let selected_path = self
            .selected
            .and_then(|i| entries.get(i))
            .map(|e| e.path.clone());

        let rows = entries
            .iter()
            .enumerate()
            .map(|(i, e)| self.entry_row(i, e, cx))
            .collect::<Vec<_>>();
        let list_body = match list_body(self.listing.is_some(), self.loading, rows.len()) {
            ListBody::Skeleton => motion::shimmer(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .p(px(4.))
                    .children([0.35, 0.5, 0.28, 0.42, 0.6, 0.33].map(row_skeleton)),
                "fb-skeleton",
            )
            .into_any_element(),
            ListBody::NothingLoaded => theme::muted("Nothing loaded.")
                .p(px(10.))
                .into_any_element(),
            ListBody::Empty => theme::muted("Nothing to show here.")
                .p(px(10.))
                .into_any_element(),
            ListBody::Rows => div()
                .flex()
                .flex_col()
                .gap(px(1.))
                .p(px(4.))
                .children(rows)
                .into_any_element(),
        };

        let go_text = self.path.clone();
        let close = self.session.clone();
        let open_label = match target {
            Some(Activate::Enter(_)) => "Open folder",
            _ => "Open",
        };
        let open_what = target.clone();
        let (has_parent, can_open) = (parent.is_some(), open_what.is_some());
        theme::dialog(700.)
            .child(theme::page_title(
                "Browse for the README",
                Some("Double-click a README to use it, or a folder to look inside.".into()),
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(motion::pressable(
                        "fb-up-lift",
                        theme::secondary_button("fb-up", "↑ Parent")
                            .disabled(!has_parent)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(p) = parent.clone() {
                                    this.load(Some(p), cx);
                                }
                            })),
                        has_parent,
                    ))
                    .child(div().flex_1().min_w_0().child(Input::new(&self.path)))
                    .child(motion::pressable(
                        "fb-go-lift",
                        theme::secondary_button("fb-go", "Go").on_click(cx.listener(
                            move |this, _, _, cx| {
                                let text = go_text.read(cx).value().to_string();
                                this.load(typed_folder(&text), cx);
                            },
                        )),
                        true,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.))
                    .child(theme::muted("Locations").text_xs())
                    .children(roots.into_iter().enumerate().map(|(i, root)| {
                        let go = root.clone();
                        motion::pressable(
                            ("fb-root-lift", i),
                            theme::secondary_button(("fb-root", i), root)
                                .small()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.load(Some(go.clone()), cx)
                                })),
                            true,
                        )
                    }))
                    .child(div().flex_1())
                    .child(
                        Checkbox::new("fb-readme-only")
                            .label("Show only README files")
                            .checked(self.readme_only)
                            .on_click(cx.listener(|this, on: &bool, _, cx| {
                                this.readme_only = *on;
                                this.reload(cx);
                            })),
                    ),
            )
            .children(
                self.error
                    .clone()
                    .map(|why| theme::callout(Tone::Danger).child(why)),
            )
            .child(
                div()
                    .id("fb-list")
                    .h(px(320.))
                    .flex_none()
                    .overflow_y_scroll()
                    .bg(theme::c(theme::BG))
                    .border_1()
                    .border_color(theme::c(theme::BORDER))
                    .rounded(px(8.))
                    .opacity(if self.loading && self.listing.is_some() {
                        0.6
                    } else {
                        1.
                    })
                    .child(list_body),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().flex_1().min_w_0().truncate().child(theme::muted(
                        selected_path.unwrap_or_else(|| "Nothing selected.".to_string()),
                    )))
                    .child(motion::pressable(
                        "fb-cancel-lift",
                        theme::secondary_button("fb-cancel", "Cancel").on_click(move |_, _, cx| {
                            close.update(cx, |s, cx| s.close_browser(cx))
                        }),
                        true,
                    ))
                    .child(motion::pressable(
                        "fb-open-lift",
                        theme::primary_button("fb-open", open_label)
                            .disabled(!can_open)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(what) = open_what.clone() {
                                    this.activate(what, cx);
                                }
                            })),
                        can_open,
                    )),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Activate, ListBody, activation, falls_back_to_start, list_body, open_target, typed_folder,
    };
    use pinnacle_core::files::{self, Entry};

    fn entry(name: &str, is_dir: bool) -> Entry {
        Entry {
            name: name.into(),
            path: format!("/x/{name}"),
            is_dir,
            readme_like: !is_dir && files::readme_like(name),
        }
    }

    #[test]
    fn double_clicking_a_folder_enters_and_a_file_picks() {
        assert_eq!(
            activation(&entry("sub", true)),
            Activate::Enter("/x/sub".into())
        );
        assert_eq!(
            activation(&entry("README.html", false)),
            Activate::Pick("/x/README.html".into())
        );
    }

    #[test]
    fn open_does_what_a_double_click_on_the_selection_does() {
        let entries = [entry("d", true), entry("a.html", false)];
        assert_eq!(open_target(&entries, None), None);
        assert_eq!(
            open_target(&entries, Some(0)),
            Some(Activate::Enter("/x/d".into()))
        );
        assert_eq!(
            open_target(&entries, Some(1)),
            Some(Activate::Pick("/x/a.html".into()))
        );
        assert_eq!(open_target(&entries, Some(9)), None, "stale selection");
    }

    #[test]
    fn a_bad_first_path_falls_back_to_the_start_folder_but_a_later_one_does_not() {
        assert!(falls_back_to_start(Some("/gone"), false, true));
        assert!(!falls_back_to_start(Some("/gone"), true, true));
        assert!(!falls_back_to_start(None, false, true));
        assert!(!falls_back_to_start(Some(""), false, true));
        assert!(!falls_back_to_start(Some("/ok"), false, false));
    }

    #[test]
    fn only_the_first_listing_gets_a_skeleton() {
        assert_eq!(list_body(false, true, 0), ListBody::Skeleton);
        assert_eq!(
            list_body(true, true, 5),
            ListBody::Rows,
            "a reload keeps rows"
        );
        assert_eq!(list_body(false, false, 0), ListBody::NothingLoaded);
        assert_eq!(list_body(true, false, 0), ListBody::Empty);
    }

    #[test]
    fn a_blank_path_field_means_the_start_folder_and_text_is_trimmed() {
        assert_eq!(typed_folder("   "), None);
        assert_eq!(typed_folder("  /opt/x "), Some("/opt/x".to_string()));
    }
}

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The file browser, for choosing a README the picker did not find. It lists
//! directories through the client's `ls`, which on Linux runs in the root
//! helper, so it sees what the run will see rather than what the person's
//! account can read. Stub: lists and navigates; the next pass adds roots,
//! a path field and the README-only filter toggle.
//!
//! This is also the reference for calling the client from a view: spawn,
//! await, then store the answer through `this.update`.

use gpui_kit::*;
use pinnacle_frontend::{DirListing, WebAction};

use crate::session::{BrowseFor, Session};
use crate::tabs::act;
use crate::theme::{self, Tone};

pub struct FileBrowser {
    session: Entity<Session>,
    listing: Option<Result<DirListing, String>>,
    loading: bool,
    /// The purpose it was last opened for; a change reloads the start folder.
    opened_for: Option<BrowseFor>,
    _session_changed: Subscription,
}

impl FileBrowser {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        let _session_changed = cx.observe(&session, |this: &mut Self, session, cx| {
            let purpose = session.read(cx).browsing();
            if purpose != this.opened_for {
                this.opened_for = purpose;
                if purpose.is_some() {
                    this.load(None, cx);
                }
            }
            cx.notify();
        });
        Self {
            session,
            listing: None,
            loading: false,
            opened_for: None,
            _session_changed,
        }
    }

    /// List `path`, or the usual starting folder for `None`.
    fn load(&mut self, path: Option<String>, cx: &mut Context<Self>) {
        let Some(client) = self.session.read(cx).client() else {
            return;
        };
        self.loading = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let answer = client.ls(path, true).await;
            let _ = this.update(cx, |this, cx| {
                this.listing = Some(answer);
                this.loading = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for FileBrowser {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body = match &self.listing {
            None => theme::muted("Loading...").into_any_element(),
            Some(Err(why)) => theme::callout(Tone::Danger)
                .child(why.clone())
                .into_any_element(),
            Some(Ok(l)) => {
                let up = l.listing.parent.clone().map(|parent| {
                    div()
                        .id("fb-up")
                        .px(px(10.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::c(theme::HOVER)))
                        .child("..")
                        .on_click(
                            cx.listener(move |this, _, _, cx| this.load(Some(parent.clone()), cx)),
                        )
                });
                let rows = l.listing.entries.iter().enumerate().map(|(i, e)| {
                    let path = e.path.clone();
                    let is_dir = e.is_dir;
                    let session = self.session.clone();
                    div()
                        .id(("fb-entry", i))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(10.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::c(theme::HOVER)))
                        .child(if is_dir {
                            format!("{}/", e.name)
                        } else {
                            e.name.clone()
                        })
                        .children(e.readme_like.then(|| theme::pill("README", Tone::Accent)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if is_dir {
                                this.load(Some(path.clone()), cx);
                            } else {
                                act(&session, WebAction::UseReadme { path: path.clone() }, cx);
                                session.update(cx, |s, cx| s.close_browser(cx));
                            }
                        }))
                });
                div()
                    .flex()
                    .flex_col()
                    .child(theme::muted(l.listing.path.clone()))
                    .child(
                        div()
                            .id("fb-list")
                            .h(px(340.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .children(up)
                            .children(rows),
                    )
                    .into_any_element()
            }
        };
        let close = self.session.clone();
        theme::dialog(560.)
            .child(theme::page_title("Choose the README", None))
            .child(body)
            .child(
                div().flex().justify_end().child(
                    theme::secondary_button("fb-close", "Close")
                        .on_click(move |_, _, cx| close.update(cx, |s, cx| s.close_browser(cx))),
                ),
            )
            .opacity(if self.loading { 0.85 } else { 1. })
    }
}

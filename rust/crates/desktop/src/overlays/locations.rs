// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The README locations picker, shown at start-up while the session asks
//! where the README is. Mirrors the web page's picker: the candidates
//! discovery found as selectable cards, a path field the cards fill in, and
//! the three ways out.

use gpui_kit::base::Disableable as _;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use pinnacle_core::app_config::ReadmeCandidate;
use pinnacle_frontend::WebAction;

use crate::motion;
use crate::session::{BrowseFor, Session};
use crate::tabs::act;
use crate::theme::{self, Tone};

pub struct LocationsPicker {
    session: Entity<Session>,
    path: Entity<InputState>,
    /// The candidate whose card is highlighted.
    selected: Option<usize>,
    /// Set while the picker is closed, so the next opening starts from the
    /// session's README path again instead of the last visit's text.
    needs_seed: bool,
    _session_changed: Subscription,
    _path_events: Subscription,
}

/// May a candidate be picked? Only one discovery could follow to a document.
fn selectable(c: &ReadmeCandidate) -> bool {
    c.resolved.is_some()
}

/// The path to use, from the field: blank text is no path.
fn chosen_path(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// What a card says about where it leads: the document when that is not the
/// thing on disk already.
fn leads_to(c: &ReadmeCandidate) -> Option<&str> {
    c.resolved.as_deref().filter(|r| *r != c.location)
}

/// Cards past this position appear at once: the first screenful enters.
const ENTER_CARDS: usize = motion::STAGGER_CAP;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PickerBody {
    Looking,
    NoneFound,
    List,
}

/// Discovery under way wins over an old result, so "Search again" shows the
/// skeleton rather than the last list.
fn picker_body(discovering: bool, found: usize) -> PickerBody {
    if discovering {
        PickerBody::Looking
    } else if found == 0 {
        PickerBody::NoneFound
    } else {
        PickerBody::List
    }
}

/// A placeholder with the box of a candidate card, so the list does not jump
/// when it arrives.
fn candidate_skeleton() -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .px(px(12.))
        .py(px(9.))
        .border_1()
        .rounded(px(8.))
        .border_color(theme::c(theme::BORDER))
        .bg(theme::c(theme::SURFACE))
        .child(motion::skeleton_block(relative(0.55), 14.))
        .child(motion::skeleton_block(relative(0.35), 11.))
}

impl LocationsPicker {
    pub fn new(session: Entity<Session>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let path = cx.new(|cx| {
            InputState::new(window, cx).placeholder("path to a .html, .url or .desktop file")
        });
        let _session_changed = cx.observe(&session, |this: &mut Self, session, cx| {
            let open = session
                .read(cx)
                .snapshot()
                .is_some_and(|s| s.locations_open);
            if !open {
                this.needs_seed = true;
                this.selected = None;
            }
            cx.notify();
        });
        let _path_events = cx.subscribe(&path, |this: &mut Self, input, ev: &InputEvent, cx| {
            match ev {
                // Typing a path by hand is no longer choosing a card.
                InputEvent::Change => {
                    this.selected = None;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    let text = input.read(cx).value().to_string();
                    this.use_path(&text, cx);
                }
                _ => {}
            }
        });
        Self {
            session,
            path,
            selected: None,
            needs_seed: true,
            _session_changed,
            _path_events,
        }
    }

    fn use_path(&self, text: &str, cx: &mut App) {
        let inspecting = self
            .session
            .read(cx)
            .snapshot()
            .is_some_and(|s| s.inspecting);
        if let (Some(path), false) = (chosen_path(text), inspecting) {
            act(&self.session, WebAction::UseReadme { path }, cx);
        }
    }

    fn card(&self, i: usize, c: &ReadmeCandidate, cx: &mut Context<Self>) -> Stateful<Div> {
        let ok = selectable(c);
        let selected = self.selected == Some(i);
        let resolved = c.resolved.clone();
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .px(px(12.))
            .py(px(9.))
            .border_1()
            .rounded(px(8.))
            .border_color(theme::c(if selected {
                theme::ACCENT
            } else {
                theme::BORDER
            }))
            .bg(theme::c(if selected {
                theme::ACCENT_SOFT
            } else {
                theme::SURFACE
            }))
            .when(ok, |d| d.cursor_pointer())
            // hover_lift replaces the old hover background: a second `.hover`
            // on one element panics in a debug build.
            .when(ok && !selected, motion::hover_lift)
            .when(!ok, |d| d.opacity(0.75))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(c.location.clone()),
            )
            .children(leads_to(c).map(|r| theme::muted(format!("opens {r}")).text_xs()))
            .children(if ok {
                c.note.clone().map(|n| theme::muted(n).text_xs())
            } else {
                Some(
                    theme::muted(
                        c.note
                            .clone()
                            .unwrap_or_else(|| "could not be followed".into()),
                    )
                    .text_xs()
                    .text_color(theme::c(theme::WARNING)),
                )
            })
            .id(("candidate", i))
            .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                let Some(path) = resolved.clone() else {
                    return;
                };
                this.selected = Some(i);
                this.path
                    .update(cx, |s, cx| s.set_value(path.clone(), window, cx));
                // set_value is silent, so the selection survives it.
                if ev.click_count() >= 2 {
                    this.use_path(&path, cx);
                }
                cx.notify();
            }))
    }
}

impl Render for LocationsPicker {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let snap = self.session.read(cx).snapshot();
        if self.needs_seed && snap.as_ref().is_some_and(|s| s.locations_open) {
            self.needs_seed = false;
            let start = snap
                .as_ref()
                .map(|s| s.readme_path.clone())
                .unwrap_or_default();
            self.path.update(cx, |s, cx| s.set_value(start, window, cx));
        }
        let discovering = snap.as_ref().is_some_and(|s| s.discovering);
        let inspecting = snap.as_ref().is_some_and(|s| s.inspecting);
        let candidates = snap
            .as_ref()
            .and_then(|s| s.candidates.clone())
            .unwrap_or_default();
        let found = candidates.len();
        let have_path = chosen_path(self.path.read(cx).value().as_ref()).is_some();

        let body =
            match picker_body(discovering, found) {
                PickerBody::Looking => div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(
                        "Looking in C:\\CyberPatriot, /opt/CyberPatriot and every Desktop...",
                    ))
                    .child(motion::shimmer(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .children((0..3).map(|_| candidate_skeleton())),
                        "candidate-skeleton",
                    ))
                    .into_any_element(),
                PickerBody::NoneFound => theme::callout(Tone::Warning)
                    .flex_col()
                    .items_start()
                    .gap(px(2.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("No README was found"),
                    )
                    .child("Enter its path below, or browse for it.")
                    .into_any_element(),
                PickerBody::List => div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!("Found {found}")),
                    )
                    .child(
                        div()
                            .id("candidate-list")
                            .max_h(px(250.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .children(
                                candidates
                                    .iter()
                                    .enumerate()
                                    .map(|(i, c)| {
                                        let card = self.card(i, c, cx);
                                        // The list leaves the tree while discovering, so a
                                        // new search replays the entrance.
                                        if i < ENTER_CARDS {
                                            motion::enter(card, ("candidate-enter", i), i)
                                                .into_any_element()
                                        } else {
                                            card.into_any_element()
                                        }
                                    })
                                    .collect::<Vec<_>>(),
                            ),
                    )
                    .into_any_element(),
            };

        let (browse, skip, again, use_it) = (
            self.session.clone(),
            self.session.clone(),
            self.session.clone(),
            self.path.clone(),
        );
        theme::dialog(640.)
            .child(theme::page_title(
                "Choose the README",
                Some(
                    "The round's README says who may be on the machine and what must stay running."
                        .into(),
                ),
            ))
            .child(body)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Or enter a path by hand"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .child(div().flex_1().min_w_0().child(Input::new(&self.path)))
                            .child(motion::pressable(
                                "locations-browse-lift",
                                theme::secondary_button("locations-browse", "Browse...").on_click(
                                    move |_, _, cx| {
                                        browse.update(cx, |s, cx| {
                                            s.open_browser(BrowseFor::Readme, cx)
                                        })
                                    },
                                ),
                                true,
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(motion::pressable(
                        "locations-use-lift",
                        theme::primary_button("locations-use", "Use this README")
                            .disabled(!have_path || inspecting)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let text = use_it.read(cx).value().to_string();
                                this.use_path(&text, cx);
                            })),
                        have_path && !inspecting,
                    ))
                    .child(motion::pressable(
                        "locations-again-lift",
                        theme::secondary_button("locations-again", "Search again")
                            .disabled(discovering)
                            .on_click(move |_, _, cx| act(&again, WebAction::Discover, cx)),
                        !discovering,
                    ))
                    .child(div().flex_1())
                    .child(motion::pressable(
                        "locations-skip-lift",
                        theme::secondary_button("locations-skip", "Continue without README")
                            .on_click(move |_, _, cx| {
                                act(&skip, WebAction::ContinueWithoutReadme, cx)
                            }),
                        true,
                    )),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{PickerBody, chosen_path, leads_to, picker_body, selectable};
    use pinnacle_core::app_config::ReadmeCandidate;

    fn candidate(location: &str, resolved: Option<&str>) -> ReadmeCandidate {
        ReadmeCandidate {
            location: location.into(),
            resolved: resolved.map(Into::into),
            note: None,
        }
    }

    #[test]
    fn only_a_candidate_that_resolved_can_be_picked() {
        assert!(selectable(&candidate("/a.html", Some("/a.html"))));
        assert!(!selectable(&candidate("/a.url", None)));
    }

    #[test]
    fn a_shortcut_says_where_it_leads_and_a_document_does_not() {
        let link = candidate("/Desktop/README.desktop", Some("/opt/README.html"));
        assert_eq!(leads_to(&link), Some("/opt/README.html"));
        assert_eq!(leads_to(&candidate("/a.html", Some("/a.html"))), None);
        assert_eq!(leads_to(&candidate("/a.url", None)), None);
    }

    #[test]
    fn discovering_shows_the_skeleton_even_over_an_old_list() {
        assert_eq!(picker_body(true, 3), PickerBody::Looking);
        assert_eq!(picker_body(true, 0), PickerBody::Looking);
        assert_eq!(picker_body(false, 0), PickerBody::NoneFound);
        assert_eq!(picker_body(false, 2), PickerBody::List);
    }

    #[test]
    fn the_path_field_is_trimmed_and_blank_is_no_path() {
        assert_eq!(
            chosen_path("  /opt/README.html \n"),
            Some("/opt/README.html".into())
        );
        assert_eq!(chosen_path("   "), None);
    }
}

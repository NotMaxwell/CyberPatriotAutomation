// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The README tab: what was parsed, the directives sorted by who does the
//! work, and an editor for every field of the parsed data. Mirrors the web
//! page's `readmeTab`.
//!
//! Edits go into a local draft, never straight to the session: "Save edits"
//! sends the whole draft as `set_readme`, "Revert to parsed" asks the session
//! to drop its edits. The draft restarts from `readme.effective` whenever
//! that changes, which is how a save, a revert and a different README all
//! land. Every text box is its own input entity, rebuilt from the draft
//! whenever the draft's shape changes (a row added or removed, a reset);
//! typing only writes the one field it belongs to.
//!
//! The decisions (what an edit does to the data, what a save sends, whether
//! Continue is allowed, how directives are ordered, what to draw while a
//! README loads and when "Saved" shows) are plain functions above the drawing
//! code so they are tested without a window.

use gpui_kit::base::Disableable as _;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::*;
use pinnacle_core::models::{AuthorizedUser, GroupRequirement, ReadmeData, SoftwareRequirement};
use pinnacle_frontend::api::DirectiveView;
use pinnacle_frontend::{Snapshot, TabName, WebAction};

use super::{PAGE_PADDING, act, observe_session};
use crate::motion::{self, Feedback};
use crate::session::Session;
use crate::theme::{self, Tone};

// --- the draft: what an edit does to the data ---------------------------------

/// The two rosters. A person added to one starts with that list's admin flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum People {
    Administrators,
    Users,
}

/// The plain lists of text. Guidelines are sentences, so they get a taller box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lines {
    ProhibitedSoftware,
    CriticalServices,
    ProhibitedServices,
    UsersToCreate,
    Guidelines,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonCol {
    Username,
    Password,
    Notes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftwareCol {
    Name,
    Version,
    Notes,
}

/// A text box and where its text goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Title,
    OperatingSystem,
    Scenario,
    Person(People, usize, PersonCol),
    Software(usize, SoftwareCol),
    Line(Lines, usize),
    GroupName(usize),
}

/// A checkbox and which flag it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    Admin(People, usize),
    Primary(People, usize),
    Latest(usize),
    Required(usize),
}

/// A list that rows are added to and removed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    People(People),
    Software,
    Lines(Lines),
    Groups,
}

fn people_mut(d: &mut ReadmeData, which: People) -> &mut Vec<AuthorizedUser> {
    match which {
        People::Administrators => &mut d.administrators,
        People::Users => &mut d.users,
    }
}

fn lines_mut(d: &mut ReadmeData, which: Lines) -> &mut Vec<String> {
    match which {
        Lines::ProhibitedSoftware => &mut d.prohibited_software,
        Lines::CriticalServices => &mut d.critical_services,
        Lines::ProhibitedServices => &mut d.prohibited_services,
        Lines::UsersToCreate => &mut d.users_to_create,
        Lines::Guidelines => &mut d.guidelines,
    }
}

/// Optional text: an emptied box means "not given", not an empty string, so
/// the run log's before/after difference stays honest.
fn optional(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

/// Put `text` where `field` says. A row that no longer exists is ignored: an
/// input outliving a removal can still deliver one last change.
pub fn set_text(d: &mut ReadmeData, field: Field, text: &str) {
    match field {
        Field::Title => d.title = text.to_string(),
        Field::OperatingSystem => d.operating_system = text.to_string(),
        Field::Scenario => d.scenario = text.to_string(),
        Field::Person(which, row, col) => {
            if let Some(p) = people_mut(d, which).get_mut(row) {
                match col {
                    PersonCol::Username => p.username = text.to_string(),
                    PersonCol::Password => p.password = optional(text),
                    PersonCol::Notes => p.notes = optional(text),
                }
            }
        }
        Field::Software(row, col) => {
            if let Some(s) = d.required_software.get_mut(row) {
                match col {
                    SoftwareCol::Name => s.name = text.to_string(),
                    SoftwareCol::Version => s.version = optional(text),
                    SoftwareCol::Notes => s.notes = optional(text),
                }
            }
        }
        Field::Line(which, row) => {
            if let Some(line) = lines_mut(d, which).get_mut(row) {
                *line = text.to_string();
            }
        }
        Field::GroupName(row) => {
            if let Some(g) = d.group_requirements.get_mut(row) {
                g.group_name = text.to_string();
            }
        }
    }
}

pub fn set_flag(d: &mut ReadmeData, flag: Flag, on: bool) {
    match flag {
        Flag::Admin(which, row) => {
            if let Some(p) = people_mut(d, which).get_mut(row) {
                p.is_admin = on;
            }
        }
        Flag::Primary(which, row) => {
            if let Some(p) = people_mut(d, which).get_mut(row) {
                p.is_primary_user = on;
            }
        }
        Flag::Latest(row) => {
            if let Some(s) = d.required_software.get_mut(row) {
                s.should_be_latest = on;
            }
        }
        Flag::Required(row) => {
            if let Some(s) = d.required_software.get_mut(row) {
                s.is_required = on;
            }
        }
    }
}

/// Append a blank row and return its index.
pub fn add_row(d: &mut ReadmeData, table: Table) -> usize {
    match table {
        Table::People(which) => {
            let is_admin = which == People::Administrators;
            let list = people_mut(d, which);
            list.push(AuthorizedUser {
                is_admin,
                ..Default::default()
            });
            list.len() - 1
        }
        Table::Software => {
            d.required_software.push(SoftwareRequirement::default());
            d.required_software.len() - 1
        }
        Table::Lines(which) => {
            let list = lines_mut(d, which);
            list.push(String::new());
            list.len() - 1
        }
        Table::Groups => {
            d.group_requirements.push(GroupRequirement::default());
            d.group_requirements.len() - 1
        }
    }
}

pub fn remove_row(d: &mut ReadmeData, table: Table, row: usize) {
    fn remove<T>(list: &mut Vec<T>, row: usize) {
        if row < list.len() {
            list.remove(row);
        }
    }
    match table {
        Table::People(which) => remove(people_mut(d, which), row),
        Table::Software => remove(&mut d.required_software, row),
        Table::Lines(which) => remove(lines_mut(d, which), row),
        Table::Groups => remove(&mut d.group_requirements, row),
    }
}

/// Add a member to a group; false (and no change) for blank text or someone
/// already in it. Account names are not case-sensitive to the checks that use
/// these lists, so `Alice` after `alice` is the same member.
pub fn add_member(d: &mut ReadmeData, group: usize, name: &str) -> bool {
    let name = name.trim();
    let Some(g) = d.group_requirements.get_mut(group) else {
        return false;
    };
    if name.is_empty() || g.members.iter().any(|m| m.eq_ignore_ascii_case(name)) {
        return false;
    }
    g.members.push(name.to_string());
    true
}

pub fn remove_member(d: &mut ReadmeData, group: usize, member: usize) {
    if let Some(g) = d.group_requirements.get_mut(group)
        && member < g.members.len()
    {
        g.members.remove(member);
    }
}

/// What "Save edits" sends: the draft without the blank rows that "Add" left
/// behind, which are noise rather than data.
pub fn finalize(d: &ReadmeData) -> ReadmeData {
    let mut out = d.clone();
    let blank = |s: &str| s.trim().is_empty();
    for list in [
        &mut out.prohibited_software,
        &mut out.critical_services,
        &mut out.prohibited_services,
        &mut out.users_to_create,
        &mut out.guidelines,
    ] {
        list.retain(|s| !blank(s));
    }
    for g in &mut out.group_requirements {
        g.members.retain(|m| !blank(m));
    }
    out.group_requirements.retain(|g| !blank(&g.group_name));
    out.administrators.retain(|u| !blank(&u.username));
    out.users.retain(|u| !blank(&u.username));
    out.required_software.retain(|s| !blank(&s.name));
    out
}

/// No one is authorised: every account on the machine would look like an
/// intruder, so the run must not go on.
pub fn roster_empty(d: &ReadmeData) -> bool {
    d.administrators.is_empty() && d.users.is_empty()
}

/// Why "Continue to Run" is off, most urgent first.
pub fn continue_blocker(inspecting: bool, dirty: bool, roster_empty: bool) -> Option<&'static str> {
    if inspecting {
        Some("Still reading the README.")
    } else if dirty {
        Some("Save or discard your edits first.")
    } else if roster_empty {
        Some("No administrators or users.")
    } else {
        None
    }
}

/// What the tab is waiting for, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loading {
    No,
    Discovering,
    Inspecting,
}

/// A README being read always shows the skeleton (what is on screen is about
/// to be replaced, so editing it would be thrown away); discovery only does
/// when there is nothing to show, since the picker covers the tab anyway.
pub fn loading(inspecting: bool, discovering: bool, have_readme: bool) -> Loading {
    if inspecting {
        Loading::Inspecting
    } else if discovering && !have_readme {
        Loading::Discovering
    } else {
        Loading::No
    }
}

/// The line under the page title: the skeleton replaces the only status text,
/// so the words say what is happening. `reading` is `snapshot.readme_path`.
pub fn subtitle(source: Option<&str>, loading: Loading, reading: &str) -> String {
    match loading {
        Loading::Inspecting if !reading.trim().is_empty() => format!("Reading {reading}"),
        Loading::Inspecting => "Reading the README...".to_string(),
        Loading::Discovering => "Looking for the README...".to_string(),
        Loading::No => source.map_or("No README loaded".to_string(), |s| format!("Read from {s}")),
    }
}

/// Whether a restart of the draft is the session confirming our save: one was
/// sent and the data came back marked edited (a revert or a new README comes
/// back unedited). "Saved" must not show before this, since a refusal only
/// reaches the banner. Call only when the draft restarted.
pub fn save_landed(save_sent: bool, edited: bool) -> bool {
    save_sent && edited
}

/// Only the password column is ever hidden, and only until the person asks
/// to see passwords: a glance at the screen, or a screenshot in a help
/// request, must not leak the round's accounts.
pub fn masks(col: PersonCol, show_passwords: bool) -> bool {
    col == PersonCol::Password && !show_passwords
}

/// A string that changes exactly when something the editors show changes.
/// `sections` is left out because it is a `HashMap` whose order differs from
/// one deserialisation to the next, and nothing here edits it; a changed
/// `actionable_items` shows through its descriptions for the same reason.
pub fn signature(d: &ReadmeData) -> String {
    let items: Vec<_> = d
        .actionable_items
        .iter()
        .map(|i| (i.item_type, &i.description, &i.raw_text))
        .collect();
    format!(
        "{:?}",
        (
            (&d.title, &d.operating_system, &d.scenario),
            (&d.administrators, &d.users, &d.required_software),
            (
                &d.prohibited_software,
                &d.critical_services,
                &d.prohibited_services
            ),
            (&d.group_requirements, &d.users_to_create, &d.guidelines),
            items,
        )
    )
}

/// The directives in three groups: by hand, automated, left alone. Forensics
/// questions lead the by-hand group: they are worth the most points and are
/// the easiest to forget.
pub struct Grouped<'a> {
    pub by_hand: Vec<&'a DirectiveView>,
    pub automated: Vec<&'a DirectiveView>,
    pub left_alone: Vec<&'a DirectiveView>,
}

pub fn group_directives(all: &[DirectiveView]) -> Grouped<'_> {
    let pick = |handling: &str| -> Vec<&DirectiveView> {
        all.iter().filter(|d| d.handling == handling).collect()
    };
    let mut by_hand = pick("manual");
    by_hand.sort_by_key(|d| !d.subject.to_lowercase().contains("forensic"));
    Grouped {
        by_hand,
        automated: pick("automated"),
        left_alone: pick("not_touched"),
    }
}

// --- the input entities -------------------------------------------------------

struct PersonInputs {
    username: Entity<InputState>,
    password: Entity<InputState>,
    notes: Entity<InputState>,
}

struct SoftwareInputs {
    name: Entity<InputState>,
    version: Entity<InputState>,
    notes: Entity<InputState>,
}

struct GroupInputs {
    name: Entity<InputState>,
    add_member: Entity<InputState>,
}

/// One entity per text box, built from the draft. Replaced as a whole when the
/// draft's shape changes.
struct Inputs {
    title: Entity<InputState>,
    operating_system: Entity<InputState>,
    scenario: Entity<TextareaState>,
    administrators: Vec<PersonInputs>,
    users: Vec<PersonInputs>,
    software: Vec<SoftwareInputs>,
    /// Indexed by `Lines as usize`; empty for guidelines, which are in
    /// `guidelines`.
    lines: Vec<Vec<Entity<InputState>>>,
    guidelines: Vec<Entity<TextareaState>>,
    groups: Vec<GroupInputs>,
    _subscriptions: Vec<Subscription>,
}

/// What to focus after a rebuild: the first box of a row just added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Row(Table, usize),
    GroupMember(usize),
}

impl Inputs {
    fn focus(&self, what: Focus, window: &mut Window, cx: &mut App) {
        let input = match what {
            Focus::Row(Table::People(which), row) => {
                let list = match which {
                    People::Administrators => &self.administrators,
                    People::Users => &self.users,
                };
                list.get(row).map(|p| &p.username)
            }
            Focus::Row(Table::Software, row) => self.software.get(row).map(|s| &s.name),
            Focus::Row(Table::Groups, row) => self.groups.get(row).map(|g| &g.name),
            Focus::Row(Table::Lines(Lines::Guidelines), row) => {
                if let Some(area) = self.guidelines.get(row) {
                    area.update(cx, |s, cx| s.focus(window, cx));
                }
                return;
            }
            Focus::Row(Table::Lines(which), row) => {
                self.lines.get(which as usize).and_then(|l| l.get(row))
            }
            Focus::GroupMember(row) => self.groups.get(row).map(|g| &g.add_member),
        };
        if let Some(input) = input {
            input.update(cx, |s, cx| s.focus(window, cx));
        }
    }

    fn password_inputs(&self) -> impl Iterator<Item = &Entity<InputState>> {
        self.administrators
            .iter()
            .chain(&self.users)
            .map(|p| &p.password)
    }
}

// --- the tab ------------------------------------------------------------------

pub struct ReadmeTab {
    session: Entity<Session>,
    draft: Option<ReadmeData>,
    /// What the draft was last started from, and whether that was an edit.
    synced: Option<String>,
    dirty: bool,
    /// "Saved" on the Save button for a moment after the session takes the edits.
    saved: Feedback,
    /// A save was sent and has not come back yet.
    save_sent: bool,
    show_passwords: bool,
    inputs: Option<Inputs>,
    rebuild: bool,
    focus_next: Option<Focus>,
    scroll: ScrollHandle,
    /// Scroll to the editors once they are laid out; a development hook for
    /// the screenshots (`PINNACLE_GUI_README_SCROLL=editors`).
    scroll_to_editors: bool,
    _session_changed: Subscription,
}

impl ReadmeTab {
    pub fn new(session: Entity<Session>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            _session_changed: observe_session(&session, cx),
            session,
            draft: None,
            synced: None,
            dirty: false,
            saved: Feedback::default(),
            save_sent: false,
            show_passwords: false,
            inputs: None,
            rebuild: false,
            focus_next: None,
            scroll: ScrollHandle::new(),
            scroll_to_editors: std::env::var("PINNACLE_GUI_README_SCROLL")
                .is_ok_and(|v| v == "editors"),
        }
    }

    /// Start the draft over when the session's data changed under it. True
    /// when it did.
    fn sync(&mut self, effective: Option<&ReadmeData>, edited: bool) -> bool {
        let now = effective.map(|d| format!("{edited}|{}", signature(d)));
        if now == self.synced {
            return false;
        }
        self.synced = now;
        self.draft = effective.cloned();
        self.dirty = false;
        self.rebuild = true;
        true
    }

    fn edit(&mut self, field: Field, text: &str, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.draft {
            set_text(d, field, text);
            self.dirty = true;
            cx.notify();
        }
    }

    fn flag(&mut self, flag: Flag, on: bool, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.draft {
            set_flag(d, flag, on);
            self.dirty = true;
            cx.notify();
        }
    }

    fn add(&mut self, table: Table, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.draft {
            let row = add_row(d, table);
            self.dirty = true;
            self.rebuild = true;
            self.focus_next = Some(Focus::Row(table, row));
            cx.notify();
        }
    }

    fn remove(&mut self, table: Table, row: usize, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.draft {
            remove_row(d, table, row);
            self.dirty = true;
            self.rebuild = true;
            cx.notify();
        }
    }

    fn add_member(&mut self, group: usize, name: &str, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.draft
            && add_member(d, group, name)
        {
            self.dirty = true;
            self.rebuild = true;
            self.focus_next = Some(Focus::GroupMember(group));
            cx.notify();
        }
    }

    fn remove_member(&mut self, group: usize, member: usize, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.draft {
            remove_member(d, group, member);
            self.dirty = true;
            self.rebuild = true;
            cx.notify();
        }
    }

    /// Throw the draft away and start from what the session has.
    fn discard(&mut self, cx: &mut Context<Self>) {
        self.save_sent = false;
        self.synced = None;
        cx.notify();
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let Some(draft) = &self.draft else { return };
        let data = finalize(draft);
        let snap = self.session.read(cx).snapshot();
        let unchanged = snap
            .as_ref()
            .and_then(|s| s.readme.as_ref())
            .and_then(|r| r.effective.as_ref())
            .is_some_and(|e| signature(e) == signature(&data));
        if unchanged {
            // Nothing to record; the session would only mark the README
            // edited, and the draft would never see a change to restart on.
            self.discard(cx);
        } else {
            act(
                &self.session,
                WebAction::SetReadme {
                    data: Box::new(data),
                },
                cx,
            );
            self.save_sent = true;
        }
    }

    fn set_show_passwords(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.show_passwords = on;
        if let Some(inputs) = &self.inputs {
            for input in inputs.password_inputs() {
                input.update(cx, |s, cx| s.set_masked(!on, window, cx));
            }
        }
        cx.notify();
    }

    // --- building the input entities

    fn text_input(
        text: &str,
        placeholder: &str,
        masked: bool,
        field: Field,
        subs: &mut Vec<Subscription>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<InputState> {
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(placeholder.to_string())
                .masked(masked)
                .default_value(text.to_string())
        });
        subs.push(cx.subscribe(
            &input,
            move |this: &mut Self, input, ev: &InputEvent, cx| {
                if matches!(ev, InputEvent::Change) {
                    let text = input.read(cx).value().to_string();
                    this.edit(field, &text, cx);
                }
            },
        ));
        input
    }

    fn area_input(
        text: &str,
        field: Field,
        subs: &mut Vec<Subscription>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TextareaState> {
        let area = cx.new(|cx| TextareaState::new(window, cx).default_value(text.to_string()));
        subs.push(
            cx.subscribe(&area, move |this: &mut Self, area, ev: &InputEvent, cx| {
                if matches!(ev, InputEvent::Change) {
                    let text = area.read(cx).value().to_string();
                    this.edit(field, &text, cx);
                }
            }),
        );
        area
    }

    fn build_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = self.draft.clone() else {
            self.inputs = None;
            return;
        };
        let mut subs = Vec::new();
        let show = self.show_passwords;
        let mut people = |which: People,
                          list: &[AuthorizedUser],
                          subs: &mut Vec<Subscription>,
                          cx: &mut Context<Self>|
         -> Vec<PersonInputs> {
            list.iter()
                .enumerate()
                .map(|(i, p)| PersonInputs {
                    username: Self::text_input(
                        &p.username,
                        "username",
                        false,
                        Field::Person(which, i, PersonCol::Username),
                        subs,
                        window,
                        cx,
                    ),
                    password: Self::text_input(
                        p.password.as_deref().unwrap_or(""),
                        "password",
                        masks(PersonCol::Password, show),
                        Field::Person(which, i, PersonCol::Password),
                        subs,
                        window,
                        cx,
                    ),
                    notes: Self::text_input(
                        p.notes.as_deref().unwrap_or(""),
                        "notes",
                        false,
                        Field::Person(which, i, PersonCol::Notes),
                        subs,
                        window,
                        cx,
                    ),
                })
                .collect()
        };
        let administrators = people(People::Administrators, &d.administrators, &mut subs, cx);
        let users = people(People::Users, &d.users, &mut subs, cx);

        let software = d
            .required_software
            .iter()
            .enumerate()
            .map(|(i, s)| SoftwareInputs {
                name: Self::text_input(
                    &s.name,
                    "software",
                    false,
                    Field::Software(i, SoftwareCol::Name),
                    &mut subs,
                    window,
                    cx,
                ),
                version: Self::text_input(
                    s.version.as_deref().unwrap_or(""),
                    "version",
                    false,
                    Field::Software(i, SoftwareCol::Version),
                    &mut subs,
                    window,
                    cx,
                ),
                notes: Self::text_input(
                    s.notes.as_deref().unwrap_or(""),
                    "notes",
                    false,
                    Field::Software(i, SoftwareCol::Notes),
                    &mut subs,
                    window,
                    cx,
                ),
            })
            .collect();

        let mut lines = Vec::new();
        for which in [
            Lines::ProhibitedSoftware,
            Lines::CriticalServices,
            Lines::ProhibitedServices,
            Lines::UsersToCreate,
            Lines::Guidelines,
        ] {
            if which == Lines::Guidelines {
                lines.push(Vec::new());
                continue;
            }
            let texts = match which {
                Lines::ProhibitedSoftware => &d.prohibited_software,
                Lines::CriticalServices => &d.critical_services,
                Lines::ProhibitedServices => &d.prohibited_services,
                _ => &d.users_to_create,
            };
            lines.push(
                texts
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        Self::text_input(t, "", false, Field::Line(which, i), &mut subs, window, cx)
                    })
                    .collect(),
            );
        }
        let guidelines = d
            .guidelines
            .iter()
            .enumerate()
            .map(|(i, t)| {
                Self::area_input(t, Field::Line(Lines::Guidelines, i), &mut subs, window, cx)
            })
            .collect();

        let groups = d
            .group_requirements
            .iter()
            .enumerate()
            .map(|(gi, g)| {
                let add_member =
                    cx.new(|cx| InputState::new(window, cx).placeholder("add a member"));
                subs.push(cx.subscribe_in(
                    &add_member,
                    window,
                    move |this: &mut Self, input, ev: &InputEvent, window, cx| {
                        if matches!(ev, InputEvent::PressEnter { .. }) {
                            let text = input.read(cx).value().to_string();
                            if text.trim().is_empty() {
                                return;
                            }
                            this.add_member(gi, &text, cx);
                            let _ = window;
                        }
                    },
                ));
                GroupInputs {
                    name: Self::text_input(
                        &g.group_name,
                        "group name",
                        false,
                        Field::GroupName(gi),
                        &mut subs,
                        window,
                        cx,
                    ),
                    add_member,
                }
            })
            .collect();

        self.inputs = Some(Inputs {
            title: Self::text_input(
                &d.title,
                "title",
                false,
                Field::Title,
                &mut subs,
                window,
                cx,
            ),
            operating_system: Self::text_input(
                &d.operating_system,
                "operating system",
                false,
                Field::OperatingSystem,
                &mut subs,
                window,
                cx,
            ),
            scenario: Self::area_input(&d.scenario, Field::Scenario, &mut subs, window, cx),
            administrators,
            users,
            software,
            lines,
            guidelines,
            groups,
            _subscriptions: subs,
        });
    }
}

// --- drawing ------------------------------------------------------------------

/// A column header above table rows.
fn column(label: &'static str, width: Option<f32>) -> Div {
    let head = div()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme::c(theme::MUTED))
        .child(label);
    match width {
        Some(w) => head.w(px(w)).flex_none().flex().justify_center(),
        None => head.flex_1().min_w_0(),
    }
}

/// A text box as a table cell.
fn cell(input: &Entity<InputState>) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .child(Input::new(input).small().cleanable(false))
}

fn narrow_cell(child: impl IntoElement) -> Div {
    div()
        .w(px(CHECK_COLUMN))
        .flex_none()
        .flex()
        .justify_center()
        .child(child)
}

/// Fixed rather than grown with the text: the box measures its text only
/// after it first paints, and nothing then asks it to paint again, so a
/// growing box would sit clipped until the next keystroke.
const SCENARIO_HEIGHT: f32 = 130.;
const GUIDELINE_HEIGHT: f32 = 64.;
const CHECK_COLUMN: f32 = 64.;
const REMOVE_COLUMN: f32 = 76.;

fn row_box() -> Div {
    div().flex().items_center().gap(px(8.))
}

fn remove_button(id: String, label: &'static str) -> Button {
    Button::new(SharedString::from(id))
        .ghost()
        .small()
        .label(label)
        .text_color(theme::c(theme::DANGER))
}

fn editor_card(title: String, lead: &'static str) -> Div {
    theme::card()
        .child(theme::section_title(title))
        .child(theme::muted(lead))
}

fn none_yet() -> Div {
    theme::muted("None.").text_xs()
}

/// A button that keeps its own width in a column instead of stretching.
fn left(child: impl IntoElement) -> Div {
    div().flex().child(child)
}

fn add_button(id: &'static str, label: &'static str) -> Button {
    theme::secondary_button(id, label).small()
}

/// Placeholders shaped like the summary, the directives and an editor card,
/// while a README is read or looked for. One shimmer for all of it: each loop
/// redraws the window (motion.rs). `animate` is false while the locations picker
/// is open over the tab: its own skeleton already runs the one loop.
fn readme_skeleton(animate: bool) -> AnyElement {
    use motion::skeleton_block as block;
    let summary = theme::card()
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(12.))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(block(relative(0.45), 22.))
                        .child(block(relative(0.3), 12.)),
                )
                .child(block(px(120.), 32.)),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(px(10.))
                .children((0..5).map(|_| block(px(110.), 66.))),
        );
    let directives = theme::card()
        .child(block(relative(0.35), 18.))
        .child(block(relative(0.55), 12.))
        .children((0..3).map(|_| block(relative(1.), 52.)));
    let editor = theme::card()
        .child(block(relative(0.25), 18.))
        .child(block(relative(0.5), 12.))
        .children((0..3).map(|_| block(relative(1.), 28.)));
    let column = div()
        .flex()
        .flex_col()
        .gap(px(theme::GAP))
        .child(summary)
        .child(directives)
        .child(editor);
    if animate {
        motion::shimmer(column, "readme-skeleton").into_any_element()
    } else {
        column.into_any_element()
    }
}

impl ReadmeTab {
    fn summary(&self, snap: &Snapshot, cx: &mut Context<Self>) -> AnyElement {
        let readme = snap.readme.as_ref();
        let Some(d) = readme.and_then(|r| r.effective.as_ref()) else {
            return motion::fade_in(self.no_readme(snap, cx), "readme-none").into_any_element();
        };
        let session = self.session.clone();
        let source = readme.and_then(|r| r.source.clone());
        let sub = [Some(d.operating_system.clone()), source]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("   |   ");
        let card = theme::card()
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(div().text_xl().font_weight(FontWeight::BOLD).child(
                                if d.title.is_empty() {
                                    "(untitled README)".to_string()
                                } else {
                                    d.title.clone()
                                },
                            ))
                            .child(theme::muted(sub).text_xs()),
                    )
                    .child(motion::pressable(
                        "readme-change-lift",
                        theme::secondary_button("readme-change", "Change README")
                            .on_click(move |_, _, cx| act(&session, WebAction::Discover, cx)),
                        true,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(10.))
                    .child(theme::stat_tile(
                        "Administrators",
                        motion::count_up("readme-stat-admins", d.administrators.len() as f64, 0),
                        Tone::Accent,
                    ))
                    .child(theme::stat_tile(
                        "Users",
                        motion::count_up("readme-stat-users", d.users.len() as f64, 0),
                        Tone::Accent,
                    ))
                    .child(theme::stat_tile(
                        "Groups",
                        motion::count_up(
                            "readme-stat-groups",
                            d.group_requirements.len() as f64,
                            0,
                        ),
                        Tone::Neutral,
                    ))
                    .child(theme::stat_tile(
                        "Critical services",
                        motion::count_up(
                            "readme-stat-critical",
                            d.critical_services.len() as f64,
                            0,
                        ),
                        Tone::Success,
                    ))
                    .child(theme::stat_tile(
                        "Prohibited software",
                        motion::count_up(
                            "readme-stat-prohibited",
                            d.prohibited_software.len() as f64,
                            0,
                        ),
                        Tone::Warning,
                    )),
            );
        motion::enter(card, "readme-summary", 0).into_any_element()
    }

    fn no_readme(&self, snap: &Snapshot, cx: &mut Context<Self>) -> Div {
        let _ = cx;
        let session = self.session.clone();
        let attempts = snap
            .readme
            .as_ref()
            .map(|r| r.attempts.clone())
            .unwrap_or_default();
        theme::card()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .child("No README loaded"),
            )
            .child(theme::muted(
                "The README is how the tool knows who belongs on this machine.",
            ))
            .child(div().child(
                "Without it, tasks that need the roster are off. You can still run the rest.",
            ))
            .children((!attempts.is_empty()).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .children(attempts.into_iter().map(|a| theme::muted(a).text_xs()))
            }))
            .child(left(motion::pressable(
                "readme-choose-lift",
                theme::primary_button("readme-choose", "Choose README")
                    .on_click(move |_, _, cx| act(&session, WebAction::Discover, cx)),
                true,
            )))
    }

    fn directives(&self, all: &[DirectiveView]) -> Option<Div> {
        if all.is_empty() {
            return None;
        }
        let g = group_directives(all);
        let group =
            |title: &'static str, sub: &'static str, tone: Tone, items: &[&DirectiveView]| {
                (!items.is_empty()).then(|| {
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(theme::section_title(title))
                                .child(theme::pill(items.len().to_string(), tone)),
                        )
                        .child(theme::muted(sub).text_xs())
                        .children(items.iter().map(|d| {
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .pl(px(12.))
                                .pr(px(10.))
                                .py(px(8.))
                                .border_l_4()
                                .border_color(tone.fg())
                                .bg(tone.bg())
                                .rounded(px(6.))
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(d.subject.to_string()),
                                )
                                .child(d.sentence.clone())
                                .children(
                                    (!d.detail.is_empty())
                                        .then(|| theme::muted(d.detail.to_string()).text_xs()),
                                )
                        }))
                })
            };
        Some(
            theme::card()
                .child(theme::section_title("What this round asks for"))
                .child(theme::muted(
                    "The README's own sentences, sorted by who does the work.",
                ))
                .children(group(
                    "Do these by hand",
                    "The tool cannot do these for you.",
                    Tone::Warning,
                    &g.by_hand,
                ))
                .children(group(
                    "Handled by the tool",
                    "Automated: the matching task does this.",
                    Tone::Success,
                    &g.automated,
                ))
                .children(group(
                    "Left alone on purpose",
                    "Not touched: doing nothing is the safe choice.",
                    Tone::Neutral,
                    &g.left_alone,
                )),
        )
    }

    fn show_passwords_toggle(&self, id: &'static str, cx: &mut Context<Self>) -> Checkbox {
        Checkbox::new(id)
            .label("Show passwords")
            .checked(self.show_passwords)
            .on_click(
                cx.listener(|this, on: &bool, window, cx| this.set_show_passwords(*on, window, cx)),
            )
    }

    fn details_card(&self, inputs: &Inputs) -> Div {
        editor_card(
            "Round details".to_string(),
            "Everything below is local until you press Save edits.",
        )
        .child(
            div()
                .flex()
                .gap(px(12.))
                .child(labelled("Title", Input::new(&inputs.title).small()))
                .child(labelled(
                    "Operating system",
                    Input::new(&inputs.operating_system).small(),
                )),
        )
        .child(labelled(
            "Scenario",
            Textarea::new(&inputs.scenario).h(px(SCENARIO_HEIGHT)),
        ))
    }

    fn people_card(
        &self,
        which: People,
        d: &ReadmeData,
        inputs: &Inputs,
        cx: &mut Context<Self>,
    ) -> Div {
        let (title, lead, list, rows, tag, add_label) = match which {
            People::Administrators => (
                "Administrators",
                "Accounts that must exist and keep administrator rights.",
                &d.administrators,
                &inputs.administrators,
                "adm",
                "Add administrator",
            ),
            People::Users => (
                "Users",
                "Authorised standard accounts. Anyone else is flagged.",
                &d.users,
                &inputs.users,
                "usr",
                "Add user",
            ),
        };
        let table = Table::People(which);
        let mut card = editor_card(format!("{title} ({})", list.len()), lead).child(
            self.show_passwords_toggle(
                match which {
                    People::Administrators => "show-pw-adm",
                    People::Users => "show-pw-usr",
                },
                cx,
            ),
        );
        if list.is_empty() {
            card = card.child(none_yet());
        } else {
            card = card.child(
                row_box()
                    .child(column("Username", None))
                    .child(column("Password", None))
                    .child(column("Admin", Some(CHECK_COLUMN)))
                    .child(column("Primary", Some(CHECK_COLUMN)))
                    .child(column("Notes", None))
                    .child(div().w(px(REMOVE_COLUMN)).flex_none()),
            );
            for (i, (u, row)) in list.iter().zip(rows).enumerate() {
                card = card.child(
                    row_box()
                        .child(cell(&row.username))
                        .child(cell(&row.password))
                        .child(narrow_cell(
                            Checkbox::new(SharedString::from(format!("{tag}-admin-{i}")))
                                .checked(u.is_admin)
                                .on_click(cx.listener(move |this, on: &bool, _, cx| {
                                    this.flag(Flag::Admin(which, i), *on, cx)
                                })),
                        ))
                        .child(narrow_cell(
                            Checkbox::new(SharedString::from(format!("{tag}-primary-{i}")))
                                .checked(u.is_primary_user)
                                .on_click(cx.listener(move |this, on: &bool, _, cx| {
                                    this.flag(Flag::Primary(which, i), *on, cx)
                                })),
                        ))
                        .child(cell(&row.notes))
                        .child(div().w(px(REMOVE_COLUMN)).flex_none().child(
                            remove_button(format!("{tag}-remove-{i}"), "Remove").on_click(
                                cx.listener(move |this, _, _, cx| this.remove(table, i, cx)),
                            ),
                        )),
                );
            }
        }
        let add_id = match which {
            People::Administrators => "add-adm",
            People::Users => "add-usr",
        };
        card.child(left(motion::pressable(
            motion::keyed("readme-add-lift", add_id),
            add_button(add_id, add_label)
                .on_click(cx.listener(move |this, _, _, cx| this.add(table, cx))),
            true,
        )))
    }

    fn software_card(&self, d: &ReadmeData, inputs: &Inputs, cx: &mut Context<Self>) -> Div {
        let mut card = editor_card(
            format!("Required software ({})", d.required_software.len()),
            "Software the README says must be installed.",
        );
        if d.required_software.is_empty() {
            card = card.child(none_yet());
        } else {
            card = card.child(
                row_box()
                    .child(column("Name", None))
                    .child(column("Version", None))
                    .child(column("Latest", Some(CHECK_COLUMN)))
                    .child(column("Required", Some(CHECK_COLUMN)))
                    .child(column("Notes", None))
                    .child(div().w(px(REMOVE_COLUMN)).flex_none()),
            );
            for (i, (s, row)) in d.required_software.iter().zip(&inputs.software).enumerate() {
                card = card.child(
                    row_box()
                        .child(cell(&row.name))
                        .child(cell(&row.version))
                        .child(narrow_cell(
                            Checkbox::new(SharedString::from(format!("sw-latest-{i}")))
                                .checked(s.should_be_latest)
                                .on_click(cx.listener(move |this, on: &bool, _, cx| {
                                    this.flag(Flag::Latest(i), *on, cx)
                                })),
                        ))
                        .child(narrow_cell(
                            Checkbox::new(SharedString::from(format!("sw-required-{i}")))
                                .checked(s.is_required)
                                .on_click(cx.listener(move |this, on: &bool, _, cx| {
                                    this.flag(Flag::Required(i), *on, cx)
                                })),
                        ))
                        .child(cell(&row.notes))
                        .child(div().w(px(REMOVE_COLUMN)).flex_none().child(
                            remove_button(format!("sw-remove-{i}"), "Remove").on_click(
                                cx.listener(move |this, _, _, cx| {
                                    this.remove(Table::Software, i, cx)
                                }),
                            ),
                        )),
                );
            }
        }
        card.child(left(motion::pressable(
            motion::keyed("readme-add-lift", "add-sw"),
            add_button("add-sw", "Add software")
                .on_click(cx.listener(|this, _, _, cx| this.add(Table::Software, cx))),
            true,
        )))
    }

    fn lines_card(
        &self,
        which: Lines,
        d: &ReadmeData,
        inputs: &Inputs,
        cx: &mut Context<Self>,
    ) -> Div {
        let (title, lead, tag, add_label, list) = match which {
            Lines::ProhibitedSoftware => (
                "Prohibited software",
                "Packages the README says must not be present.",
                "psw",
                "Add prohibited software",
                &d.prohibited_software,
            ),
            Lines::CriticalServices => (
                "Critical services",
                "Services that must keep running.",
                "csv",
                "Add critical service",
                &d.critical_services,
            ),
            Lines::ProhibitedServices => (
                "Prohibited services",
                "Services that must be stopped and disabled.",
                "psv",
                "Add prohibited service",
                &d.prohibited_services,
            ),
            Lines::UsersToCreate => (
                "Users to create",
                "Accounts the README asks you to add.",
                "mku",
                "Add user to create",
                &d.users_to_create,
            ),
            Lines::Guidelines => (
                "Guidelines",
                "Other rules the README states.",
                "gdl",
                "Add guideline",
                &d.guidelines,
            ),
        };
        let table = Table::Lines(which);
        let mut card = editor_card(format!("{title} ({})", list.len()), lead);
        if list.is_empty() {
            card = card.child(none_yet());
        }
        for i in 0..list.len() {
            let control = if which == Lines::Guidelines {
                inputs
                    .guidelines
                    .get(i)
                    .map(|a| Textarea::new(a).h(px(GUIDELINE_HEIGHT)).into_any_element())
            } else {
                inputs
                    .lines
                    .get(which as usize)
                    .and_then(|l| l.get(i))
                    .map(|st| Input::new(st).small().cleanable(false).into_any_element())
            };
            card =
                card.child(
                    row_box()
                        .items_start()
                        .child(div().flex_1().min_w_0().children(control))
                        .child(div().w(px(REMOVE_COLUMN)).flex_none().child(
                            remove_button(format!("{tag}-remove-{i}"), "Remove").on_click(
                                cx.listener(move |this, _, _, cx| this.remove(table, i, cx)),
                            ),
                        )),
                );
        }
        card.child(left(motion::pressable(
            motion::keyed("readme-add-lift", tag),
            add_button(tag, add_label)
                .on_click(cx.listener(move |this, _, _, cx| this.add(table, cx))),
            true,
        )))
    }

    fn groups_card(&self, d: &ReadmeData, inputs: &Inputs, cx: &mut Context<Self>) -> Div {
        let mut card = editor_card(
            format!("Groups ({})", d.group_requirements.len()),
            "Groups that must exist, and who belongs to them.",
        );
        if d.group_requirements.is_empty() {
            card = card.child(none_yet());
        }
        for (gi, (g, row)) in d.group_requirements.iter().zip(&inputs.groups).enumerate() {
            let add_input = row.add_member.clone();
            let chips = if g.members.is_empty() {
                vec![theme::muted("No members").text_xs().into_any_element()]
            } else {
                g.members
                    .iter()
                    .enumerate()
                    .map(|(mi, m)| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .pl(px(10.))
                            .pr(px(4.))
                            .py(px(2.))
                            .rounded_full()
                            .bg(theme::c(theme::ACCENT_SOFT))
                            .text_color(theme::c(theme::ACCENT))
                            .child(m.clone())
                            .child(
                                div()
                                    .id(SharedString::from(format!("member-remove-{gi}-{mi}")))
                                    .px(px(5.))
                                    .rounded_full()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(theme::c(theme::HOVER)))
                                    .child("×")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.remove_member(gi, mi, cx)
                                    })),
                            )
                            .into_any_element()
                    })
                    .collect()
            };
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .p(px(12.))
                    .bg(theme::c(theme::BG))
                    .border_1()
                    .border_color(theme::c(theme::BORDER))
                    .rounded(px(8.))
                    .child(
                        row_box()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&row.name).small()),
                            )
                            .child(
                                div().w(px(REMOVE_COLUMN + 30.)).flex_none().child(
                                    remove_button(format!("group-remove-{gi}"), "Remove group")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.remove(Table::Groups, gi, cx)
                                        })),
                                ),
                            ),
                    )
                    .child(div().flex().flex_wrap().gap(px(6.)).children(chips))
                    .child(
                        row_box()
                            .child(theme::muted("Member").text_xs())
                            .child(div().w(px(240.)).child(Input::new(&row.add_member).small()))
                            .child(motion::pressable(
                                ("readme-member-add-lift", gi),
                                theme::secondary_button(
                                    SharedString::from(format!("member-add-{gi}")),
                                    "Add member",
                                )
                                .small()
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        let text = add_input.read(cx).value().to_string();
                                        this.add_member(gi, &text, cx);
                                    },
                                )),
                                true,
                            )),
                    ),
            );
        }
        card.child(left(motion::pressable(
            motion::keyed("readme-add-lift", "add-group"),
            add_button("add-group", "Add group")
                .on_click(cx.listener(|this, _, _, cx| this.add(Table::Groups, cx))),
            true,
        )))
    }

    fn editors(&self, d: &ReadmeData, inputs: &Inputs, cx: &mut Context<Self>) -> Div {
        let cards = [
            self.details_card(inputs),
            self.people_card(People::Administrators, d, inputs, cx),
            self.people_card(People::Users, d, inputs, cx),
            self.software_card(d, inputs, cx),
            self.lines_card(Lines::ProhibitedSoftware, d, inputs, cx),
            self.lines_card(Lines::CriticalServices, d, inputs, cx),
            self.lines_card(Lines::ProhibitedServices, d, inputs, cx),
            self.groups_card(d, inputs, cx),
            self.lines_card(Lines::UsersToCreate, d, inputs, cx),
            self.lines_card(Lines::Guidelines, d, inputs, cx),
        ];
        div().flex().flex_col().gap(px(theme::GAP)).children(
            cards
                .into_iter()
                .enumerate()
                .map(|(k, card)| motion::enter(card, ("readme-editor", k), 2 + k)),
        )
    }

    /// The scrolling column the sections sit in.
    fn page(&self, sections: Vec<AnyElement>) -> Stateful<Div> {
        div()
            .id("readme-page")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.scroll)
            .px(px(PAGE_PADDING.0))
            .py(px(PAGE_PADDING.1))
            .flex()
            .flex_col()
            .gap(px(theme::GAP))
            .children(sections)
    }

    fn save_bar(&self, edited: bool, blocker: Option<&'static str>, cx: &mut Context<Self>) -> Div {
        let (revert, run) = (self.session.clone(), self.session.clone());
        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(8.))
            .px(px(PAGE_PADDING.0))
            .py(px(10.))
            .bg(theme::c(theme::SURFACE))
            .border_t_1()
            .border_color(theme::c(theme::BORDER))
            .child(motion::pressable(
                "readme-save-lift",
                theme::primary_button("readme-save", self.saved.label("Save edits", "Saved"))
                    .disabled(!self.dirty)
                    .on_click(cx.listener(|this, _, _, cx| this.save(cx))),
                self.dirty,
            ))
            .children(self.dirty.then(|| {
                motion::pressable(
                    "readme-discard-lift",
                    theme::secondary_button("readme-discard", "Discard changes")
                        .on_click(cx.listener(|this, _, _, cx| this.discard(cx))),
                    true,
                )
            }))
            .child(motion::pressable(
                "readme-revert-lift",
                theme::secondary_button("readme-revert", "Revert to parsed")
                    .disabled(!edited)
                    .on_click(move |_, _, cx| act(&revert, WebAction::RevertReadme, cx)),
                edited,
            ))
            .children(self.dirty.then(|| {
                motion::pop(
                    theme::pill("Unsaved changes", Tone::Warning),
                    "readme-unsaved",
                )
            }))
            .child(div().flex_1())
            .children(blocker.map(|b| theme::muted(b).text_xs()))
            .child(motion::pressable(
                "readme-continue-lift",
                theme::primary_button("readme-continue", "Continue to Run")
                    .disabled(blocker.is_some())
                    .on_click(move |_, _, cx| {
                        act(&run, WebAction::SetTab { tab: TabName::Run }, cx)
                    }),
                blocker.is_none(),
            ))
    }
}

fn labelled(label: &'static str, control: impl IntoElement) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::c(theme::MUTED))
                .child(label),
        )
        .child(control)
}

impl Render for ReadmeTab {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(snap) = self.session.read(cx).snapshot() else {
            return div().size_full().into_any_element();
        };
        let readme = snap.readme.as_ref();
        let effective = readme.and_then(|r| r.effective.as_ref());
        let edited = readme.is_some_and(|r| r.edited);
        if self.sync(effective, edited) {
            if save_landed(self.save_sent, edited) {
                self.saved.trigger(cx);
            }
            self.save_sent = false;
        }
        if self.rebuild {
            self.rebuild = false;
            self.build_inputs(window, cx);
            if let (Some(what), Some(inputs)) = (self.focus_next.take(), &self.inputs) {
                inputs.focus(what, window, cx);
            }
        }

        let source = readme.and_then(|r| r.source.clone());
        let loading = loading(snap.inspecting, snap.discovering, effective.is_some());
        let roster_bare = effective.is_some_and(roster_empty);
        let blocker = continue_blocker(snap.inspecting, self.dirty, roster_bare);

        let mut sections: Vec<AnyElement> = Vec::new();
        sections.push(
            theme::page_title(
                "README",
                Some(subtitle(source.as_deref(), loading, &snap.readme_path).into()),
            )
            .into_any_element(),
        );
        if loading != Loading::No {
            // The draft stays current underneath, so the editors come back
            // intact if the load is abandoned.
            sections.push(readme_skeleton(!snap.locations_open));
            return div()
                .size_full()
                .flex()
                .flex_col()
                .child(self.page(sections))
                .into_any_element();
        }
        sections.push(self.summary(&snap, cx));
        if edited {
            sections.push(
                motion::fade_in(
                    theme::callout(Tone::Warning)
                        .child("Edited by hand — the run log records the difference"),
                    "readme-edited",
                )
                .into_any_element(),
            );
        }
        if roster_bare {
            sections.push(
                theme::callout(Tone::Danger)
                    .flex_col()
                    .items_start()
                    .gap(px(2.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("The run cannot continue"),
                    )
                    .child(
                        "No administrators or users were found in the README. An empty roster \
                         makes every account look unauthorised, so the tool would flag all of \
                         them. Add the authorised accounts below, or choose a different README.",
                    )
                    .into_any_element(),
            );
        }
        if let Some(directives) = readme.and_then(|r| self.directives(&r.directives)) {
            sections.push(motion::enter(directives, "readme-directives", 1).into_any_element());
        }
        if let (Some(d), Some(inputs)) = (self.draft.as_ref(), self.inputs.as_ref()) {
            if self.scroll_to_editors {
                self.scroll_to_editors = false;
                self.scroll.scroll_to_item(sections.len());
            }
            sections.push(self.editors(d, inputs, cx).into_any_element());
        }

        div()
            .size_full()
            .flex()
            .flex_col()
            .child(self.page(sections))
            .children(effective.map(|_| self.save_bar(edited, blocker, cx)))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::{
        DirectiveView, Field, Flag, Lines, Loading, People, PersonCol, SoftwareCol, Table,
        add_member, add_row, continue_blocker, finalize, group_directives, loading, masks,
        remove_member, remove_row, roster_empty, save_landed, set_flag, set_text, signature,
        subtitle,
    };
    use pinnacle_core::models::{
        ActionableItem, AuthorizedUser, GroupRequirement, ReadmeData, SoftwareRequirement,
    };

    fn person(name: &str) -> AuthorizedUser {
        AuthorizedUser {
            username: name.to_string(),
            ..Default::default()
        }
    }

    fn directive(subject: &str, handling: &str) -> DirectiveView {
        DirectiveView {
            subject: subject.to_string().into(),
            sentence: String::new(),
            handling: handling.to_string().into(),
            detail: "".into(),
        }
    }

    #[test]
    fn text_lands_in_the_field_it_belongs_to() {
        let mut d = ReadmeData {
            administrators: vec![person("root")],
            users: vec![person("alice")],
            required_software: vec![SoftwareRequirement::default()],
            critical_services: vec!["ssh".into()],
            guidelines: vec!["g".into()],
            group_requirements: vec![GroupRequirement::default()],
            ..Default::default()
        };
        set_text(&mut d, Field::Title, "Round 3");
        set_text(&mut d, Field::OperatingSystem, "Ubuntu 22");
        set_text(&mut d, Field::Scenario, "line one\nline two");
        set_text(
            &mut d,
            Field::Person(People::Users, 0, PersonCol::Username),
            "bob",
        );
        set_text(&mut d, Field::Software(0, SoftwareCol::Name), "firefox");
        set_text(&mut d, Field::Line(Lines::CriticalServices, 0), "cron");
        set_text(&mut d, Field::Line(Lines::Guidelines, 0), "no games");
        set_text(&mut d, Field::GroupName(0), "devs");
        assert_eq!(d.title, "Round 3");
        assert_eq!(d.operating_system, "Ubuntu 22");
        assert_eq!(d.scenario, "line one\nline two");
        assert_eq!(d.users[0].username, "bob");
        assert_eq!(
            d.administrators[0].username, "root",
            "the other roster is untouched"
        );
        assert_eq!(d.required_software[0].name, "firefox");
        assert_eq!(d.critical_services, ["cron"]);
        assert_eq!(d.guidelines, ["no games"]);
        assert_eq!(d.group_requirements[0].group_name, "devs");
    }

    #[test]
    fn an_emptied_optional_box_is_none_not_an_empty_string() {
        let mut d = ReadmeData {
            users: vec![person("alice")],
            required_software: vec![SoftwareRequirement::default()],
            ..Default::default()
        };
        let pw = Field::Person(People::Users, 0, PersonCol::Password);
        set_text(&mut d, pw, "hunter2");
        assert_eq!(d.users[0].password.as_deref(), Some("hunter2"));
        set_text(&mut d, pw, "");
        assert_eq!(d.users[0].password, None);
        set_text(
            &mut d,
            Field::Person(People::Users, 0, PersonCol::Notes),
            "",
        );
        assert_eq!(d.users[0].notes, None);
        set_text(&mut d, Field::Software(0, SoftwareCol::Version), "1.2");
        assert_eq!(d.required_software[0].version.as_deref(), Some("1.2"));
        set_text(&mut d, Field::Software(0, SoftwareCol::Version), "");
        assert_eq!(d.required_software[0].version, None);
        set_text(
            &mut d,
            Field::Person(People::Users, 0, PersonCol::Username),
            "",
        );
        assert_eq!(
            d.users[0].username, "",
            "a required text box keeps empty text"
        );
    }

    #[test]
    fn an_edit_for_a_row_that_was_removed_is_ignored() {
        let mut d = ReadmeData::default();
        set_text(
            &mut d,
            Field::Person(People::Users, 3, PersonCol::Username),
            "x",
        );
        set_text(&mut d, Field::Line(Lines::Guidelines, 0), "x");
        set_text(&mut d, Field::GroupName(1), "x");
        set_flag(&mut d, Flag::Latest(2), true);
        assert!(d.users.is_empty() && d.guidelines.is_empty() && d.group_requirements.is_empty());
    }

    #[test]
    fn flags_flip_the_row_they_name() {
        let mut d = ReadmeData {
            administrators: vec![person("root")],
            required_software: vec![SoftwareRequirement::default()],
            ..Default::default()
        };
        set_flag(&mut d, Flag::Admin(People::Administrators, 0), true);
        set_flag(&mut d, Flag::Primary(People::Administrators, 0), true);
        set_flag(&mut d, Flag::Latest(0), true);
        set_flag(&mut d, Flag::Required(0), false);
        assert!(d.administrators[0].is_admin && d.administrators[0].is_primary_user);
        assert!(d.required_software[0].should_be_latest);
        assert!(!d.required_software[0].is_required);
    }

    #[test]
    fn a_new_row_starts_blank_and_a_new_administrator_is_one() {
        let mut d = ReadmeData::default();
        assert_eq!(add_row(&mut d, Table::People(People::Administrators)), 0);
        assert_eq!(add_row(&mut d, Table::People(People::Users)), 0);
        assert!(d.administrators[0].is_admin);
        assert!(!d.users[0].is_admin);
        assert_eq!(add_row(&mut d, Table::Software), 0);
        assert!(
            d.required_software[0].is_required,
            "software is required by default"
        );
        assert_eq!(add_row(&mut d, Table::Lines(Lines::Guidelines)), 0);
        assert_eq!(add_row(&mut d, Table::Lines(Lines::Guidelines)), 1);
        assert_eq!(add_row(&mut d, Table::Groups), 0);
        assert_eq!(d.guidelines, ["", ""]);
        assert!(d.group_requirements[0].members.is_empty());
    }

    #[test]
    fn removing_a_row_closes_the_gap_and_a_bad_index_does_nothing() {
        let mut d = ReadmeData {
            prohibited_software: vec!["a".into(), "b".into(), "c".into()],
            ..Default::default()
        };
        remove_row(&mut d, Table::Lines(Lines::ProhibitedSoftware), 1);
        assert_eq!(d.prohibited_software, ["a", "c"]);
        remove_row(&mut d, Table::Lines(Lines::ProhibitedSoftware), 9);
        remove_row(&mut d, Table::Groups, 0);
        assert_eq!(d.prohibited_software, ["a", "c"]);
    }

    #[test]
    fn group_members_add_remove_and_never_repeat() {
        let mut d = ReadmeData {
            group_requirements: vec![GroupRequirement::default()],
            ..Default::default()
        };
        assert!(add_member(&mut d, 0, " alice "));
        assert!(add_member(&mut d, 0, "bob"));
        assert!(
            !add_member(&mut d, 0, "ALICE"),
            "case-insensitive duplicate"
        );
        assert!(!add_member(&mut d, 0, "   "));
        assert!(!add_member(&mut d, 4, "carol"), "no such group");
        remove_member(&mut d, 0, 0);
        remove_member(&mut d, 0, 7);
        assert_eq!(d.group_requirements[0].members, ["bob"]);
    }

    #[test]
    fn saving_drops_the_blank_rows_that_add_left_behind() {
        let mut d = ReadmeData {
            administrators: vec![person("root"), person("  ")],
            users: vec![person("")],
            required_software: vec![SoftwareRequirement::default()],
            critical_services: vec!["ssh".into(), " ".into()],
            guidelines: vec![String::new()],
            group_requirements: vec![
                GroupRequirement {
                    group_name: "devs".into(),
                    members: vec!["a".into(), "".into()],
                },
                GroupRequirement::default(),
            ],
            title: "kept".into(),
            ..Default::default()
        };
        d.sections.insert("Intro".into(), "text".into());
        let out = finalize(&d);
        assert_eq!(out.administrators.len(), 1);
        assert!(out.users.is_empty() && out.required_software.is_empty());
        assert_eq!(out.critical_services, ["ssh"]);
        assert!(out.guidelines.is_empty());
        assert_eq!(out.group_requirements.len(), 1);
        assert_eq!(out.group_requirements[0].members, ["a"]);
        assert_eq!(out.title, "kept");
        assert_eq!(out.sections.get("Intro").map(String::as_str), Some("text"));
        assert_eq!(d.users.len(), 1, "the draft itself is not changed");
    }

    #[test]
    fn a_readme_with_nobody_in_it_has_an_empty_roster() {
        let mut d = ReadmeData::default();
        assert!(roster_empty(&d));
        d.users.push(person("alice"));
        assert!(!roster_empty(&d));
        d.users.clear();
        d.administrators.push(person("root"));
        assert!(!roster_empty(&d), "an administrator alone is a roster");
    }

    #[test]
    fn continue_is_refused_for_the_most_urgent_reason_first() {
        assert_eq!(continue_blocker(false, false, false), None);
        assert_eq!(
            continue_blocker(true, true, true),
            Some("Still reading the README.")
        );
        assert_eq!(
            continue_blocker(false, true, true),
            Some("Save or discard your edits first.")
        );
        assert_eq!(
            continue_blocker(false, false, true),
            Some("No administrators or users.")
        );
    }

    #[test]
    fn only_the_password_column_is_masked_and_showing_unmasks_it() {
        assert!(masks(PersonCol::Password, false));
        assert!(!masks(PersonCol::Password, true));
        assert!(!masks(PersonCol::Username, false));
        assert!(!masks(PersonCol::Notes, false));
    }

    #[test]
    fn by_hand_directives_come_first_with_forensics_leading() {
        let all = [
            directive("Passwords", "automated"),
            directive("Install updates", "manual"),
            directive("Forensics Question 1", "manual"),
            directive("Media files", "not_touched"),
            directive("Forensics Question 2", "manual"),
        ];
        let g = group_directives(&all);
        let by_hand: Vec<&str> = g.by_hand.iter().map(|d| &*d.subject).collect();
        assert_eq!(
            by_hand,
            [
                "Forensics Question 1",
                "Forensics Question 2",
                "Install updates"
            ]
        );
        assert_eq!(g.automated.len(), 1);
        assert_eq!(g.left_alone.len(), 1);
    }

    #[test]
    fn the_signature_follows_the_edits_and_not_the_hash_map_order() {
        let mut a = ReadmeData {
            title: "t".into(),
            ..Default::default()
        };
        let mut b = a.clone();
        for i in 0..20 {
            a.sections.insert(format!("s{i}"), "x".into());
        }
        for i in (0..20).rev() {
            b.sections.insert(format!("s{i}"), "x".into());
        }
        assert_eq!(signature(&a), signature(&b));
        b.users.push(person("alice"));
        assert_ne!(signature(&a), signature(&b));
        let mut c = a.clone();
        c.actionable_items.push(ActionableItem {
            description: "do it".into(),
            ..Default::default()
        });
        assert_ne!(signature(&a), signature(&c));
    }

    #[test]
    fn reading_a_readme_shows_the_skeleton_even_over_one_already_loaded() {
        assert_eq!(loading(true, false, true), Loading::Inspecting);
        assert_eq!(loading(true, true, false), Loading::Inspecting);
    }

    #[test]
    fn discovery_shows_the_skeleton_only_when_no_readme_is_loaded() {
        assert_eq!(loading(false, true, false), Loading::Discovering);
        assert_eq!(loading(false, true, true), Loading::No);
        assert_eq!(loading(false, false, false), Loading::No);
    }

    #[test]
    fn the_subtitle_says_what_is_being_read_and_falls_back_to_the_source() {
        assert_eq!(
            subtitle(None, Loading::Inspecting, "/opt/R.html"),
            "Reading /opt/R.html"
        );
        assert_eq!(
            subtitle(None, Loading::Inspecting, "  "),
            "Reading the README..."
        );
        assert_eq!(
            subtitle(None, Loading::Discovering, ""),
            "Looking for the README..."
        );
        assert_eq!(subtitle(Some("/a"), Loading::No, ""), "Read from /a");
        assert_eq!(subtitle(None, Loading::No, ""), "No README loaded");
    }

    #[test]
    fn saved_shows_only_when_the_session_comes_back_with_our_edits() {
        assert!(save_landed(true, true));
        assert!(!save_landed(true, false));
        assert!(!save_landed(false, true));
    }
}

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! Who keeps a user right (WN11-UR), decided as pure data.
//!
//! [`plan_right`] takes one [`UserRight`] row and the right's current holders
//! (`policy_ops::Holder`) and says which SIDs to remove, which to add, which to
//! keep and why, or that the whole right must be left alone. It does no I/O:
//! the reads and writes belong to the caller, through `policy_ops`.
//!
//! The order in which a holder outside an `OnlyThese` list is judged, first
//! match wins:
//!
//! 1. the account running this tool is kept;
//! 2. a service identity (by SID) is kept, so no service, CCS Client included,
//!    loses a privilege whichever account it runs as;
//! 3. a SID whose lookup failed is kept, since it isn't known to be an orphan;
//! 4. an account a service logs on as is kept;
//! 5. on a CAT I row a direct grant to a user account is removed, whether or
//!    not the README authorises the user;
//! 6. otherwise by kind: users and unresolved SIDs against the README, groups
//!    by their members (on a CAT I row only a service logon account in the
//!    group protects it), well-known groups removed.
//!
//! Text in [`KeepReason::why`], [`RightPlan::refused`] and [`holder_text`]
//! contains strings that came from the machine. Callers must pass them
//! through `ui::escape` before `ui::markup_line`.

use crate::knowledge::{GUESTS_SID, RIGHT_SID_NAMES, RightRule, UserRight};
use crate::policy_ops::{Holder, HolderKind, RightChange, name_part};
use pinnacle_core::models::ReadmeData;
use std::collections::{HashMap, HashSet};

/// Lowercased README administrators, users and users to create, or `None`
/// when there is no README or it parsed with no administrators. That means
/// the parse failed, not that nobody is authorised.
pub fn authorised_set(readme: Option<&ReadmeData>) -> Option<HashSet<String>> {
    let rd = readme?;
    if rd.administrators.is_empty() {
        return None;
    }
    let mut set: HashSet<String> = HashSet::new();
    set.extend(rd.administrators.iter().map(|a| a.username.to_lowercase()));
    set.extend(rd.users.iter().map(|u| u.username.to_lowercase()));
    set.extend(rd.users_to_create.iter().map(|u| u.to_lowercase()));
    Some(set)
}

/// The lowercase account name an SCM start name (`lpServiceStartName`) refers
/// to, or `None` for the built-in identities (covered by SID) and blanks.
pub fn service_logon_name(start_name: &str) -> Option<String> {
    let s = start_name.trim().to_lowercase();
    if s.is_empty()
        || s == "localsystem"
        || s.starts_with("nt authority\\")
        || s.starts_with("nt service\\")
    {
        return None;
    }
    let name = match s.split_once('@') {
        Some((before, _)) => before,
        None => name_part(&s),
    };
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// SYSTEM, LOCAL SERVICE, NETWORK SERVICE, SERVICE, or a per-service /
/// app-pool / VM / Window Manager / Font Driver Host SID. Any service could
/// run as one of these, including the scoring engine (CCS Client).
pub fn is_service_identity(sid: &str) -> bool {
    const EXACT: [&str; 4] = ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-6"];
    const PREFIXES: [&str; 5] = [
        "S-1-5-80-",
        "S-1-5-82-",
        "S-1-5-83-",
        "S-1-5-90-",
        "S-1-5-96-",
    ];
    let upper = sid.to_ascii_uppercase();
    EXACT.contains(&upper.as_str()) || PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// The built-in Guest account (RID 501 of a machine or domain).
pub fn is_builtin_guest(sid: &str) -> bool {
    let upper = sid.to_ascii_uppercase();
    upper.starts_with("S-1-5-21-") && upper.ends_with("-501")
}

pub struct Context<'a> {
    /// `policy_ops::running_account_sid()`. WG04c skips the step if unreadable.
    pub running_sid: &'a str,
    /// `DOMAIN\name` of the running account, when it resolves.
    pub running_account: Option<&'a str>,
    /// `authorised_set(readme)`.
    pub authorised: Option<&'a HashSet<String>>,
    /// `service_logon_name` of every service's start name; `None` = unreadable.
    pub service_logons: Option<&'a HashSet<String>>,
    pub readme: Option<&'a ReadmeData>,
    /// Members (`DOMAIN\name`) by upper-case group SID. A missing key or a
    /// `None` value means unreadable, and the group is kept.
    pub members: &'a HashMap<String, Option<Vec<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepReason {
    RunningAccount,
    ServiceIdentity {
        service: Option<String>,
        readme_requires: bool,
    },
    ServiceLogonAccount,
    LookupFailed,
    AuthorisedUser,
    NoAuthorisedList,
    GroupHasProtectedMember(String),
    GroupMembersUnreadable,
    UnrecognisedKind,
}

impl KeepReason {
    /// Ledger text. Can contain machine strings: escape before markup.
    pub fn why(&self) -> String {
        match self {
            KeepReason::RunningAccount => "the account running this tool keeps its rights; remove it by hand if it should not hold this right".to_string(),
            KeepReason::ServiceIdentity { service: Some(s), readme_requires: true } => format!("service identity of {s}, which the README requires; service identities are never removed"),
            KeepReason::ServiceIdentity { service: Some(s), readme_requires: false } => format!("service identity of {s}; service identities are never removed (check it by hand)"),
            KeepReason::ServiceIdentity { service: None, .. } => "built-in service identity; never removed, so no service (including CCS Client) loses a privilege".to_string(),
            KeepReason::ServiceLogonAccount => "a service logs on as this account; removing the right could stop that service".to_string(),
            KeepReason::LookupFailed => "the SID could not be looked up, so it is not known to be an orphan".to_string(),
            KeepReason::AuthorisedUser => "README-authorised user; left for review".to_string(),
            KeepReason::NoAuthorisedList => "there is no README, or it listed no administrators, so it is not known who is authorised".to_string(),
            KeepReason::GroupHasProtectedMember(m) => format!("the group contains {m}, a README user, service account or the account running this tool"),
            KeepReason::GroupMembersUnreadable => "the group's members could not be read".to_string(),
            KeepReason::UnrecognisedKind => "the SID is not a user, group or well-known identity".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightPlan {
    /// Carries the row's right and label.
    pub change: RightChange,
    pub kept: Vec<(Holder, KeepReason)>,
    /// Set when the whole right must be left alone; `change` and `kept` are
    /// then empty. Can contain machine strings: escape before markup.
    pub refused: Option<String>,
}

/// `account (SID)`, or the bare SID when there is no account. Contains a
/// machine string: escape before markup.
pub fn holder_text(h: &Holder) -> String {
    match &h.account {
        Some(a) => format!("{a} ({})", h.sid),
        None => h.sid.clone(),
    }
}

/// The `RIGHT_SID_NAMES` entry (case-insensitive), or the SID itself.
pub fn sid_name(sid: &str) -> String {
    RIGHT_SID_NAMES
        .iter()
        .find(|(s, _)| s.eq_ignore_ascii_case(sid))
        .map_or_else(|| sid.to_string(), |(_, n)| (*n).to_string())
}

/// What the row asks for, as the `remediation::apply` intent.
pub fn intent(row: &UserRight) -> String {
    let names = |l: &[&str]| l.iter().map(|s| sid_name(s)).collect::<Vec<_>>().join(", ");
    match row.rule {
        RightRule::OnlyThese([]) => "assigned to no account".to_string(),
        RightRule::OnlyThese(l) => format!("only {}", names(l)),
        RightRule::MustInclude(l) => format!("includes {}", names(l)),
    }
}

/// The upper-case SIDs of the group holders, plus Guests (the deny rows read
/// its members), sorted and deduplicated. The caller reads each once into
/// `Context::members`.
pub fn groups_to_read<'h>(holders: impl IntoIterator<Item = &'h Holder>) -> Vec<String> {
    let mut sids: Vec<String> = holders
        .into_iter()
        .filter(|h| h.kind.is_group())
        .map(|h| h.sid.to_ascii_uppercase())
        .collect();
    sids.push(GUESTS_SID.to_ascii_uppercase());
    sids.sort();
    sids.dedup();
    sids
}

/// A group member the README, a service or this run depends on.
fn is_protected_member(member: &str, ctx: &Context) -> bool {
    let name = name_part(member).to_lowercase();
    ctx.authorised.is_some_and(|s| s.contains(&name))
        || ctx.service_logons.is_some_and(|s| s.contains(&name))
        || ctx
            .running_account
            .is_some_and(|a| name_part(a).to_lowercase() == name)
}

pub fn plan_right(row: &UserRight, holders: &[Holder], ctx: &Context) -> RightPlan {
    let mut plan = RightPlan {
        change: RightChange {
            right: row.right,
            label: row.label,
            remove: vec![],
            add: vec![],
        },
        kept: vec![],
        refused: None,
    };
    let held = |sid: &str| holders.iter().any(|h| h.sid.eq_ignore_ascii_case(sid));

    match row.rule {
        RightRule::MustInclude(list) => {
            let missing: Vec<&str> = list.iter().copied().filter(|s| !held(s)).collect();
            for sid in &missing {
                if let Some(why) = guests_refusal(row, sid, ctx) {
                    plan.refused = Some(why);
                    return plan;
                }
            }
            plan.change.add = missing.iter().map(|s| s.to_string()).collect();
        }
        RightRule::OnlyThese(list) => {
            if row.right.ends_with("LogonRight") && list.iter().any(|s| !held(s)) {
                let names: Vec<String> = list.iter().map(|s| sid_name(s)).collect();
                plan.refused = Some(format!(
                    "{} must already hold {}: removing the other holders could stop README users logging on, so fix it by hand",
                    names.join(" and "),
                    row.label
                ));
                return plan;
            }
            for h in holders {
                if list.iter().any(|s| h.sid.eq_ignore_ascii_case(s)) {
                    continue;
                }
                match decide(row, h, ctx) {
                    None => plan.change.remove.push(h.sid.clone()),
                    Some(reason) => plan.kept.push((h.clone(), reason)),
                }
            }
        }
    }
    plan
}

/// Why adding `sid` (Guests) to a deny row would deny someone it shouldn't.
fn guests_refusal(row: &UserRight, sid: &str, ctx: &Context) -> Option<String> {
    let name = sid_name(sid);
    let members = match ctx.members.get(&sid.to_ascii_uppercase()) {
        Some(Some(m)) => m,
        _ => {
            return Some(format!(
                "the members of {name} could not be read, so adding it to {} could deny a README user; check it by hand",
                row.label
            ));
        }
    };
    if let Some(m) = members.iter().find(|m| is_protected_member(m, ctx)) {
        return Some(format!(
            "{m} is in {name}; adding {name} to {} would deny it",
            row.label
        ));
    }
    // A local group can hold well-known principals (Authenticated Users,
    // INTERACTIVE, Everyone), and members come back as names without a SID
    // type. Denying such a group denies every README user, so every member
    // must be an account of the running account's own domain (the machine
    // name for a local account). This holds in any locale, unlike name checks.
    // SYSTEM and the service accounts live in NT AUTHORITY, the same domain as
    // Authenticated Users and INTERACTIVE, so only a real machine or domain
    // account (S-1-5-21-) gives a domain the check can trust.
    if !ctx
        .running_sid
        .to_ascii_uppercase()
        .starts_with("S-1-5-21-")
    {
        return Some(format!(
            "the tool is not running as a user account, so the members of {name} cannot be vouched for; check {} by hand",
            row.label
        ));
    }
    let own_domain = ctx
        .running_account
        .and_then(|a| a.rsplit_once('\\'))
        .map(|(d, _)| d);
    let Some(own_domain) = own_domain else {
        return Some(format!(
            "the running account's domain is not known, so the members of {name} cannot be vouched for; check {} by hand",
            row.label
        ));
    };
    if let Some(m) = members.iter().find(|m| {
        m.rsplit_once('\\')
            .is_none_or(|(d, _)| !d.eq_ignore_ascii_case(own_domain))
    }) {
        return Some(format!(
            "{m} is in {name} but is not an account of this machine; adding {name} to {} could deny every user; check it by hand",
            row.label
        ));
    }
    if ctx.authorised.is_none()
        && members
            .iter()
            .any(|m| !name_part(m).eq_ignore_ascii_case("guest"))
    {
        return Some(format!(
            "there is no usable README user list and {name} has members other than Guest; check {} by hand",
            row.label
        ));
    }
    None
}

/// `None` means remove the holder; `Some` keeps it, with the reason.
fn decide(row: &UserRight, h: &Holder, ctx: &Context) -> Option<KeepReason> {
    let name = h.name_part().map(str::to_lowercase);
    let running_name = ctx.running_account.map(|a| name_part(a).to_lowercase());
    let is_user = h.kind.is_user_account();

    if h.sid.eq_ignore_ascii_case(ctx.running_sid)
        || (is_user && name.is_some() && name == running_name)
    {
        return Some(KeepReason::RunningAccount);
    }
    if is_service_identity(&h.sid) {
        let service = h.account.as_deref().and_then(|a| {
            a.rsplit_once('\\')
                .filter(|(d, _)| d.eq_ignore_ascii_case("NT SERVICE"))
                .map(|(_, n)| n.to_string())
        });
        let readme_requires = service
            .as_deref()
            .is_some_and(|s| crate::readme_services::is_critical(ctx.readme, s));
        return Some(KeepReason::ServiceIdentity {
            service,
            readme_requires,
        });
    }
    if h.kind == HolderKind::LookupFailed || (is_user && h.account.is_none()) {
        return Some(KeepReason::LookupFailed);
    }
    if is_user
        && name
            .as_ref()
            .is_some_and(|n| ctx.service_logons.is_some_and(|s| s.contains(n)))
    {
        return Some(KeepReason::ServiceLogonAccount);
    }
    if row.cat_i && is_user && ctx.service_logons.is_some() {
        return None;
    }
    match h.kind {
        HolderKind::User => match ctx.authorised {
            None if is_builtin_guest(&h.sid) => None,
            None => Some(KeepReason::NoAuthorisedList),
            Some(set) => {
                if name.as_ref().is_some_and(|n| set.contains(n)) {
                    Some(KeepReason::AuthorisedUser)
                } else {
                    None
                }
            }
        },
        HolderKind::Unresolved => {
            if ctx.authorised.is_some() {
                None
            } else {
                Some(KeepReason::NoAuthorisedList)
            }
        }
        // On a CAT I row the STIG allows no group beyond the table's list, so a
        // group is judged only by whether it hides a service logon account.
        // README users and the running account don't protect it: removing a
        // privilege locks nobody out, and Administrators always contains both.
        HolderKind::LocalGroup | HolderKind::DomainGroup
            if row.cat_i && ctx.service_logons.is_some() =>
        {
            let Some(logons) = ctx.service_logons else {
                return Some(KeepReason::GroupMembersUnreadable);
            };
            if logons.is_empty() {
                return None;
            }
            match ctx.members.get(&h.sid.to_ascii_uppercase()) {
                Some(Some(m)) => m
                    .iter()
                    .find(|m| logons.contains(&name_part(m).to_lowercase()))
                    .map(|m| KeepReason::GroupHasProtectedMember(m.clone())),
                _ => Some(KeepReason::GroupMembersUnreadable),
            }
        }
        HolderKind::LocalGroup | HolderKind::DomainGroup => {
            match ctx.members.get(&h.sid.to_ascii_uppercase()) {
                Some(Some(m)) => m
                    .iter()
                    .find(|m| is_protected_member(m, ctx))
                    .map(|m| KeepReason::GroupHasProtectedMember(m.clone())),
                _ => Some(KeepReason::GroupMembersUnreadable),
            }
        }
        HolderKind::WellKnown => None,
        HolderKind::Other(_) => Some(KeepReason::UnrecognisedKind),
        HolderKind::LookupFailed => Some(KeepReason::LookupFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{ADMINISTRATORS_SID, USER_RIGHTS, USERS_SID};
    use pinnacle_core::models::AuthorizedUser;

    const RUNNING: &str = "S-1-5-21-1-2-3-1000";
    const EVERYONE: &str = "S-1-1-0";
    const BACKUP_OPS: &str = "S-1-5-32-551";

    fn user(rid: u32, name: &str) -> Holder {
        Holder {
            sid: format!("S-1-5-21-1-2-3-{rid}"),
            account: Some(format!("PC\\{name}")),
            kind: HolderKind::User,
        }
    }
    fn group(sid: &str, name: &str) -> Holder {
        Holder {
            sid: sid.to_string(),
            account: Some(format!("BUILTIN\\{name}")),
            kind: HolderKind::LocalGroup,
        }
    }
    fn wk(sid: &str, name: &str) -> Holder {
        Holder {
            sid: sid.to_string(),
            account: Some(name.to_string()),
            kind: HolderKind::WellKnown,
        }
    }
    fn bare(sid: &str, kind: HolderKind) -> Holder {
        Holder {
            sid: sid.to_string(),
            account: None,
            kind,
        }
    }
    fn admins() -> Holder {
        group(ADMINISTRATORS_SID, "Administrators")
    }
    fn everyone() -> Holder {
        wk(EVERYONE, "Everyone")
    }

    fn au(name: &str) -> AuthorizedUser {
        AuthorizedUser {
            username: name.to_string(),
            ..Default::default()
        }
    }
    fn readme(admins: &[&str], users: &[&str], critical: &[&str]) -> ReadmeData {
        ReadmeData {
            administrators: admins.iter().map(|n| au(n)).collect(),
            users: users.iter().map(|n| au(n)).collect(),
            critical_services: critical.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    struct Fx {
        authorised: Option<HashSet<String>>,
        service_logons: Option<HashSet<String>>,
        readme: Option<ReadmeData>,
        members: HashMap<String, Option<Vec<String>>>,
    }
    fn fx(readme: Option<ReadmeData>) -> Fx {
        Fx {
            authorised: authorised_set(readme.as_ref()),
            service_logons: Some(HashSet::new()),
            readme,
            members: HashMap::new(),
        }
    }
    impl Fx {
        fn ctx(&self) -> Context<'_> {
            Context {
                running_sid: RUNNING,
                running_account: Some("PC\\runner"),
                authorised: self.authorised.as_ref(),
                service_logons: self.service_logons.as_ref(),
                readme: self.readme.as_ref(),
                members: &self.members,
            }
        }
        fn with_members(mut self, sid: &str, m: &[&str]) -> Fx {
            self.members.insert(
                sid.to_ascii_uppercase(),
                Some(m.iter().map(|s| s.to_string()).collect()),
            );
            self
        }
        fn plan(&self, right: &str, holders: &[Holder]) -> RightPlan {
            plan_right(row(right), holders, &self.ctx())
        }
    }
    fn standard() -> Fx {
        fx(Some(readme(&["alice"], &["bob"], &[])))
    }

    fn row(right: &str) -> &'static UserRight {
        USER_RIGHTS.iter().find(|r| r.right == right).unwrap()
    }
    fn removed(p: &RightPlan) -> Vec<&str> {
        p.change.remove.iter().map(String::as_str).collect()
    }
    fn kept(p: &RightPlan) -> Vec<(&str, &KeepReason)> {
        p.kept.iter().map(|(h, r)| (h.sid.as_str(), r)).collect()
    }
    fn svc_logons(names: &[&str]) -> Option<HashSet<String>> {
        Some(names.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn everyone_is_removed_from_debug_programs_and_administrators_stay() {
        let p = standard().plan("SeDebugPrivilege", &[admins(), everyone()]);
        assert_eq!(removed(&p), [EVERYONE]);
        assert!(p.change.add.is_empty());
        assert!(p.kept.is_empty());
        assert!(p.refused.is_none());
    }

    #[test]
    fn an_empty_cat_i_right_loses_every_unprotected_holder_even_real_groups() {
        let f = standard()
            .with_members(BACKUP_OPS, &[])
            .with_members(ADMINISTRATORS_SID, &["PC\\alice", "PC\\runner"])
            .with_members(USERS_SID, &["PC\\bob"]);
        let holders = [
            admins(),
            group(USERS_SID, "Users"),
            everyone(),
            user(1500, "mallory"),
            group(BACKUP_OPS, "Backup Operators"),
        ];
        for right in ["SeTcbPrivilege", "SeCreateTokenPrivilege"] {
            let p = f.plan(right, &holders);
            assert_eq!(removed(&p).len(), 5, "{right}");
            assert!(p.kept.is_empty(), "{right}");
        }
    }

    #[test]
    fn a_group_hiding_a_service_logon_account_keeps_a_cat_i_right() {
        let mut f = standard().with_members(ADMINISTRATORS_SID, &["PC\\alice", "PC\\svc_sql"]);
        f.service_logons = svc_logons(&["svc_sql"]);
        let p = f.plan("SeTcbPrivilege", &[admins()]);
        assert!(p.change.is_empty());
        assert_eq!(
            kept(&p),
            [(
                ADMINISTRATORS_SID,
                &KeepReason::GroupHasProtectedMember("PC\\svc_sql".to_string())
            )]
        );
        // Unreadable members with a non-empty service set: keep.
        f.members.clear();
        let p = f.plan("SeTcbPrivilege", &[admins()]);
        assert_eq!(
            kept(&p),
            [(ADMINISTRATORS_SID, &KeepReason::GroupMembersUnreadable)]
        );
    }

    #[test]
    fn deny_rows_are_refused_when_the_tool_runs_as_system() {
        let f = standard().with_members(GUESTS_SID, &["NT AUTHORITY\\Authenticated Users"]);
        let ctx = Context {
            running_sid: "S-1-5-18",
            running_account: Some("NT AUTHORITY\\SYSTEM"),
            ..f.ctx()
        };
        let p = plan_right(row("SeDenyInteractiveLogonRight"), &[everyone()], &ctx);
        assert!(p.refused.is_some() && p.change.is_empty());
    }

    #[test]
    fn deny_rows_are_refused_when_guests_holds_a_well_known_principal() {
        let p = standard()
            .with_members(
                GUESTS_SID,
                &["PC\\Guest", "NT AUTHORITY\\Authenticated Users"],
            )
            .plan("SeDenyInteractiveLogonRight", &[everyone()]);
        assert!(p.refused.is_some() && p.change.is_empty());
    }

    #[test]
    fn the_running_account_keeps_a_right_it_should_not_hold() {
        let by_sid = Holder {
            sid: RUNNING.to_string(),
            account: Some("PC\\runner".to_string()),
            kind: HolderKind::User,
        };
        let by_name = user(1600, "runner");
        let other = Holder {
            account: Some("OTHER\\runner".to_string()),
            ..by_name
        };
        let p = standard().plan("SeDebugPrivilege", &[admins(), by_sid, other]);
        assert!(p.change.is_empty());
        assert_eq!(p.kept.len(), 2);
        assert!(p.kept.iter().all(|(_, r)| *r == KeepReason::RunningAccount));
    }

    #[test]
    fn a_readme_user_keeps_a_direct_cat_ii_grant_matched_by_name_part_and_case() {
        let f = fx(Some(readme(&["root"], &["alice"], &[])));
        let h = Holder {
            account: Some("PC\\ALICE".to_string()),
            ..user(1501, "x")
        };
        let p = f.plan("SeBackupPrivilege", &[admins(), h.clone()]);
        assert!(p.change.is_empty());
        assert_eq!(kept(&p), [(h.sid.as_str(), &KeepReason::AuthorisedUser)]);
    }

    #[test]
    fn an_unauthorised_user_loses_the_right() {
        let h = user(1502, "mallory");
        let p = standard().plan("SeBackupPrivilege", &[admins(), h.clone()]);
        assert_eq!(removed(&p), [h.sid.as_str()]);
    }

    #[test]
    fn a_readme_administrator_loses_a_direct_cat_i_grant_and_a_group_that_holds_it_too() {
        // alice still holds SeDebug through Administrators, which the STIG allows.
        let alice = user(1503, "alice");
        let debuggers = group("S-1-5-21-1-2-3-2000", "Debuggers");
        let f = standard().with_members(&debuggers.sid, &["PC\\alice"]);
        let p = f.plan(
            "SeDebugPrivilege",
            &[admins(), alice.clone(), debuggers.clone()],
        );
        assert_eq!(removed(&p), [alice.sid.as_str(), debuggers.sid.as_str()]);
        assert!(p.kept.is_empty());
    }

    #[test]
    fn a_direct_cat_i_grant_is_stripped_even_without_a_readme() {
        let bob = user(1504, "bob");
        let f = fx(None);
        let p = f.plan("SeTcbPrivilege", std::slice::from_ref(&bob));
        assert_eq!(removed(&p), [bob.sid.as_str()]);
        let p = f.plan("SeBackupPrivilege", &[admins(), bob.clone()]);
        assert_eq!(
            kept(&p),
            [(bob.sid.as_str(), &KeepReason::NoAuthorisedList)]
        );
    }

    #[test]
    fn a_direct_cat_i_grant_falls_back_to_the_readme_rules_when_service_logons_are_unreadable() {
        let mut f = standard();
        f.service_logons = None;
        let alice = user(1503, "alice");
        let mallory = user(1502, "mallory");
        let p = f.plan(
            "SeDebugPrivilege",
            &[admins(), alice.clone(), mallory.clone()],
        );
        assert_eq!(removed(&p), [mallory.sid.as_str()]);
        assert_eq!(
            kept(&p),
            [(alice.sid.as_str(), &KeepReason::AuthorisedUser)]
        );
    }

    #[test]
    fn a_service_logon_account_is_never_stripped() {
        let mut f = standard();
        f.service_logons = svc_logons(&["svc_sql"]);
        let svc = user(1505, "svc_sql");
        for right in ["SeTcbPrivilege", "SeBackupPrivilege"] {
            let p = f.plan(right, std::slice::from_ref(&svc));
            assert!(p.change.is_empty(), "{right}");
            assert_eq!(
                kept(&p),
                [(svc.sid.as_str(), &KeepReason::ServiceLogonAccount)],
                "{right}"
            );
        }
    }

    #[test]
    fn without_a_usable_readme_user_accounts_and_unresolved_sids_are_kept() {
        let no_admins = readme(&[], &["bob"], &[]);
        for f in [fx(None), fx(Some(no_admins))] {
            let u = user(1504, "bob");
            let orphan = bare("S-1-5-21-1-2-3-4000", HolderKind::Unresolved);
            let p = f.plan("SeBackupPrivilege", &[admins(), u.clone(), orphan.clone()]);
            assert!(p.change.is_empty());
            assert_eq!(
                kept(&p),
                [
                    (u.sid.as_str(), &KeepReason::NoAuthorisedList),
                    (orphan.sid.as_str(), &KeepReason::NoAuthorisedList)
                ]
            );
        }
    }

    #[test]
    fn the_builtin_guest_is_removed_even_without_a_readme() {
        let guest = user(501, "Guest");
        let p = fx(None).plan("SeBackupPrivilege", &[admins(), guest.clone()]);
        assert_eq!(removed(&p), [guest.sid.as_str()]);
    }

    #[test]
    fn an_orphaned_sid_is_removed_when_the_readme_parsed() {
        let orphan = bare("S-1-5-21-1-2-3-4000", HolderKind::Unresolved);
        let p = standard().plan("SeBackupPrivilege", &[admins(), orphan.clone()]);
        assert_eq!(removed(&p), [orphan.sid.as_str()]);
    }

    #[test]
    fn a_sid_whose_lookup_failed_is_never_treated_as_an_orphan() {
        let failed = bare("S-1-5-21-1-2-3-4001", HolderKind::LookupFailed);
        let no_account = bare("S-1-5-21-1-2-3-4002", HolderKind::User);
        for right in ["SeTcbPrivilege", "SeBackupPrivilege"] {
            let p = standard().plan(right, &[failed.clone(), no_account.clone()]);
            assert!(p.change.is_empty(), "{right}");
            assert_eq!(
                kept(&p),
                [
                    (failed.sid.as_str(), &KeepReason::LookupFailed),
                    (no_account.sid.as_str(), &KeepReason::LookupFailed)
                ],
                "{right}"
            );
        }
    }

    #[test]
    fn service_identities_are_never_removed() {
        let sids = [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-6",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-82-1-2-3-4-5",
            "S-1-5-83-1-2-3-4-5",
            "S-1-5-90-0-1",
            "S-1-5-96-0-1",
        ];
        let holders: Vec<Holder> = sids.iter().map(|s| wk(s, "svc")).collect();
        let p = standard().plan("SeDebugPrivilege", &holders);
        assert!(p.change.remove.is_empty());
        assert_eq!(p.kept.len(), sids.len());
        assert!(
            p.kept
                .iter()
                .all(|(_, r)| matches!(r, KeepReason::ServiceIdentity { .. }))
        );
    }

    #[test]
    fn a_readme_required_service_identity_says_so_in_the_reason() {
        let f = fx(Some(readme(&["alice"], &[], &["IIS", "CCS Client"])));
        let svc = |sid: &str, name: &str| Holder {
            sid: sid.to_string(),
            account: Some(format!("NT SERVICE\\{name}")),
            kind: HolderKind::WellKnown,
        };
        let holders = [
            svc("S-1-5-80-1-1-1-1-1", "W3SVC"),
            svc("S-1-5-80-2-2-2-2-2", "CCSClient"),
            svc("S-1-5-80-3-3-3-3-3", "Spooler"),
        ];
        let p = f.plan("SeDebugPrivilege", &holders);
        let reasons: Vec<&KeepReason> = p.kept.iter().map(|(_, r)| r).collect();
        let expect = |s: &str, req: bool| KeepReason::ServiceIdentity {
            service: Some(s.to_string()),
            readme_requires: req,
        };
        assert_eq!(*reasons[0], expect("W3SVC", true));
        assert_eq!(*reasons[1], expect("CCSClient", true));
        assert_eq!(*reasons[2], expect("Spooler", false));
        assert!(reasons[0].why().contains("W3SVC"));

        let p = fx(None).plan("SeDebugPrivilege", &holders[1..2]);
        assert_eq!(p.kept.len(), 1);
        assert!(p.change.is_empty());
    }

    #[test]
    fn a_group_is_removed_only_when_no_member_is_protected() {
        let ops = group(BACKUP_OPS, "Backup Operators");
        let case = |members: &[&str], logons: Option<HashSet<String>>| {
            let mut f = standard().with_members(BACKUP_OPS, members);
            f.service_logons = logons;
            let p = f.plan("SeBackupPrivilege", &[admins(), ops.clone()]);
            !p.change.remove.is_empty()
        };
        assert!(case(&[], Some(HashSet::new())));
        assert!(!case(&["PC\\alice"], Some(HashSet::new())));
        assert!(!case(&["PC\\runner"], Some(HashSet::new())));
        assert!(!case(&["PC\\svc_sql"], svc_logons(&["svc_sql"])));
    }

    #[test]
    fn a_group_whose_members_cannot_be_read_is_kept() {
        let local = group("S-1-5-32-551", "Backup Operators");
        let domain = Holder {
            sid: "S-1-5-21-9-9-9-513".to_string(),
            account: Some("CORP\\Domain Users".to_string()),
            kind: HolderKind::DomainGroup,
        };
        let mut f = standard();
        f.members.insert(domain.sid.clone(), None);
        // `local` has no key at all; `domain` has a `None` value.
        let p = f.plan(
            "SeBackupPrivilege",
            &[admins(), local.clone(), domain.clone()],
        );
        assert!(p.change.is_empty());
        assert_eq!(
            kept(&p),
            [
                (local.sid.as_str(), &KeepReason::GroupMembersUnreadable),
                (domain.sid.as_str(), &KeepReason::GroupMembersUnreadable)
            ]
        );
    }

    #[test]
    fn an_unrecognised_sid_type_is_kept() {
        let h = bare("S-1-5-21-1-2-3-4003", HolderKind::Other(3));
        let p = standard().plan("SeBackupPrivilege", &[admins(), h.clone()]);
        assert_eq!(kept(&p), [(h.sid.as_str(), &KeepReason::UnrecognisedKind)]);
    }

    #[test]
    fn allow_log_on_locally_is_refused_when_users_is_missing() {
        let p = standard().plan("SeInteractiveLogonRight", &[admins(), everyone()]);
        assert!(p.refused.is_some());
        assert!(p.change.is_empty());
        assert!(p.kept.is_empty());
    }

    #[test]
    fn allow_log_on_locally_drops_guest_and_backup_operators_when_both_groups_hold_it() {
        let f = fx(None).with_members(BACKUP_OPS, &[]);
        let guest = user(501, "Guest");
        let ops = group(BACKUP_OPS, "Backup Operators");
        let holders = [
            admins(),
            group(USERS_SID, "Users"),
            guest.clone(),
            ops.clone(),
        ];
        let p = f.plan("SeInteractiveLogonRight", &holders);
        assert_eq!(removed(&p), [guest.sid.as_str(), ops.sid.as_str()]);
    }

    #[test]
    fn hyper_v_virtual_machines_keep_create_symbolic_links() {
        let vm = wk("S-1-5-83-0", "NT VIRTUAL MACHINE\\Virtual Machines");
        let p = standard().plan("SeCreateSymbolicLinkPrivilege", &[admins(), vm]);
        assert!(p.change.is_empty());
        assert!(p.kept.is_empty());
    }

    #[test]
    fn deny_rows_add_guests_when_missing_and_never_remove() {
        let f = standard().with_members(GUESTS_SID, &["PC\\Guest"]);
        let guests = group(GUESTS_SID, "Guests");
        for right in [
            "SeDenyNetworkLogonRight",
            "SeDenyInteractiveLogonRight",
            "SeDenyRemoteInteractiveLogonRight",
        ] {
            let p = f.plan(right, &[everyone()]);
            assert_eq!(p.change.add, [GUESTS_SID], "{right}");
            assert!(p.change.remove.is_empty(), "{right}");
            let p = f.plan(right, &[everyone(), guests.clone()]);
            assert!(p.change.is_empty(), "{right}");
        }
    }

    #[test]
    fn deny_rows_are_refused_when_guests_could_hold_a_readme_user() {
        let right = "SeDenyInteractiveLogonRight";
        let holders = [everyone()];
        let p = standard()
            .with_members(GUESTS_SID, &["PC\\Guest", "PC\\alice"])
            .plan(right, &holders);
        assert!(p.refused.is_some() && p.change.is_empty());

        let p = standard().plan(right, &holders);
        assert!(p.refused.is_some() && p.change.is_empty());

        let p = fx(None)
            .with_members(GUESTS_SID, &["PC\\Guest", "PC\\bob"])
            .plan(right, &holders);
        assert!(p.refused.is_some() && p.change.is_empty());

        let p = fx(None)
            .with_members(GUESTS_SID, &["PC\\Guest"])
            .plan(right, &holders);
        assert!(p.refused.is_none());
        assert_eq!(p.change.add, [GUESTS_SID]);
    }

    #[test]
    fn an_already_compliant_right_plans_no_change() {
        let f = standard();
        for (right, holders) in [
            ("SeDebugPrivilege", vec![admins()]),
            ("SeTcbPrivilege", vec![]),
        ] {
            let p = f.plan(right, &holders);
            assert!(p.change.is_empty(), "{right}");
            assert!(p.kept.is_empty(), "{right}");
            assert!(p.refused.is_none(), "{right}");
        }
    }

    #[test]
    fn the_authorised_set_is_lowercase_and_none_without_administrators() {
        let mut rd = readme(&["Alice"], &["BOB"], &[]);
        rd.users_to_create = vec!["Carol".to_string()];
        let set = authorised_set(Some(&rd)).unwrap();
        let mut names: Vec<&str> = set.iter().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["alice", "bob", "carol"]);
        assert!(authorised_set(Some(&readme(&[], &["bob"], &[]))).is_none());
        assert!(authorised_set(None).is_none());
    }

    #[test]
    fn service_logon_names_reduce_to_the_lowercase_account_name() {
        for s in [".\\SvcSql", "PC\\svcsql", "svcsql@corp.local"] {
            assert_eq!(service_logon_name(s).as_deref(), Some("svcsql"), "{s}");
        }
        for s in [
            "LocalSystem",
            "NT AUTHORITY\\LocalService",
            "NT SERVICE\\x",
            "  ",
        ] {
            assert_eq!(service_logon_name(s), None, "{s:?}");
        }
    }

    #[test]
    fn every_group_holder_and_guests_are_read_once() {
        let g = group(BACKUP_OPS, "Backup Operators");
        let g2 = group("s-1-5-32-551", "Backup Operators");
        let u = user(1500, "mallory");
        let result = groups_to_read([&g, &u, &g2, &g]);
        assert_eq!(result, [GUESTS_SID.to_string(), BACKUP_OPS.to_string()]);
    }

    #[test]
    fn the_intent_names_what_the_row_allows() {
        assert_eq!(intent(row("SeTcbPrivilege")), "assigned to no account");
        assert_eq!(
            intent(row("SeSystemtimePrivilege")),
            "only Administrators, LOCAL SERVICE"
        );
        assert_eq!(intent(row("SeDenyNetworkLogonRight")), "includes Guests");
    }
}

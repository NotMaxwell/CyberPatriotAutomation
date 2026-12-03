// =============================================================================
// PinnacleCyPat - Account permissions (Linux)
// Author: Maxwell McCormick
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! The account findings that do not depend on a README: passwordless logins,
//! duplicate uid 0, service accounts with a real shell, and password ageing.
//!
//! Every one of these is scored, and every one is invisible from the desktop.
//! An account with an empty hash field in `/etc/shadow` logs in by pressing
//! enter; an account with uid 0 that is not called `root` is a second
//! superuser that `sudo` never records; a `NOPASSWD:` sudo rule makes every
//! administrator root without a password.
//!
//! **Every blank `/etc/shadow` hash is locked** (UBTU-22-611065). People are
//! locked and expired; root and service accounts are only password-locked,
//! since an expiry would stop their cron jobs. The operator (`$SUDO_USER`, or
//! the account `$PKEXEC_UID` names under the desktop app's pkexec helper) and
//! a display-manager auto-login account are reported, never locked, and root and
//! accounts with full sudo are locked only while a person admin with a
//! password remains. When the README names administrators, only they count as
//! that admin.
//!
//! A sudoers rule that gives *every* account full sudo (`ALL ALL=(ALL) ALL`)
//! is commented out, but only while a person admin with a password (only a
//! README administrator, when the README names any) and the operator
//! would keep sudo; otherwise it is reported and kept.
//!
//! **System accounts lose their shell** (UBTU-22-412040): an account with
//! `0 < uid < 1000` whose shell doesn't end in `nologin` or `false` gets
//! `/usr/sbin/nologin`. People hiding below uid 1000, admins, README-authorised
//! names, the operator, auto-login accounts and restricted shells (`git-shell`
//! and the like) are reported, never changed. `INACTIVE=35` is set for new
//! accounts (UBTU-22-411035). Every shared uid is reported (UBTU-22-411015).
//!
//! Display-manager auto-login is reported, not changed: the README usually
//! says the primary account auto-logs in on purpose, and the README parser
//! doesn't read that wording. LightDM guest sessions are turned off, because no
//! README wants an anonymous login and the round scores "Guest account is
//! disabled".
//!
//! Unlike User Management, this task needs no README. Given one, it uses only
//! the administrator list, to narrow who counts as an admin who keeps sudo,
//! never to delete or demote anyone. That is why it is careful to change only
//! things that are wrong on any image, and to *report* rather than act where a
//! legitimate configuration exists. A second uid 0 account is reported, not
//! deleted: it may be the image's own administrator, and removing the only
//! account someone can log in as would end the round.

use pinnacle_core::models::{ReadmeData, SystemInfo, TaskResult};
use pinnacle_core::task::Task;
use pinnacle_core::{impl_task_meta, remediation, ui};

use crate::knowledge::{FIRST_HUMAN_UID, SYSTEM_ACCOUNTS};
use crate::sudo_ops;
use crate::tasks::user_management::{self, Authorised};
use crate::user_ops::{self, Account};
use async_trait::async_trait;
use std::collections::HashSet;

/// The ageing this task applies to every human account, matching
/// `login.defs` as set by Security Hardening. `login.defs` governs accounts
/// created *afterwards*; existing accounts keep whatever they were made with,
/// which on a competition image is `99999` - effectively never.
const MAX_DAYS: u32 = 90;
const MIN_DAYS: u32 = 2;
const WARN_DAYS: u32 = 14;
/// Days after a password expires before `useradd` disables the account, for
/// accounts created from now on. The STIG's value (UBTU-22-411035); it never
/// locks an existing account, so nothing locks during a round.
// STIG: UBTU-22-411035
const INACTIVE_DAYS: u32 = 35;

pub struct AccountPermissionsTask {
    name: String,
    description: String,
    dry_run: bool,
    readme_data: Option<ReadmeData>,
}

impl AccountPermissionsTask {
    pub fn new() -> Self {
        Self {
            name: "Account Permissions".to_string(),
            description: "Passwordless logins, duplicate root, password ageing".to_string(),
            dry_run: false,
            readme_data: None,
        }
    }

    /// The README, when one is loaded. Used only to narrow who counts as an
    /// admin who keeps sudo; nothing is deleted or demoted because of it.
    pub fn set_readme_data(&mut self, data: ReadmeData) {
        self.readme_data = Some(data);
    }
}

impl Default for AccountPermissionsTask {
    fn default() -> Self {
        Self::new()
    }
}

/// Does root have to be locked? Only when its shadow hash is empty, meaning
/// anyone can log in as root with no password. A root that has a hash is
/// presumably how the round is being run, and one already locked needs nothing.
pub fn root_needs_lock(password_state: Option<&str>) -> bool {
    password_state == Some("no password")
}

/// Accounts sharing uid 0 with root.
///
/// Reported rather than acted on: one of them may be the only account anyone
/// can log in as.
pub fn duplicate_superusers(accounts: &[Account]) -> Vec<String> {
    accounts
        .iter()
        .filter(|a| a.uid == 0 && a.name != "root")
        .map(|a| a.name.clone())
        .collect()
}

// STIG: UBTU-22-411015
/// Every uid other than 0 that more than one account has, with the names, in
/// uid order. Reported only: renumbering orphans the account's files.
pub fn duplicate_uids(accounts: &[Account]) -> Vec<(u32, Vec<String>)> {
    let mut by_uid: std::collections::BTreeMap<u32, Vec<String>> =
        std::collections::BTreeMap::new();
    for a in accounts.iter().filter(|a| a.uid != 0) {
        by_uid.entry(a.uid).or_default().push(a.name.clone());
    }
    by_uid.into_iter().filter(|(_, n)| n.len() > 1).collect()
}

/// Names the STIG's awk exempts (`$1 !~ /^(halt|sync|shutdown)$/`).
const SHELL_EXEMPT_NAMES: [&str; 3] = ["halt", "sync", "shutdown"];
/// Non-interactive shells a service may need (git over SSH, scp/sftp-only
/// logins): reported, never replaced.
const RESTRICTED_SHELLS: [&str; 4] = ["git-shell", "rssh", "scponly", "sftp-server"];

/// The STIG's `$7 !~ /(nologin|false)$/`: an empty field is /bin/sh, so it
/// counts. Wider than `user_ops::is_nologin_shell`, which also accepts `true`,
/// `sync`, `halt`, `shutdown` and the empty string.
pub fn stig_interactive_shell(shell: &str) -> bool {
    !(shell.ends_with("nologin") || shell.ends_with("false"))
}

/// Does an account have SSH keys, given what reading its `authorized_keys`
/// and `authorized_keys2` returned (`Err` carries the error kind)? Any file
/// with non-blank content counts, and so does any read error other than
/// NotFound (an unreadable home or key file is "has keys", never "no keys").
pub fn has_ssh_keys(reads: &[Result<String, std::io::ErrorKind>]) -> bool {
    reads.iter().any(|r| match r {
        Ok(text) => !text.trim().is_empty(),
        Err(kind) => *kind != std::io::ErrorKind::NotFound,
    })
}

/// The most of a key file that is read. A regular file larger than this counts
/// as having keys without being read (a planted giant file must not stall the
/// run); a file whose first 64 KiB are blank but which is larger is therefore
/// also "has keys", the safe side.
const KEY_FILE_CAP: u64 = 64 * 1024;

/// What to do with a key file once it is open, from its metadata.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyFileKind {
    /// Empty regular file: no keys, nothing to read.
    Blank,
    /// Small regular file: read it and look for content.
    Read,
    /// Not a regular file (FIFO, device, directory) or over the cap: counts as
    /// keys, never read.
    Keys,
}

pub fn classify_key_file(is_file: bool, len: u64) -> KeyFileKind {
    if !is_file || len > KEY_FILE_CAP {
        KeyFileKind::Keys
    } else if len == 0 {
        KeyFileKind::Blank
    } else {
        KeyFileKind::Read
    }
}

/// Judge a key file by a stat of its path alone, before anything opens it.
/// `metadata` follows symlinks and never opens, so
/// `authorized_keys -> /dev/watchdog` is seen as a char device here and
/// never reaches the driver's open (some watchdog drivers arm on open, and
/// an unexpected close then reboots the host).
pub fn key_file_kind_by_path(path: &std::path::Path) -> Result<KeyFileKind, std::io::ErrorKind> {
    let meta = std::fs::metadata(path).map_err(|e| e.kind())?;
    Ok(classify_key_file(meta.is_file(), meta.len()))
}

/// Read one key file without letting a hostile path hang, exhaust or poke the
/// run. `home` comes from /etc/passwd and a service's home is writable by the
/// service, so `authorized_keys` may be a FIFO (a plain open blocks forever,
/// uncancellably), a symlink to `/dev/zero` (a read never ends) or to
/// `/dev/watchdog` (the open itself can arm a reboot).
///
/// Stage 1 is a stat by path (`key_file_kind_by_path`). Anything that isn't a
/// small regular file is decided there and never opened, because open alone
/// can have side effects or block. An empty file is blank and isn't opened.
///
/// Stage 2 opens only a small regular file, `O_NONBLOCK | O_NOCTTY`, and
/// judges it again by `fstat` on the handle. That catches a swap to a FIFO or
/// an oversized file between the stat and the open, and the read uses the
/// same handle.
///
/// The remaining window is a swap to a device between the stat and the open.
/// It needs a racing attacker against a root process. Closing it would take
/// `O_PATH` plus a reopen through `/proc/self/fd`, which isn't worth it for
/// an exemption check.
/// NotFound is `Err(NotFound)`; every other failure counts as keys.
pub fn read_key_file(path: &std::path::Path) -> Result<String, std::io::ErrorKind> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK (0o4000) | O_NOCTTY (0o400): Linux values on x86 and arm.
    const FLAGS: i32 = 0o4000 | 0o400;
    match key_file_kind_by_path(path)? {
        KeyFileKind::Keys => return Err(std::io::ErrorKind::Other),
        KeyFileKind::Blank => return Ok(String::new()),
        KeyFileKind::Read => {}
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FLAGS)
        .open(path)
        .map_err(|e| e.kind())?;
    let meta = file.metadata().map_err(|e| e.kind())?;
    match classify_key_file(meta.is_file(), meta.len()) {
        KeyFileKind::Blank => Ok(String::new()),
        KeyFileKind::Keys => Err(std::io::ErrorKind::Other),
        KeyFileKind::Read => {
            let mut buf = Vec::new();
            file.take(KEY_FILE_CAP)
                .read_to_end(&mut buf)
                .map_err(|e| e.kind())?;
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
    }
}

/// Names of the accounts in `accounts` that have SSH keys in their passwd home.
async fn accounts_with_ssh_keys(accounts: &[Account]) -> HashSet<String> {
    let mut names = HashSet::new();
    for a in accounts {
        let mut reads = Vec::new();
        for file in ["authorized_keys", "authorized_keys2"] {
            let path = std::path::Path::new(&a.home).join(".ssh").join(file);
            let read = tokio::task::spawn_blocking(move || read_key_file(&path))
                .await
                .unwrap_or(Err(std::io::ErrorKind::Other));
            reads.push(read);
        }
        if has_ssh_keys(&reads) {
            names.insert(a.name.clone());
        }
    }
    names
}

/// What to do about system accounts that have a shell.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ShellPlan {
    /// Get `user_ops::NOLOGIN`.
    pub to_nologin: Vec<String>,
    /// Left alone, with why; reported.
    pub kept: Vec<(String, String)>,
}

// STIG: UBTU-22-412040
/// `www-data` with `/bin/bash` is a backdoor wearing a familiar name, and a
/// service never needs a login shell to run its daemon. Every account a human
/// may be logging in through is reported instead: people hiding below uid
/// 1000, admins, the protected accounts, README-authorised names (lowercase,
/// from [`readme_accounts`]; a README may list an account below uid 1000
/// whose home is outside `/home`), restricted shells, and accounts with SSH
/// keys (`ssh_keys`, from [`has_ssh_keys`]): sshd runs even a forced command
/// through the login shell, so nologin would break a Gitea or GitLab `git`
/// user. Those stay red findings, so a backdoor key stays visible.
pub fn system_shell_plan(
    accounts: &[Account],
    admins: &[String],
    protected: &[(String, String)],
    readme_authorised: Option<&HashSet<String>>,
    ssh_keys: &HashSet<String>,
) -> ShellPlan {
    let mut plan = ShellPlan::default();
    for a in accounts {
        if !(a.uid > 0
            && a.uid < FIRST_HUMAN_UID
            && !SHELL_EXEMPT_NAMES.contains(&a.name.as_str())
            && stig_interactive_shell(&a.shell))
        {
            continue;
        }
        let basename = a.shell.rsplit('/').next().unwrap_or_default();
        let keep = if let Some((_, why)) = protected.iter().find(|(n, _)| *n == a.name) {
            Some(why.clone())
        } else if a.is_hidden_human()
            // An empty shell field is /bin/sh to login, but can_log_in says no.
            || (a.shell.is_empty()
                && a.home.starts_with("/home/")
                && !SYSTEM_ACCOUNTS
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(&a.name)))
        {
            Some("a person below uid 1000; User Management decides with the README".to_string())
        } else if ssh_keys.contains(&a.name) {
            Some(
                "it has SSH keys: a service or person logs in to it over SSH, and sshd \
                 runs their commands through the login shell"
                    .to_string(),
            )
        } else if admins.contains(&a.name) {
            Some("it has administrative rights".to_string())
        } else if readme_authorised.is_some_and(|r| r.contains(&a.name.to_lowercase())) {
            Some("the README authorises it".to_string())
        } else if RESTRICTED_SHELLS.contains(&basename) {
            Some(format!(
                "its shell {} is a restricted shell a service may rely on",
                a.shell
            ))
        } else if !user_ops::is_valid_name(&a.name) {
            Some("its name can't be passed to usermod safely".to_string())
        } else {
            None
        };
        match keep {
            Some(why) => plan.kept.push((a.name.clone(), why)),
            None => plan.to_nologin.push(a.name.clone()),
        }
    }
    plan
}

/// Accounts a full-ALL rule in `texts` names, directly or through a `%group`
/// (primary gid counts). The `ALL` principal is left out: it is never relied on.
pub fn full_sudo_accounts(
    texts: &[String],
    accounts: &[Account],
    groups: &[(String, u32, Vec<String>)],
) -> Vec<String> {
    let principals: Vec<String> = sudo_ops::full_sudo_principals(texts)
        .into_iter()
        .filter(|p| p != "ALL")
        .collect();
    accounts
        .iter()
        .filter(|a| {
            principals.iter().any(|p| match p.strip_prefix('%') {
                None => *p == a.name,
                Some(g) => groups
                    .iter()
                    .any(|(n, gid, m)| n == g && (*gid == a.gid || m.contains(&a.name))),
            })
        })
        .map(|a| a.name.clone())
        .collect()
}

/// Who the README authorises, once it can be trusted: `None` with no README,
/// or when it names no administrator. Every README names one, so an empty
/// set means the parse failed, and acting on it would treat every admin on
/// the image as unauthorised (the rule User Management's
/// `accounts_to_remove` follows). Names are lowercase.
pub fn readme_accounts(readme: Option<&ReadmeData>) -> Option<Authorised> {
    let authorised = user_management::authorised_from(readme?);
    (!authorised.admins.is_empty()).then_some(authorised)
}

/// Person admins who can use sudo with their password (is_person, can_log_in,
/// shadow "set", full sudo). Err when that can't be known: sudoers can't be
/// fully understood, or /etc/shadow is unreadable. Ok may be empty.
///
/// `readme_admins` is the README's administrators from [`readme_accounts`]:
/// when given, only they count. An admin the README doesn't name is about to
/// be demoted or deleted by User Management, which runs after this task, so it
/// is no proof that sudo survives.
pub fn usable_sudo_admins(
    texts: &[String],
    accounts: &[Account],
    groups: &[(String, u32, Vec<String>)],
    shadow: Option<&[(String, String)]>,
    readme_admins: Option<&HashSet<String>>,
) -> Result<Vec<String>, String> {
    if let Some(why) = sudo_ops::untrusted_reason(texts) {
        return Err(format!("{why}, so who keeps sudo can't be confirmed"));
    }
    let full = full_sudo_accounts(texts, accounts, groups);
    let Some(shadow) = shadow else {
        return Err(
            "/etc/shadow could not be read, so no administrator could be confirmed".to_string(),
        );
    };
    Ok(accounts
        .iter()
        .filter(|a| full.contains(&a.name) && a.is_person() && a.can_log_in())
        .filter(|a| shadow.iter().any(|(n, s)| *n == a.name && s == "set"))
        .filter(|a| readme_admins.is_none_or(|r| r.contains(&a.name.to_lowercase())))
        .map(|a| a.name.clone())
        .collect())
}

/// May the `ALL ALL=…` rules be removed? `after` is every sudoers file as it
/// would read after this run's edits. Ok holds the person admins who keep full
/// sudo; Err says why the rule stays.
///
/// Root is locked on Ubuntu and Mint, so losing the last full-sudo rule would
/// leave nobody able to get it back. An unreadable shadow file is not evidence
/// of an admin, so it refuses too.
pub fn everyone_rule_verdict(
    after: &[String],
    accounts: &[Account],
    groups: &[(String, u32, Vec<String>)],
    shadow: Option<&[(String, String)]>,
    invoking: Option<&str>,
    readme_admins: Option<&HashSet<String>>,
) -> Result<Vec<String>, String> {
    let usable = usable_sudo_admins(after, accounts, groups, shadow, readme_admins)?;
    if usable.is_empty() {
        return Err(if readme_admins.is_some() {
            "no administrator the README names has a password and would keep full sudo, so removing it could leave nobody able to use sudo once User Management removes the others".to_string()
        } else {
            "no person with a password would keep full sudo, so removing it could leave nobody able to use sudo".to_string()
        });
    }
    if let Some(u) = invoking
        && !full_sudo_accounts(after, accounts, groups).contains(&u.to_string())
    {
        return Err(format!(
            "{u}, who is running this tool, gets sudo only from that rule"
        ));
    }
    Ok(usable)
}

/// What to do about blank shadow hashes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EmptyHashPlan {
    /// People: `user_ops::lock` (lock + expiry).
    pub lock: Vec<String>,
    /// Root and every other account: `user_ops::lock_password` (no expiry).
    pub lock_password: Vec<String>,
    /// Left blank on purpose, with the reason; reported.
    pub kept: Vec<(String, String)>,
    /// Shadow entries /etc/passwd has no record of; reported.
    pub orphans: Vec<String>,
}

// STIG: UBTU-22-611065
/// Every blank shadow entry is locked, except those that would cut off
/// administration. `protected` is (name, why it is never locked); `admins` is
/// what [`usable_sudo_admins`] said. An empty or unknown admin set means keep.
pub fn empty_hash_plan(
    shadow: &[(String, String)],
    accounts: &[Account],
    protected: &[(String, String)],
    full_sudo: &[String],
    admins: &Result<Vec<String>, String>,
) -> EmptyHashPlan {
    let mut plan = EmptyHashPlan::default();
    let mut seen: Vec<&str> = Vec::new();
    for (name, state) in shadow {
        if seen.contains(&name.as_str()) {
            continue;
        }
        seen.push(name);
        if state != "no password" {
            continue;
        }
        let Some(account) = accounts.iter().find(|a| a.name == *name) else {
            plan.orphans.push(name.clone());
            continue;
        };
        // By uid, not name: a second uid-0 account is root, and may be the only
        // way back in.
        let reaches_root = account.uid == 0 || full_sudo.contains(name);
        if let Some((_, why)) = protected.iter().find(|(n, _)| n == name) {
            plan.kept.push((name.clone(), why.clone()));
        } else if !user_ops::is_valid_name(name) {
            plan.kept.push((
                name.clone(),
                "its name can't be passed to usermod safely".to_string(),
            ));
        } else if reaches_root && !admins.as_ref().is_ok_and(|a| !a.is_empty()) {
            let mut why =
                "it can reach root, and no other person with a password was confirmed to keep sudo"
                    .to_string();
            if let Err(e) = admins {
                why.push_str(&format!(": {e}"));
            }
            plan.kept.push((name.clone(), why));
        } else if account.is_person() {
            plan.lock.push(name.clone());
        } else {
            plan.lock_password.push(name.clone());
        }
    }
    plan
}

/// Every sudoers file `sudo_ops::files()` lists, read; unreadable ones are skipped.
async fn read_sudo_texts() -> Vec<(String, String)> {
    let mut sudo_texts = Vec::new();
    for path in sudo_ops::files().await {
        if let Ok(text) = tokio::fs::read_to_string(&path).await {
            sudo_texts.push((path, text));
        }
    }
    sudo_texts
}

/// GDM's AutomaticLogin/TimedLogin when enabled, and every LightDM autologin-user.
/// Security Hardening also reads it: a screen lock on one of these accounts with
/// no password would lock the desktop for good.
pub(crate) async fn autologin_accounts() -> Vec<String> {
    let mut names = Vec::new();
    if let Some(text) = read_lossy(GDM_CONF).await
        && let Some(user) = gdm_autologin(&text)
    {
        names.push(user);
    }
    for (_, text) in lightdm_files().await {
        names.extend(all_ini_values(&text, "autologin-user"));
    }
    names.retain(|n| !n.is_empty());
    names.sort();
    names.dedup();
    names
}

/// A file's text, with invalid UTF-8 replaced, or `None` when absent/unreadable.
/// One stray byte must not make an auto-login setting invisible.
async fn read_lossy(path: &str) -> Option<String> {
    tokio::fs::read(path)
        .await
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The reason auto-login can't be ruled out, from the display-manager config
/// paths that exist but could not be read, or `None` when all were readable.
pub(crate) fn autologin_unreadable_reason(unreadable: &[String]) -> Option<String> {
    if unreadable.is_empty() {
        return None;
    }
    Some(format!(
        "the display-manager configuration {} could not be read, so whether an account logs in automatically is unknown; fix the permissions by hand, then run again",
        unreadable.join(", ")
    ))
}

/// Push `path` onto `bad` when it exists but can't be read.
async fn note_unreadable(path: &str, bad: &mut Vec<String>) {
    match tokio::fs::read(path).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => bad.push(path.to_string()),
    }
}

/// Display-manager config paths that exist but can't be read (GDM, LightDM).
/// Security Hardening treats these as "auto-login unknown" and skips the lock.
pub(crate) async fn autologin_config_unreadable() -> Option<String> {
    let mut bad = Vec::new();
    note_unreadable(GDM_CONF, &mut bad).await;
    note_unreadable(LIGHTDM_CONF, &mut bad).await;
    for dir in LIGHTDM_DIRS {
        match tokio::fs::read_dir(dir).await {
            Ok(mut entries) => {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.ends_with(".conf") {
                        note_unreadable(&format!("{dir}/{name}"), &mut bad).await;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => bad.push(dir.to_string()),
        }
    }
    autologin_unreadable_reason(&bad)
}

/// The plan as the machine stands now; None when /etc/shadow can't be read.
async fn empty_hash_plan_now(
    accounts: &[Account],
    sudo_texts: &[(String, String)],
    readme_admins: Option<&HashSet<String>>,
) -> Option<EmptyHashPlan> {
    let shadow = user_ops::read_shadow_states().await?;
    let groups = user_ops::parse_group(
        &tokio::fs::read_to_string("/etc/group")
            .await
            .unwrap_or_default(),
    );
    let texts: Vec<String> = sudo_ops::read_by_sudo(sudo_texts)
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    let full = full_sudo_accounts(&texts, accounts, &groups);
    let admins = usable_sudo_admins(&texts, accounts, &groups, Some(&shadow), readme_admins);
    let protected = protected_accounts().await;
    Some(empty_hash_plan(
        &shadow, accounts, &protected, &full, &admins,
    ))
}

/// Accounts a change must never take from a person, each with why: the
/// operator (see `user_ops::operator_name`) and every auto-login account.
fn protected_list(operator: Option<String>, autologin: Vec<String>) -> Vec<(String, String)> {
    let mut protected: Vec<(String, String)> = Vec::new();
    if let Some(u) = operator {
        protected.push((u, "it is the account running this tool".to_string()));
    }
    for u in autologin {
        protected.push((
            u,
            "it is the display manager's auto-login account".to_string(),
        ));
    }
    protected
}

/// [`protected_list`] for this machine: its environment, /etc/passwd and
/// display-manager config.
async fn protected_accounts() -> Vec<(String, String)> {
    protected_list(user_ops::operator().await, autologin_accounts().await)
}

/// Shell plan as the machine stands now. Admins = ADMIN_GROUPS members
/// (`user_ops::administrators`) plus `full_sudo_accounts` over the files sudo
/// reads. Not narrowed to README admins: narrowing an exemption would give
/// nologin to more accounts.
async fn shell_plan_now(
    accounts: &[Account],
    sudo_texts: &[(String, String)],
    readme_authorised: Option<&HashSet<String>>,
) -> ShellPlan {
    let groups = user_ops::parse_group(
        &tokio::fs::read_to_string("/etc/group")
            .await
            .unwrap_or_default(),
    );
    let texts: Vec<String> = sudo_ops::read_by_sudo(sudo_texts)
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    let mut admins = user_ops::administrators().await;
    admins.extend(full_sudo_accounts(&texts, accounts, &groups));
    let candidates: Vec<Account> = accounts
        .iter()
        .filter(|a| {
            a.uid > 0
                && a.uid < FIRST_HUMAN_UID
                && !SHELL_EXEMPT_NAMES.contains(&a.name.as_str())
                && stig_interactive_shell(&a.shell)
                && !RESTRICTED_SHELLS.contains(&a.shell.rsplit('/').next().unwrap_or_default())
        })
        .cloned()
        .collect();
    let ssh_keys = accounts_with_ssh_keys(&candidates).await;
    system_shell_plan(
        accounts,
        &admins,
        &protected_accounts().await,
        readme_authorised,
        &ssh_keys,
    )
}

/// GDM's settings: auto-login lives in `[daemon]`.
const GDM_CONF: &str = "/etc/gdm3/custom.conf";
/// LightDM's main file and drop-ins: guest sessions and auto-login.
const LIGHTDM_CONF: &str = "/etc/lightdm/lightdm.conf";
const LIGHTDM_CONF_D: &str = "/etc/lightdm/lightdm.conf.d";
/// The drop-in this task owns. Any later `/etc/lightdm` file that enables guests
/// is edited in place as well, since it would override this one.
const LIGHTDM_NO_GUEST: &str = "/etc/lightdm/lightdm.conf.d/50-pinnacle-no-guest.conf";
const LIGHTDM_NO_GUEST_BODY: &str = "# Written by PinnacleCyPat: a guest session is an anonymous login.\n[Seat:*]\nallow-guest=false\n";
/// Where LightDM's older Ubuntu guest mechanism lives.
const LIGHTDM_GUEST_FILES: [&str; 3] = [
    "/usr/share/lightdm/lightdm.conf.d/50-guest-wrapper.conf",
    "/usr/lib/lightdm/lightdm-guest-session",
    "/usr/lib/lightdm/guest-session-auto.sh",
];

/// The value of `key` in `[section]` of an ini-style file, ignoring comments.
/// `section` of `None` matches any section.
pub fn ini_value(text: &str, section: Option<&str>, key: &str) -> Option<String> {
    let mut current = String::new();
    let mut found = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.starts_with(';') || t.is_empty() {
            continue;
        }
        if let Some(name) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            current = name.trim().to_string();
            continue;
        }
        if section.is_some_and(|s| s != current) {
            continue;
        }
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == key
        {
            // Last definition wins, as in both display managers' parsers.
            found = Some(v.trim().to_string());
        }
    }
    found
}

/// Every non-comment `key=` value in any section, not just the last. Used where
/// over-collecting is the safe direction.
fn all_ini_values(text: &str, key: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|t| !t.starts_with('#') && !t.starts_with(';'))
        .filter_map(|t| t.split_once('='))
        .filter(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

fn is_true(value: Option<String>) -> bool {
    value.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
}

/// The account GDM logs in without a password, if auto-login or timed login is
/// on.
pub fn gdm_autologin(custom_conf: &str) -> Option<String> {
    let daemon = Some("daemon");
    if is_true(ini_value(custom_conf, daemon, "AutomaticLoginEnable")) {
        return Some(ini_value(custom_conf, daemon, "AutomaticLogin").unwrap_or_default());
    }
    if is_true(ini_value(custom_conf, daemon, "TimedLoginEnable")) {
        return Some(ini_value(custom_conf, daemon, "TimedLogin").unwrap_or_default());
    }
    None
}

/// Is this ini section one whose `allow-guest` LightDM honours? `Seat:*` is the
/// current spelling, `SeatDefaults` the pre-1.15 one, and `Seat:<name>`
/// overrides `Seat:*` for a single seat.
fn is_seat_section(name: &str) -> bool {
    name == "SeatDefaults" || name.starts_with("Seat:")
}

/// Whether guest sessions are on, given LightDM's files in precedence order
/// (earliest first; the last definition of a key wins).
///
/// LightDM's default is `true`, so a machine with no setting at all allows
/// guests - a missing key is therefore not compliant. Each seat section is
/// resolved separately across the files, and guests are on if *any* resolves
/// to true: `[Seat:seat0]` saying true overrides a `[Seat:*]` saying false for
/// that seat, so a single false is not proof.
pub fn effective_allow_guest(files: &[(String, String)]) -> bool {
    let mut sections: Vec<(String, bool)> = Vec::new();
    for (_, text) in files {
        let mut current = String::new();
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            if let Some(name) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                current = name.trim().to_string();
                continue;
            }
            if !is_seat_section(&current) {
                continue;
            }
            if let Some((k, v)) = t.split_once('=')
                && k.trim() == "allow-guest"
            {
                let on = is_true(Some(v.trim().to_string()));
                match sections.iter_mut().find(|(n, _)| *n == current) {
                    Some(entry) => entry.1 = on,
                    None => sections.push((current.clone(), on)),
                }
            }
        }
    }
    sections.is_empty() || sections.iter().any(|(_, on)| *on)
}

/// `text` with every active seat-section `allow-guest=true` set to false, or
/// `None` if nothing needed changing. Rewritten in place, not deleted, so the
/// old value stays readable.
pub fn without_guest(text: &str) -> Option<String> {
    let mut current = String::new();
    let mut changed = false;
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(name) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            current = name.trim().to_string();
        } else if is_seat_section(&current)
            && !t.starts_with('#')
            && !t.starts_with(';')
            && let Some((k, v)) = t.split_once('=')
            && k.trim() == "allow-guest"
            && is_true(Some(v.trim().to_string()))
        {
            // The note is its own line: a keyfile value runs to the end of the
            // line, so a trailing comment would make the boolean unparsable.
            out.push(format!("# {t}    # superseded by PinnacleCyPat"));
            out.push("allow-guest=false".to_string());
            changed = true;
            continue;
        }
        out.push(line.to_string());
    }
    changed.then(|| out.join("\n") + "\n")
}

/// LightDM's configuration in the order it reads it, later overriding earlier:
/// the packaged and XDG drop-ins, `/etc/lightdm/lightdm.conf.d/*.conf`, then
/// `/etc/lightdm/lightdm.conf` itself. The main file therefore beats every
/// drop-in, so a drop-in alone cannot undo `allow-guest=true` written there.
const LIGHTDM_DIRS: [&str; 3] = [
    "/usr/share/lightdm/lightdm.conf.d",
    "/etc/xdg/lightdm/lightdm.conf.d",
    LIGHTDM_CONF_D,
];

async fn lightdm_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for dir in LIGHTDM_DIRS {
        let mut names = Vec::new();
        if let Ok(mut entries) = tokio::fs::read_dir(dir).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".conf") {
                    names.push(name);
                }
            }
        }
        names.sort();
        for name in names {
            let path = format!("{dir}/{name}");
            if let Some(text) = read_lossy(&path).await {
                files.push((path, text));
            }
        }
    }
    if let Some(text) = read_lossy(LIGHTDM_CONF).await {
        files.push((LIGHTDM_CONF.to_string(), text));
    }
    files
}

async fn lightdm_installed() -> bool {
    tokio::fs::metadata("/etc/lightdm").await.is_ok() || crate::apt::is_installed("lightdm").await
}

/// Turn LightDM guest sessions off and prove the *effective* value is false.
///
/// The drop-in is needed because the default is true; any later file that says
/// true is edited in place because it would override the drop-in. The proof
/// reads every file again.
async fn disable_lightdm_guest() -> Result<(), String> {
    remediation::apply(
        "LightDM allow-guest",
        "guest sessions are off (effective value across lightdm.conf and its drop-ins)",
        || async {
            let on = effective_allow_guest(&lightdm_files().await);
            Some(if on { "true" } else { "false" }.to_string())
        },
        |state| state == "false",
        &format!(
            "write allow-guest=false to {LIGHTDM_NO_GUEST} and to any /etc/lightdm file that enables it"
        ),
        || async {
            tokio::fs::create_dir_all(LIGHTDM_CONF_D)
                .await
                .map_err(|e| format!("could not create {LIGHTDM_CONF_D}: {e}"))?;
            crate::file_ops::write_atomically(LIGHTDM_NO_GUEST, LIGHTDM_NO_GUEST_BODY).await?;
            for (path, text) in lightdm_files().await {
                if !path.starts_with("/etc/lightdm/") || path == LIGHTDM_NO_GUEST {
                    continue;
                }
                if let Some(updated) = without_guest(&text) {
                    crate::file_ops::back_up(&path, &text).await?;
                    crate::file_ops::write_atomically(&path, &updated).await?;
                }
            }
            Ok(())
        },
    )
    .await
}

/// Report the older Ubuntu guest mechanism. It is a package's files rather than
/// a setting, and removing the package is not this task's call.
async fn report_guest_wrapper() -> usize {
    let mut present = Vec::new();
    for path in LIGHTDM_GUEST_FILES {
        if tokio::fs::metadata(path).await.is_ok() {
            present.push(path);
        }
    }
    if user_ops::accounts()
        .await
        .iter()
        .any(|a| a.name == "guest" || a.name.starts_with("guest-"))
    {
        present.push("a guest account in /etc/passwd");
    }
    if present.is_empty() {
        return 0;
    }
    ui::markup_line(&format!(
        "[yellow]⚠ LightDM guest-session machinery is present ({}); allow-guest=false stops it \
         being offered, but it is left installed[/]",
        ui::escape(&present.join(", "))
    ));
    remediation::record_finding(
        "LightDM guest session",
        "no guest login mechanism is installed",
        false,
        &format!("present: {}; not removed", present.join(", ")),
    );
    1
}

/// Report display-manager auto-login, and turn LightDM guest sessions off.
async fn report_display_manager() -> usize {
    let mut findings = 0;
    if let Ok(text) = tokio::fs::read_to_string(GDM_CONF).await {
        let user = gdm_autologin(&text);
        if let Some(user) = &user {
            findings += 1;
            ui::markup_line(&format!(
                "[yellow]⚠ GDM logs {} in automatically. Leave it if the README names this as \
                 the auto-login account; otherwise set AutomaticLoginEnable=false in {GDM_CONF}.[/]",
                ui::escape(if user.is_empty() { "an account" } else { user })
            ));
        }
        remediation::record_finding(
            GDM_CONF,
            "no account logs in without a password, unless the README says so",
            user.is_none(),
            &match &user {
                Some(u) => format!(
                    "auto-login is on for '{u}'; not changed, since the README usually makes the \
                     primary account auto-login on purpose"
                ),
                None => "auto-login and timed login are off".to_string(),
            },
        );
    }

    if lightdm_installed().await {
        match disable_lightdm_guest().await {
            Ok(()) => {}
            Err(e) => {
                findings += 1;
                ui::markup_line(&format!(
                    "[red]✗ could not turn off LightDM guest sessions: {}[/]",
                    ui::escape(&e)
                ));
            }
        }
        findings += report_guest_wrapper().await;
    }

    let lightdm = lightdm_files().await;
    for (path, text) in &lightdm {
        if let Some(user) = ini_value(text, None, "autologin-user").filter(|u| !u.is_empty()) {
            findings += 1;
            ui::markup_line(&format!(
                "[yellow]⚠ LightDM logs {} in automatically ({}); leave it only if the README says so[/]",
                ui::escape(&user),
                ui::escape(path)
            ));
            remediation::record_finding(
                path,
                "no account logs in without a password, unless the README says so",
                false,
                &format!("autologin-user={user}"),
            );
        }
    }
    findings
}

#[async_trait]
impl Task for AccountPermissionsTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let accounts = user_ops::accounts().await;
        SystemInfo {
            raw_output: Some(format!(
                "{} accounts, {} of them human",
                accounts.len(),
                accounts.iter().filter(|a| a.is_human()).count()
            )),
            ..Default::default()
        }
    }

    async fn execute(&mut self) -> TaskResult {
        let mut result = TaskResult {
            task_name: self.name.clone(),
            success: true,
            ..Default::default()
        };

        let accounts = user_ops::accounts().await;
        let humans: Vec<&Account> = accounts.iter().filter(|a| a.is_human()).collect();

        // Only the README's administrators count as admins who keep sudo: this
        // task runs before User Management, which removes the others.
        let readme = readme_accounts(self.readme_data.as_ref());
        let readme_admins = readme.as_ref().map(|r| &r.admins);
        match &readme {
            Some(r) => {
                let mut names: Vec<&String> = r.admins.iter().collect();
                names.sort();
                let names: Vec<String> = names.iter().map(|n| ui::escape(n)).collect();
                ui::markup_line(&format!(
                    "[dim]Counting only the README's administrators as admins who keep sudo: {}[/]",
                    names.join(", ")
                ));
            }
            None if self.readme_data.is_some() => ui::markup_line(
                "[yellow]⚠ The README names no administrators (the parse probably failed), so the machine's own admins are counted[/]",
            ),
            None => {}
        }

        // --- findings, reported rather than acted on ------------------------
        let doubles = duplicate_superusers(&accounts);
        for name in &doubles {
            ui::markup_line(&format!(
                "[red]✗ {} has uid 0 - a second superuser account[/]",
                ui::escape(name)
            ));
        }
        remediation::record_finding(
            "uid 0",
            "only root has uid 0",
            doubles.is_empty(),
            &if doubles.is_empty() {
                "no other account shares uid 0".to_string()
            } else {
                format!(
                    "{} also has uid 0; left in place deliberately, since removing the \
                     only usable login would end the round",
                    doubles.join(", ")
                )
            },
        );

        // STIG: UBTU-22-411015
        let dups = duplicate_uids(&accounts);
        for (uid, names) in &dups {
            ui::markup_line(&format!(
                "[yellow]⚠ uid {uid} is shared by {}: one person could act as the other[/]",
                ui::escape(&names.join(", "))
            ));
        }
        remediation::record_finding(
            "duplicate uids",
            "every account has its own uid",
            dups.is_empty(),
            &if dups.is_empty() {
                "no two accounts share a uid".to_string()
            } else {
                format!(
                    "{}; reported only, since renumbering would orphan their files",
                    dups.iter()
                        .map(|(uid, names)| format!("uid {uid}: {}", names.join(", ")))
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            },
        );

        let display_findings = report_display_manager().await;

        // --- passwordless sudo, which is acted on ---------------------------
        let sudo_texts = read_sudo_texts().await;
        let mut sudo_entries: Vec<(String, Vec<String>)> = Vec::new();
        for (path, text) in &sudo_texts {
            let entries = sudo_ops::passwordless_entries(text);
            if !entries.is_empty() {
                sudo_entries.push((path.clone(), entries));
            }
        }

        // STIG: UBTU-22-412040
        let shells =
            shell_plan_now(&accounts, &sudo_texts, readme.as_ref().map(|r| &r.everyone)).await;
        // STIG: UBTU-22-411035
        let inactive = user_ops::inactive_default().await;

        // STIG: UBTU-22-654224
        // Rules that give every account full sudo. Removed only if the
        // configuration that would remain still has a usable person admin.
        let everyone: Vec<(String, Vec<String>)> = sudo_texts
            .iter()
            .map(|(p, t)| (p.clone(), sudo_ops::everyone_rules(t)))
            .filter(|(_, r)| !r.is_empty())
            .collect();
        let verdict = if everyone.is_empty() {
            Ok(Vec::new())
        } else {
            // Only files sudo reads count as evidence of an admin.
            let after: Vec<String> = sudo_ops::read_by_sudo(&sudo_texts)
                .iter()
                .map(|(_, t)| sudo_ops::without_everyone_rules(&sudo_ops::rewrite(t)))
                .collect();
            let groups = user_ops::parse_group(
                &tokio::fs::read_to_string("/etc/group")
                    .await
                    .unwrap_or_default(),
            );
            let shadow = user_ops::read_shadow_states().await;
            let operator = user_ops::operator().await;
            everyone_rule_verdict(
                &after,
                &accounts,
                &groups,
                shadow.as_deref(),
                operator.as_deref(),
                readme_admins,
            )
        };

        // --- blank-password accounts, which are acted on --------------------
        // STIG: UBTU-22-611065
        let plan = empty_hash_plan_now(&accounts, &sudo_texts, readme_admins).await;
        let empty = EmptyHashPlan::default();
        let (lock, lock_password, kept, orphans) = match &plan {
            Some(p) => (&p.lock, &p.lock_password, &p.kept, &p.orphans),
            None => (
                &empty.lock,
                &empty.lock_password,
                &empty.kept,
                &empty.orphans,
            ),
        };
        if plan.is_none() {
            ui::markup_line(
                "[yellow]⚠ /etc/shadow could not be read, so no account was checked for a blank password[/]",
            );
            remediation::record_finding(
                "/etc/shadow",
                "no account has a blank password",
                false,
                "could not be read, so no account was checked",
            );
        }
        for (name, why) in kept {
            ui::markup_line(&format!(
                "[yellow]⚠ {} has no password but was not locked: {}. Set one by hand (passwd {}).[/]",
                ui::escape(name),
                ui::escape(why),
                ui::escape(name)
            ));
            remediation::record_finding(
                &format!("account {name}"),
                "has a password or is locked",
                false,
                &format!("blank password, not locked: {why}"),
            );
        }
        for name in orphans {
            let note = format!(
                "/etc/shadow has a blank entry for {name} but /etc/passwd has no such account; not changed (check with pwck)"
            );
            ui::markup_line(&format!("[yellow]⚠ {}[/]", ui::escape(&note)));
            remediation::record_finding(
                &format!("account {name}"),
                "has a password or is locked",
                false,
                &note,
            );
        }

        for (name, why) in &shells.kept {
            let shell = accounts
                .iter()
                .find(|a| a.name == *name)
                .map_or("", |a| a.shell.as_str());
            ui::markup_line(&format!(
                "[yellow]⚠ {} is a system account with the shell {}; not changed: {}[/]",
                ui::escape(name),
                ui::escape(shell),
                ui::escape(why)
            ));
            remediation::record_finding(
                &format!("account {name}"),
                "system accounts have no interactive shell",
                false,
                why,
            );
        }
        if shells.to_nologin.is_empty() && shells.kept.is_empty() {
            remediation::record_finding(
                "service account shells",
                "system accounts have no interactive shell",
                true,
                "every account below uid 1000 has nologin or false",
            );
        }

        result.items_attempted = (lock.len()
            + lock_password.len()
            + humans.len()
            + sudo_entries.len()
            + everyone.len()
            + shells.to_nologin.len()
            + 1) as i32;

        if self.dry_run {
            for name in &shells.to_nologin {
                let shell = accounts
                    .iter()
                    .find(|a| a.name == *name)
                    .map_or("", |a| a.shell.as_str());
                ui::markup_line(&format!(
                    "[cyan]Would set the shell of {} to {} [dim](was {})[/][/]",
                    ui::escape(name),
                    user_ops::NOLOGIN,
                    ui::escape(shell)
                ));
            }
            if inactive.as_deref() != Some("35") {
                ui::markup_line(&format!(
                    "[cyan]Would set INACTIVE=35 in {} [dim](now {})[/][/]",
                    user_ops::USERADD_DEFAULTS,
                    ui::escape(inactive.as_deref().unwrap_or("unreadable"))
                ));
            }
            for name in lock {
                ui::markup_line(&format!(
                    "[cyan]Would lock: {} [dim](no password set)[/][/]",
                    ui::escape(name)
                ));
            }
            for name in lock_password {
                ui::markup_line(&format!(
                    "[cyan]Would lock the password of: {} [dim](no password set; not expired)[/][/]",
                    ui::escape(name)
                ));
            }
            for (path, entries) in &sudo_entries {
                ui::markup_line(&format!(
                    "[cyan]Would require a password in {}: {}[/]",
                    ui::escape(path),
                    ui::escape(&entries.join(" | "))
                ));
            }
            for (path, rules) in &everyone {
                match &verdict {
                    Ok(admins) => ui::markup_line(&format!(
                        "[cyan]Would disable in {}: {} [dim](sudo stays with {})[/][/]",
                        ui::escape(path),
                        ui::escape(&rules.join(" | ")),
                        ui::escape(&admins.join(", "))
                    )),
                    Err(reason) => ui::markup_line(&format!(
                        "[yellow]⚠ Would leave {}: {} — {}[/]",
                        ui::escape(path),
                        ui::escape(&rules.join(" | ")),
                        ui::escape(reason)
                    )),
                }
            }
            result.message = format!(
                "DRY RUN: would lock {} passwordless accounts, age {} accounts, fix {} \
                 passwordless sudo files, and disable {} rules that give every account \
                 full sudo, give {} system accounts nologin, and set INACTIVE=35.",
                lock.len() + lock_password.len(),
                humans.len(),
                sudo_entries.len(),
                everyone.iter().map(|(_, r)| r.len()).sum::<usize>(),
                shells.to_nologin.len()
            );
            return result;
        }

        let mut failures: Vec<String> = Vec::new();
        for name in lock {
            // Locked, not given a password. A generated password would let the
            // account keep working with a credential nobody has been told, and
            // the README does not authorise it in the first place - locking is
            // the reversible option.
            match user_ops::lock(name, "the account had no password at all").await {
                Ok(()) => {
                    result.items_succeeded += 1;
                    ui::markup_line(&format!(
                        "[green]✓ Locked: {} [dim](had no password)[/][/]",
                        ui::escape(name)
                    ));
                }
                Err(e) => failures.push(format!("{name}: {e}")),
            }
        }
        for name in lock_password {
            // Root and service accounts are not expired: that would fail
            // pam_unix's account stage and stop their cron jobs.
            match user_ops::lock_password(name, "the account had no password at all").await {
                Ok(()) => {
                    result.items_succeeded += 1;
                    ui::markup_line(&format!(
                        "[green]✓ Locked the password of: {} [dim](had none; not expired)[/][/]",
                        ui::escape(name)
                    ));
                }
                Err(e) => failures.push(format!("{name}: {e}")),
            }
        }

        for name in &shells.to_nologin {
            match user_ops::set_shell(
                name,
                user_ops::NOLOGIN,
                "a system account needs no interactive shell",
            )
            .await
            {
                Ok(()) => {
                    result.items_succeeded += 1;
                    ui::markup_line(&format!(
                        "[green]✓ {} can no longer log in [dim](shell set to {})[/][/]",
                        ui::escape(name),
                        user_ops::NOLOGIN
                    ));
                }
                Err(e) => failures.push(format!("{name}: {e}")),
            }
        }
        match user_ops::set_inactive_default(
            INACTIVE_DAYS,
            "accounts are disabled 35 days after their password expires",
        )
        .await
        {
            Ok(()) => result.items_succeeded += 1,
            Err(e) => failures.push(format!("{}: {e}", user_ops::USERADD_DEFAULTS)),
        }

        let mut sudo_fixed = 0;
        for (path, entries) in &sudo_entries {
            match sudo_ops::require_password(path).await {
                Ok(_) => {
                    result.items_succeeded += 1;
                    sudo_fixed += 1;
                    ui::markup_line(&format!(
                        "[green]✓ sudo now asks for a password: {} [dim]({})[/][/]",
                        ui::escape(path),
                        ui::escape(&entries.join(" | "))
                    ));
                }
                Err(e) => {
                    ui::markup_line(&format!(
                        "[red]✗ {}: {}[/]",
                        ui::escape(path),
                        ui::escape(&e)
                    ));
                    failures.push(format!("{path}: {e}"));
                }
            }
        }

        // STIG: UBTU-22-654224
        let mut everyone_fixed = 0;
        match &verdict {
            Err(reason) => {
                for (path, rules) in &everyone {
                    let rules = rules.join(" | ");
                    ui::markup_line(&format!(
                        "[yellow]⚠ Left in {}: {} — {}[/]",
                        ui::escape(path),
                        ui::escape(&rules),
                        ui::escape(reason)
                    ));
                    remediation::record_finding(
                        path,
                        "no sudoers rule gives every account full sudo",
                        false,
                        &format!("{rules}: not removed; {reason}"),
                    );
                }
            }
            Ok(admins) => {
                for (path, _) in &everyone {
                    match sudo_ops::remove_everyone_rules(path).await {
                        Ok(n) => {
                            if n > 0 {
                                result.items_succeeded += 1;
                                everyone_fixed += n;
                                ui::markup_line(&format!(
                                    "[green]✓ Disabled the rule that gave every account full sudo: {} [dim](sudo stays with {})[/][/]",
                                    ui::escape(path),
                                    ui::escape(&admins.join(", "))
                                ));
                            }
                        }
                        Err(e) => {
                            ui::markup_line(&format!(
                                "[red]✗ {}: {}[/]",
                                ui::escape(path),
                                ui::escape(&e)
                            ));
                            failures.push(format!("{path}: {e}"));
                        }
                    }
                }
            }
        }

        for account in &humans {
            match user_ops::set_ageing(&account.name, MAX_DAYS, MIN_DAYS, WARN_DAYS).await {
                Ok(()) => result.items_succeeded += 1,
                Err(e) => failures.push(format!("{}: {e}", account.name)),
            }
        }

        result.success = failures.is_empty();
        result.message = format!(
            "{} passwordless accounts locked, {} accounts aged, {} sudoers files fixed, \
             {} sudo-for-everyone rules disabled, {} system shells set to nologin; \
             {} findings reported.",
            lock.len() + lock_password.len(),
            humans.len(),
            sudo_fixed,
            everyone_fixed,
            shells.to_nologin.len(),
            doubles.len()
                + dups.len()
                + shells.kept.len()
                + display_findings
                + kept.len()
                + orphans.len()
        );
        if !failures.is_empty() {
            result.error_details = Some(failures.join("; "));
        }
        result
    }

    async fn verify(&mut self) -> bool {
        // Only the things the task actually changed are verified. The findings
        // are reported, not remediated, so failing verification on them would
        // report the task as broken for correctly declining to act.
        // Protected and gated accounts are correct refusals, so only what the
        // plan would still lock counts. An unreadable shadow changed nothing.
        let sudo_texts = read_sudo_texts().await;
        // With the same README view as execute, or a correctly kept root would
        // read as pending.
        let readme = readme_accounts(self.readme_data.as_ref());
        if let Some(plan) = empty_hash_plan_now(
            &user_ops::accounts().await,
            &sudo_texts,
            readme.as_ref().map(|r| &r.admins),
        )
        .await
            && !(plan.lock.is_empty() && plan.lock_password.is_empty())
        {
            return false;
        }
        for (_, text) in &sudo_texts {
            if !sudo_ops::passwordless_entries(text).is_empty() {
                return false;
            }
        }
        // STIG: UBTU-22-412040
        if !shell_plan_now(
            &user_ops::accounts().await,
            &sudo_texts,
            readme.as_ref().map(|r| &r.everyone),
        )
        .await
        .to_nologin
        .is_empty()
        {
            return false;
        }
        // STIG: UBTU-22-411035. Unreadable means nothing was changed.
        if let Some(s) = user_ops::inactive_default().await
            && s != "35"
        {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_display_manager_config_makes_auto_login_unknown() {
        assert_eq!(autologin_unreadable_reason(&[]), None);
        let r = autologin_unreadable_reason(&["/etc/gdm3/custom.conf".to_string()]).unwrap();
        assert!(
            r.contains("/etc/gdm3/custom.conf") && r.contains("unknown"),
            "{r}"
        );
    }

    #[test]
    fn gdm_autologin_is_read_from_the_daemon_section() {
        let conf = "\
[daemon]
AutomaticLoginEnable=True
AutomaticLogin=perry

[security]
";
        assert_eq!(gdm_autologin(conf), Some("perry".to_string()));
    }

    /// The stock file ships the keys commented out.
    #[test]
    fn the_stock_gdm_file_has_no_autologin() {
        let stock = "\
[daemon]
# AutomaticLoginEnable = true
# AutomaticLogin = user1
";
        assert_eq!(gdm_autologin(stock), None);
    }

    #[test]
    fn the_key_in_another_section_does_not_count() {
        let conf = "[security]\nAutomaticLoginEnable=true\n[daemon]\n";
        assert_eq!(gdm_autologin(conf), None);
    }

    #[test]
    fn lightdm_guest_is_found_in_any_section() {
        assert!(is_true(ini_value(
            "[Seat:*]\nallow-guest=true\n",
            None,
            "allow-guest"
        )));
        assert!(!is_true(ini_value(
            "[Seat:*]\nallow-guest=false\n",
            None,
            "allow-guest"
        )));
    }

    fn account(name: &str, uid: u32, shell: &str) -> Account {
        Account {
            name: name.to_string(),
            uid,
            gid: uid,
            comment: String::new(),
            home: format!("/home/{name}"),
            shell: shell.to_string(),
        }
    }

    /// A second uid 0 account is a superuser `sudo` never logs. It is the
    /// highest-value finding this task produces.
    #[test]
    fn root_is_locked_only_when_it_has_no_password() {
        assert!(root_needs_lock(Some("no password")));
        assert!(!root_needs_lock(Some("set")));
        assert!(!root_needs_lock(Some("locked")));
        // An unreadable shadow file is not evidence of anything.
        assert!(!root_needs_lock(None));
    }

    #[test]
    fn password_ageing_minimum_is_inside_the_scored_range() {
        assert!((1..=3).contains(&MIN_DAYS));
    }

    #[test]
    fn a_second_uid_zero_account_is_found() {
        let accounts = vec![
            account("root", 0, "/bin/bash"),
            account("toor", 0, "/bin/bash"),
            account("alice", 1000, "/bin/bash"),
        ];
        assert_eq!(duplicate_superusers(&accounts), ["toor"]);
    }

    #[test]
    fn root_alone_is_not_a_duplicate() {
        let accounts = vec![account("root", 0, "/bin/bash")];
        assert!(duplicate_superusers(&accounts).is_empty());
    }

    fn svc(name: &str, uid: u32, home: &str, shell: &str) -> Account {
        Account {
            home: home.to_string(),
            ..account(name, uid, shell)
        }
    }

    fn shell_plan(accounts: &[Account]) -> ShellPlan {
        system_shell_plan(accounts, &[], &[], None, &HashSet::new())
    }

    fn in_no_list(plan: &ShellPlan, name: &str) -> bool {
        !plan.to_nologin.iter().any(|n| n == name) && !plan.kept.iter().any(|(n, _)| n == name)
    }

    #[test]
    fn the_stig_shell_test_matches_its_awk() {
        for shell in ["/bin/bash", "/bin/sh", "/bin/true", "/bin/rbash", ""] {
            assert!(stig_interactive_shell(shell), "{shell:?}");
        }
        for shell in [
            "/usr/sbin/nologin",
            "/sbin/nologin",
            "/bin/false",
            "/usr/bin/false",
        ] {
            assert!(!stig_interactive_shell(shell), "{shell:?}");
        }
    }

    /// `www-data` with a real shell is a backdoor wearing a familiar name.
    #[test]
    fn a_service_account_given_a_shell_gets_nologin() {
        let plan = shell_plan(&[
            svc("www-data", 33, "/var/www", "/bin/bash"),
            svc("postgres", 120, "/var/lib/postgresql", "/bin/bash"),
            svc("backup", 34, "/var/backups", "/bin/sh"),
        ]);
        assert_eq!(plan.to_nologin, ["www-data", "postgres", "backup"]);
        assert!(plan.kept.is_empty());
    }

    #[test]
    fn root_people_and_nologin_accounts_are_not_selected() {
        let plan = shell_plan(&[
            account("root", 0, "/bin/bash"),
            account("alice", 1000, "/bin/bash"),
            svc("nobody", 65534, "/nonexistent", "/bin/bash"),
            svc("daemon", 1, "/usr/sbin", "/usr/sbin/nologin"),
        ]);
        for name in ["root", "alice", "nobody", "daemon"] {
            assert!(in_no_list(&plan, name), "{name}");
        }
    }

    #[test]
    fn halt_sync_and_shutdown_are_skipped_by_name() {
        let plan = shell_plan(&[
            svc("sync", 4, "/bin", "/bin/sync"),
            svc("halt", 7, "/sbin", "/sbin/halt"),
            svc("shutdown", 6, "/sbin", "/sbin/shutdown"),
        ]);
        assert_eq!(plan, ShellPlan::default());
    }

    #[test]
    fn readme_authorised_service_style_accounts_are_reported_not_changed() {
        let deploy = [svc("deploy", 500, "/srv/deploy", "/bin/bash")];
        let named = set(&["deploy"]);
        let plan = system_shell_plan(&deploy, &[], &[], Some(&named), &HashSet::new());
        assert!(plan.to_nologin.is_empty());
        assert_eq!(
            plan.kept,
            [("deploy".to_string(), "the README authorises it".to_string())]
        );
        assert_eq!(
            system_shell_plan(&deploy, &[], &[], None, &HashSet::new()).to_nologin,
            ["deploy"]
        );

        let readme = readme_accounts(Some(&readme_with_admins(&["kirk"], &["Deploy"]))).unwrap();
        let plan = system_shell_plan(&deploy, &[], &[], Some(&readme.everyone), &HashSet::new());
        assert!(plan.to_nologin.is_empty() && plan.kept.len() == 1);
    }

    #[test]
    fn hidden_humans_admins_and_protected_accounts_are_reported_not_changed() {
        let accounts = [
            svc("liv", 999, "/home/liv", "/bin/bash"),
            svc("ops", 500, "/var/ops", "/bin/bash"),
            svc("kirk", 998, "/var/k", "/bin/bash"),
        ];
        let protected = [(
            "kirk".to_string(),
            "it is the account running this tool".to_string(),
        )];
        let plan = system_shell_plan(
            &accounts,
            &["ops".to_string()],
            &protected,
            None,
            &HashSet::new(),
        );
        assert!(plan.to_nologin.is_empty());
        let why = |n: &str| plan.kept.iter().find(|(k, _)| k == n).unwrap().1.clone();
        assert!(why("liv").contains("a person below uid 1000"));
        assert!(why("ops").contains("administrative"));
        assert!(why("kirk").contains("running this tool"));
    }

    #[test]
    fn restricted_shells_are_reported_not_changed() {
        let plan = shell_plan(&[svc("git", 110, "/var/lib/git", "/usr/bin/git-shell")]);
        assert!(plan.to_nologin.is_empty());
        assert!(
            plan.kept[0].1.contains("/usr/bin/git-shell"),
            "{:?}",
            plan.kept
        );
    }

    #[test]
    fn an_unsafe_name_is_reported_not_passed_to_usermod_for_a_shell() {
        let plan = shell_plan(&[svc("-x", 200, "/var/x", "/bin/bash")]);
        assert!(plan.to_nologin.is_empty());
        assert_eq!(plan.kept.len(), 1);
    }

    #[test]
    fn ssh_keys_are_found_absent_or_assumed_when_unreadable() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let nf = || Err(NotFound);
        assert!(has_ssh_keys(&[Ok("ssh-ed25519 AAAA git\n".into()), nf()]));
        assert!(has_ssh_keys(&[
            nf(),
            Ok("command=\"x\" ssh-rsa AAAA\n".into())
        ]));
        assert!(!has_ssh_keys(&[nf(), nf()]));
        assert!(!has_ssh_keys(&[Ok(" \n".into()), nf()]));
        assert!(has_ssh_keys(&[Err(PermissionDenied), nf()]));
    }

    #[test]
    fn a_gitea_style_git_user_with_keys_keeps_its_shell() {
        let git = [svc("git", 998, "/var/lib/gitea", "/bin/bash")];
        let keys = set(&["git"]);
        let plan = system_shell_plan(&git, &[], &[], None, &keys);
        assert!(plan.to_nologin.is_empty());
        assert!(plan.kept[0].1.contains("SSH keys"), "{:?}", plan.kept);
        let plan = system_shell_plan(&git, &[], &[], None, &HashSet::new());
        assert_eq!(plan.to_nologin, ["git"]);
    }

    #[test]
    fn only_a_small_regular_file_is_ever_read() {
        assert_eq!(classify_key_file(false, 0), KeyFileKind::Keys);
        assert_eq!(classify_key_file(true, 0), KeyFileKind::Blank);
        assert_eq!(classify_key_file(true, 100), KeyFileKind::Read);
        assert_eq!(classify_key_file(true, KEY_FILE_CAP), KeyFileKind::Read);
        assert_eq!(classify_key_file(true, KEY_FILE_CAP + 1), KeyFileKind::Keys);
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pinnacle-keys-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn key_files_that_could_hang_or_flood_count_as_keys_without_being_read() {
        let dir = scratch("hostile");
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if matches!(made, Ok(s) if s.success()) {
            // Would block forever on a plain open.
            assert!(has_ssh_keys(&[read_key_file(&fifo)]));
            assert_eq!(key_file_kind_by_path(&fifo), Ok(KeyFileKind::Keys));
        }
        let zero = dir.join("zero");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        assert!(has_ssh_keys(&[read_key_file(&zero)]));

        // Blank prefix longer than the cap: keys come after it, still keys.
        let big = dir.join("big");
        let mut text = " ".repeat(KEY_FILE_CAP as usize + 10);
        text.push_str("ssh-ed25519 AAAA\n");
        std::fs::write(&big, text).unwrap();
        assert!(has_ssh_keys(&[read_key_file(&big)]));

        let ok = dir.join("ok");
        std::fs::write(&ok, "ssh-ed25519 AAAA\n").unwrap();
        assert!(has_ssh_keys(&[read_key_file(&ok)]));
        let empty = dir.join("empty");
        std::fs::write(&empty, "").unwrap();
        assert!(!has_ssh_keys(&[read_key_file(&empty)]));
        assert!(!has_ssh_keys(&[read_key_file(&dir.join("absent"))]));
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
        assert_eq!(read_key_file(&dangling), Err(std::io::ErrorKind::NotFound));
        assert!(!has_ssh_keys(&[read_key_file(&dangling)]));
        assert_eq!(key_file_kind_by_path(&empty), Ok(KeyFileKind::Blank));
        assert_eq!(
            key_file_kind_by_path(&dir.join("absent")),
            Err(std::io::ErrorKind::NotFound)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_file_symlinked_to_a_device_is_keys_without_being_opened() {
        let dir = scratch("device");
        let link = dir.join("authorized_keys");
        // /dev/null stands in for /dev/watchdog: safe to stat, and never
        // opened by the code under test.
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        assert_eq!(key_file_kind_by_path(&link), Ok(KeyFileKind::Keys));
        assert_eq!(read_key_file(&link), Err(std::io::ErrorKind::Other));
        assert!(has_ssh_keys(&[read_key_file(&link)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_file_that_is_a_directory_is_keys_without_being_opened() {
        let dir = scratch("keydir");
        let d = dir.join("authorized_keys");
        std::fs::create_dir(&d).unwrap();
        assert_eq!(key_file_kind_by_path(&d), Ok(KeyFileKind::Keys));
        assert!(has_ssh_keys(&[read_key_file(&d)]));
        let link = dir.join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert_eq!(key_file_kind_by_path(&link), Ok(KeyFileKind::Keys));
        assert!(has_ssh_keys(&[read_key_file(&link)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_person_below_uid_1000_with_an_empty_shell_is_kept() {
        let plan = shell_plan(&[svc("liv", 999, "/home/liv", "")]);
        assert!(plan.to_nologin.is_empty());
        assert_eq!(plan.kept.len(), 1);
    }

    #[test]
    fn every_shared_uid_is_reported_once() {
        let accounts = [
            account("alice", 1001, "/bin/bash"),
            account("bob", 1001, "/bin/bash"),
            account("root", 0, "/bin/bash"),
            account("toor", 0, "/bin/bash"),
            account("carol", 1002, "/bin/bash"),
        ];
        assert_eq!(
            duplicate_uids(&accounts),
            [(1001, vec!["alice".to_string(), "bob".to_string()])]
        );
    }

    fn files(list: &[&str]) -> Vec<(String, String)> {
        list.iter()
            .map(|t| (String::new(), t.to_string()))
            .collect()
    }

    /// LightDM's own default is to allow guests.
    #[test]
    fn no_setting_at_all_means_guests_are_allowed() {
        assert!(effective_allow_guest(&files(&[])));
        assert!(effective_allow_guest(&files(&[
            "[Seat:*]\n#allow-guest=false\n"
        ])));
    }

    #[test]
    fn a_later_file_overrides_an_earlier_one() {
        let off = "[Seat:*]\nallow-guest=false\n";
        let on = "[Seat:*]\nallow-guest=true\n";
        assert!(!effective_allow_guest(&files(&[on, off])));
        assert!(effective_allow_guest(&files(&[off, on])));
    }

    #[test]
    fn a_seat_specific_true_is_not_hidden_by_the_wildcard() {
        assert!(effective_allow_guest(&files(&[
            "[Seat:*]\nallow-guest=false\n[Seat:seat0]\nallow-guest=true\n"
        ])));
    }

    #[test]
    fn the_legacy_section_counts_and_other_sections_do_not() {
        assert!(effective_allow_guest(&files(&[
            "[SeatDefaults]\nallow-guest=true\n"
        ])));
        assert!(!effective_allow_guest(&files(&[
            "[Seat:*]\nallow-guest=false\n[LightDM]\nallow-guest=true\n"
        ])));
    }

    #[test]
    fn without_guest_rewrites_only_enabled_seat_lines() {
        let text = "[Seat:*]\nallow-guest=true\nautologin-user=a\n[Other]\nallow-guest=true\n";
        let fixed = without_guest(text).unwrap();
        assert!(!effective_allow_guest(&files(&[&fixed])));
        assert!(fixed.contains("autologin-user=a"));
        assert!(fixed.contains("[Other]\nallow-guest=true"));
        assert_eq!(without_guest(&fixed), None);
    }

    const STOCK_SUDOERS: &str =
        "root\tALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n";

    fn person(name: &str, uid: u32, gid: u32, shell: &str) -> Account {
        Account {
            gid,
            ..account(name, uid, shell)
        }
    }

    fn sudo_group(gid: u32, members: &[&str]) -> Vec<(String, u32, Vec<String>)> {
        vec![(
            "sudo".to_string(),
            gid,
            members.iter().map(|m| m.to_string()).collect(),
        )]
    }

    fn shadow(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(n, s)| (n.to_string(), s.to_string()))
            .collect()
    }

    fn verdict(
        after: &str,
        accounts: &[Account],
        groups: &[(String, u32, Vec<String>)],
        sh: Option<&[(String, String)]>,
        invoking: Option<&str>,
    ) -> Result<Vec<String>, String> {
        everyone_rule_verdict(&[after.to_string()], accounts, groups, sh, invoking, None)
    }

    #[test]
    fn the_everyone_rule_is_removed_while_a_person_admin_keeps_sudo() {
        let accounts = [person("alice", 1000, 1000, "/bin/bash")];
        let sh = shadow(&[("alice", "set")]);
        let r = verdict(
            STOCK_SUDOERS,
            &accounts,
            &sudo_group(27, &["alice"]),
            Some(&sh),
            None,
        );
        assert_eq!(r, Ok(vec!["alice".to_string()]));
    }

    #[test]
    fn an_admin_by_primary_group_counts() {
        let accounts = [person("alice", 1000, 27, "/bin/bash")];
        let sh = shadow(&[("alice", "set")]);
        let r = verdict(
            STOCK_SUDOERS,
            &accounts,
            &sudo_group(27, &[]),
            Some(&sh),
            None,
        );
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn the_everyone_rule_is_kept_when_no_person_with_a_password_keeps_sudo() {
        let groups = sudo_group(27, &["alice"]);
        let bash = [person("alice", 1000, 1000, "/bin/bash")];
        for state in ["locked", "no password"] {
            let sh = shadow(&[("alice", state)]);
            assert!(verdict(STOCK_SUDOERS, &bash, &groups, Some(&sh), None).is_err());
        }
        let sh = shadow(&[("alice", "set")]);
        let nologin = [person("alice", 1000, 1000, "/usr/sbin/nologin")];
        assert!(verdict(STOCK_SUDOERS, &nologin, &groups, Some(&sh), None).is_err());
        assert!(verdict("root ALL=(ALL:ALL) ALL\n", &bash, &groups, Some(&sh), None).is_err());
    }

    #[test]
    fn a_system_account_never_counts_as_the_admin() {
        let accounts = [person("www-data", 33, 33, "/bin/bash")];
        let sh = shadow(&[("www-data", "set")]);
        let r = verdict(
            "www-data ALL=(ALL:ALL) ALL\n",
            &accounts,
            &[],
            Some(&sh),
            None,
        );
        assert!(r.is_err());
    }

    #[test]
    fn the_everyone_rule_is_kept_when_the_invoking_user_would_lose_sudo() {
        let accounts = [
            person("alice", 1000, 1000, "/bin/bash"),
            person("bob", 1001, 1001, "/bin/bash"),
        ];
        let sh = shadow(&[("alice", "set"), ("bob", "set")]);
        let groups = sudo_group(27, &["alice"]);
        let r = verdict(STOCK_SUDOERS, &accounts, &groups, Some(&sh), Some("bob"));
        assert!(r.unwrap_err().contains("bob"));
        let r = verdict(STOCK_SUDOERS, &accounts, &groups, Some(&sh), Some("alice"));
        assert!(r.is_ok());
    }

    #[test]
    fn an_unreadable_shadow_file_keeps_the_everyone_rule() {
        let accounts = [person("alice", 1000, 1000, "/bin/bash")];
        let r = verdict(
            STOCK_SUDOERS,
            &accounts,
            &sudo_group(27, &["alice"]),
            None,
            None,
        );
        assert!(r.is_err());
    }

    #[test]
    fn a_limited_rule_does_not_make_an_admin() {
        let accounts = [person("alice", 1000, 1000, "/bin/bash")];
        let sh = shadow(&[("alice", "set")]);
        let r = verdict(
            "%sudo ALL=(ALL) /usr/bin/apt\n",
            &accounts,
            &sudo_group(27, &["alice"]),
            Some(&sh),
            None,
        );
        assert!(r.is_err());
    }

    #[allow(clippy::type_complexity)]
    fn usable_alice() -> (
        Vec<Account>,
        Vec<(String, u32, Vec<String>)>,
        Vec<(String, String)>,
    ) {
        (
            vec![person("alice", 1000, 1000, "/bin/bash")],
            sudo_group(27, &["alice"]),
            shadow(&[("alice", "set")]),
        )
    }

    #[test]
    fn the_everyone_rule_is_kept_when_sudoers_cannot_be_fully_read() {
        let (a, g, sh) = usable_alice();
        let cases = [
            // a continued rule
            "alice, \\\nbob ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
            // a negation that denies an admin (last match wins)
            "%sudo ALL=(ALL:ALL) ALL\nalice ALL=(ALL) !ALL\n",
            // an alias
            "User_Alias ADMINS = alice\n%sudo ALL=(ALL:ALL) ALL\n",
            "Cmnd_Alias SU = /bin/su\n%sudo ALL=(ALL:ALL) ALL\n",
        ];
        for c in cases {
            assert!(verdict(c, &a, &g, Some(&sh), None).is_err(), "{c}");
        }
        // the reviewer's three-file example, as the guard sees it
        let after = [
            "%sudo ALL=(ALL:ALL) ALL\n".to_string(),
            "alice ALL=(ALL) !ALL\n".to_string(),
            "# disabled\n".to_string(),
        ];
        assert!(everyone_rule_verdict(&after, &a, &g, Some(&sh), Some("alice"), None).is_err());
    }

    #[test]
    fn a_defaults_negation_does_not_block_the_removal() {
        let (a, g, sh) = usable_alice();
        let text = format!("Defaults !lecture\n{STOCK_SUDOERS}");
        assert!(verdict(&text, &a, &g, Some(&sh), None).is_ok());
    }

    // --- UBTU-22-611065: every blank shadow entry -------------------------

    fn plan(
        sh: &[(&str, &str)],
        accounts: &[Account],
        protected: &[(&str, &str)],
        full: &[&str],
        admins: Result<Vec<String>, String>,
    ) -> EmptyHashPlan {
        let protected: Vec<(String, String)> = protected
            .iter()
            .map(|(n, w)| (n.to_string(), w.to_string()))
            .collect();
        let full: Vec<String> = full.iter().map(|n| n.to_string()).collect();
        empty_hash_plan(&shadow(sh), accounts, &protected, &full, &admins)
    }

    fn carol() -> Result<Vec<String>, String> {
        Ok(vec!["carol".to_string()])
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn every_blank_shadow_entry_is_locked_by_kind() {
        let mut liv = person("liv", 999, 999, "/bin/bash");
        liv.home = "/home/liv".to_string();
        let accounts = [
            person("alice", 1000, 1000, "/bin/bash"),
            liv,
            account("daemon", 1, "/usr/sbin/nologin"),
            person("bob", 1001, 1001, "/bin/bash"),
        ];
        let p = plan(
            &[
                ("alice", "no password"),
                ("liv", "no password"),
                ("daemon", "no password"),
                ("bob", "set"),
            ],
            &accounts,
            &[],
            &[],
            carol(),
        );
        assert_eq!(p.lock, names(&["alice", "liv"]));
        assert_eq!(p.lock_password, names(&["daemon"]));
        assert!(p.kept.is_empty() && p.orphans.is_empty());
    }

    #[test]
    fn a_blank_root_is_password_locked_not_expired() {
        let accounts = [account("root", 0, "/bin/bash")];
        let p = plan(&[("root", "no password")], &accounts, &[], &[], carol());
        assert_eq!(p.lock_password, names(&["root"]));
        assert!(p.lock.is_empty());
    }

    #[test]
    fn a_root_with_a_password_or_already_locked_is_left_alone() {
        let accounts = [account("root", 0, "/bin/bash")];
        for state in ["set", "locked"] {
            let p = plan(&[("root", state)], &accounts, &[], &[], carol());
            assert_eq!(p, EmptyHashPlan::default(), "{state}");
        }
    }

    #[test]
    fn the_invoking_and_auto_login_accounts_are_never_locked() {
        let accounts = [
            person("kirk", 1000, 1000, "/bin/bash"),
            person("perry", 1001, 1001, "/bin/bash"),
        ];
        let p = plan(
            &[("kirk", "no password"), ("perry", "no password")],
            &accounts,
            &[("kirk", "runs the tool"), ("perry", "auto-login")],
            &[],
            carol(),
        );
        assert!(p.lock.is_empty() && p.lock_password.is_empty());
        assert_eq!(
            p.kept,
            vec![
                ("kirk".to_string(), "runs the tool".to_string()),
                ("perry".to_string(), "auto-login".to_string())
            ]
        );
    }

    #[test]
    fn an_operator_named_only_by_pkexec_is_never_locked() {
        let passwd =
            "kirk:x:1000:1000::/home/kirk:/bin/bash\nperry:x:1001:1001::/home/perry:/bin/bash\n";
        let op = user_ops::operator_name(None, Some("1000"), Some(passwd));
        let protected = protected_list(op, vec![]);
        let accounts = [
            person("kirk", 1000, 1000, "/bin/bash"),
            person("perry", 1001, 1001, "/bin/bash"),
        ];
        let p = empty_hash_plan(
            &shadow(&[("kirk", "no password"), ("perry", "no password")]),
            &accounts,
            &protected,
            &[],
            &carol(),
        );
        assert!(
            p.kept
                .iter()
                .any(|(n, why)| n == "kirk" && why.contains("running this tool"))
        );
        assert_eq!(p.lock, vec!["perry".to_string()]);
        assert!(!p.lock.contains(&"kirk".to_string()));
        assert!(!p.lock_password.contains(&"kirk".to_string()));
    }

    #[test]
    fn root_and_sudo_accounts_stay_blank_when_no_usable_admin_remains() {
        let accounts = [
            account("root", 0, "/bin/bash"),
            person("dave", 1000, 1000, "/bin/bash"),
            person("erin", 1001, 1001, "/bin/bash"),
            account("daemon", 1, "/usr/sbin/nologin"),
        ];
        for admins in [Ok(vec![]), Err("x".to_string())] {
            let is_err = admins.is_err();
            let p = plan(
                &[
                    ("root", "no password"),
                    ("dave", "no password"),
                    ("erin", "no password"),
                    ("daemon", "no password"),
                ],
                &accounts,
                &[],
                &["dave"],
                admins,
            );
            let kept: Vec<&str> = p.kept.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(kept, ["root", "dave"]);
            if is_err {
                assert!(p.kept.iter().all(|(_, why)| why.contains('x')));
            }
            assert_eq!(p.lock, names(&["erin"]));
            assert_eq!(p.lock_password, names(&["daemon"]));
        }
    }

    #[test]
    fn a_blank_second_uid_0_account_is_gated_like_root() {
        let accounts = [account("toor", 0, "/bin/bash")];
        for admins in [Ok(vec![]), Err("x".to_string())] {
            let p = plan(&[("toor", "no password")], &accounts, &[], &[], admins);
            assert_eq!(p.kept.len(), 1);
            assert!(p.lock.is_empty() && p.lock_password.is_empty());
        }
        let p = plan(&[("toor", "no password")], &accounts, &[], &[], carol());
        assert_eq!(p.lock_password, names(&["toor"]));
        assert!(p.lock.is_empty());
    }

    #[test]
    fn every_autologin_user_in_a_file_is_collected() {
        let text =
            "[Seat:*]\nautologin-user=a\n# autologin-user=z\n[Seat:seat0]\nautologin-user=b\n";
        assert_eq!(all_ini_values(text, "autologin-user"), names(&["a", "b"]));
    }

    #[test]
    fn a_shadow_entry_without_an_account_is_reported_not_locked() {
        let p = plan(&[("ghost", "no password")], &[], &[], &[], carol());
        assert_eq!(p.orphans, names(&["ghost"]));
        assert!(p.lock.is_empty() && p.lock_password.is_empty() && p.kept.is_empty());
    }

    #[test]
    fn an_unsafe_name_is_reported_not_passed_to_usermod() {
        let accounts = [account("-rf", 1, "/usr/sbin/nologin")];
        let p = plan(&[("-rf", "no password")], &accounts, &[], &[], carol());
        assert_eq!(p.kept.len(), 1);
        assert!(p.lock.is_empty() && p.lock_password.is_empty());
    }

    #[test]
    fn a_repeated_shadow_entry_is_planned_once() {
        let accounts = [person("alice", 1000, 1000, "/bin/bash")];
        let p = plan(
            &[("alice", "no password"), ("alice", "no password")],
            &accounts,
            &[],
            &[],
            carol(),
        );
        assert_eq!(p.lock, names(&["alice"]));
    }

    #[test]
    fn full_sudo_accounts_never_rely_on_the_everyone_rule() {
        let accounts = [person("alice", 1000, 1000, "/bin/bash")];
        let g = sudo_group(27, &["alice"]);
        assert!(full_sudo_accounts(&["ALL ALL=(ALL) ALL\n".to_string()], &accounts, &g).is_empty());
        assert_eq!(
            full_sudo_accounts(&[STOCK_SUDOERS.to_string()], &accounts, &g),
            names(&["alice"])
        );
    }

    #[test]
    fn usable_sudo_admins_refuses_what_it_cannot_confirm() {
        let accounts = [person("alice", 1000, 1000, "/bin/bash")];
        let g = sudo_group(27, &["alice"]);
        let stock = [STOCK_SUDOERS.to_string()];
        assert!(usable_sudo_admins(&stock, &accounts, &g, None, None).is_err());
        let alias = ["User_Alias ADMINS = alice\n".to_string()];
        let sh = shadow(&[("alice", "set")]);
        assert!(usable_sudo_admins(&alias, &accounts, &g, Some(&sh), None).is_err());
        let locked = shadow(&[("alice", "locked")]);
        assert_eq!(
            usable_sudo_admins(&stock, &accounts, &g, Some(&locked), None),
            Ok(vec![])
        );
        assert_eq!(
            usable_sudo_admins(&stock, &accounts, &g, Some(&sh), None),
            Ok(names(&["alice"]))
        );
    }

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn readme_with_admins(admins: &[&str], users: &[&str]) -> ReadmeData {
        let user = |n: &&str, is_admin: bool| pinnacle_core::models::AuthorizedUser {
            username: n.to_string(),
            is_admin,
            ..Default::default()
        };
        ReadmeData {
            administrators: admins.iter().map(|n| user(n, true)).collect(),
            users: users.iter().map(|n| user(n, false)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn the_readme_narrows_nothing_until_it_names_an_administrator() {
        assert!(readme_accounts(None).is_none());
        assert!(readme_accounts(Some(&ReadmeData::default())).is_none());
        assert!(readme_accounts(Some(&readme_with_admins(&[], &["bob"]))).is_none());

        let got = readme_accounts(Some(&readme_with_admins(&["Alice"], &["bob"]))).unwrap();
        assert_eq!(got.admins, set(&["alice"]));
        assert!(got.everyone.contains("alice") && got.everyone.contains("bob"));

        let mut groups_only = ReadmeData::default();
        groups_only
            .group_requirements
            .push(pinnacle_core::models::GroupRequirement {
                group_name: "sudo".to_string(),
                members: vec!["carol".to_string()],
            });
        let got = readme_accounts(Some(&groups_only)).unwrap();
        assert!(got.admins.contains("carol"));
    }

    #[test]
    fn only_readme_admins_count_as_admins_who_keep_sudo() {
        let accounts = [
            person("alice", 1000, 1000, "/bin/bash"),
            person("mallory", 1001, 1001, "/bin/bash"),
        ];
        let g = sudo_group(27, &["alice", "mallory"]);
        let sh = shadow(&[("alice", "set"), ("mallory", "set")]);
        let texts = [STOCK_SUDOERS.to_string()];
        let run =
            |r: Option<&HashSet<String>>| usable_sudo_admins(&texts, &accounts, &g, Some(&sh), r);
        assert_eq!(run(None), Ok(vec!["alice".into(), "mallory".into()]));
        assert_eq!(run(Some(&set(&["alice"]))), Ok(vec!["alice".into()]));
        let from_readme = readme_accounts(Some(&readme_with_admins(&["Alice"], &[]))).unwrap();
        assert_eq!(run(Some(&from_readme.admins)), Ok(vec!["alice".into()]));
        assert_eq!(run(Some(&set(&["carol"]))), Ok(vec![]));
    }

    #[test]
    fn the_everyone_rule_stays_when_only_an_admin_the_readme_does_not_name_keeps_sudo() {
        let accounts = [
            person("mallory", 1001, 1001, "/bin/bash"),
            person("alice", 1000, 1000, "/bin/bash"),
        ];
        let g = sudo_group(27, &["mallory"]);
        let sh = shadow(&[("mallory", "set"), ("alice", "set")]);
        let after = [STOCK_SUDOERS.to_string()];
        assert_eq!(
            everyone_rule_verdict(&after, &accounts, &g, Some(&sh), None, None),
            Ok(vec!["mallory".to_string()])
        );
        let err = everyone_rule_verdict(
            &after,
            &accounts,
            &g,
            Some(&sh),
            None,
            Some(&set(&["alice"])),
        )
        .unwrap_err();
        assert!(err.contains("the README names"), "{err}");
    }

    #[test]
    fn a_blank_readme_admin_is_not_locked_on_the_strength_of_an_admin_the_readme_does_not_name() {
        let accounts = [
            account("root", 0, "/bin/bash"),
            person("alice", 1000, 1000, "/bin/bash"),
            person("mallory", 1001, 1001, "/bin/bash"),
        ];
        let g = sudo_group(27, &["alice", "mallory"]);
        let texts = [STOCK_SUDOERS.to_string()];
        let sh = shadow(&[
            ("root", "no password"),
            ("alice", "no password"),
            ("mallory", "set"),
        ]);
        let full = full_sudo_accounts(&texts, &accounts, &g);
        let plan = |r: Option<&HashSet<String>>| {
            let admins = usable_sudo_admins(&texts, &accounts, &g, Some(&sh), r);
            empty_hash_plan(&sh, &accounts, &[], &full, &admins)
        };
        let machine = plan(None);
        assert_eq!(machine.lock_password, vec!["root".to_string()]);
        assert_eq!(machine.lock, vec!["alice".to_string()]);

        let readme = plan(Some(&set(&["alice"])));
        assert!(readme.lock.is_empty() && readme.lock_password.is_empty());
        let kept: Vec<&str> = readme.kept.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            kept.contains(&"root") && kept.contains(&"alice"),
            "{kept:?}"
        );
        assert!(readme.kept.iter().all(|(_, why)| {
            why.contains("no other person with a password was confirmed to keep sudo")
        }));
    }

    #[test]
    fn the_task_keeps_the_readme_it_is_given() {
        let mut task = AccountPermissionsTask::new();
        assert!(task.readme_data.is_none());
        task.set_readme_data(readme_with_admins(&["alice"], &[]));
        assert!(readme_accounts(task.readme_data.as_ref()).is_some());
    }
}

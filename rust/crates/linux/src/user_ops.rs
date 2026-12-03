// =============================================================================
// PinnacleCyPat - Proved account operations
// Author: Maxwell McCormick
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! What `account_ops` is on Windows, for the shadow suite.
//!
//! One thing is markedly better here than on Windows. `net user` prints a
//! localised table, so a parser written against English output returns nothing
//! on a non-English image - and "nothing" reads as *already compliant* rather
//! than as a failure. That is why the Windows port went to netapi32. On Linux
//! the account database *is* the file: `/etc/passwd` and `/etc/group` are
//! colon-separated records with a format fixed by POSIX and no locale anywhere
//! near them. Reading them directly is both simpler and more reliable than
//! anything that shells out.
//!
//! Writing still goes through `useradd`, `usermod`, `chage` and `gpasswd`, and
//! deliberately so: those tools take the lock on `/etc/passwd`, keep
//! `/etc/shadow` in step, and create or move the home directory. Editing the
//! files directly would race with anything else on the machine and silently
//! desynchronise the shadow file.

use pinnacle_core::command;
use pinnacle_core::remediation;

use crate::knowledge::{ADMIN_GROUPS, FIRST_HUMAN_UID, SYSTEM_ACCOUNTS};

/// One account, as `/etc/passwd` records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// The GECOS field - a full name, when the image bothered to set one.
    pub comment: String,
    pub home: String,
    pub shell: String,
}

impl Account {
    /// Is this a human account rather than one a package created?
    ///
    /// Both halves are needed. The uid rule alone would classify `nobody`
    /// (65534) as a person; the name list alone would miss an account an
    /// attacker added with a plausible system-sounding name.
    pub fn is_human(&self) -> bool {
        self.uid >= FIRST_HUMAN_UID
            && self.uid != 65534
            && !SYSTEM_ACCOUNTS
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&self.name))
    }

    /// A person hiding below the human uid range.
    ///
    /// Mint 21 Training 2 plants `liv:x:999:999::/home/liv:/bin/bash`: uid 999 is
    /// under [`FIRST_HUMAN_UID`], so [`Account::is_human`] says "package account",
    /// yet the account has a real shell and a home under `/home/`, which no
    /// package account has. All three must hold, and the name must not be a
    /// known system account, so `daemon`, `www-data`, `nobody` and `syslog`
    /// (nologin shells, homes in `/var` or `/nonexistent`) are never selected.
    pub fn is_hidden_human(&self) -> bool {
        (1..FIRST_HUMAN_UID).contains(&self.uid)
            && self.can_log_in()
            && self.home.starts_with("/home/")
            && !SYSTEM_ACCOUNTS
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&self.name))
    }

    /// A person the README's authorised list has to account for: a normal human
    /// account or one hiding below uid 1000.
    pub fn is_person(&self) -> bool {
        self.is_human() || self.is_hidden_human()
    }

    /// Can this account log in at all?
    ///
    /// A shell of `nologin` or `false` is how a service account is kept out. An
    /// account with a real shell that should not have one is a finding.
    ///
    /// Matched on the *basename*, not the full path. The directory differs by
    /// distribution - Debian and Ubuntu ship `/usr/sbin/nologin`, Arch and
    /// Fedora `/usr/bin/nologin` - and a list of full paths reported every
    /// system account on the wrong distribution as able to log in. That was
    /// found by running the audit, not by reading it.
    pub fn can_log_in(&self) -> bool {
        !is_nologin_shell(&self.shell)
    }
}

/// Is this shell one that refuses the login?
///
/// Compared by file name so it holds on every distribution - see
/// [`Account::can_log_in`].
pub fn is_nologin_shell(shell: &str) -> bool {
    let name = shell.rsplit('/').next().unwrap_or(shell);
    shell.trim().is_empty()
        || matches!(
            name,
            "nologin" | "false" | "true" | "sync" | "halt" | "shutdown"
        )
}

/// Parse `/etc/passwd` content into accounts.
///
/// Separated from the read so it can be tested against real fixtures without a
/// Linux host - which is also what lets the Windows CI check this crate.
pub fn parse_passwd(text: &str) -> Vec<Account> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            // name:password:uid:gid:gecos:home:shell - a short record is
            // corrupt, and guessing at which fields are missing would be worse
            // than skipping it.
            if f.len() < 7 {
                return None;
            }
            Some(Account {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                comment: f[4].to_string(),
                home: f[5].to_string(),
                shell: f[6].to_string(),
            })
        })
        .collect()
}

/// Every account on the machine.
pub async fn accounts() -> Vec<Account> {
    match tokio::fs::read_to_string("/etc/passwd").await {
        Ok(text) => parse_passwd(&text),
        Err(_) => Vec::new(),
    }
}

/// Who ran the tool: the account a front end must never take from the person.
///
/// `sudo` names it in `SUDO_USER`; `pkexec` (the desktop app's root helper)
/// sets only `PKEXEC_UID`, so without the second the operator went unprotected
/// under the helper (G04). `SUDO_USER` wins when it names a non-root account.
/// The uid is resolved through `passwd` (the text of `/etc/passwd`), first
/// record wins as with `getpwuid`. `None` means run as root directly, or a
/// uid that can't be parsed or resolved.
pub fn operator_name(
    sudo_user: Option<&str>,
    pkexec_uid: Option<&str>,
    passwd: Option<&str>,
) -> Option<String> {
    if let Some(u) = sudo_user
        && !u.is_empty()
        && u != "root"
    {
        return Some(u.to_string());
    }
    // Strict parse: guessing a name from a malformed value could exempt the
    // wrong account.
    // (A shared uid resolves to the first record, as getpwuid does; the
    // duplicate is reported separately by UBTU-22-411015.)
    let uid = pkexec_uid?.parse::<u32>().ok()?;
    if uid == 0 {
        return None;
    }
    parse_passwd(passwd?)
        .into_iter()
        .find(|a| a.uid == uid)
        .map(|a| a.name)
        .filter(|n| !n.is_empty() && n != "root")
}

/// [`operator_name`] for this process: its environment and `/etc/passwd`.
pub async fn operator() -> Option<String> {
    let sudo_user = std::env::var("SUDO_USER").ok();
    let pkexec_uid = std::env::var("PKEXEC_UID").ok();
    let passwd = if pkexec_uid.is_some() {
        tokio::fs::read_to_string("/etc/passwd").await.ok()
    } else {
        None
    };
    operator_name(
        sudo_user.as_deref(),
        pkexec_uid.as_deref(),
        passwd.as_deref(),
    )
}

/// The human accounts - the ones a README is talking about.
pub async fn human_accounts() -> Vec<Account> {
    accounts()
        .await
        .into_iter()
        .filter(|a| a.is_human())
        .collect()
}

/// Is this a name safe to hand to `groupadd`, `gpasswd` or `useradd`?
///
/// The names come out of README prose. Anything outside the portable set
/// (letters, digits, `_`, `-`, `.`, not starting with `-` or a digit-only
/// string) is prose that was mistaken for a name, and it must never become an
/// argument on a command line.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && !name.chars().all(|c| c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Does this account exist?
pub async fn exists(name: &str) -> bool {
    accounts().await.iter().any(|a| a.name == name)
}

/// Parse `/etc/group` into `(group, members)` pairs.
///
/// The member list here is the *supplementary* membership only. An account
/// whose primary gid is the group does not appear in it, which is why
/// [`group_members`] also consults `/etc/passwd`.
pub fn parse_group(text: &str) -> Vec<(String, u32, Vec<String>)> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 {
                return None;
            }
            let members = f[3]
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect();
            Some((f[0].to_string(), f[2].parse().ok()?, members))
        })
        .collect()
}

/// Everyone in `group`, counting primary membership as well as supplementary.
///
/// Missing the primary-gid case is a real bug, not a corner: `usermod -g sudo`
/// grants administrative rights without adding a name to `/etc/group`, so an
/// audit that reads only the group file reports the account as unprivileged.
pub async fn group_members(group: &str) -> Vec<String> {
    let group_text = tokio::fs::read_to_string("/etc/group")
        .await
        .unwrap_or_default();
    let groups = parse_group(&group_text);
    let Some((_, gid, mut members)) = groups.into_iter().find(|(g, _, _)| g == group) else {
        return Vec::new();
    };
    for account in accounts().await {
        if account.gid == gid && !members.contains(&account.name) {
            members.push(account.name);
        }
    }
    members.sort();
    members
}

/// Everyone with administrative rights, from whichever admin group the image
/// uses.
pub async fn administrators() -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    for group in ADMIN_GROUPS {
        for member in group_members(group).await {
            if !all.contains(&member) {
                all.push(member);
            }
        }
    }
    all.sort();
    all
}

/// Is the account locked?
///
/// A locked account's hash in `/etc/shadow` is prefixed with `!`; `*` means no
/// password was ever set, which also prevents password login. An empty hash
/// field means the account logs in with *no password at all*, which is the
/// single worst finding on an image and is reported as its own state.
///
/// `None` means `/etc/shadow` could not be read - which, run as root, means
/// something is genuinely wrong rather than that the account is fine.
pub async fn password_state(name: &str) -> Option<String> {
    let text = tokio::fs::read_to_string("/etc/shadow").await.ok()?;
    let hash = text
        .lines()
        .find_map(|l| l.split_once(':').filter(|(n, _)| *n == name))
        .map(|(_, rest)| rest.split(':').next().unwrap_or("").to_string())?;
    Some(classify_hash(&hash))
}

/// Turn a shadow hash field into the state it represents.
pub fn classify_hash(hash: &str) -> String {
    match hash {
        "" => "no password".to_string(),
        "!" | "!!" | "*" => "locked".to_string(),
        h if h.starts_with('!') => "locked".to_string(),
        _ => "set".to_string(),
    }
}

/// Every `/etc/shadow` entry as `(name, state)`, state from [`classify_hash`].
pub fn shadow_states(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, rest)| {
            (
                n.to_string(),
                classify_hash(rest.split(':').next().unwrap_or("")),
            )
        })
        .collect()
}

/// `None` when `/etc/shadow` can't be read (run as root, that is a real fault).
pub async fn read_shadow_states() -> Option<Vec<(String, String)>> {
    let text = tokio::fs::read_to_string("/etc/shadow").await.ok()?;
    Some(shadow_states(&text))
}

/// Lock an account, and prove it.
pub async fn lock(name: &str, why: &str) -> Result<(), String> {
    remediation::apply(
        &format!("account {name}"),
        &format!("locked ({why})"),
        || async { password_state(name).await },
        |state| state == "locked",
        &format!("usermod --lock {name}"),
        || async {
            // `--lock` alone leaves the shell intact, so an account with an SSH
            // key still logs in. Expiring it as well is what actually closes
            // the account.
            let (ok, _o, e) = command::execute("usermod", Some(&format!("--lock {name}"))).await;
            let _ = command::execute("usermod", Some(&format!("--expiredate 1 {name}"))).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("usermod --lock {name} failed")))
            }
        },
    )
    .await
}

/// Lock an account's password and prove it, without expiring the account.
/// For root and service accounts: an expiry makes pam_unix's account stage
/// reject them, which stops their cron jobs. `passwd -l` semantics.
pub async fn lock_password(name: &str, why: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!("{name:?} is not a valid account name"));
    }
    remediation::apply(
        &format!("account {name}"),
        &format!("password locked ({why})"),
        || async { password_state(name).await },
        |state| state == "locked",
        &format!("usermod --lock {name}"),
        || async {
            let (ok, _o, e) = command::execute("usermod", Some(&format!("--lock {name}"))).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("usermod --lock {name} failed")))
            }
        },
    )
    .await
}

/// The shell `usermod` gives an account that must not log in. Debian, Ubuntu
/// and Mint path.
pub const NOLOGIN: &str = "/usr/sbin/nologin";

/// The account's shell from /etc/passwd; `Some("absent")` if no such account,
/// `None` only if /etc/passwd can't be read.
async fn shell_of(name: &str) -> Option<String> {
    let text = tokio::fs::read_to_string("/etc/passwd").await.ok()?;
    Some(
        parse_passwd(&text)
            .into_iter()
            .find(|a| a.name == name)
            .map_or_else(|| "absent".to_string(), |a| a.shell),
    )
}

/// Set an account's login shell and prove it by reading /etc/passwd back.
///
/// Refuses a shell that doesn't exist, so a typo can't leave an account with a
/// shell `login` can't start.
pub async fn set_shell(name: &str, shell: &str, why: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!("{name:?} is not a valid account name"));
    }
    if !std::path::Path::new(shell).exists() {
        return Err(format!("{shell} does not exist"));
    }
    remediation::apply(
        &format!("account {name}"),
        &format!("shell is {shell} ({why})"),
        || async { shell_of(name).await },
        |state| state == shell,
        &format!("usermod --shell {shell} {name}"),
        || async {
            let (ok, _o, e) =
                command::execute("usermod", Some(&format!("--shell {shell} {name}"))).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("usermod --shell {shell} {name} failed")))
            }
        },
    )
    .await
}

/// useradd's defaults file. INACTIVE here applies to accounts useradd creates.
pub const USERADD_DEFAULTS: &str = "/etc/default/useradd";

/// INACTIVE as useradd itself reads it: lines starting exactly `INACTIVE=` (no
/// leading space, no space before '='). `"absent"` when none;
/// `"a, b (2 definitions)"` when several, which is never compliant:
/// `useradd -D` rewrites only the first, so the extra line must be removed by
/// hand.
///
/// Not `file_ops::Style::Equals`: that accepts `INACTIVE = 35`, which useradd
/// ignores and the STIG's `grep INACTIVE=35` doesn't match.
pub fn inactive_value(text: &str) -> String {
    let values: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("INACTIVE="))
        .map(str::trim_end)
        .collect();
    match values.as_slice() {
        [] => "absent".to_string(),
        [one] => (*one).to_string(),
        many => format!("{} ({} definitions)", many.join(", "), many.len()),
    }
}

/// Some(state); NotFound is `Some("absent")`; `None` only for another read error.
pub async fn inactive_default() -> Option<String> {
    match tokio::fs::read_to_string(USERADD_DEFAULTS).await {
        Ok(text) => Some(inactive_value(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("absent".to_string()),
        Err(_) => None,
    }
}

/// `useradd -D -f <days>`, proved by [`inactive_default`].
///
/// Through useradd rather than `file_ops::set`, which would write
/// `INACTIVE = 35` that useradd's own parser ignores. `useradd -D` may also
/// append the other defaults it knows with their current values; that changes
/// no behaviour, and the original is kept by `file_ops::back_up`.
pub async fn set_inactive_default(days: u32, why: &str) -> Result<(), String> {
    remediation::apply(
        &format!("{USERADD_DEFAULTS}:INACTIVE"),
        &format!("INACTIVE={days} ({why})"),
        || async { inactive_default().await },
        |state| state == days.to_string(),
        &format!("useradd -D -f {days}"),
        || async {
            if let Ok(original) = tokio::fs::read_to_string(USERADD_DEFAULTS).await {
                crate::file_ops::back_up(USERADD_DEFAULTS, &original).await?;
            }
            let (ok, _o, e) = command::execute("useradd", Some(&format!("-D -f {days}"))).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("useradd -D -f {days} failed")))
            }
        },
    )
    .await
}

/// Set an account's password, without a proof.
///
/// Uses [`remediation::apply_unprovable`] deliberately. The shadow file stores
/// a salted hash, so reading it back can confirm that *a* password is set but
/// never that it is *this* password - and claiming a proof that was not taken
/// is worse than saying plainly that none was.
///
/// The password is passed on `chpasswd`'s stdin rather than in the command
/// line, so it never reaches the process table or the run log's record of the
/// command.
pub async fn set_password(name: &str, password: &str) -> Result<(), String> {
    remediation::apply_unprovable(
        &format!("account {name}"),
        "password set to a generated value",
        "set the password via chpasswd",
        "the shadow file stores a salted hash, so a read-back cannot confirm which password was set",
        || async { chpasswd(name, password).await },
    )
    .await
}

/// Feed one `user:password` line to `chpasswd` on stdin.
async fn chpasswd(name: &str, password: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let mut child = tokio::process::Command::new("chpasswd")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run chpasswd: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{name}:{password}\n").as_bytes())
            .await
            .map_err(|e| format!("could not write to chpasswd: {e}"))?;
        // Dropping the handle closes the pipe; chpasswd waits for EOF.
        drop(stdin);
    }

    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("chpasswd did not complete: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Does this group exist in `/etc/group`?
pub async fn group_exists(group: &str) -> bool {
    let text = tokio::fs::read_to_string("/etc/group")
        .await
        .unwrap_or_default();
    parse_group(&text).iter().any(|(g, _, _)| g == group)
}

/// Create a group, and prove it by reading `/etc/group` back.
pub async fn create_group(name: &str, why: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!("{name:?} is not a valid group name"));
    }
    remediation::apply(
        &format!("group {name}"),
        &format!("exists ({why})"),
        || async {
            Some(
                if group_exists(name).await {
                    "present"
                } else {
                    "absent"
                }
                .to_string(),
            )
        },
        |state| state == "present",
        &format!("groupadd {name}"),
        || async {
            let (ok, _o, e) = command::execute("groupadd", Some(name)).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("groupadd {name} failed")))
            }
        },
    )
    .await
}

/// Add an account to a group, and prove it.
pub async fn add_to_group(name: &str, group: &str, why: &str) -> Result<(), String> {
    remediation::apply(
        &format!("group {group}"),
        &format!("{name} is a member ({why})"),
        || async { Some(group_members(group).await.join(", ")) },
        |state| state.split(", ").any(|m| m == name),
        &format!("gpasswd --add {name} {group}"),
        || async {
            let (ok, _o, e) =
                command::execute("gpasswd", Some(&format!("--add {name} {group}"))).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("could not add {name} to {group}")))
            }
        },
    )
    .await
}

/// Remove an account from a group, and prove it.
pub async fn remove_from_group(name: &str, group: &str, why: &str) -> Result<(), String> {
    remediation::apply(
        &format!("group {group}"),
        &format!("{name} is not a member ({why})"),
        || async { Some(group_members(group).await.join(", ")) },
        |state| !state.split(", ").any(|m| m == name),
        &format!("gpasswd --delete {name} {group}"),
        || async {
            let (ok, _o, e) =
                command::execute("gpasswd", Some(&format!("--delete {name} {group}"))).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("could not remove {name} from {group}")))
            }
        },
    )
    .await
}

/// Create an account, and prove it.
pub async fn create(name: &str, why: &str) -> Result<(), String> {
    remediation::apply(
        &format!("account {name}"),
        &format!("exists ({why})"),
        || async {
            Some(
                if exists(name).await {
                    "present"
                } else {
                    "absent"
                }
                .to_string(),
            )
        },
        |state| state == "present",
        &format!("useradd --create-home {name}"),
        || async {
            // `--create-home` explicitly: whether useradd does it by default is
            // a distribution setting, and an account with no home directory
            // fails to log in with an error that names neither.
            let (ok, _o, e) = command::execute(
                "useradd",
                Some(&format!("--create-home --shell /bin/bash {name}")),
            )
            .await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("useradd {name} failed")))
            }
        },
    )
    .await
}

/// Remove an account, and prove it.
///
/// The home directory is **kept**. Deleting it would destroy the forensics
/// questions' evidence along with the account, and an unauthorised account's
/// home directory is often where the answer is.
pub async fn delete(name: &str, why: &str) -> Result<(), String> {
    if SYSTEM_ACCOUNTS.iter().any(|s| s.eq_ignore_ascii_case(name)) {
        return Err(format!("{name} is a system account and is never removed"));
    }
    remediation::apply(
        &format!("account {name}"),
        &format!("removed ({why})"),
        || async {
            Some(
                if exists(name).await {
                    "present"
                } else {
                    "absent"
                }
                .to_string(),
            )
        },
        |state| state == "absent",
        &format!("userdel {name}, keeping the home directory as evidence"),
        || async {
            let (ok, _o, e) = command::execute("userdel", Some(name)).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("userdel {name} failed")))
            }
        },
    )
    .await
}

/// Apply password ageing to an account, and prove it.
pub async fn set_ageing(
    name: &str,
    max_days: u32,
    min_days: u32,
    warn_days: u32,
) -> Result<(), String> {
    remediation::apply(
        &format!("account {name}"),
        &format!("password ages out after {max_days} days"),
        || async { ageing(name).await },
        |state| state == format!("{max_days}/{min_days}/{warn_days}"),
        &format!("chage -M {max_days} -m {min_days} -W {warn_days} {name}"),
        || async {
            let (ok, _o, e) = command::execute(
                "chage",
                Some(&format!(
                    "-M {max_days} -m {min_days} -W {warn_days} {name}"
                )),
            )
            .await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| format!("chage failed for {name}")))
            }
        },
    )
    .await
}

/// An account's `max/min/warn` ageing values, read from `/etc/shadow`.
///
/// Read from the file rather than from `chage -l`, whose output is a localised
/// sentence - the exact problem that pushed the Windows port off `net user`.
async fn ageing(name: &str) -> Option<String> {
    let text = tokio::fs::read_to_string("/etc/shadow").await.ok()?;
    let line = text.lines().find(|l| l.starts_with(&format!("{name}:")))?;
    let f: Vec<&str> = line.split(':').collect();
    // name:hash:lastchange:min:max:warn:inactive:expire:reserved
    if f.len() < 6 {
        return None;
    }
    let get = |i: usize| if f[i].is_empty() { "-1" } else { f[i] };
    Some(format!("{}/{}/{}", get(4), get(3), get(5)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_states_classify_every_entry() {
        let text = "root:!:19000:0:99999:7:::\nalice:$y$j9T$x:19000:0:99999:7:::\n\nghost::19000:::::\nno colon here\ndaemon:*:19000:0:99999:7:::\n";
        let want = [
            ("root", "locked"),
            ("alice", "set"),
            ("ghost", "no password"),
            ("daemon", "locked"),
        ]
        .map(|(n, s)| (n.to_string(), s.to_string()));
        assert_eq!(shadow_states(text), want);
    }

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
alice:x:1000:1000:Alice Example,,,:/home/alice:/bin/bash
bob:x:1001:1001::/home/bob:/bin/bash
mallory:x:1002:1002::/home/mallory:/bin/bash
";

    #[test]
    fn passwd_records_are_parsed_into_accounts() {
        let accounts = parse_passwd(PASSWD);
        assert_eq!(accounts.len(), 7);
        let alice = accounts.iter().find(|a| a.name == "alice").unwrap();
        assert_eq!(alice.uid, 1000);
        assert_eq!(alice.home, "/home/alice");
        assert_eq!(alice.shell, "/bin/bash");
        assert_eq!(alice.comment, "Alice Example,,,");
    }

    #[test]
    fn the_operator_is_the_sudo_user_under_sudo() {
        assert_eq!(
            operator_name(Some("alice"), None, None),
            Some("alice".to_string())
        );
    }

    #[test]
    fn the_operator_is_the_pkexec_uid_resolved_through_passwd() {
        assert_eq!(
            operator_name(None, Some("1001"), Some(PASSWD)),
            Some("bob".to_string())
        );
    }

    #[test]
    fn sudo_user_takes_precedence_over_pkexec_uid() {
        assert_eq!(
            operator_name(Some("alice"), Some("1001"), Some(PASSWD)),
            Some("alice".to_string())
        );
    }

    #[test]
    fn there_is_no_operator_when_neither_is_set() {
        assert_eq!(operator_name(None, None, Some(PASSWD)), None);
    }

    #[test]
    fn an_unparseable_pkexec_uid_names_no_operator() {
        for bad in ["", "abc", "-1", "1001x", " 1001", "99999999999"] {
            assert_eq!(
                operator_name(None, Some(bad), Some(PASSWD)),
                None,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_pkexec_uid_with_no_passwd_record_or_no_passwd_names_no_operator() {
        assert_eq!(operator_name(None, Some("4242"), Some(PASSWD)), None);
        assert_eq!(operator_name(None, Some("1000"), None), None);
    }

    #[test]
    fn root_is_never_the_operator() {
        assert_eq!(operator_name(Some("root"), None, None), None);
        assert_eq!(operator_name(None, Some("0"), Some(PASSWD)), None);
        assert_eq!(
            operator_name(Some(""), Some("1000"), Some(PASSWD)),
            Some("alice".to_string())
        );
        assert_eq!(
            operator_name(Some("root"), Some("1000"), Some(PASSWD)),
            Some("alice".to_string())
        );
    }

    #[test]
    fn a_shared_uid_resolves_to_the_first_record_as_getpwuid_does() {
        let passwd =
            "kirk:x:1000:1000::/home/kirk:/bin/bash\nshadowkirk:x:1000:1000::/home/s:/bin/bash\n";
        assert_eq!(
            operator_name(None, Some("1000"), Some(passwd)),
            Some("kirk".to_string())
        );
    }

    /// The rule that decides who a README is talking about. Getting it wrong in
    /// the permissive direction means deleting `www-data`.
    #[test]
    fn only_real_people_are_human_accounts() {
        let accounts = parse_passwd(PASSWD);
        let humans: Vec<&str> = accounts
            .iter()
            .filter(|a| a.is_human())
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(humans, ["alice", "bob", "mallory"]);
    }

    /// `nobody` has uid 65534, well above the 1000 threshold. A uid rule on its
    /// own would classify it as a person and offer it for deletion.
    #[test]
    fn nobody_is_not_a_person_despite_its_uid() {
        let nobody = parse_passwd(PASSWD)
            .into_iter()
            .find(|a| a.name == "nobody")
            .unwrap();
        assert!(nobody.uid > FIRST_HUMAN_UID);
        assert!(!nobody.is_human());
    }

    /// A corrupt or truncated line is skipped rather than guessed at. Guessing
    /// which fields are missing could shift the shell into the home column and
    /// make a service account look like a person.
    #[test]
    fn a_short_record_is_skipped_rather_than_misread() {
        let accounts = parse_passwd("alice:x:1000:1000\nbob:x:1001:1001::/home/bob:/bin/bash\n");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "bob");
    }

    #[test]
    fn a_service_shell_means_the_account_cannot_log_in() {
        let accounts = parse_passwd(PASSWD);
        let www = accounts.iter().find(|a| a.name == "www-data").unwrap();
        assert!(!www.can_log_in());
        let alice = accounts.iter().find(|a| a.name == "alice").unwrap();
        assert!(alice.can_log_in());
    }

    /// Found by running the audit on Arch, which puts `nologin` in `/usr/bin`
    /// rather than `/usr/sbin`. Matching full paths reported every system
    /// account on that image as able to log in - fourteen false positives in
    /// one run, which is exactly how a reader learns to ignore a finding.
    #[test]
    fn nologin_is_recognised_wherever_the_distribution_puts_it() {
        for shell in [
            "/usr/sbin/nologin",
            "/sbin/nologin",
            "/usr/bin/nologin",
            "/bin/false",
            "/usr/bin/false",
            "",
        ] {
            assert!(is_nologin_shell(shell), "{shell:?} should refuse a login");
        }
        for shell in ["/bin/bash", "/usr/bin/zsh", "/bin/sh", "/usr/bin/fish"] {
            assert!(!is_nologin_shell(shell), "{shell:?} is a real shell");
        }
    }

    /// Mint 21 Training 2 hides `liv` at uid 999 with a login shell and a home
    /// under /home. Real package accounts must never be selected.
    #[test]
    fn a_login_account_below_uid_1000_with_a_home_is_a_hidden_human() {
        let text = format!(
            "{PASSWD}syslog:x:104:110::/home/syslog:/usr/sbin/nologin\n\
             liv:x:999:999::/home/liv:/bin/bash\n\
             postgres:x:120:125:PostgreSQL:/var/lib/postgresql:/bin/bash\n"
        );
        let accounts = parse_passwd(&text);
        let hidden: Vec<&str> = accounts
            .iter()
            .filter(|a| a.is_hidden_human())
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(hidden, ["liv"]);
        for never in ["root", "daemon", "www-data", "nobody", "syslog", "postgres"] {
            let a = accounts.iter().find(|a| a.name == never).unwrap();
            assert!(!a.is_hidden_human(), "{never} must not be selected");
        }
        let liv = accounts.iter().find(|a| a.name == "liv").unwrap();
        assert!(liv.is_person());
        assert!(!liv.is_human(), "is_human is unchanged for other tasks");
    }

    #[test]
    fn names_are_validated_before_they_reach_a_command() {
        for good in ["spider", "may", "a_b-c.d", "user1"] {
            assert!(is_valid_name(good), "{good}");
        }
        for bad in ["", "-rf", "a b", "x;y", "$(id)", "12345", "a/b", "it's"] {
            assert!(!is_valid_name(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn an_invalid_name_never_reaches_usermod() {
        let err = lock_password("bad name", "t").await.unwrap_err();
        assert!(err.contains("not a valid account name"), "{err}");
    }

    #[test]
    fn inactive_is_read_the_way_useradd_reads_it() {
        assert_eq!(inactive_value("INACTIVE=35\n"), "35");
        assert_eq!(inactive_value("# INACTIVE=-1\n"), "absent");
        assert_eq!(inactive_value("INACTIVE = 35\n"), "absent");
        assert_eq!(inactive_value(" INACTIVE=35\n"), "absent");
        assert_eq!(
            inactive_value("INACTIVE=-1\nINACTIVE=35\n"),
            "-1, 35 (2 definitions)"
        );
        assert_eq!(
            inactive_value(
                "# Default values for useradd(8)\n# INACTIVE=-1\nSHELL=/bin/sh\n# SKEL=/etc/skel\n"
            ),
            "absent"
        );
    }

    #[tokio::test]
    async fn a_shell_change_refuses_a_bad_name_or_a_missing_shell() {
        let err = set_shell("bad name", NOLOGIN, "t").await.unwrap_err();
        assert!(err.contains("not a valid account name"), "{err}");
        let err = set_shell("alice", "/nonexistent/shell", "t")
            .await
            .unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
    }

    #[tokio::test]
    async fn an_invalid_group_name_is_refused_before_any_command_runs() {
        let err = create_group("bad name; rm", "test").await.unwrap_err();
        assert!(err.contains("not a valid group name"), "{err}");
    }

    #[test]
    fn group_records_are_parsed_with_their_members() {
        let groups = parse_group("sudo:x:27:alice,bob\nempty:x:100:\n");
        assert_eq!(groups[0].0, "sudo");
        assert_eq!(groups[0].1, 27);
        assert_eq!(groups[0].2, ["alice", "bob"]);
        // An empty member list is empty, not a list containing "".
        assert!(groups[1].2.is_empty());
    }

    /// Every state the shadow hash field can hold, and what each means. The
    /// empty case is the one that matters: it is a passwordless account, not a
    /// locked one, and reporting it as locked would hide the worst finding on
    /// the image.
    #[test]
    fn a_shadow_hash_is_classified_by_its_prefix() {
        assert_eq!(classify_hash(""), "no password");
        assert_eq!(classify_hash("!"), "locked");
        assert_eq!(classify_hash("!!"), "locked");
        assert_eq!(classify_hash("*"), "locked");
        assert_eq!(classify_hash("!$6$salt$hash"), "locked");
        assert_eq!(classify_hash("$6$salt$hash"), "set");
        assert_eq!(classify_hash("$y$j9T$salt$hash"), "set");
    }

    #[tokio::test]
    async fn a_system_account_is_refused_before_any_command_runs() {
        // No process is spawned: the guard returns first. This is the check
        // that stands between a malformed README and an unbootable image.
        let err = delete("root", "not in the README").await.unwrap_err();
        assert!(err.contains("system account"), "{err}");
    }
}

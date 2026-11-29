//! Password and lockout policy writes for the tasks: the Windows API where
//! available, otherwise `net accounts`.
//!
//! Deciding here rather than at every call site keeps the tasks readable and the
//! fallback in one place, mirroring `PolicyOps` in the C# port. `net accounts`
//! reports failure only through an exit code, so "the value is out of range"
//! and "you are not an administrator" looked alike; netapi32 returns a status.
//!
//! Every write is followed by a read of the policy, recorded in the run log as
//! the evidence for it. That matters more here than elsewhere: Windows
//! normalises several of these values silently - a lockout observation window
//! wider than the duration is narrowed to match - so a write that succeeds and a
//! policy that ends up as asked are genuinely different things.
//!
//! Values with no API (`[System Access]` in secedit: complexity, reversible
//! encryption, anonymous SID translation) are written by importing a one-key
//! secedit template and proved by a fresh `secedit /export`.
//!
//! User rights (User Rights Assignment) are read and written through LSA
//! (`native::user_rights`), not secedit `[Privilege Rights]`, which names
//! holders by localised account name. The proof is a fresh enumeration of the
//! holders.

use pinnacle_core::command;
use pinnacle_core::models::PasswordPolicyInfo;
use pinnacle_core::private_temp::{self, PrivateDir};
use pinnacle_core::remediation;
use pinnacle_core::{bounded_read, ui};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

/// Set the minimum password length, in characters.
pub async fn set_min_password_length(characters: i32) -> Result<(), String> {
    apply(
        "Minimum password length",
        &format!("{characters} characters"),
        |p| p.min_password_length,
        characters,
        || set_min_password_length_core(characters),
    )
    .await
}

/// Set the maximum password age, in days. Zero means "never expires".
pub async fn set_max_password_age_days(days: i32) -> Result<(), String> {
    apply(
        "Maximum password age",
        &format!("{days} days"),
        |p| p.max_password_age,
        days,
        || set_max_password_age_days_core(days),
    )
    .await
}

/// Set the minimum password age, in days.
pub async fn set_min_password_age_days(days: i32) -> Result<(), String> {
    apply(
        "Minimum password age",
        &format!("{days} days"),
        |p| p.min_password_age,
        days,
        || set_min_password_age_days_core(days),
    )
    .await
}

/// Set how many previous passwords are remembered.
pub async fn set_password_history_length(count: i32) -> Result<(), String> {
    apply(
        "Password history",
        &format!("{count} remembered"),
        |p| p.password_history_count,
        count,
        || set_password_history_length_core(count),
    )
    .await
}

/// Set how many bad passwords lock an account out. Zero disables lockout.
pub async fn set_lockout_threshold(attempts: i32) -> Result<(), String> {
    apply(
        "Account lockout threshold",
        &format!("{attempts} bad attempts"),
        |p| p.lockout_threshold,
        attempts,
        || set_lockout_threshold_core(attempts),
    )
    .await
}

/// Set how long an account stays locked out, in minutes.
pub async fn set_lockout_duration_minutes(minutes: i32) -> Result<(), String> {
    apply(
        "Account lockout duration",
        &format!("{minutes} minutes"),
        |p| p.lockout_duration,
        minutes,
        || set_lockout_duration_minutes_core(minutes),
    )
    .await
}

/// Set how long bad attempts are counted for, in minutes.
pub async fn set_lockout_observation_minutes(minutes: i32) -> Result<(), String> {
    apply(
        "Lockout observation window",
        &format!("{minutes} minutes"),
        |p| p.lockout_observation_window,
        minutes,
        || set_lockout_observation_minutes_core(minutes),
    )
    .await
}

/// Apply one policy value and prove it, reading the whole policy back and
/// picking the one field out of it.
async fn apply<Field, Apply, ApplyFut>(
    target: &str,
    intent: &str,
    field: Field,
    wanted: i32,
    apply_write: Apply,
) -> Result<(), String>
where
    Field: Fn(&PasswordPolicyInfo) -> i32,
    Apply: FnOnce() -> ApplyFut,
    ApplyFut: std::future::Future<Output = Result<(), String>>,
{
    remediation::apply(
        &format!("Password policy: {target}"),
        intent,
        || async { read_policy().await.map(|p| field(&p).to_string()) },
        |state| state == wanted.to_string(),
        &format!("set it to {wanted}"),
        apply_write,
    )
    .await
}

/// The current policy, or `None` when it could not be read.
///
/// The fallback re-parses `net accounts` through the model's own parser, so
/// evidence on a machine without the API path is read exactly the way the task
/// reads it, rather than by a second parser that could disagree.
/// `PasswordPolicyTask` reads through it too, so the task and the evidence
/// cannot disagree.
pub async fn read_policy() -> Option<PasswordPolicyInfo> {
    #[cfg(windows)]
    if let Some(values) = crate::native::accounts::password_policy() {
        return Some(PasswordPolicyInfo {
            min_password_length: values.min_password_length as i32,
            max_password_age: values.max_password_age_days as i32,
            min_password_age: values.min_password_age_days as i32,
            password_history_count: values.password_history_length as i32,
            lockout_threshold: values.lockout_threshold as i32,
            lockout_duration: values.lockout_duration_minutes as i32,
            lockout_observation_window: values.lockout_observation_minutes as i32,
            ..Default::default()
        });
    }

    let (success, output, _e) = command::execute("net", Some("accounts")).await;
    if !success {
        return None;
    }
    Some(PasswordPolicyInfo::parse_net_accounts(&output))
}

/// One secedit `[System Access]` value the tool sets. `label` is the gpedit
/// wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemAccessSetting {
    pub key: &'static str,
    pub value: u32,
    pub label: &'static str,
}

/// What a read returns for a `[System Access]` key the export does not list.
/// Absent is a readable, non-compliant state; `None` means only "could not read".
pub const NOT_SET: &str = "(not set)";

/// A SECURITYPOLICY export is tens of KB as UTF-16. Over this it is refused, not truncated.
const SECEDIT_EXPORT_CAP: u64 = 1024 * 1024;

/// Decode a secedit file. secedit exports UTF-16LE with a BOM, and
/// `read_to_string` rejected it, so complexity always read as off. Accepts
/// UTF-16LE/BE and UTF-8, each with or without a BOM. Core has the same decoder
/// but it is private and core is another lane.
pub fn decode_inf(bytes: &[u8]) -> String {
    fn utf16(bytes: &[u8], le: bool) -> String {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                if le {
                    u16::from_le_bytes(c)
                } else {
                    u16::from_be_bytes(c)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    }
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The value of `key` inside `[System Access]`, or `None` when it is absent.
/// A same-named line in another section is ignored.
pub fn system_access_value(inf: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    for line in inf.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].eq_ignore_ascii_case("System Access");
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn system_access_template(key: &str, value: u32) -> String {
    [
        "[Unicode]",
        "Unicode=yes",
        "[System Access]",
        &format!("{key} = {value}"),
        "[Version]",
        "signature=\"$CHICAGO$\"",
        "Revision=1",
    ]
    .iter()
    .map(|l| format!("{l}\r\n"))
    .collect()
}

/// BOM plus UTF-16LE: secedit's own files are UTF-16 and the template declares
/// `Unicode=yes`.
fn encode_utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    out.extend(text.encode_utf16().flat_map(|u| u.to_le_bytes()));
    out
}

/// Read and delete a secedit export. The file is removed on every path,
/// a refusal included, so nothing of the policy is left in the temp directory.
fn read_export(path: &Path) -> Option<String> {
    let read = bounded_read::read(path, SECEDIT_EXPORT_CAP);
    let _ = std::fs::remove_file(path);
    match read {
        Ok(bytes) => Some(decode_inf(&bytes)),
        Err(refusal) => {
            ui::markup_line(&format!(
                "[yellow]⚠ The security policy export at {} was not read: {}[/]",
                ui::escape(&path.display().to_string()),
                ui::escape(&refusal.to_string())
            ));
            None
        }
    }
}

/// Export the security policy and return it decoded, or `None` when it could
/// not be read.
pub async fn export_security_policy() -> Option<String> {
    // `secedit` is spawned directly rather than through a shell, so a literal
    // "%TEMP%" is never expanded and the export lands in a file named
    // "%TEMP%\..." relative to the working directory, while the `cmd /c type`
    // that read it back did expand the variable and looked somewhere else.
    // Complexity therefore always read as disabled. Resolve the path here.
    // The file goes in this run's private temp directory; a fixed name in a
    // shared `%TEMP%` could be pre-planted.
    let path = match private_temp::process_dir().and_then(|d| d.fresh_file("secedit_export", "inf"))
    {
        Ok(p) => p,
        Err(e) => {
            ui::markup_line(&format!(
                "[yellow]⚠ Could not prepare a private file for the security policy export: {}[/]",
                ui::escape(&e.to_string())
            ));
            return None;
        }
    };
    let p = path.to_string_lossy().into_owned();
    let (ok, _o, _e) = command::execute(
        "secedit",
        Some(&format!(
            "/export /cfg \"{p}\" /areas SECURITYPOLICY /quiet"
        )),
    )
    .await;
    if !ok {
        // secedit may have left a partial file.
        let _ = std::fs::remove_file(&path);
        return None;
    }
    read_export(&path)
}

/// A `[System Access]` key as it stands now: its value, [`NOT_SET`], or `None`
/// when the export failed.
pub async fn read_system_access(key: &str) -> Option<String> {
    export_security_policy()
        .await
        .map(|inf| system_access_value(&inf, key).unwrap_or_else(|| NOT_SET.to_string()))
}

/// The template, database and journal for one `secedit /configure`, in `dir`.
/// secedit writes the `.jfm` next to the `.sdb` with the same stem. None of
/// the three exists yet.
fn apply_files(dir: &PrivateDir) -> io::Result<[PathBuf; 3]> {
    let inf = dir.fresh_file("secedit_apply", "inf")?;
    let sdb = inf.with_extension("sdb");
    let jfm = inf.with_extension("jfm");
    // `fresh_file` only proves the .inf name is free. A stale database would
    // merge an old template, so refuse rather than reuse one.
    for p in [&sdb, &jfm] {
        match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("{} already exists", p.display()),
                ));
            }
            Err(e) => return Err(e),
        }
    }
    Ok([inf, sdb, jfm])
}

async fn configure_system_access(key: &str, value: u32) -> Result<(), String> {
    use std::io::Write;
    // The files live in this run's private temp directory: `%TEMP%` is
    // `C:\Windows\Temp` under SYSTEM, where other accounts can create files.
    let [inf, db, jfm] = private_temp::process_dir()
        .and_then(apply_files)
        .map_err(|e| format!("could not prepare secedit files for {key}: {e}"))?;
    let cleanup = || {
        for f in [&inf, &db, &jfm] {
            let _ = std::fs::remove_file(f);
        }
    };
    // `create_new` fails if the file appeared since, rather than using it.
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&inf)
        .and_then(|mut f| f.write_all(&encode_utf16le(&system_access_template(key, value))));
    if let Err(e) = written {
        cleanup();
        return Err(e.to_string());
    }
    let (ok, _o, error) = command::execute(
        "secedit",
        Some(&format!(
            "/configure /db \"{}\" /cfg \"{}\" /areas SECURITYPOLICY /overwrite /quiet",
            db.to_string_lossy(),
            inf.to_string_lossy()
        )),
    )
    .await;
    cleanup();
    if ok {
        Ok(())
    } else {
        Err(error
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| format!("secedit /configure failed for {key}")))
    }
}

/// Set one `[System Access]` value by importing a one-key template (so nothing
/// else in the policy is re-applied) and prove it with a fresh export.
pub async fn set_system_access(setting: SystemAccessSetting) -> Result<(), String> {
    let SystemAccessSetting { key, value, label } = setting;
    remediation::apply(
        &format!("Security policy: {label} ({key})"),
        &format!("[System Access] {key} = {value}"),
        || read_system_access(key),
        |state| state == value.to_string(),
        &format!("import a one-key secedit template setting {key} = {value}"),
        || configure_system_access(key, value),
    )
    .await
}

// --- User rights ---

/// What kind of account holds a right, from LookupAccountSidW's SID_NAME_USE.
/// WG04b strips CAT I rights assigned directly to a user account but keeps
/// rights held through a group, so the two must never be confused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderKind {
    /// SidTypeUser (1): an individual account, local or domain.
    User,
    /// SidTypeAlias (4): a local group, e.g. BUILTIN\Administrators.
    LocalGroup,
    /// SidTypeGroup (2): a domain group. Its members are not readable locally.
    DomainGroup,
    /// SidTypeWellKnownGroup (5): Everyone, SYSTEM, LOCAL SERVICE, NT SERVICE\x ...
    WellKnown,
    /// The SID maps to no account (ERROR_NONE_MAPPED) or SidTypeDeletedAccount (6).
    Unresolved,
    /// The lookup failed for another reason. Never treat this as Unresolved.
    LookupFailed,
    /// Any other SID_NAME_USE (domain, computer, label, invalid, unknown ...).
    Other(i32),
}

impl HolderKind {
    pub fn from_sid_name_use(u: i32) -> HolderKind {
        match u {
            1 => HolderKind::User,
            4 => HolderKind::LocalGroup,
            2 => HolderKind::DomainGroup,
            5 => HolderKind::WellKnown,
            6 => HolderKind::Unresolved,
            n => HolderKind::Other(n),
        }
    }

    pub fn is_group(self) -> bool {
        matches!(self, HolderKind::LocalGroup | HolderKind::DomainGroup)
    }

    pub fn is_user_account(self) -> bool {
        self == HolderKind::User
    }

    /// For ledger text.
    pub fn describe(self) -> String {
        match self {
            HolderKind::User => "user account".to_string(),
            HolderKind::LocalGroup => "local group".to_string(),
            HolderKind::DomainGroup => "domain group".to_string(),
            HolderKind::WellKnown => "well-known group".to_string(),
            HolderKind::Unresolved => "unresolved SID".to_string(),
            HolderKind::LookupFailed => "SID lookup failed".to_string(),
            HolderKind::Other(n) => format!("SID type {n}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// As ConvertSidToStringSidW printed it (upper case `S-1-...`).
    pub sid: String,
    /// `DOMAIN\name`, or `name` when the domain is empty. `None` when the lookup found no account or failed.
    pub account: Option<String>,
    pub kind: HolderKind,
}

impl Holder {
    /// The account's name after the last `\`, the form README names are matched in.
    pub fn name_part(&self) -> Option<&str> {
        self.account.as_deref().map(name_part)
    }
}

/// The text after the last `\` (the whole string when there is none).
pub fn name_part(account: &str) -> &str {
    account.rsplit('\\').next().unwrap_or(account)
}

/// How a right nobody holds reads. A readable state, not a failure.
pub const NO_HOLDERS: &str = "(none)";

/// Canonical state text: sorted by upper-cased SID, `SID=account` or a bare
/// `SID`, joined by "; ". `;` and `=` in a name become `_`: Windows forbids
/// both in account names, but this string came from the machine and the SIDs
/// are parsed back out of it.
pub fn format_holders(holders: &[Holder]) -> String {
    if holders.is_empty() {
        return NO_HOLDERS.to_string();
    }
    let mut entries: Vec<(String, String)> = holders
        .iter()
        .map(|h| {
            let sid = h.sid.to_ascii_uppercase();
            let text = match &h.account {
                Some(a) => format!("{sid}={}", a.replace([';', '='], "_")),
                None => sid.clone(),
            };
            (sid, text)
        })
        .collect();
    entries.sort();
    entries
        .into_iter()
        .map(|(_, t)| t)
        .collect::<Vec<_>>()
        .join("; ")
}

/// The SIDs in a `format_holders` string. `NO_HOLDERS` gives an empty Vec.
pub fn sids_in_state(state: &str) -> Vec<String> {
    if state == NO_HOLDERS {
        return Vec::new();
    }
    state
        .split(';')
        .map(|e| e.split('=').next().unwrap_or("").trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// One right's planned change. `remove` and `add` are SID strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightChange {
    pub right: &'static str,
    pub label: &'static str,
    pub remove: Vec<String>,
    pub add: Vec<String>,
}

impl RightChange {
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.add.is_empty()
    }

    /// No SID in `remove` is present and every SID in `add` is (ASCII
    /// case-insensitive). This means the planned change holds, not that the
    /// right is STIG-clean: holders WG04b keeps may remain.
    pub fn satisfied_by(&self, sids: &[String]) -> bool {
        let has = |s: &String| sids.iter().any(|x| x.eq_ignore_ascii_case(s));
        !self.remove.iter().any(has) && self.add.iter().all(has)
    }

    /// The ledger target.
    pub fn target(&self) -> String {
        format!("User right: {} ({})", self.label, self.right)
    }

    /// "remove A, B; add C", "remove A", "add C", or "nothing" when empty.
    pub fn action(&self) -> String {
        let mut parts = Vec::new();
        if !self.remove.is_empty() {
            parts.push(format!("remove {}", self.remove.join(", ")));
        }
        if !self.add.is_empty() {
            parts.push(format!("add {}", self.add.join(", ")));
        }
        if parts.is_empty() {
            "nothing".to_string()
        } else {
            parts.join("; ")
        }
    }
}

/// Everyone who holds `right`, with each holder's account and kind. `None`
/// means the SID list could not be read. A failed name lookup keeps the SID
/// as `LookupFailed`, because the list itself was read.
pub async fn read_user_right(right: &str) -> Option<Vec<Holder>> {
    #[cfg(windows)]
    {
        let sids = crate::native::user_rights::holders(right)?;
        let mut out = Vec::with_capacity(sids.len());
        for sid in sids {
            let (account, kind) = match crate::native::user_rights::lookup(&sid) {
                Ok(Some((acct, u))) => (Some(acct), HolderKind::from_sid_name_use(u)),
                Ok(None) => (None, HolderKind::Unresolved),
                Err(_) => (None, HolderKind::LookupFailed),
            };
            out.push(Holder { sid, account, kind });
        }
        Some(out)
    }

    #[cfg(not(windows))]
    {
        let _ = right;
        None
    }
}

/// The account a SID names and its kind, or `None` when it cannot be resolved.
pub async fn account_of(sid: &str) -> Option<(String, HolderKind)> {
    #[cfg(windows)]
    {
        let (account, u) = crate::native::user_rights::lookup(sid).ok().flatten()?;
        Some((account, HolderKind::from_sid_name_use(u)))
    }

    #[cfg(not(windows))]
    {
        let _ = sid;
        None
    }
}

/// The SID of the account this process runs as.
pub async fn running_account_sid() -> Option<String> {
    #[cfg(windows)]
    {
        crate::native::user_rights::running_account_sid()
    }

    #[cfg(not(windows))]
    {
        None
    }
}

/// Members of the local group `sid` names. `None` means unreadable (not a
/// local group, or the lookup failed) and the caller must keep the holder.
/// Only local groups are enumerated: a domain group's name part would look up
/// the *local* group of the same name. Don't use `tasks::local_group_members`
/// here, because it returns an empty Vec on failure.
pub async fn group_members_of(sid: &str) -> Option<Vec<String>> {
    let (account, kind) = account_of(sid).await?;
    #[cfg(windows)]
    {
        let computer = std::env::var("COMPUTERNAME").ok();
        if !is_machine_local_group(sid, &account, kind, computer.as_deref()) {
            return None;
        }
        crate::native::accounts::group_members(name_part(&account))
    }

    #[cfg(not(windows))]
    {
        let _ = (account, kind);
        None
    }
}

/// Whether `sid` names a group that lives on this machine, so a lookup of its
/// members by name part reads the right group. A domain-local group
/// (`CONTOSO\X`) is also SidTypeAlias, and its name part could match a
/// different local group `X`. Accept BUILTIN aliases and an account domain
/// equal to this computer's NetBIOS name; anything else is unreadable.
pub fn is_machine_local_group(
    sid: &str,
    account: &str,
    kind: HolderKind,
    computer: Option<&str>,
) -> bool {
    if kind != HolderKind::LocalGroup {
        return false;
    }
    if sid.to_ascii_uppercase().starts_with("S-1-5-32-") {
        return true;
    }
    match (account.rsplit_once('\\'), computer) {
        (Some((domain, _)), Some(pc)) => !pc.is_empty() && domain.eq_ignore_ascii_case(pc),
        _ => false,
    }
}

async fn read_user_right_state(right: &'static str) -> Option<String> {
    read_user_right(right).await.map(|h| format_holders(&h))
}

async fn write_user_right(change: &RightChange) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut errors = Vec::new();
        for sid in &change.remove {
            if let Err(e) = crate::native::user_rights::remove(change.right, sid) {
                errors.push(format!("remove {sid}: {e}"));
            }
        }
        for sid in &change.add {
            if let Err(e) = crate::native::user_rights::add(change.right, sid) {
                errors.push(format!("add {sid}: {e}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    #[cfg(not(windows))]
    {
        let _ = change;
        Err("user rights can only be changed on Windows".to_string())
    }
}

/// Apply one right's change and prove it with a fresh enumeration of the
/// holders. `remediation::apply` never writes in a dry run, and an empty
/// change reads as AlreadyCompliant when the right can be read.
pub async fn set_user_right(change: &RightChange, intent: &str) -> Result<(), String> {
    remediation::apply(
        &change.target(),
        intent,
        || read_user_right_state(change.right),
        |state| change.satisfied_by(&sids_in_state(state)),
        &change.action(),
        || write_user_right(change),
    )
    .await
}

async fn set_min_password_length_core(characters: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_min_password_length(clamp(characters))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("minpwlen:{characters}")).await
    }
}

async fn set_max_password_age_days_core(days: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_max_password_age_days(clamp(days))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("maxpwage:{days}")).await
    }
}

async fn set_min_password_age_days_core(days: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_min_password_age_days(clamp(days))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("minpwage:{days}")).await
    }
}

async fn set_password_history_length_core(count: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_password_history_length(clamp(count))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("uniquepw:{count}")).await
    }
}

async fn set_lockout_threshold_core(attempts: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_lockout_threshold(clamp(attempts))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("lockoutthreshold:{attempts}")).await
    }
}

async fn set_lockout_duration_minutes_core(minutes: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_lockout_duration_minutes(clamp(minutes))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("lockoutduration:{minutes}")).await
    }
}

async fn set_lockout_observation_minutes_core(minutes: i32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::native::accounts::set_lockout_observation_minutes(clamp(minutes))
    }

    #[cfg(not(windows))]
    {
        net_accounts(&format!("lockoutwindow:{minutes}")).await
    }
}

#[cfg(not(windows))]
async fn net_accounts(argument: &str) -> Result<(), String> {
    let (success, _o, error) =
        command::execute("net", Some(&format!("accounts /{argument}"))).await;
    if success {
        Ok(())
    } else {
        Err(error.unwrap_or_else(|| format!("net accounts /{argument} failed")))
    }
}

/// The policy standards are `i32` so a task can compare them against a parsed
/// value; the API takes unsigned counts, and a negative one is meaningless.
#[cfg(windows)]
fn clamp(value: i32) -> u32 {
    value.max(0) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(sid: &str, account: Option<&str>, kind: HolderKind) -> Holder {
        Holder {
            sid: sid.to_string(),
            account: account.map(str::to_string),
            kind,
        }
    }

    #[test]
    fn only_groups_that_belong_to_this_machine_have_members_read_by_name() {
        let k = HolderKind::LocalGroup;
        let pc = Some("PC1");
        assert!(is_machine_local_group(
            "S-1-5-32-551",
            "BUILTIN\\Backup Operators",
            k,
            pc
        ));
        assert!(is_machine_local_group(
            "S-1-5-21-1-2-3-1000",
            "PC1\\Helpers",
            k,
            pc
        ));
        assert!(is_machine_local_group(
            "S-1-5-21-1-2-3-1000",
            "pc1\\Helpers",
            k,
            pc
        ));
        assert!(!is_machine_local_group(
            "S-1-5-21-9-9-9-1000",
            "CONTOSO\\Helpers",
            k,
            pc
        ));
        assert!(!is_machine_local_group(
            "S-1-5-21-1-2-3-1000",
            "PC1\\Helpers",
            k,
            None
        ));
        assert!(!is_machine_local_group(
            "S-1-5-21-9-9-9-1000",
            "PC1\\Helpers",
            HolderKind::DomainGroup,
            pc
        ));
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn change(remove: &[&str], add: &[&str]) -> RightChange {
        RightChange {
            right: "SeDebugPrivilege",
            label: "Debug programs",
            remove: strs(remove),
            add: strs(add),
        }
    }

    #[test]
    fn holder_state_round_trips_to_the_same_sids() {
        let hs = [
            h(
                "S-1-5-32-544",
                Some("BUILTIN\\Administrators"),
                HolderKind::LocalGroup,
            ),
            h("S-1-5-21-1-2-3-1001", None, HolderKind::Unresolved),
            h("S-1-1-0", Some("Everyone"), HolderKind::WellKnown),
        ];
        assert_eq!(
            sids_in_state(&format_holders(&hs)),
            ["S-1-1-0", "S-1-5-21-1-2-3-1001", "S-1-5-32-544"]
        );
    }

    #[test]
    fn the_state_is_sorted_so_the_same_holders_always_read_the_same() {
        let a = h("S-1-1-0", Some("Everyone"), HolderKind::WellKnown);
        let b = h(
            "S-1-5-32-544",
            Some("BUILTIN\\Administrators"),
            HolderKind::LocalGroup,
        );
        assert_eq!(
            format_holders(&[a.clone(), b.clone()]),
            format_holders(&[b, a])
        );
    }

    #[test]
    fn an_empty_right_reads_as_none_and_parses_to_no_sids() {
        assert_eq!(format_holders(&[]), NO_HOLDERS);
        assert!(sids_in_state(NO_HOLDERS).is_empty());
    }

    #[test]
    fn unresolved_holders_render_as_a_bare_sid() {
        let s = format_holders(&[
            h("S-1-5-21-1-2-3-1001", None, HolderKind::Unresolved),
            h("S-1-5-21-1-2-3-1002", None, HolderKind::LookupFailed),
        ]);
        assert!(!s.contains('='), "{s}");
    }

    #[test]
    fn separators_in_an_account_name_cannot_split_the_state() {
        let s = format_holders(&[h(
            "S-1-5-21-1-2-3-1001",
            Some("EVIL;S-1-5-32-544=x"),
            HolderKind::User,
        )]);
        assert!(s.contains("EVIL_S-1-5-32-544_x"), "{s}");
        assert_eq!(sids_in_state(&s), ["S-1-5-21-1-2-3-1001"]);
    }

    #[test]
    fn a_change_is_satisfied_only_when_every_removal_and_addition_holds() {
        let c = change(&["S-1-1-0"], &["S-1-5-32-546"]);
        assert!(c.satisfied_by(&strs(&["S-1-5-32-546"])));
        assert!(!c.satisfied_by(&strs(&["S-1-1-0", "S-1-5-32-546"])));
        assert!(!c.satisfied_by(&strs(&[])));
        assert!(!c.satisfied_by(&strs(&["S-1-1-0"])));
    }

    #[test]
    fn an_empty_change_is_satisfied_by_any_state() {
        let c = change(&[], &[]);
        assert!(c.is_empty());
        assert!(c.satisfied_by(&[]));
        assert!(c.satisfied_by(&strs(&["S-1-1-0"])));
    }

    #[test]
    fn sid_comparison_ignores_case() {
        let r = change(&["S-1-5-21-1-2-3-1001"], &[]);
        assert!(!r.satisfied_by(&strs(&["s-1-5-21-1-2-3-1001"])));
        let a = change(&[], &["S-1-5-32-546"]);
        assert!(a.satisfied_by(&strs(&["s-1-5-32-546"])));
    }

    #[test]
    fn the_action_names_every_removal_and_addition() {
        assert_eq!(
            change(&["S-1-1-0", "S-1-5-32-551"], &["S-1-5-32-546"]).action(),
            "remove S-1-1-0, S-1-5-32-551; add S-1-5-32-546"
        );
        assert_eq!(change(&["S-1-1-0"], &[]).action(), "remove S-1-1-0");
        assert_eq!(change(&[], &["S-1-5-32-546"]).action(), "add S-1-5-32-546");
        assert_eq!(change(&[], &[]).action(), "nothing");
    }

    #[test]
    fn the_target_names_the_label_and_the_constant() {
        assert_eq!(
            change(&[], &[]).target(),
            "User right: Debug programs (SeDebugPrivilege)"
        );
    }

    #[test]
    fn sid_name_use_keeps_user_accounts_apart_from_groups() {
        assert_eq!(HolderKind::from_sid_name_use(1), HolderKind::User);
        assert_eq!(HolderKind::from_sid_name_use(4), HolderKind::LocalGroup);
        assert_eq!(HolderKind::from_sid_name_use(2), HolderKind::DomainGroup);
        assert_eq!(HolderKind::from_sid_name_use(5), HolderKind::WellKnown);
        assert_eq!(HolderKind::from_sid_name_use(6), HolderKind::Unresolved);
        for n in [3, 7, 8, 9, 10, 11] {
            assert_eq!(HolderKind::from_sid_name_use(n), HolderKind::Other(n));
        }
    }

    #[test]
    fn only_user_accounts_are_direct_user_assignments_and_only_groups_are_groups() {
        let kinds = [
            HolderKind::User,
            HolderKind::LocalGroup,
            HolderKind::DomainGroup,
            HolderKind::WellKnown,
            HolderKind::Unresolved,
            HolderKind::LookupFailed,
            HolderKind::Other(9),
        ];
        for k in kinds {
            assert_eq!(k.is_user_account(), k == HolderKind::User, "{k:?}");
            assert_eq!(
                k.is_group(),
                matches!(k, HolderKind::LocalGroup | HolderKind::DomainGroup),
                "{k:?}"
            );
        }
    }

    #[test]
    fn every_kind_describes_its_sid_type() {
        let kinds = [
            HolderKind::User,
            HolderKind::LocalGroup,
            HolderKind::DomainGroup,
            HolderKind::WellKnown,
            HolderKind::Unresolved,
            HolderKind::LookupFailed,
            HolderKind::Other(9),
        ];
        let texts: std::collections::HashSet<String> = kinds.iter().map(|k| k.describe()).collect();
        assert_eq!(texts.len(), kinds.len());
        assert!(texts.iter().all(|t| !t.is_empty()));
        assert!(HolderKind::Other(9).describe().contains('9'));
    }

    #[test]
    fn the_name_part_is_after_the_last_backslash() {
        assert_eq!(name_part("BUILTIN\\Administrators"), "Administrators");
        assert_eq!(name_part("NT SERVICE\\W3SVC"), "W3SVC");
        assert_eq!(name_part("Everyone"), "Everyone");
        assert_eq!(name_part("A\\B\\c"), "c");
        assert_eq!(h("S-1-1-0", None, HolderKind::Unresolved).name_part(), None);
    }

    const EXPORT: &str = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordAge = 1\r\nPasswordComplexity = 1\r\nClearTextPassword = 1\r\n[Registry Values]\r\nMACHINE\\X\\PasswordComplexity=4,0\r\n";

    #[test]
    fn system_access_value_reads_only_the_system_access_section() {
        let inf =
            "[Registry Values]\nPasswordComplexity=9\n[System Access]\nPasswordComplexity = 1\n";
        assert_eq!(
            system_access_value(inf, "PasswordComplexity").as_deref(),
            Some("1")
        );
        let only_other = "[Registry Values]\nPasswordComplexity=9\n";
        assert_eq!(system_access_value(only_other, "PasswordComplexity"), None);
    }

    #[test]
    fn system_access_value_tolerates_case_spacing_and_crlf() {
        let a = "[System Access]\r\ncleartextpassword=1\r\n";
        let b = "[system access]\r\nClearTextPassword = 1\r\n";
        assert_eq!(
            system_access_value(a, "ClearTextPassword").as_deref(),
            Some("1")
        );
        assert_eq!(
            system_access_value(b, "ClearTextPassword").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn an_absent_system_access_key_is_none() {
        assert_eq!(system_access_value(EXPORT, "LSAAnonymousNameLookup"), None);
    }

    #[test]
    fn a_utf16le_export_with_bom_decodes() {
        let bytes = encode_utf16le(EXPORT);
        assert_eq!(bytes[..2], [0xFF, 0xFE]);
        assert_eq!(
            system_access_value(&decode_inf(&bytes), "ClearTextPassword").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn a_utf8_export_with_bom_decodes() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(EXPORT.as_bytes());
        let text = decode_inf(&bytes);
        assert!(text.starts_with("[Unicode]"));
        assert_eq!(
            system_access_value(&text, "PasswordComplexity").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn a_utf16be_export_decodes() {
        let mut bytes = vec![0xFE, 0xFF];
        bytes.extend(EXPORT.encode_utf16().flat_map(|u| u.to_be_bytes()));
        assert_eq!(
            system_access_value(&decode_inf(&bytes), "ClearTextPassword").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn a_utf8_export_without_bom_decodes() {
        assert_eq!(
            system_access_value(&decode_inf(EXPORT.as_bytes()), "ClearTextPassword").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn the_template_sets_only_the_named_key() {
        let t = system_access_template("ClearTextPassword", 0);
        for needle in [
            "[Unicode]",
            "Unicode=yes",
            "signature=\"$CHICAGO$\"",
            "ClearTextPassword = 0",
        ] {
            assert!(t.contains(needle), "{needle}");
        }
        let body = t
            .split("[System Access]")
            .nth(1)
            .unwrap()
            .split("[Version]")
            .next()
            .unwrap();
        assert_eq!(body.lines().filter(|l| l.contains('=')).count(), 1);
    }

    #[test]
    fn the_template_round_trips_through_the_reader() {
        let bytes = encode_utf16le(&system_access_template("LSAAnonymousNameLookup", 0));
        assert_eq!(
            system_access_value(&decode_inf(&bytes), "LSAAnonymousNameLookup").as_deref(),
            Some("0")
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pinnacle-policy-ops-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_secedit_export_is_decoded_and_then_deleted() {
        let s = scratch("decode");
        let p = s.join("x.inf");
        std::fs::write(&p, encode_utf16le(EXPORT)).unwrap();
        assert_eq!(
            read_export(&p)
                .as_deref()
                .and_then(|t| system_access_value(t, "ClearTextPassword"))
                .as_deref(),
            Some("1")
        );
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn an_export_over_the_cap_is_refused_and_deleted() {
        let s = scratch("cap");
        let p = s.join("x.inf");
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(SECEDIT_EXPORT_CAP + 1).unwrap();
        drop(f);
        assert_eq!(read_export(&p), None);
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_directory_at_the_export_path_is_refused() {
        let s = scratch("dirpath");
        let p = s.join("x.inf");
        std::fs::create_dir(&p).unwrap();
        assert_eq!(read_export(&p), None);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn the_apply_files_share_one_stem_inside_the_private_dir() {
        let s = scratch("stem");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        let files = apply_files(&d).unwrap();
        for f in &files {
            assert_eq!(f.parent().unwrap(), d.path());
            assert_eq!(f.file_stem(), files[0].file_stem());
            assert!(std::fs::symlink_metadata(f).is_err());
        }
        let exts: Vec<_> = files.iter().map(|f| f.extension().unwrap()).collect();
        assert_eq!(exts, ["inf", "sdb", "jfm"]);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_planted_database_or_journal_blocks_the_apply() {
        for ext in ["sdb", "jfm"] {
            let s = scratch(&format!("planted-{ext}"));
            let d = PrivateDir::create_in(&s, "t").unwrap();
            let planted = d.path().join(format!("secedit_apply-1.{ext}"));
            std::fs::write(&planted, b"stale").unwrap();
            let err = apply_files(&d).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read(&planted).unwrap(), b"stale");
            let _ = std::fs::remove_dir_all(&s);
        }
    }
}

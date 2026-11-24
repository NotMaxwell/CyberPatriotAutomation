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

use pinnacle_core::command;
use pinnacle_core::models::PasswordPolicyInfo;
use pinnacle_core::remediation;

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

/// Export the security policy and return it decoded, or `None` when it could
/// not be read.
pub async fn export_security_policy() -> Option<String> {
    // `secedit` is spawned directly rather than through a shell, so a literal
    // "%TEMP%" is never expanded and the export lands in a file named
    // "%TEMP%\..." relative to the working directory, while the `cmd /c type`
    // that read it back did expand the variable and looked somewhere else.
    // Complexity therefore always read as disabled. Resolve the path here.
    let path = std::env::temp_dir().join("pinnacle_secedit_export.inf");
    let p = path.to_string_lossy().into_owned();
    let (ok, _o, _e) = command::execute(
        "secedit",
        Some(&format!(
            "/export /cfg \"{p}\" /areas SECURITYPOLICY /quiet"
        )),
    )
    .await;
    if !ok {
        return None;
    }
    let bytes = std::fs::read(&path).ok();
    let _ = std::fs::remove_file(&path);
    bytes.map(|b| decode_inf(&b))
}

/// A `[System Access]` key as it stands now: its value, [`NOT_SET`], or `None`
/// when the export failed.
pub async fn read_system_access(key: &str) -> Option<String> {
    export_security_policy()
        .await
        .map(|inf| system_access_value(&inf, key).unwrap_or_else(|| NOT_SET.to_string()))
}

async fn configure_system_access(key: &str, value: u32) -> Result<(), String> {
    use std::io::Write;
    // A unique name per run, so a leftover or planted file under a predictable
    // name is never picked up (`%TEMP%` is `C:\Windows\Temp` under SYSTEM, where
    // other accounts can create files).
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let stem = format!("pinnacle_secedit_apply_{}_{stamp}", std::process::id());
    let dir = std::env::temp_dir();
    let inf = dir.join(format!("{stem}.inf"));
    let db = dir.join(format!("{stem}.sdb"));
    let jfm = dir.join(format!("{stem}.jfm"));
    let cleanup = || {
        for f in [&inf, &db, &jfm] {
            let _ = std::fs::remove_file(f);
        }
    };
    // Belt and braces: remove anything under these names, and refuse to go on
    // if it is still there. A stale database would merge an old template.
    cleanup();
    if db.exists() || inf.exists() {
        return Err(format!("could not clear a stale secedit file for {key}"));
    }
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
}

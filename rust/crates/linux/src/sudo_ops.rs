// =============================================================================
// PinnacleCyPat - Proved changes to sudoers
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Makes sudo ask for a password: removes `NOPASSWD:` tags and replaces
//! `Defaults !authenticate` lines with a comment, in `/etc/sudoers` and
//! `/etc/sudoers.d/*`.
//!
//! **The tag is removed, not the rule.** The usual plant is the stock line
//! edited to `%sudo ALL=(ALL:ALL) NOPASSWD: ALL`. Commenting that out would take
//! sudo away from every administrator - and with root's password locked, as it
//! is on Ubuntu, nobody could get it back. Dropping the tag leaves
//! `%sudo ALL=(ALL:ALL) ALL`: the same access, behind a password.
//!
//! **A rule that gives every account full sudo is commented out** (`ALL ALL=(ALL)
//! ALL`, UBTU-22-654224), but the caller decides whether that is safe: it must
//! leave a person admin with sudo, or nobody could get it back.
//!
//! **Only files sudo reads count as evidence.** [`read_by_sudo`] drops
//! `/etc/sudoers.d/*` unless `/etc/sudoers` includes the directory, so the
//! admin guards never rely on a file sudo ignores. The edits still cover every
//! file: editing an unread file is harmless and the STIG greps it.
//!
//! **A sudoers syntax error disables sudo entirely**, so every write is checked
//! with `visudo -c` over the whole configuration and reverted if it fails, and a
//! configuration that already fails the check is not touched at all - the
//! error is someone else's and a second edit only obscures it.
//!
//! **Nothing it leaves behind spells the two tokens.** The comments it writes
//! name neither one, and the backup of the original goes under [`BACKUP_ROOT`],
//! outside `/etc/sudoers.d`: the STIG's check greps that directory
//! case-insensitively, recursively, and does not skip comments or backup files.

use pinnacle_core::{command, remediation};
use std::path::{Component, Path, PathBuf};

use crate::file_ops;

pub const SUDOERS: &str = "/etc/sudoers";
pub const SUDOERS_D: &str = "/etc/sudoers.d";

/// Where the originals go before an edit. Not beside the file: a copy under
/// `/etc/sudoers.d` still holds the planted tokens, and the STIG's
/// `egrep -iR` (UBTU-22-432010/432011) recurses into it. The source path is
/// mirrored below this root (`/etc/sudoers.d/x` -> `<root>/etc/sudoers.d/x`),
/// so two files can never share a backup.
pub const BACKUP_ROOT: &str = "/var/backups/pinnacle-cypat";

/// Comment left where a `Defaults` line was removed. The wording avoids the
/// two tokens because the STIG's `egrep -iR` matches comments too.
const DEFAULTS_NOTE: &str = "# PinnacleCyPat disabled the Defaults line that stood here: it let sudo run without a password (the original is saved under /var/backups/pinnacle-cypat)";

/// Comment left above a rule that lost its passwordless tag; same wording rule.
const TAG_NOTE: &str = "# PinnacleCyPat made sudo ask for a password on the next line: its passwordless tag was removed";

/// Comment left where a rule giving every account full sudo was removed; it
/// names neither token either.
const EVERYONE_NOTE: &str = "# PinnacleCyPat disabled the rule that stood here: it gave every account full sudo (the original is saved under /var/backups/pinnacle-cypat)";

/// Where the backup of `path` goes under `root`: the full source path,
/// mirrored. Refuses anything that isn't a plain absolute path, so an odd
/// input can't land outside the root or collide with another file.
pub fn backup_path_in(root: &Path, path: &str) -> Result<PathBuf, String> {
    let rel = path
        .strip_prefix('/')
        .ok_or_else(|| format!("{path} is not an absolute path"))?;
    let rel = Path::new(rel);
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!("{path} is not a plain absolute path"));
    }
    Ok(root.join(rel))
}

/// [`backup_path_in`] under [`BACKUP_ROOT`].
pub fn backup_path(path: &str) -> Result<PathBuf, String> {
    backup_path_in(Path::new(BACKUP_ROOT), path)
}

/// Is this sudoers line one that lets sudo run without a password?
fn is_passwordless(line: &str) -> bool {
    if !file_ops::is_active(line) {
        return false;
    }
    let t = line.trim_start();
    (t.starts_with("Defaults") && t.contains("!authenticate")) || t.contains("NOPASSWD:")
}

/// Every line that lets sudo run without a password.
pub fn passwordless_entries(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| is_passwordless(l))
        .map(|l| l.trim().to_string())
        .collect()
}

/// The file with sudo asking for a password everywhere. Pure, so the rules can
/// be tested without a filesystem.
pub fn rewrite(original: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in original.lines() {
        if !is_passwordless(line) {
            out.push(line.to_string());
            continue;
        }
        if line.trim_start().starts_with("Defaults") {
            out.push(DEFAULTS_NOTE.to_string());
        } else {
            out.push(TAG_NOTE.to_string());
            out.push(strip_nopasswd(line));
        }
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// The principal of a full-ALL rule (`<who> ALL=(ALL) ALL` or
/// `<who> ALL=(ALL:ALL) ALL`, tags and spacing ignored). Aliases, `Defaults`,
/// includes and continued lines never count, so a miss can only make the
/// caller refuse more often, never remove more.
fn full_rule(line: &str) -> Option<&str> {
    if !file_ops::is_active(line) {
        return None;
    }
    let t = line.trim();
    const SKIP: [&str; 7] = [
        "Defaults",
        "@include",
        "User_Alias",
        "Runas_Alias",
        "Host_Alias",
        "Cmnd_Alias",
        "Cmd_Alias",
    ];
    if SKIP.iter().any(|k| t.starts_with(k)) || t.ends_with('\\') {
        return None;
    }
    let (who, rest) = t.split_once(char::is_whitespace)?;
    let squashed: String = strip_nopasswd(rest)
        .replace("PASSWD:", "")
        .split_whitespace()
        .collect();
    matches!(squashed.as_str(), "ALL=(ALL)ALL" | "ALL=(ALL:ALL)ALL").then_some(who)
}

/// The lines that can start a rule: a line that follows one ending in `\` is
/// the tail of that rule, never a rule of its own. Editing it would leave the
/// first half of the rule dangling.
fn rule_starts(text: &str) -> impl Iterator<Item = &str> {
    let mut continued = false;
    text.lines().filter(move |l| {
        let start = !continued;
        continued = l.trim_end().ends_with('\\');
        start
    })
}

/// Why the set of sudoers texts can't be fully understood, if it can't: a
/// continued line, an alias definition or a `!` in a rule. Any of them can
/// change who really has sudo (last match wins), so the caller must not
/// remove anything on the strength of its own reading.
pub fn untrusted_reason(texts: &[String]) -> Option<String> {
    const ALIASES: [&str; 5] = [
        "User_Alias",
        "Runas_Alias",
        "Host_Alias",
        "Cmnd_Alias",
        "Cmd_Alias",
    ];
    for line in texts.iter().flat_map(|t| t.lines()) {
        if !file_ops::is_active(line) {
            continue;
        }
        let t = line.trim();
        if t.ends_with('\\') {
            return Some("a sudoers rule continues over several lines".to_string());
        }
        if t.starts_with("Defaults") {
            continue;
        }
        if ALIASES.iter().any(|k| t.starts_with(k)) {
            return Some("sudoers defines an alias".to_string());
        }
        if t.contains('!') {
            return Some("a sudoers rule uses '!'".to_string());
        }
    }
    None
}

// STIG: UBTU-22-654224
/// `ALL ALL=(ALL) ALL` / `ALL ALL=(ALL:ALL) ALL`, tags and spacing ignored.
pub fn is_everyone_rule(line: &str) -> bool {
    full_rule(line) == Some("ALL")
}

/// Every rule that gives all accounts full sudo, trimmed.
pub fn everyone_rules(text: &str) -> Vec<String> {
    rule_starts(text)
        .filter(|l| is_everyone_rule(l))
        .map(|l| l.trim().to_string())
        .collect()
}

/// The file with those rules commented out. Pure.
pub fn without_everyone_rules(original: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut continued = false;
    for line in original.lines() {
        out.push(if !continued && is_everyone_rule(line) {
            EVERYONE_NOTE
        } else {
            line
        });
        continued = line.trim_end().ends_with('\\');
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// Principals (`%sudo`, `root`, `ALL`) every full-ALL rule names, in order.
pub fn full_sudo_principals(texts: &[String]) -> Vec<String> {
    texts
        .iter()
        .flat_map(|t| rule_starts(t))
        .filter_map(full_rule)
        .map(str::to_string)
        .collect()
}

/// `NOPASSWD:` and the whitespace after it, removed wherever it appears - a
/// rule can carry it once per command list.
fn strip_nopasswd(line: &str) -> String {
    let mut rest = line;
    let mut out = String::new();
    while let Some(at) = rest.find("NOPASSWD:") {
        out.push_str(&rest[..at]);
        rest = rest[at + "NOPASSWD:".len()..].trim_start();
    }
    out.push_str(rest);
    out
}

/// The files sudo actually reads: `/etc/sudoers` and every file in
/// `/etc/sudoers.d` it does not skip. sudo ignores names containing `.` or
/// ending in `~`, so editing those would change nothing.
pub async fn files() -> Vec<String> {
    let mut found = vec![SUDOERS.to_string()];
    let Ok(mut entries) = tokio::fs::read_dir(SUDOERS_D).await else {
        return found;
    };
    let mut extra = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains('.') || name.ends_with('~') {
            continue;
        }
        if entry.file_type().await.is_ok_and(|t| t.is_file()) {
            extra.push(format!("{SUDOERS_D}/{name}"));
        }
    }
    extra.sort();
    found.extend(extra);
    found
}

/// Does `/etc/sudoers` pull in `/etc/sudoers.d`? `@includedir` or the older
/// `#includedir` (a directive despite the `#`; `# includedir` is a comment).
pub fn includes_sudoers_d(sudoers: &str) -> bool {
    sudoers.lines().any(|line| {
        let mut tokens = line.split_whitespace();
        matches!(tokens.next(), Some("@includedir" | "#includedir"))
            && tokens
                .next()
                .is_some_and(|dir| dir.trim_end_matches('/') == SUDOERS_D)
    })
}

/// The (path, text) pairs sudo really reads: the `SUDOERS` entry, plus the
/// `/etc/sudoers.d/*` entries only when that entry includes the directory.
/// Empty when `/etc/sudoers` itself is missing from `files`. A guard that
/// counted an admin from a file sudo never reads would over-count, which is
/// the direction it exists to prevent.
pub fn read_by_sudo(files: &[(String, String)]) -> Vec<(String, String)> {
    let Some((_, main)) = files.iter().find(|(p, _)| p == SUDOERS) else {
        return Vec::new();
    };
    let with_dir = includes_sudoers_d(main);
    files
        .iter()
        .filter(|(p, _)| p == SUDOERS || with_dir)
        .cloned()
        .collect()
}

/// Keep the original under [`BACKUP_ROOT`] (dirs 0700, file 0600).
///
/// Written once, and the rule lasts across runs because the root persists: a
/// later edit must not replace the pristine copy with a modified one.
async fn back_up(path: &str, original: &str) -> Result<(), String> {
    let (path, original) = (path.to_string(), original.to_string());
    tokio::task::spawn_blocking(move || back_up_into(Path::new(BACKUP_ROOT), &path, &original))
        .await
        .map_err(|e| format!("the backup task failed: {e}"))?
}

/// The blocking body of [`back_up`], with the root as a parameter so tests can
/// use a scratch directory.
///
/// Modes are set at creation, never tightened afterwards. The copy is written
/// to a temporary file, flushed, and linked into place: `hard_link` fails if
/// the name exists, so a half-written backup is never trusted and an existing
/// one is never overwritten. A link planted at the backup name is removed and
/// replaced by a real copy, never followed ([`file_ops::write_once`]).
fn back_up_into(root: &Path, path: &str, original: &str) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let backup = backup_path_in(root, path)?;
    let fail = |e: std::io::Error| format!("could not write the backup {}: {e}", backup.display());
    if file_ops::write_once_present(&backup)? {
        return Ok(());
    }
    let dir = backup.parent().expect("a mirrored path has a parent");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(fail)?;
    // Directories that already existed may be looser; tighten root..dir.
    for d in dir.ancestors().take_while(|d| d.starts_with(root)) {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).map_err(fail)?;
    }
    file_ops::write_once(&backup, &backup.with_extension("partial"), original)
}

async fn sudoers_valid() -> Result<(), String> {
    let (ok, out, err) = command::execute("visudo", Some("-c")).await;
    if ok {
        Ok(())
    } else {
        Err(format!("{out} {}", err.unwrap_or_default())
            .trim()
            .to_string())
    }
}

/// Write `updated` over `original` at `path` the F3 way: `visudo -c` first
/// (a configuration that already fails is not touched), a write-once backup,
/// an atomic write, `visudo -c` again, and the original restored on failure.
async fn edit_checked(path: &str, original: &str, updated: &str) -> Result<(), String> {
    if let Err(e) = sudoers_valid().await {
        return Err(format!(
            "sudoers already fails visudo -c, so it was not touched: {e}"
        ));
    }
    back_up(path, original).await?;
    file_ops::write_atomically(path, updated).await?;
    if let Err(e) = sudoers_valid().await {
        // Put it back before anything else runs sudo.
        let restored = file_ops::write_atomically(path, original).await;
        return Err(format!(
            "the edited file failed visudo -c ({e}); {}",
            match restored {
                Ok(()) => "the original was restored".to_string(),
                Err(r) => format!("RESTORING THE ORIGINAL FAILED ({r}) - fix {path} by hand"),
            }
        ));
    }
    Ok(())
}

/// Make sudo ask for a password in `path`, proved by reading the file back.
pub async fn require_password(path: &str) -> Result<usize, String> {
    let Ok(original) = tokio::fs::read_to_string(path).await else {
        return Err(format!("could not read {path}"));
    };
    let count = passwordless_entries(&original).len();
    if count == 0 {
        return Ok(0);
    }

    remediation::apply(
        path,
        "sudo asks for the user's password",
        || async {
            let text = tokio::fs::read_to_string(path).await.ok()?;
            Some(match passwordless_entries(&text).len() {
                0 => "no passwordless entries".to_string(),
                n => format!(
                    "{n} passwordless entries: {}",
                    passwordless_entries(&text).join(" | ")
                ),
            })
        },
        |state| state == "no passwordless entries",
        &format!("removed NOPASSWD / !authenticate from {count} entries"),
        || async { edit_checked(path, &original, &rewrite(&original)).await },
    )
    .await?;
    Ok(count)
}

/// Comment out every rule that gives all accounts full sudo, proved by reading back.
/// The caller decides whether removal is safe (`account_permissions::everyone_rule_verdict`).
pub async fn remove_everyone_rules(path: &str) -> Result<usize, String> {
    let Ok(original) = tokio::fs::read_to_string(path).await else {
        return Err(format!("could not read {path}"));
    };
    let count = everyone_rules(&original).len();
    if count == 0 {
        return Ok(0);
    }
    let none = "no rule grants every account full sudo";
    remediation::apply(
        path,
        "only named accounts and groups get full sudo",
        || async {
            let text = tokio::fs::read_to_string(path).await.ok()?;
            let rules = everyone_rules(&text);
            Some(if rules.is_empty() {
                none.to_string()
            } else {
                format!(
                    "{} rules grant every account full sudo: {}",
                    rules.len(),
                    rules.join(" | ")
                )
            })
        },
        |state| state == none,
        &format!("commented out {count} rules that gave every account full sudo"),
        || async { edit_checked(path, &original, &without_everyone_rules(&original)).await },
    )
    .await?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_is_removed_and_the_rule_kept() {
        let out = rewrite("%sudo\tALL=(ALL:ALL) NOPASSWD: ALL\n");
        assert!(out.contains("%sudo\tALL=(ALL:ALL) ALL\n"), "{out}");
        assert!(passwordless_entries(&out).is_empty());
    }

    #[test]
    fn every_tag_on_a_line_is_removed() {
        let line = "bob ALL = NOPASSWD: /bin/ls, PASSWD: /bin/cat, NOPASSWD:NOEXEC: /bin/vi";
        assert_eq!(
            strip_nopasswd(line),
            "bob ALL = /bin/ls, PASSWD: /bin/cat, NOEXEC: /bin/vi"
        );
    }

    #[test]
    fn defaults_not_authenticate_is_replaced_by_a_comment() {
        let out = rewrite("Defaults:bob !authenticate\nDefaults env_reset\n");
        assert!(out.starts_with(DEFAULTS_NOTE), "{out}");
        assert!(out.contains("\nDefaults env_reset\n"));
        assert!(passwordless_entries(&out).is_empty());
    }

    /// The stock file: `#includedir` is a directive that looks like a comment,
    /// and must come through untouched.
    #[test]
    fn the_stock_file_is_left_alone() {
        let stock = "\
Defaults\tenv_reset
Defaults\tuse_pty
root\tALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
%sudo\tALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
#includedir /etc/sudoers.d
";
        assert!(passwordless_entries(stock).is_empty());
        assert_eq!(rewrite(stock), stock);
    }

    /// Mirrors the STIG's `egrep -iR`, which matches comment lines too.
    #[test]
    fn rewritten_sudoers_never_spells_the_stig_grep_tokens() {
        let input = "Defaults !authenticate\nDefaults:bob !authenticate\n%sudo\tALL=(ALL:ALL) NOPASSWD: ALL\nbob ALL = NOPASSWD: /bin/ls, NOPASSWD:NOEXEC: /bin/vi\n";
        let out = rewrite(input).to_lowercase();
        assert!(!out.contains("nopasswd"), "{out}");
        assert!(!out.contains("!authenticate"), "{out}");
    }

    #[test]
    fn each_changed_line_is_explained_by_a_comment() {
        assert_eq!(
            rewrite("%sudo\tALL=(ALL:ALL) NOPASSWD: ALL\n"),
            format!("{TAG_NOTE}\n%sudo\tALL=(ALL:ALL) ALL\n")
        );
        for c in [DEFAULTS_NOTE, TAG_NOTE] {
            assert!(c.starts_with("# PinnacleCyPat"));
            assert!(c.contains("password"));
            assert!(!file_ops::is_active(c));
        }
    }

    #[test]
    fn sudoers_d_counts_only_when_sudoers_includes_it() {
        for yes in [
            "@includedir /etc/sudoers.d",
            "#includedir /etc/sudoers.d",
            "@includedir /etc/sudoers.d/",
        ] {
            assert!(includes_sudoers_d(yes), "{yes}");
        }
        for no in [
            "# includedir /etc/sudoers.d",
            "@includedir /etc/other",
            "root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n",
        ] {
            assert!(!includes_sudoers_d(no), "{no}");
        }
    }

    #[test]
    fn files_sudo_never_reads_are_left_out_of_the_guard() {
        let mut files = vec![
            (SUDOERS.to_string(), "root ALL=(ALL:ALL) ALL\n".to_string()),
            (
                "/etc/sudoers.d/a".to_string(),
                "alice ALL=(ALL) ALL\n".to_string(),
            ),
        ];
        let kept = read_by_sudo(&files);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, SUDOERS);
        files[0].1.push_str("@includedir /etc/sudoers.d\n");
        assert_eq!(read_by_sudo(&files).len(), 2);
        assert!(read_by_sudo(&files[1..]).is_empty());
    }

    /// A copy under /etc/sudoers.d would still match the STIG's recursive grep.
    #[test]
    fn backups_are_kept_outside_the_sudoers_directory() {
        for p in [SUDOERS, "/etc/sudoers.d/90-cloud-init-users"] {
            let b = backup_path(p).unwrap();
            assert!(!b.starts_with(SUDOERS_D), "{b:?}");
            assert!(b.starts_with(BACKUP_ROOT), "{b:?}");
        }
    }

    /// `files()` returns `/etc/sudoers` and a drop-in that happens to be named
    /// `sudoers`; they must not share a backup.
    #[test]
    fn every_sudoers_file_gets_its_own_backup() {
        let a = backup_path(SUDOERS).unwrap();
        let b = backup_path("/etc/sudoers.d/sudoers").unwrap();
        assert_ne!(a, b);
        assert!(backup_path("etc/sudoers").is_err());
        assert!(backup_path("/etc/../sudoers").is_err());
        assert!(backup_path("/").is_err());
    }

    #[test]
    fn the_defaults_note_names_the_real_backup_root() {
        assert!(DEFAULTS_NOTE.contains(BACKUP_ROOT));
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pinnacle-f3-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_backup_is_private_and_holds_the_original() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("modes");
        back_up_into(&root, "/etc/sudoers.d/x", "original\n").unwrap();
        let file = root.join("etc/sudoers.d/x");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "original\n");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("etc")), 0o700);
        assert_eq!(mode(&root.join("etc/sudoers.d")), 0o700);
        assert!(!root.join("etc/sudoers.d/x.partial").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_dangling_backup_link_is_replaced_by_a_real_copy() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("dangling");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink(root.join("nowhere"), root.join("etc/sudoers")).unwrap();
        back_up_into(&root, "/etc/sudoers", "orig").unwrap();
        assert!(!root.join("nowhere").exists());
        let file = root.join("etc/sudoers");
        assert!(
            std::fs::symlink_metadata(&file)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "orig");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_existing_backup_is_never_overwritten() {
        let root = scratch("once");
        back_up_into(&root, "/etc/sudoers", "first").unwrap();
        back_up_into(&root, "/etc/sudoers", "second").unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("etc/sudoers")).unwrap(),
            "first"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_backup_that_cannot_be_written_is_an_error() {
        let root = scratch("fail");
        std::fs::create_dir_all(&root).unwrap();
        let blocker = root.join("blocker");
        std::fs::write(&blocker, "a regular file").unwrap();
        // The root's parent is a file, so no directory can be created.
        assert!(back_up_into(&blocker, "/etc/sudoers", "x").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_commented_nopasswd_is_not_an_entry() {
        assert!(passwordless_entries("# %sudo ALL=(ALL) NOPASSWD: ALL\n").is_empty());
    }

    const STOCK: &str = "\
Defaults\tenv_reset
Defaults\tuse_pty
root\tALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
%sudo\tALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
#includedir /etc/sudoers.d
";

    #[test]
    fn both_stig_spellings_of_the_everyone_rule_are_found() {
        for l in [
            "ALL ALL=(ALL) ALL",
            "ALL\tALL=(ALL:ALL) ALL",
            "ALL ALL = (ALL : ALL) ALL",
            "  ALL ALL=(ALL:ALL) ALL",
        ] {
            assert!(is_everyone_rule(l), "{l}");
        }
    }

    #[test]
    fn a_tagged_everyone_rule_is_still_found() {
        assert!(is_everyone_rule("ALL ALL=(ALL:ALL) NOPASSWD: ALL"));
        assert!(is_everyone_rule("ALL ALL=(ALL) PASSWD: ALL"));
    }

    #[test]
    fn rules_that_are_not_sudo_for_everyone_are_left_alone() {
        for l in [
            "%sudo ALL=(ALL:ALL) ALL",
            "root ALL=(ALL:ALL) ALL",
            "ALL ALL=(ALL) /usr/bin/passwd",
            "ALL host1=(ALL) ALL",
            "# ALL ALL=(ALL) ALL",
            "all all=(all) all",
            "Defaults env_reset",
            "User_Alias ALL = bob",
            "ALL ALL=(ALL:ALL) \\",
        ] {
            assert!(!is_everyone_rule(l), "{l}");
        }
    }

    #[test]
    fn the_stock_file_has_no_everyone_rule() {
        assert!(everyone_rules(STOCK).is_empty());
        assert_eq!(without_everyone_rules(STOCK), STOCK);
    }

    #[test]
    fn a_disabled_everyone_rule_no_longer_matches_the_stig_check() {
        let input = format!("{STOCK}ALL ALL=(ALL) ALL\nALL\tALL=(ALL:ALL) ALL\n");
        let out = without_everyone_rules(&input);
        for l in STOCK.lines() {
            assert!(out.lines().any(|o| o == l), "{l}");
        }
        for l in out.lines() {
            if l.to_lowercase().contains("all") && !l.contains('#') {
                assert!(!is_everyone_rule(l), "{l}");
            }
        }
        let low = out.to_lowercase();
        assert!(!low.contains("nopasswd") && !low.contains("!authenticate"));
        assert_eq!(without_everyone_rules(&out), out);
    }

    #[test]
    fn the_everyone_note_is_a_comment_naming_the_backup_root() {
        assert!(!file_ops::is_active(EVERYONE_NOTE));
        assert!(EVERYONE_NOTE.contains(BACKUP_ROOT));
        let low = EVERYONE_NOTE.to_lowercase();
        assert!(!low.contains("nopasswd") && !low.contains("!authenticate"));
    }

    #[test]
    fn full_sudo_principals_lists_who_each_full_rule_names() {
        let stock = STOCK.to_string();
        assert_eq!(
            full_sudo_principals(std::slice::from_ref(&stock)),
            ["root", "%admin", "%sudo"]
        );
        let extra = "bob ALL=(ALL) NOPASSWD: ALL\ncarol ALL=(ALL) /bin/ls\n".to_string();
        assert_eq!(
            full_sudo_principals(&[stock, extra]),
            ["root", "%admin", "%sudo", "bob"]
        );
    }

    #[test]
    fn the_tail_of_a_continued_rule_is_never_an_everyone_rule() {
        let text = "alice, \\\nALL ALL=(ALL) ALL\n";
        assert!(everyone_rules(text).is_empty());
        assert_eq!(without_everyone_rules(text), text);
        assert!(full_sudo_principals(&["bob, \\\nalice ALL=(ALL) ALL\n".to_string()]).is_empty());
    }

    #[test]
    fn untrusted_reason_names_what_cannot_be_understood() {
        let t = |s: &str| untrusted_reason(&[s.to_string()]);
        assert!(t(STOCK).is_none());
        assert!(t("Defaults !lecture\n").is_none());
        assert!(t("# alice ALL=(ALL) !ALL\n").is_none());
        assert!(
            t("alice, \\\nbob ALL=(ALL) ALL\n")
                .unwrap()
                .contains("continues")
        );
        assert!(t("alice ALL=(ALL) !ALL\n").unwrap().contains('!'));
        assert!(t("User_Alias ADMINS = alice\n").unwrap().contains("alias"));
        assert!(t("Cmnd_Alias SU = /bin/su\n").unwrap().contains("alias"));
    }
}

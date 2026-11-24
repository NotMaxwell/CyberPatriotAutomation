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
/// one is never overwritten.
fn back_up_into(root: &Path, path: &str, original: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let backup = backup_path_in(root, path)?;
    let fail = |e: std::io::Error| format!("could not write the backup {}: {e}", backup.display());
    if backup.exists() {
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
    let tmp = backup.with_extension("partial");
    let _ = std::fs::remove_file(&tmp);
    let written = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(original.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(e));
    }
    let linked = std::fs::hard_link(&tmp, &backup);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(fail(e)),
        _ => Ok(()),
    }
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
        || async {
            if let Err(e) = sudoers_valid().await {
                return Err(format!(
                    "sudoers already fails visudo -c, so it was not touched: {e}"
                ));
            }
            back_up(path, &original).await?;
            file_ops::write_atomically(path, &rewrite(&original)).await?;
            if let Err(e) = sudoers_valid().await {
                // Put it back before anything else runs sudo.
                let restored = file_ops::write_atomically(path, &original).await;
                return Err(format!(
                    "the edited file failed visudo -c ({e}); {}",
                    match restored {
                        Ok(()) => "the original was restored".to_string(),
                        Err(r) =>
                            format!("RESTORING THE ORIGINAL FAILED ({r}) - fix {path} by hand"),
                    }
                ));
            }
            Ok(())
        },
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
}

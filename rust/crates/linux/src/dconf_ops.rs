// =============================================================================
// PinnacleCyPat - Proved writes to the dconf system database
// Author: Maxwell McCormick
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Desktop (GSettings) keys, enforced through the dconf **system** database.
//!
//! A keyfile alone does nothing, so four pieces are written together:
//! `/etc/dconf/profile/user` must name `system-db:local` (Ubuntu ships no such
//! profile, so the STIG's own fix is inert there); `local.d/00-pinnacle` holds
//! the values; `local.d/locks/00-pinnacle` locks them, because without a lock a
//! value planted in `~/.config/dconf/user` wins; and `dconf update` compiles it
//! all into the binary database the desktop reads.
//!
//! Contrary lines in the *other* keyfiles of `local.d` are commented out in
//! place with no backup beside them: dconf compiles **every** file in that
//! directory, so a `.pinnacle.bak` there would be compiled too and bring the
//! contrary value back. The edit only comments a line out, so the file is its
//! own backup.
//!
//! The read-back is structural (profile, keyfile, locks, no contrary line, the
//! compiled database not older than its sources) **and** effective (`gsettings
//! get` returns the value). Neither alone is enough: a default that happens to
//! match would read as enforced while nothing is, and files that were never
//! compiled would look enforced to a grep.
//!
//! The escape check is made once before writing and the writes then go by path,
//! so a directory under `/etc/dconf` that a non-root user can write could still
//! race it; this tool does not make such a directory, and does not fix one.
//!
//! An owned path that resolves outside `/etc/dconf` through a link is refused
//! (Failed), so a planted link to `/etc/shadow` is never read into, copied to
//! or chmodded as a world-readable file.
//!
//! `dconf` itself (package dconf-cli) is never installed: without it the run is
//! Failed and nothing is written.

use std::time::SystemTime;

use pinnacle_core::{command, remediation, ui};

use crate::file_ops;
use crate::knowledge::DesktopSetting;

pub const PROFILE: &str = "/etc/dconf/profile/user";
pub const LOCAL_D: &str = "/etc/dconf/db/local.d";
pub const LOCKS_D: &str = "/etc/dconf/db/local.d/locks";
pub const KEYFILE: &str = "/etc/dconf/db/local.d/00-pinnacle";
pub const LOCKFILE: &str = "/etc/dconf/db/local.d/locks/00-pinnacle";
pub const COMPILED_DB: &str = "/etc/dconf/db/local";
const DCONF_ROOT: &str = "/etc/dconf";
pub const DB_DIR: &str = "/etc/dconf/db";
const PROFILE_LINE: &str = "system-db:local";
const MAX_KEYFILE: u64 = 1 << 20;
const ENFORCED: &str = "enforced";

// =============================================================================
// Pure text functions
// =============================================================================

fn squash(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The full dconf path of a key, the form a lock file lists.
pub fn lock_path(row: &DesktopSetting) -> String {
    format!("/{}/{}", row.dir(), row.key)
}

/// The keyfile: one `[dir]` group per distinct dir, in first-appearance order.
pub fn keyfile_text(rows: &[&DesktopSetting]) -> String {
    let mut out = String::from(
        "# Written by PinnacleCyPat. Locked by locks/00-pinnacle; takes effect after `dconf update`.\n",
    );
    let mut dirs: Vec<String> = Vec::new();
    for r in rows {
        let d = r.dir();
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    for d in dirs {
        out.push_str(&format!("\n[{d}]\n"));
        for r in rows.iter().filter(|r| r.dir() == d) {
            out.push_str(&format!("# {}\n{}={}\n", r.why, r.key, r.value));
        }
    }
    out
}

/// The lock file: one full key path per line.
pub fn lockfile_text(rows: &[&DesktopSetting]) -> String {
    let mut out = String::from("# Written by PinnacleCyPat.\n");
    for r in rows {
        out.push_str(&lock_path(r));
        out.push('\n');
    }
    out
}

/// Does the profile name the local database? A commented line does not count.
pub fn profile_reads_local(text: &str) -> bool {
    text.lines().any(|l| l.trim() == PROFILE_LINE)
}

/// The profile to write, or `None` if it already reads the local database.
pub fn profile_with_local(existing: Option<&str>) -> Option<String> {
    match existing {
        None => Some(format!("user-db:user\n{PROFILE_LINE}\n")),
        Some(t) if profile_reads_local(t) => None,
        Some(t) => {
            let mut out = t.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(PROFILE_LINE);
            out.push('\n');
            Some(out)
        }
    }
}

/// `(line index, section, key, value)` for each active line. Keys before any
/// section are ignored.
fn entries(text: &str) -> Vec<(usize, String, String, String)> {
    let mut out = Vec::new();
    let mut section: Option<String> = None;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = Some(t[1..t.len() - 1].trim_matches('/').to_string());
            continue;
        }
        let Some(sec) = &section else { continue };
        if let Some((k, v)) = t.split_once('=') {
            out.push((i, sec.clone(), k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// The active values of one key in one section.
pub fn keyfile_values(text: &str, dir: &str, key: &str) -> Vec<String> {
    entries(text)
        .into_iter()
        .filter(|(_, s, k, _)| s == dir && k == key)
        .map(|(_, _, _, v)| v)
        .collect()
}

fn contrary_indices(text: &str, rows: &[&DesktopSetting]) -> Vec<(usize, String)> {
    entries(text)
        .into_iter()
        .filter(|(_, s, k, v)| {
            rows.iter()
                .any(|r| r.dir() == *s && r.key == k && squash(v) != squash(r.value))
        })
        .map(|(i, s, k, v)| (i, format!("{s}/{k}={v}")))
        .collect()
}

/// Active lines that set one of the rows' keys to something else.
pub fn contrary_lines(text: &str, rows: &[&DesktopSetting]) -> Vec<String> {
    contrary_indices(text, rows)
        .into_iter()
        .map(|(_, hit)| hit)
        .collect()
}

/// Comment out each contrary line, keeping the original in the comment. Every
/// other byte is unchanged; no replacement is inserted, because our own keyfile
/// carries the value.
pub fn rewrite_contrary(text: &str, rows: &[&DesktopSetting]) -> String {
    let bad: Vec<usize> = contrary_indices(text, rows)
        .into_iter()
        .map(|(i, _)| i)
        .collect();
    let mut out = String::with_capacity(text.len() + 64);
    for (i, raw) in text.split_inclusive('\n').enumerate() {
        if bad.contains(&i) {
            let line = raw.trim_end_matches(['\n', '\r']);
            out.push_str(&format!("# {line}    # superseded by PinnacleCyPat\n"));
        } else {
            out.push_str(raw);
        }
    }
    out
}

/// Does the lock file list this key?
pub fn is_locked(text: &str, row: &DesktopSetting) -> bool {
    let p = lock_path(row);
    text.lines().any(|l| l.trim() == p)
}

/// The type from `gsettings range` output (`type as` on its first line).
pub fn range_type(stdout: &str) -> Option<&str> {
    stdout
        .lines()
        .next()?
        .trim()
        .strip_prefix("type ")
        .map(str::trim)
}

/// Is a canonical path inside `root`? Compared by whole components, so
/// `/etc/dconfx` is outside `/etc/dconf`.
pub fn resolves_inside(canonical: &std::path::Path, root: &std::path::Path) -> bool {
    canonical.starts_with(root)
}

/// Everything read from the machine, for judging whether the rows are enforced.
/// `Option` means "file absent"; `effective` is parallel to the rows.
pub struct Snapshot {
    pub profile: Option<String>,
    pub keyfile: Option<String>,
    pub lockfile: Option<String>,
    pub others: Vec<(String, String)>,
    pub db_fresh: bool,
    /// Paths desktop users cannot read (profile, compiled database, or a parent
    /// directory without o+x). Root's own reads can't see this.
    pub unreadable: Vec<String>,
    /// Owned paths that resolve outside /etc/dconf, as `path -> target`.
    pub escaped: Vec<String>,
    pub effective: Vec<String>,
}

/// What is still wrong, one string per problem. Empty means enforced.
pub fn problems(rows: &[&DesktopSetting], s: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    // Nothing was read through an escaped path, so the escapes are the only
    // finding: values from a link's target must not reach the run log.
    if !s.escaped.is_empty() {
        for e in &s.escaped {
            out.push(format!(
                "{e}; refused, so nothing is read through it or copied into a file desktop users can read"
            ));
        }
        return out;
    }
    match &s.profile {
        None => out.push(format!("{PROFILE} is absent")),
        Some(t) if !profile_reads_local(t) => {
            out.push(format!("{PROFILE} does not read the local database"))
        }
        Some(_) => {}
    }
    match &s.keyfile {
        None => out.push(format!("{KEYFILE} is absent")),
        Some(t) => {
            for r in rows {
                let vals = keyfile_values(t, &r.dir(), r.key);
                if vals.len() != 1 || squash(&vals[0]) != squash(r.value) {
                    out.push(format!(
                        "{KEYFILE} does not set {}/{}={}",
                        r.dir(),
                        r.key,
                        r.value
                    ));
                }
            }
            // Our file must hold exactly the enforced rows: a row dropped since
            // (the auto-login guard, or a row removed from the table) must come
            // out, or its value stays in force and reads as AlreadyCompliant.
            for (_, sec, key, _) in entries(t) {
                if !rows.iter().any(|r| r.dir() == sec && r.key == key) {
                    out.push(format!(
                        "{KEYFILE} also sets {sec}/{key}, which this run does not enforce"
                    ));
                }
            }
        }
    }
    for (path, text) in &s.others {
        for hit in contrary_lines(text, rows) {
            out.push(format!("{path} sets {hit}"));
        }
    }
    match &s.lockfile {
        None => out.push(format!("{LOCKFILE} is absent")),
        Some(t) => {
            for r in rows {
                if !is_locked(t, r) {
                    out.push(format!("{} is not locked", lock_path(r)));
                }
            }
            for l in t.lines().map(str::trim) {
                if !l.is_empty() && !l.starts_with('#') && !rows.iter().any(|r| lock_path(r) == l) {
                    out.push(format!(
                        "{LOCKFILE} also locks {l}, which this run does not enforce"
                    ));
                }
            }
        }
    }
    if !s.db_fresh {
        out.push(format!(
            "{COMPILED_DB} is missing or older than local.d (dconf update has not run)"
        ));
    }
    for path in &s.unreadable {
        out.push(format!("{path} is not readable by desktop users"));
    }
    for (r, eff) in rows.iter().zip(&s.effective) {
        if squash(eff) != squash(r.value) {
            out.push(format!(
                "gsettings reads {} {} = {}, not {}",
                r.schema, r.key, eff, r.value
            ));
        }
    }
    out
}

/// `enforced`, or the problems joined.
pub fn state_text(problems: &[String]) -> String {
    if problems.is_empty() {
        ENFORCED.to_string()
    } else {
        problems.join("; ")
    }
}

// =============================================================================
// I/O
// =============================================================================

fn dconf_path() -> Option<&'static str> {
    ["/usr/bin/dconf", "/bin/dconf"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
}

/// Is anything at one of these paths? A dangling link counts, and so does a
/// path that can't be inspected: when in doubt, read the state rather than
/// report "nothing to check".
async fn any_present(paths: &[&str]) -> bool {
    for p in paths {
        match tokio::fs::symlink_metadata(p).await {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

/// `Ok(None)` is absent; `Err` is a read that failed for another reason.
async fn read_optional(path: &str) -> Result<Option<String>, ()> {
    // `metadata` follows links but never opens, so a planted FIFO or device
    // under an owned name is refused here instead of hanging the read.
    match tokio::fs::metadata(path).await {
        Ok(m) if !m.is_file() => return Err(()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    }
    match tokio::fs::read_to_string(path).await {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// `Ok(Some("path -> target"))` when `path` exists and resolves (through a link
/// in it or in a parent) outside `root`. Absent or dangling is `Ok(None)`:
/// nothing is read through it, and `write_atomically`'s rename replaces a
/// dangling link itself. `Err` is a resolve that failed for another reason.
async fn escape_of(path: &std::path::Path, root: &std::path::Path) -> Result<Option<String>, ()> {
    match tokio::fs::canonicalize(path).await {
        Ok(real) if resolves_inside(&real, root) => Ok(None),
        Ok(real) => Ok(Some(format!(
            "{} -> {} resolves outside {DCONF_ROOT}",
            path.display(),
            real.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// `Some("path is hard-linked (N links)")` for a regular file with more than one
/// link. A hardlink to `/etc/shadow` resolves inside `/etc/dconf` by name, so
/// `escape_of` can't see it, yet reading, copying or chmodding it acts on the
/// shared inode.
async fn hardlink_of(path: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = tokio::fs::symlink_metadata(path).await.ok()?;
    (m.file_type().is_file() && m.nlink() > 1)
        .then(|| format!("{} is hard-linked ({} links)", path.display(), m.nlink()))
}

/// Every `OWNED_PATHS` entry that escapes `/etc/dconf` or is a hard-linked file.
/// `None` is a failed resolve.
async fn escaped_paths() -> Option<Vec<String>> {
    let root = std::path::Path::new(DCONF_ROOT);
    let mut out = Vec::new();
    for p in OWNED_PATHS {
        let path = std::path::Path::new(p);
        if let Some(e) = escape_of(path, root).await.ok()? {
            out.push(e);
        } else if let Some(e) = hardlink_of(path).await {
            out.push(e);
        }
    }
    Some(out)
}

/// Split the rows into those whose schema key exists here with the expected
/// type, and those skipped (with the reason). Records nothing.
pub async fn applicable_rows(
    rows: &[&'static DesktopSetting],
) -> (
    Vec<&'static DesktopSetting>,
    Vec<(&'static DesktopSetting, String)>,
) {
    let mut ok = Vec::new();
    let mut skipped = Vec::new();
    for &row in rows {
        let (success, stdout, _e) = command::execute(
            "gsettings",
            Some(&format!("range {} {}", row.schema, row.key)),
        )
        .await;
        if !success {
            skipped.push((
                row,
                format!(
                    "{} {} is not on this machine (no such GSettings schema or key)",
                    row.schema, row.key
                ),
            ));
            continue;
        }
        match range_type(&stdout) {
            Some(t) if t == row.gtype => ok.push(row),
            found => skipped.push((
                row,
                format!(
                    "{} {} is typed {}, not {}; a value of the wrong type is ignored",
                    row.schema,
                    row.key,
                    found.unwrap_or("something else"),
                    row.gtype
                ),
            )),
        }
    }
    (ok, skipped)
}

/// The other keyfiles of `local.d`, as `(path, text)`, sorted. `None` is a read
/// that failed.
async fn other_keyfiles() -> Option<Vec<(String, String)>> {
    let mut dir = match tokio::fs::read_dir(LOCAL_D).await {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(vec![]),
        Err(_) => return None,
    };
    let mut found = Vec::new();
    while let Ok(Some(entry)) = dir.next_entry().await {
        let path = entry.path().to_string_lossy().into_owned();
        if path == KEYFILE || path.ends_with(".pinnacle.tmp") {
            continue;
        }
        // UG02e finding L1: only regular files, judged without following links.
        // A planted symlink, device or FIFO is never opened, and
        // `write_atomically` would replace a symlink with a regular file. What
        // is skipped is still caught by the `gsettings get` read-back.
        let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_KEYFILE {
            continue;
        }
        match tokio::fs::read_to_string(&path).await {
            Ok(text) => found.push((path, text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    found.sort();
    Some(found)
}

async fn newest_mtime_under(dir: &str) -> Result<Option<SystemTime>, ()> {
    let mut newest = match tokio::fs::metadata(dir).await {
        Ok(m) => m.modified().map_err(|_| ())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let mut rd = tokio::fs::read_dir(dir).await.map_err(|_| ())?;
    while let Ok(Some(entry)) = rd.next_entry().await {
        if let Ok(m) = tokio::fs::symlink_metadata(entry.path()).await
            && let Ok(t) = m.modified()
        {
            newest = newest.max(t);
        }
    }
    Ok(Some(newest))
}

async fn db_is_fresh() -> Option<bool> {
    let db = match tokio::fs::metadata(COMPILED_DB).await {
        Ok(m) => m.modified().ok()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    let a = newest_mtime_under(LOCAL_D).await.ok()?;
    let b = newest_mtime_under(LOCKS_D).await.ok()?;
    let newest = [a, b].into_iter().flatten().max();
    Some(newest.is_none_or(|n| db >= n))
}

/// Add `bits` to a path's mode if missing. Desktop users read these files and
/// directories, and a restrictive umask (this tool sets UMASK 027) would
/// otherwise leave them unreadable to everyone but root.
async fn ensure_mode_bits(path: &str, bits: u32) -> Result<(), String> {
    if let Some(mode) = file_ops::file_mode(path).await
        && mode & bits != bits
    {
        file_ops::set_file_mode(path, (mode & 0o7777) | bits)
            .await
            .map_err(|e| format!("could not make {path} readable by desktop users: {e}"))?;
    }
    Ok(())
}

/// Desktop users walk these to reach the profile and the compiled database.
/// `local.d` and its `locks` are read only by root (`dconf update`), so a site
/// that keeps them 0700 is left alone (UG03a r2 minor 2).
const WORLD_DIRS: [&str; 3] = [DCONF_ROOT, "/etc/dconf/profile", DB_DIR];

/// Every path this module reads as its own, writes, or chmods. Each must
/// resolve inside `/etc/dconf`, or a planted link would have its target read,
/// copied into a world-readable file, or widened (UG03a r2 minor 1).
const OWNED_PATHS: [&str; 9] = [
    DCONF_ROOT,
    "/etc/dconf/profile",
    DB_DIR,
    LOCAL_D,
    LOCKS_D,
    PROFILE,
    KEYFILE,
    LOCKFILE,
    COMPILED_DB,
];

/// `dconf update` rebuilds every stale database (`gdm`, `ibus`...) under this
/// process's umask, not only `local`, and the greeter must still read `gdm`.
/// Only a regular file `<name>` beside a `<name>.d` directory is widened, never
/// through a link, and a failure is a warning: our own result doesn't depend on it.
async fn widen_other_databases() {
    let Ok(mut rd) = tokio::fs::read_dir(DB_DIR).await else {
        return;
    };
    while let Ok(Some(entry)) = rd.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(db) = name.strip_suffix(".d") else {
            continue;
        };
        let path = format!("{DB_DIR}/{db}");
        if path == COMPILED_DB {
            continue;
        }
        let is_dir = tokio::fs::symlink_metadata(entry.path())
            .await
            .is_ok_and(|m| m.is_dir());
        // Only a lone, root-owned regular file: a hardlink would chmod the
        // shared inode (a planted link to /etc/shadow).
        let is_file = tokio::fs::symlink_metadata(&path).await.is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            m.file_type().is_file() && m.nlink() == 1 && m.uid() == 0
        });
        if is_dir
            && is_file
            && let Err(e) = ensure_mode_bits(&path, 0o004).await
        {
            ui::markup_line(&format!("[yellow]⚠ {}[/]", ui::escape(&e)));
        }
    }
}

async fn unreadable_paths() -> Vec<String> {
    let mut out = Vec::new();
    for d in WORLD_DIRS {
        if let Some(m) = file_ops::file_mode(d).await
            && m & 0o005 != 0o005
        {
            out.push(d.to_string());
        }
    }
    for f in [PROFILE, COMPILED_DB] {
        if let Some(m) = file_ops::file_mode(f).await
            && m & 0o004 == 0
        {
            out.push(f.to_string());
        }
    }
    out
}

async fn snapshot(rows: &[&DesktopSetting]) -> Option<Snapshot> {
    let escaped = escaped_paths().await?;
    if !escaped.is_empty() {
        return Some(Snapshot {
            profile: None,
            keyfile: None,
            lockfile: None,
            others: vec![],
            db_fresh: false,
            unreadable: vec![],
            escaped,
            effective: vec![],
        });
    }
    let profile = read_optional(PROFILE).await.ok()?;
    let keyfile = read_optional(KEYFILE).await.ok()?;
    let lockfile = read_optional(LOCKFILE).await.ok()?;
    let others = other_keyfiles().await?;
    let db_fresh = db_is_fresh().await?;
    let mut effective = Vec::new();
    for r in rows {
        let (ok, out, _e) =
            command::execute("gsettings", Some(&format!("get {} {}", r.schema, r.key))).await;
        if !ok {
            return None;
        }
        effective.push(out.trim().to_string());
    }
    Some(Snapshot {
        profile,
        keyfile,
        lockfile,
        others,
        db_fresh,
        unreadable: unreadable_paths().await,
        escaped,
        effective,
    })
}

async fn read_state(rows: &[&DesktopSetting]) -> Option<String> {
    let s = snapshot(rows).await?;
    Some(state_text(&problems(rows, &s)))
}

async fn write_all(rows: &[&DesktopSetting]) -> Result<(), String> {
    let Some(dconf) = dconf_path() else {
        return Err("dconf (package dconf-cli) is not installed, so the database could not be compiled; nothing was written. Install dconf-cli and run again".into());
    };
    let escaped = escaped_paths()
        .await
        .ok_or_else(|| format!("could not resolve the paths under {DCONF_ROOT}"))?;
    if !escaped.is_empty() {
        return Err(format!(
            "refused, nothing written: {} (a symbolic or hard link), \
             and writing would copy or expose the target. Remove the link by hand and run again",
            escaped.join(", ")
        ));
    }
    for dir in ["/etc/dconf/profile", LOCKS_D] {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| format!("could not create {dir}: {e}"))?;
    }

    for d in WORLD_DIRS {
        ensure_mode_bits(d, 0o005).await?;
    }

    let existing = read_optional(PROFILE)
        .await
        .map_err(|_| format!("could not read {PROFILE}"))?;
    if let Some(new) = profile_with_local(existing.as_deref()) {
        if let Some(old) = &existing {
            file_ops::back_up(PROFILE, old).await?;
        }
        file_ops::write_atomically(PROFILE, &new).await?;
    }
    // Also covers an existing profile that lacks o+r, and a new one made under
    // a restrictive umask.
    ensure_mode_bits(PROFILE, 0o004).await?;

    // No back_up here (see the module doc): the commented line is the backup.
    let others = other_keyfiles()
        .await
        .ok_or_else(|| format!("could not read {LOCAL_D}"))?;
    for (path, text) in others {
        let n = contrary_lines(&text, rows).len();
        if n > 0 {
            file_ops::write_atomically(&path, &rewrite_contrary(&text, rows)).await?;
            ui::markup_line(&format!(
                "[green]✓ Commented out {n} contrary dconf line(s) in {}[/]",
                ui::escape(&path)
            ));
        }
    }

    // Lock first, keyfile last: the keyfile's rename is what makes `local.d`
    // newer than the compiled database, right before `dconf update`.
    file_ops::write_atomically(LOCKFILE, &lockfile_text(rows)).await?;
    file_ops::write_atomically(KEYFILE, &keyfile_text(rows)).await?;

    let (ok, _o, err) = command::execute(dconf, Some("update")).await;
    if !ok {
        return Err(format!(
            "dconf update failed: {}",
            err.unwrap_or_default().trim()
        ));
    }
    // GLib writes the compiled databases under the process umask too: ours
    // (a hard failure) and the others `dconf update` rebuilt (a warning).
    ensure_mode_bits(COMPILED_DB, 0o004).await?;
    widen_other_databases().await;
    Ok(())
}

/// Enforce the rows that apply on this machine, proving the result. Rows whose
/// schema is missing are recorded as Skipped.
pub async fn enforce(rows: &[&'static DesktopSetting]) -> Result<(), String> {
    let (rows, skipped) = applicable_rows(rows).await;
    for (row, reason) in &skipped {
        remediation::record_skipped(
            &format!("dconf:{}", lock_path(row)),
            &format!("{} {} = {} ({})", row.schema, row.key, row.value, row.why),
            reason,
        );
    }
    // Files from an earlier run may still carry rows that no longer apply (the
    // auto-login guard dropped the lock rows); they must be withdrawn even when
    // no row applies now.
    let ours_exist = any_present(&[KEYFILE, LOCKFILE]).await;
    if rows.is_empty() && !ours_exist {
        ui::markup_line(
            "[dim]No GNOME or Cinnamon settings to enforce on this machine; desktop settings skipped.[/]",
        );
        return Ok(());
    }
    let intent = if rows.is_empty() {
        "no desktop setting applies now; withdraw the settings and locks an earlier run wrote to the dconf system database".to_string()
    } else {
        format!(
            "{} desktop setting(s) set and locked in the dconf system database: {}",
            rows.len(),
            rows.iter()
                .map(|r| format!("{} {} = {}", r.schema, r.key, r.value))
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    let action = if dconf_path().is_none() {
        "nothing: dconf (package dconf-cli) is not installed"
    } else {
        "set the profile, wrote local.d/00-pinnacle and its lock file, commented out contrary lines, ran dconf update"
    };
    remediation::apply(
        KEYFILE,
        &intent,
        || read_state(&rows),
        |s| s == ENFORCED,
        action,
        || write_all(&rows),
    )
    .await
}

/// Do the applicable rows hold? No applicable rows and none of our files is
/// vacuously true; files of ours left by an earlier run are still checked, so a
/// withdrawal that failed reads as not holding. Records nothing.
pub async fn holds(rows: &[&'static DesktopSetting]) -> bool {
    let (rows, _) = applicable_rows(rows).await;
    if rows.is_empty() && !any_present(&[KEYFILE, LOCKFILE]).await {
        return true;
    }
    read_state(&rows).await.as_deref() == Some(ENFORCED)
}

/// One line for the task's system-state dump.
pub async fn describe(rows: &[&'static DesktopSetting]) -> String {
    let (rows, _) = applicable_rows(rows).await;
    if rows.is_empty() && !any_present(&[KEYFILE, LOCKFILE]).await {
        return "no desktop schema".to_string();
    }
    read_state(&rows)
        .await
        .unwrap_or_else(|| "unreadable".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::DESKTOP_SETTINGS;

    const GNOME_DIR: &str = "org/gnome/settings-daemon/plugins/media-keys";

    fn all() -> Vec<&'static DesktopSetting> {
        DESKTOP_SETTINGS.iter().collect()
    }

    fn complete() -> Snapshot {
        let rows = all();
        Snapshot {
            profile: Some("user-db:user\nsystem-db:local\n".into()),
            keyfile: Some(keyfile_text(&rows)),
            lockfile: Some(lockfile_text(&rows)),
            others: vec![],
            db_fresh: true,
            unreadable: vec![],
            escaped: vec![],
            effective: rows.iter().map(|r| r.value.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn a_stale_file_of_ours_counts_as_present() {
        let dir = std::env::temp_dir().join(format!("pinnacle-f4-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let absent = dir.join("absent");
        let regular = dir.join("regular");
        let dangling = dir.join("dangling");
        std::fs::write(&regular, "x").unwrap();
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
        let s = |p: &std::path::Path| p.to_str().unwrap().to_string();
        assert!(!any_present(&[&s(&absent)]).await);
        assert!(any_present(&[&s(&absent), &s(&regular)]).await);
        assert!(any_present(&[&s(&dangling)]).await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn with_no_applicable_row_a_stale_keyfile_is_not_enforced() {
        let stale = Snapshot {
            keyfile: Some(keyfile_text(&all())),
            lockfile: Some(lockfile_text(&all())),
            effective: vec![],
            ..complete()
        };
        let p = problems(&[], &stale);
        assert!(p.iter().any(|l| l.contains("also sets")), "{p:?}");
        assert!(p.iter().any(|l| l.contains("also locks")), "{p:?}");
        let withdrawn = Snapshot {
            keyfile: Some(keyfile_text(&[])),
            lockfile: Some(lockfile_text(&[])),
            effective: vec![],
            ..complete()
        };
        assert!(problems(&[], &withdrawn).is_empty());
    }

    #[test]
    fn a_resolved_path_outside_etc_dconf_is_outside() {
        use std::path::Path;
        let root = Path::new("/etc/dconf");
        assert!(!resolves_inside(Path::new("/etc/shadow"), root));
        assert!(!resolves_inside(Path::new("/etc/dconfx/user"), root));
        assert!(resolves_inside(Path::new("/etc/dconf/profile/gdm"), root));
        assert!(resolves_inside(Path::new("/etc/dconf"), root));
    }

    #[tokio::test]
    async fn a_planted_link_out_of_the_dconf_tree_is_refused() {
        use std::os::unix::fs::symlink;
        let scratch =
            std::env::temp_dir().join(format!("pinnacle-ug03b-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(scratch.join("dconf/profile")).unwrap();
        std::fs::write(scratch.join("secret"), "root:$6$hash").unwrap();
        let root = std::fs::canonicalize(scratch.join("dconf")).unwrap();
        let profile = root.join("profile");
        std::fs::write(profile.join("real"), "x").unwrap();
        symlink(scratch.join("secret"), profile.join("user")).unwrap();
        symlink(profile.join("real"), profile.join("inner")).unwrap();
        symlink(scratch.join("nowhere"), profile.join("dangling")).unwrap();

        let out = escape_of(&profile.join("user"), &root).await;
        assert!(
            matches!(&out, Ok(Some(s)) if s.contains("secret")),
            "{out:?}"
        );
        assert_eq!(escape_of(&profile.join("inner"), &root).await, Ok(None));
        assert_eq!(escape_of(&profile.join("absent"), &root).await, Ok(None));
        assert_eq!(escape_of(&profile.join("dangling"), &root).await, Ok(None));
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[tokio::test]
    async fn a_hard_linked_owned_file_is_refused() {
        let scratch =
            std::env::temp_dir().join(format!("pinnacle-ug03b-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let secret = scratch.join("secret");
        std::fs::write(&secret, "root:$6$hash").unwrap();
        let alone = scratch.join("alone");
        std::fs::write(&alone, "x").unwrap();
        let linked = scratch.join("user");
        std::fs::hard_link(&secret, &linked).unwrap();

        let out = hardlink_of(&linked).await;
        assert!(
            out.as_deref().is_some_and(|s| s.contains("hard-linked")),
            "{out:?}"
        );
        assert_eq!(hardlink_of(&alone).await, None);
        assert_eq!(hardlink_of(&scratch.join("absent")).await, None);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn an_escaped_path_is_not_enforced() {
        let mut s = complete();
        s.escaped = vec!["/etc/dconf/profile/user -> /etc/shadow".into()];
        let p = problems(&all(), &s);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("/etc/shadow") && p[0].contains("refused"));
    }

    #[test]
    fn a_lock_row_left_in_our_files_by_an_earlier_run_is_not_enforced() {
        let rows: Vec<&DesktopSetting> = all().into_iter().filter(|r| !r.session_lock).collect();
        let build = |written: &[&DesktopSetting]| Snapshot {
            keyfile: Some(keyfile_text(written)),
            lockfile: Some(lockfile_text(written)),
            effective: rows.iter().map(|r| r.value.to_string()).collect(),
            ..complete()
        };
        let p = problems(&rows, &build(&all()));
        assert!(
            p.iter().any(|l| l.contains("also sets")
                && l.contains("org/gnome/desktop/screensaver/lock-enabled")),
            "{p:?}"
        );
        assert!(
            p.iter()
                .any(|l| l.contains("also locks")
                    && l.contains("/org/gnome/desktop/session/idle-delay")),
            "{p:?}"
        );
        assert!(problems(&rows, &build(&rows)).is_empty());
    }

    #[test]
    fn the_session_lock_rows_share_one_group_per_schema() {
        let text = keyfile_text(&all());
        assert_eq!(text.matches("[org/gnome/desktop/screensaver]").count(), 1);
        assert!(text.lines().any(|l| l == "lock-enabled=true"));
        assert!(text.lines().any(|l| l == "lock-delay=uint32 0"));
        assert!(text.contains("[org/gnome/desktop/session]"));
        assert!(text.lines().any(|l| l == "idle-delay=uint32 600"));
    }

    #[test]
    fn only_the_directories_desktop_users_walk_are_widened() {
        assert_eq!(
            WORLD_DIRS,
            ["/etc/dconf", "/etc/dconf/profile", "/etc/dconf/db"]
        );
        for p in [PROFILE, KEYFILE, LOCKFILE, COMPILED_DB] {
            assert!(OWNED_PATHS.contains(&p), "{p}");
        }
    }

    #[test]
    fn the_keyfile_groups_rows_by_section_and_types_every_value() {
        let text = keyfile_text(&all());
        assert!(text.contains(&format!("[{GNOME_DIR}]\n")));
        assert!(text.lines().any(|l| l == "logout=@as []"));

        let a = DesktopSetting {
            schema: "org.example.one",
            key: "a",
            value: "true",
            gtype: "b",
            session_lock: false,
            why: "a",
        };
        let b = DesktopSetting {
            key: "b",
            ..a_clone(&a)
        };
        let text = keyfile_text(&[&a, &b]);
        assert_eq!(text.matches("[org/example/one]").count(), 1);
        assert!(text.contains("a=true") && text.contains("b=true"));
    }

    fn a_clone(a: &DesktopSetting) -> DesktopSetting {
        DesktopSetting {
            schema: a.schema,
            key: a.key,
            value: a.value,
            gtype: a.gtype,
            session_lock: a.session_lock,
            why: a.why,
        }
    }

    #[test]
    fn the_lock_file_names_every_row_by_its_full_dconf_path() {
        let text = lockfile_text(&all());
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.contains(&format!("/{GNOME_DIR}/logout").as_str()));
        assert!(lines.contains(&"/org/cinnamon/desktop/keybindings/media-keys/logout"));
    }

    #[test]
    fn a_missing_profile_is_created_with_the_user_database_first() {
        assert_eq!(
            profile_with_local(None),
            Some("user-db:user\nsystem-db:local\n".to_string())
        );
    }

    #[test]
    fn the_profile_gains_the_local_database_keeping_its_other_lines() {
        let old = "user-db:user\nsystem-db:site";
        let new = profile_with_local(Some(old)).unwrap();
        assert!(new.starts_with(old));
        assert!(new.ends_with("\nsystem-db:local\n"));
    }

    #[test]
    fn a_profile_that_already_reads_the_local_database_is_left_alone() {
        assert_eq!(
            profile_with_local(Some("user-db:user\nsystem-db:local\n")),
            None
        );
    }

    #[test]
    fn a_commented_system_db_line_does_not_count() {
        assert!(!profile_reads_local("# system-db:local\n"));
        assert!(profile_with_local(Some("# system-db:local\n")).is_some());
    }

    #[test]
    fn a_contrary_line_is_found_only_in_its_own_section() {
        let rows = all();
        let text =
            format!("[{GNOME_DIR}]\nlogout=['<Control><Alt>Delete']\n[org/other]\nlogout=['x']\n");
        let hits = contrary_lines(&text, &rows);
        assert_eq!(
            hits,
            vec![format!("{GNOME_DIR}/logout=['<Control><Alt>Delete']")]
        );
        let same = format!("[{GNOME_DIR}]\nlogout=@as  []\n");
        assert!(contrary_lines(&same, &rows).is_empty());
    }

    #[test]
    fn contrary_lines_are_commented_out_keeping_the_original() {
        let rows = all();
        let text = format!(
            "# top\n[{GNOME_DIR}]\nlogout=['<Control><Alt>Delete']\nother=1\n[org/other]\nlogout=['x']\n"
        );
        let out = rewrite_contrary(&text, &rows);
        assert_eq!(
            out,
            format!(
                "# top\n[{GNOME_DIR}]\n# logout=['<Control><Alt>Delete']    # superseded by PinnacleCyPat\nother=1\n[org/other]\nlogout=['x']\n"
            )
        );
        assert!(contrary_lines(&out, &rows).is_empty());
    }

    #[test]
    fn a_file_with_nothing_contrary_is_rewritten_byte_identical() {
        let rows = all();
        let t = "[org/x]\nfoo=1\n# c\n\nbar=2";
        assert_eq!(rewrite_contrary(t, &rows), t);
    }

    #[test]
    fn gsettings_range_output_gives_the_type() {
        assert_eq!(range_type("type as\n"), Some("as"));
        assert_eq!(range_type("type u"), Some("u"));
        assert_eq!(range_type("enum\n'a'\n"), None);
        assert_eq!(range_type(""), None);
    }

    #[test]
    fn a_complete_snapshot_is_enforced() {
        let rows = all();
        let p = problems(&rows, &complete());
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(state_text(&p), "enforced");
    }

    #[test]
    fn the_right_effective_value_without_the_files_is_not_enforced() {
        let rows = all();
        let s = Snapshot {
            profile: None,
            keyfile: None,
            lockfile: None,
            ..complete()
        };
        let p = problems(&rows, &s).join("\n");
        assert!(p.contains(PROFILE) && p.contains(KEYFILE) && p.contains(LOCKFILE));
    }

    #[test]
    fn a_stale_database_or_a_contrary_keyfile_is_not_enforced() {
        let rows = all();
        let stale = Snapshot {
            db_fresh: false,
            ..complete()
        };
        let p = problems(&rows, &stale);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("dconf update"));

        let contrary = Snapshot {
            others: vec![(
                "/etc/dconf/db/local.d/10-site".into(),
                format!("[{GNOME_DIR}]\nlogout=['<Control><Alt>Delete']\n"),
            )],
            ..complete()
        };
        let p = problems(&rows, &contrary);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("/etc/dconf/db/local.d/10-site"));
    }

    #[test]
    fn an_unlocked_key_is_not_enforced() {
        let rows = all();
        let s = Snapshot {
            lockfile: Some(String::new()),
            ..complete()
        };
        let p = problems(&rows, &s).join("\n");
        assert!(p.contains(&format!("/{GNOME_DIR}/logout is not locked")));
    }

    #[test]
    fn files_desktop_users_cannot_read_are_not_enforced() {
        let rows = all();
        let s = Snapshot {
            unreadable: vec![COMPILED_DB.to_string()],
            ..complete()
        };
        let p = problems(&rows, &s);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains(COMPILED_DB) && p[0].contains("not readable"));
    }
}

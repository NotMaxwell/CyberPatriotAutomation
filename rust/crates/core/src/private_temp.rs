// =============================================================================
// PinnacleCyPat - Private temp directories
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================
//! Temp directories only this process can use.
//!
//! The README used to be downloaded, as root, to the fixed path
//! `<temp>/pinnaclecypat_readme.html`. Any local user could pre-create that
//! name or plant a symlink there. Without `fs.protected_symlinks` and
//! `fs.protected_regular` that hands them the README the run trusts
//! (authorised users, admins, critical services); with them it only breaks the
//! download.
//!
//! The scheme: an exclusive, non-recursive `mkdir` of a directory with an
//! unpredictable 128-bit name (mode 0700 on unix), one directory per process,
//! and counter-named files inside it. `mkdir` fails on any existing entry,
//! symlinks included, and never follows one, so a planted name is skipped.

use std::hash::BuildHasher;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bounds the retry when a name is already taken, so a hostile or full temp
/// directory gives an error rather than a loop.
const MAX_ATTEMPTS: usize = 16;

/// A directory this process created, that nobody else had a name for.
#[derive(Debug)]
pub struct PrivateDir {
    path: PathBuf,
    next: AtomicU64,
}

impl PrivateDir {
    /// Create `<parent>/<prefix>-<32 hex>`, exclusively.
    pub fn create_in(parent: &Path, prefix: &str) -> io::Result<PrivateDir> {
        create_unique_dir(parent, || format!("{prefix}-{}", random_suffix()))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A path inside the directory that does not exist yet:
    /// `<dir>/<stem>-<n>.<ext>`.
    ///
    /// The file is deliberately not created: `command::download_file` treats
    /// "exit 0 and the destination is a file" as success, so an empty
    /// pre-created file would turn a silent downloader failure into success.
    pub fn fresh_file(&self, stem: &str, ext: &str) -> io::Result<PathBuf> {
        for _ in 0..MAX_ATTEMPTS {
            let n = self.next.fetch_add(1, Ordering::Relaxed);
            let p = self.path.join(format!("{stem}-{n}.{ext}"));
            match std::fs::symlink_metadata(&p) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(p),
                Ok(_) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "every candidate file name in the private temp directory was already taken",
        ))
    }
}

/// This process's private directory under `std::env::temp_dir()`, created on
/// first use. A failed creation is not cached, so the next call retries.
///
/// One allocation is leaked per process on purpose: the GUI and web UI hold
/// paths inside it for the whole process.
pub fn process_dir() -> io::Result<&'static PrivateDir> {
    static DIR: Mutex<Option<&'static PrivateDir>> = Mutex::new(None);
    let mut slot = DIR.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(dir) = *slot {
        return Ok(dir);
    }
    let dir: &'static PrivateDir = Box::leak(Box::new(PrivateDir::create_in(
        &std::env::temp_dir(),
        "pinnaclecypat",
    )?));
    *slot = Some(dir);
    Ok(dir)
}

fn create_unique_dir(
    parent: &Path,
    mut next_name: impl FnMut() -> String,
) -> io::Result<PrivateDir> {
    for _ in 0..MAX_ATTEMPTS {
        let path = parent.join(next_name());
        match make_private_dir(&path) {
            Ok(()) => {
                return Ok(PrivateDir {
                    path,
                    next: AtomicU64::new(1),
                });
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "every candidate name for a private temp directory was already taken",
    ))
}

fn make_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    // Never create parents. Only the last component is ours, and mkdir on it
    // fails on any existing entry, symlinks included, without following it.
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::other(
            "the private temp directory is not a plain directory",
        ));
    }
    Ok(())
}

/// 32 lowercase hex characters. The unpredictability comes from
/// `RandomState`'s keys, which std seeds from the OS RNG. The pid and the
/// clock are guessable on their own, which is why a pid+nanos name isn't
/// enough here.
fn random_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let a = std::hash::RandomState::new().hash_one((std::process::id(), nanos, n));
    let b = std::hash::RandomState::new().hash_one((n, nanos, 0xC3u8));
    format!("{a:016x}{b:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pinnacle-private-temp-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(list: &'static [&'static str]) -> impl FnMut() -> String {
        let mut i = 0;
        move || {
            let s = list[i.min(list.len() - 1)];
            i += 1;
            s.to_string()
        }
    }

    #[test]
    fn a_private_dir_is_a_new_real_directory_inside_the_parent() {
        let s = scratch("real");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        assert_eq!(d.path().parent().unwrap(), s);
        assert!(
            std::fs::symlink_metadata(d.path())
                .unwrap()
                .file_type()
                .is_dir()
        );
        let name = d.path().file_name().unwrap().to_str().unwrap();
        let hex = name.strip_prefix("t-").unwrap();
        assert_eq!(hex.len(), 32);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn two_private_dirs_never_share_a_name() {
        let s = scratch("two");
        let a = PrivateDir::create_in(&s, "t").unwrap();
        let b = PrivateDir::create_in(&s, "t").unwrap();
        assert_ne!(a.path(), b.path());
        assert!(a.path().exists() && b.path().exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_private_dir_is_closed_to_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let s = scratch("mode");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        let mode = std::fs::metadata(d.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_planted_file_under_the_chosen_name_is_skipped_and_left_alone() {
        let s = scratch("file");
        std::fs::write(s.join("planted"), b"attacker").unwrap();
        let d = create_unique_dir(&s, names(&["planted", "fresh"])).unwrap();
        assert_eq!(d.path(), s.join("fresh"));
        assert_eq!(std::fs::read(s.join("planted")).unwrap(), b"attacker");
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_under_the_chosen_name_is_never_followed() {
        use std::os::unix::fs::symlink;
        let s = scratch("symlink");
        std::fs::create_dir(s.join("victim")).unwrap();
        symlink(s.join("victim"), s.join("link")).unwrap();
        symlink(s.join("nowhere"), s.join("dangling")).unwrap();
        let d = create_unique_dir(&s, names(&["link", "dangling", "fresh"])).unwrap();
        assert_eq!(d.path(), s.join("fresh"));
        assert_eq!(std::fs::read_dir(s.join("victim")).unwrap().count(), 0);
        assert!(!s.join("nowhere").exists());
        assert!(
            std::fs::symlink_metadata(s.join("link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_planted_directory_under_the_chosen_name_is_not_reused() {
        let s = scratch("dir");
        std::fs::create_dir(s.join("taken")).unwrap();
        std::fs::write(s.join("taken").join("f"), b"x").unwrap();
        let d = create_unique_dir(&s, names(&["taken", "fresh"])).unwrap();
        assert_eq!(d.path(), s.join("fresh"));
        assert_eq!(std::fs::read(s.join("taken").join("f")).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn creation_gives_up_rather_than_reusing_a_taken_name() {
        let s = scratch("giveup");
        std::fs::write(s.join("planted"), b"x").unwrap();
        let mut calls = 0;
        let r = create_unique_dir(&s, || {
            calls += 1;
            "planted".to_string()
        });
        assert_eq!(r.unwrap_err().kind(), ErrorKind::AlreadyExists);
        assert_eq!(calls, MAX_ATTEMPTS);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn fresh_files_are_distinct_paths_that_do_not_exist_yet() {
        let s = scratch("fresh");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        let a = d.fresh_file("readme", "html").unwrap();
        let b = d.fresh_file("readme", "html").unwrap();
        assert_ne!(a, b);
        for p in [&a, &b] {
            assert_eq!(p.parent().unwrap(), d.path());
            assert_eq!(p.extension().unwrap(), "html");
            assert!(std::fs::symlink_metadata(p).is_err());
        }
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_fresh_file_skips_a_name_already_present() {
        let s = scratch("skip");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        let taken = d.path().join("readme-1.html");
        std::fs::write(&taken, b"x").unwrap();
        let p = d.fresh_file("readme", "html").unwrap();
        assert_ne!(p, taken);
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn the_downloaded_readme_never_lands_on_the_old_fixed_name() {
        let s = scratch("oldname");
        let planted = s.join("pinnaclecypat_readme.html");
        std::fs::write(&planted, b"attacker").unwrap();
        #[cfg(unix)]
        {
            std::fs::write(s.join("victim.txt"), b"victim").unwrap();
            std::os::unix::fs::symlink(s.join("victim.txt"), s.join("pinnaclecypat_readme.htm"))
                .unwrap();
        }
        let d = PrivateDir::create_in(&s, "pinnaclecypat").unwrap();
        let p = d.fresh_file("readme", "html").unwrap();
        assert_ne!(p, planted);
        assert_ne!(p.parent().unwrap(), s);
        assert_eq!(std::fs::read(&planted).unwrap(), b"attacker");
        #[cfg(unix)]
        assert_eq!(std::fs::read(s.join("victim.txt")).unwrap(), b"victim");
        let _ = std::fs::remove_dir_all(&s);
    }
}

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
//!
//! The directory is checked again before each use: it must still be a plain
//! directory and the same one (same device/inode and owner and still no
//! group/other bits on unix; same creation time where both reads report one).
//! If it isn't, `fresh_file` fails and `process_dir()` makes a new directory;
//! the old one is left alone, since it may now belong to someone else. Where a
//! creation time is the only identity there is, that check is weak (file-name
//! tunnelling can carry it over to a recreated name). A platform can add its
//! own creator and check (`DirGuard`, installed at startup from
//! `Platform::PRIVATE_DIR`), and that check is the real one there.

use std::hash::BuildHasher;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// Bounds the retry when a name is already taken, so a hostile or full temp
/// directory gives an error rather than a loop.
const MAX_ATTEMPTS: usize = 16;

/// How a platform makes the private directory and proves it is still private.
///
/// `create` makes exactly the last path component and fails with
/// `ErrorKind::AlreadyExists` if anything is there (that kind alone means
/// "try another name"). `verify` runs after the generic checks, on creation
/// and before every use; an error means the directory is not private.
#[derive(Clone, Copy, Debug)]
pub struct DirGuard {
    pub create: fn(&Path) -> io::Result<()>,
    pub verify: fn(&Path) -> io::Result<()>,
}

impl DirGuard {
    /// An exclusive mkdir (mode 0700 where the filesystem has modes), no extra check.
    pub const STD: DirGuard = DirGuard {
        create: make_dir,
        verify: no_platform_check,
    };
}

static GUARD: OnceLock<DirGuard> = OnceLock::new();

/// Set the guard `process_dir()` uses. Call once at startup, before anything
/// touches the temp directory; later calls are ignored. Without it the
/// guard is `DirGuard::STD`.
pub fn install(guard: DirGuard) {
    let _ = GUARD.set(guard);
}

fn installed_guard() -> DirGuard {
    GUARD.get().copied().unwrap_or(DirGuard::STD)
}

/// A directory this process created, that nobody else had a name for.
#[derive(Debug)]
pub struct PrivateDir {
    path: PathBuf,
    next: AtomicU64,
    /// `symlink_metadata` taken right after the mkdir: what `still_ours` compares against.
    created: std::fs::Metadata,
    /// Made this directory; its verify runs in still_ours.
    guard: DirGuard,
}

impl PrivateDir {
    /// Create `<parent>/<prefix>-<32 hex>`, exclusively.
    pub fn create_in(parent: &Path, prefix: &str) -> io::Result<PrivateDir> {
        PrivateDir::create_in_with(parent, prefix, DirGuard::STD)
    }

    /// `create_in`, with a platform's creator and check.
    pub fn create_in_with(parent: &Path, prefix: &str, guard: DirGuard) -> io::Result<PrivateDir> {
        create_unique_dir(parent, guard, || format!("{prefix}-{}", random_suffix()))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Refuses unless the directory is still the one this process created.
    pub fn still_ours(&self) -> io::Result<()> {
        let now = std::fs::symlink_metadata(&self.path)?;
        if !now.file_type().is_dir() {
            return Err(changed("it is no longer a plain directory"));
        }
        #[cfg(unix)]
        unix_identity_check(UnixId::of(&self.created), UnixId::of(&now))?;
        if let (Ok(then), Ok(now_c)) = (self.created.created(), now.created())
            && then != now_c
        {
            return Err(changed("its creation time differs"));
        }
        (self.guard.verify)(&self.path)
            .map_err(|e| changed(&format!("the platform check failed: {e}")))
    }

    /// A path inside the directory that does not exist yet:
    /// `<dir>/<stem>-<n>.<ext>`.
    ///
    /// The file is deliberately not created: `command::download_file` treats
    /// "exit 0 and the destination is a file" as success, so an empty
    /// pre-created file would turn a silent downloader failure into success.
    ///
    /// Fails if the directory is no longer the one this process created (see
    /// `still_ours`): a missing directory would otherwise read as "name is free".
    pub fn fresh_file(&self, stem: &str, ext: &str) -> io::Result<PathBuf> {
        self.still_ours()?;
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
/// A cached directory that fails `still_ours` is replaced, with a warning; the
/// old one is left alone.
///
/// One allocation is leaked per process on purpose: the GUI and web UI hold
/// paths inside it for the whole process.
pub fn process_dir() -> io::Result<&'static PrivateDir> {
    static DIR: Mutex<Option<&'static PrivateDir>> = Mutex::new(None);
    let guard = installed_guard();
    let mut slot = DIR.lock().unwrap_or_else(|p| p.into_inner());
    reuse_or_create(
        &mut slot,
        || PrivateDir::create_in_with(&std::env::temp_dir(), "pinnaclecypat", guard),
        |old, e| {
            crate::ui::markup_line(&format!(
                "[yellow]⚠ The private temp folder {} changed since this run created it ({}); using a new one[/]",
                crate::ui::escape(&old.display().to_string()),
                crate::ui::escape(&e.to_string())
            ))
        },
    )
}

/// The cached directory if it is still ours, otherwise a new one from `create`.
/// Separate from `process_dir` so tests can drive it with scratch parents.
fn reuse_or_create(
    slot: &mut Option<&'static PrivateDir>,
    create: impl FnOnce() -> io::Result<PrivateDir>,
    on_replace: impl FnOnce(&Path, &io::Error),
) -> io::Result<&'static PrivateDir> {
    if let Some(dir) = *slot {
        match dir.still_ours() {
            Ok(()) => return Ok(dir),
            Err(e) => {
                on_replace(dir.path(), &e);
                // Cleared before creating: a failed creation must not leave the
                // slot pointing at a directory that failed its check.
                *slot = None;
            }
        }
    }
    let dir: &'static PrivateDir = Box::leak(Box::new(create()?));
    *slot = Some(dir);
    Ok(dir)
}

fn create_unique_dir(
    parent: &Path,
    guard: DirGuard,
    mut next_name: impl FnMut() -> String,
) -> io::Result<PrivateDir> {
    for _ in 0..MAX_ATTEMPTS {
        let path = parent.join(next_name());
        match (guard.create)(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
        let created = plain_dir_metadata(&path)?;
        if let Err(e) = (guard.verify)(&path) {
            // Only an empty directory is removed, and rmdir never follows a link:
            // a dir that failed its platform check must not be left for reuse.
            let _ = std::fs::remove_dir(&path);
            return Err(io::Error::new(
                e.kind(),
                format!("the new private temp directory failed the platform check: {e}"),
            ));
        }
        return Ok(PrivateDir {
            path,
            next: AtomicU64::new(1),
            created,
            guard,
        });
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "every candidate name for a private temp directory was already taken",
    ))
}

fn make_dir(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    // Never create parents. Only the last component is ours, and mkdir on it
    // fails on any existing entry, symlinks included, without following it.
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn no_platform_check(_: &Path) -> io::Result<()> {
    Ok(())
}

fn plain_dir_metadata(path: &Path) -> io::Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::other(
            "the private temp directory is not a plain directory",
        ));
    }
    Ok(meta)
}

fn changed(why: &str) -> io::Error {
    io::Error::other(format!(
        "the private temp directory changed since it was created: {why}"
    ))
}

/// The unix identity `still_ours` compares; plain values so each branch is testable.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct UnixId {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
}

#[cfg(unix)]
impl UnixId {
    fn of(m: &std::fs::Metadata) -> UnixId {
        use std::os::unix::fs::MetadataExt;
        UnixId {
            dev: m.dev(),
            ino: m.ino(),
            uid: m.uid(),
            mode: m.mode(),
        }
    }
}

#[cfg(unix)]
fn unix_identity_check(then: UnixId, now: UnixId) -> io::Result<()> {
    if (now.dev, now.ino) != (then.dev, then.ino) {
        return Err(changed("it is a different directory under the same name"));
    }
    if now.uid != then.uid {
        return Err(changed("its owner differs"));
    }
    if now.mode & 0o077 != 0 {
        return Err(changed("other users can now open it"));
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
        let d = create_unique_dir(&s, DirGuard::STD, names(&["planted", "fresh"])).unwrap();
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
        let d =
            create_unique_dir(&s, DirGuard::STD, names(&["link", "dangling", "fresh"])).unwrap();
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
        let d = create_unique_dir(&s, DirGuard::STD, names(&["taken", "fresh"])).unwrap();
        assert_eq!(d.path(), s.join("fresh"));
        assert_eq!(std::fs::read(s.join("taken").join("f")).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn creation_gives_up_rather_than_reusing_a_taken_name() {
        let s = scratch("giveup");
        std::fs::write(s.join("planted"), b"x").unwrap();
        let mut calls = 0;
        let r = create_unique_dir(&s, DirGuard::STD, || {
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

    fn never_replaced(_: &Path, _: &io::Error) {
        panic!("an intact directory must not be replaced");
    }

    #[test]
    fn an_intact_private_dir_is_reused() {
        let s = scratch("reuse");
        let mut slot = None;
        let a =
            reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), never_replaced).unwrap();
        let b =
            reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), never_replaced).unwrap();
        assert!(std::ptr::eq(a, b));
        assert!(a.still_ours().is_ok());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_removed_private_dir_is_replaced_and_not_recreated() {
        let s = scratch("removed");
        let mut slot = None;
        let old =
            reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), never_replaced).unwrap();
        std::fs::remove_dir_all(old.path()).unwrap();
        let mut seen = None;
        let new = reuse_or_create(
            &mut slot,
            || PrivateDir::create_in(&s, "t"),
            |p, _| seen = Some(p.to_path_buf()),
        )
        .unwrap();
        assert_eq!(seen.as_deref(), Some(old.path()));
        assert_ne!(new.path(), old.path());
        assert!(new.path().is_dir());
        assert!(!old.path().exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_dir_recreated_under_the_same_name_is_not_reused_or_touched() {
        use std::os::unix::fs::PermissionsExt;
        let s = scratch("recreated");
        let mut slot = None;
        let old =
            reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), never_replaced).unwrap();
        std::fs::remove_dir(old.path()).unwrap();
        std::fs::create_dir(old.path()).unwrap();
        std::fs::set_permissions(old.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let new = reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), |_, _| {}).unwrap();
        assert_ne!(new.path(), old.path());
        assert_eq!(std::fs::read_dir(old.path()).unwrap().count(), 0);
        let mode = std::fs::metadata(old.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_dir_opened_to_other_users_is_refused_and_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let s = scratch("opened");
        let mut slot = None;
        let old =
            reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), never_replaced).unwrap();
        std::fs::set_permissions(old.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(old.fresh_file("readme", "html").is_err());
        let new = reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), |_, _| {}).unwrap();
        assert_ne!(new.path(), old.path());
        assert_eq!(std::fs::read_dir(old.path()).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_dir_swapped_for_a_symlink_is_never_followed() {
        use std::os::unix::fs::{DirBuilderExt, symlink};
        let s = scratch("swapped");
        let mut slot = None;
        let old =
            reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), never_replaced).unwrap();
        std::fs::remove_dir_all(old.path()).unwrap();
        let victim = s.join("victim");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&victim)
            .unwrap();
        symlink(&victim, old.path()).unwrap();
        assert!(old.still_ours().is_err());
        assert!(old.fresh_file("readme", "html").is_err());
        let new = reuse_or_create(&mut slot, || PrivateDir::create_in(&s, "t"), |_, _| {}).unwrap();
        assert_ne!(new.path(), old.path());
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_fresh_file_fails_once_its_dir_is_gone() {
        let s = scratch("gone");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        std::fs::remove_dir(d.path()).unwrap();
        assert!(d.fresh_file("readme", "html").is_err());
        assert!(!d.path().exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_guarded_dir_is_verified_on_creation_and_before_each_use() {
        use std::sync::atomic::AtomicUsize;
        static CREATES: AtomicUsize = AtomicUsize::new(0);
        static VERIFIES: AtomicUsize = AtomicUsize::new(0);
        fn create(p: &Path) -> io::Result<()> {
            CREATES.fetch_add(1, Ordering::SeqCst);
            make_dir(p)
        }
        fn verify(_: &Path) -> io::Result<()> {
            VERIFIES.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        let g = DirGuard { create, verify };
        let s = scratch("guard-calls");
        let d = PrivateDir::create_in_with(&s, "t", g).unwrap();
        assert_eq!(CREATES.load(Ordering::SeqCst), 1);
        assert_eq!(VERIFIES.load(Ordering::SeqCst), 1);
        d.fresh_file("readme", "html").unwrap();
        assert_eq!(VERIFIES.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_new_dir_that_fails_the_guard_check_is_removed_and_not_retried() {
        use std::sync::atomic::AtomicUsize;
        static CREATES: AtomicUsize = AtomicUsize::new(0);
        fn create(p: &Path) -> io::Result<()> {
            CREATES.fetch_add(1, Ordering::SeqCst);
            make_dir(p)
        }
        // AlreadyExists on purpose: it must not be mistaken for a taken name.
        fn verify(_: &Path) -> io::Result<()> {
            Err(io::Error::new(ErrorKind::AlreadyExists, "acl"))
        }
        let s = scratch("guard-fail");
        let r = PrivateDir::create_in_with(&s, "t", DirGuard { create, verify });
        assert!(r.is_err());
        assert_eq!(CREATES.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read_dir(&s).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_guard_create_reporting_a_taken_name_moves_on_to_the_next_name() {
        use std::sync::atomic::AtomicUsize;
        static CREATES: AtomicUsize = AtomicUsize::new(0);
        fn create(p: &Path) -> io::Result<()> {
            if CREATES.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(io::Error::from(ErrorKind::AlreadyExists));
            }
            make_dir(p)
        }
        let s = scratch("guard-taken");
        let d = PrivateDir::create_in_with(
            &s,
            "t",
            DirGuard {
                create,
                verify: no_platform_check,
            },
        )
        .unwrap();
        assert_eq!(CREATES.load(Ordering::SeqCst), 2);
        assert!(d.path().is_dir());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_guard_create_failure_of_another_kind_is_returned_at_once() {
        use std::sync::atomic::AtomicUsize;
        static CREATES: AtomicUsize = AtomicUsize::new(0);
        fn create(_: &Path) -> io::Result<()> {
            CREATES.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::from(ErrorKind::PermissionDenied))
        }
        let s = scratch("guard-denied");
        let r = PrivateDir::create_in_with(
            &s,
            "t",
            DirGuard {
                create,
                verify: no_platform_check,
            },
        );
        assert_eq!(r.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert_eq!(CREATES.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read_dir(&s).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_dir_whose_guard_check_starts_failing_is_refused_and_replaced() {
        static BAD: Mutex<Option<PathBuf>> = Mutex::new(None);
        fn verify(p: &Path) -> io::Result<()> {
            let bad = BAD.lock().unwrap_or_else(|e| e.into_inner());
            if bad.as_deref() == Some(p) {
                Err(io::Error::other("acl changed"))
            } else {
                Ok(())
            }
        }
        let g = DirGuard {
            create: make_dir,
            verify,
        };
        let s = scratch("guard-later");
        let mut slot = None;
        let old = reuse_or_create(
            &mut slot,
            || PrivateDir::create_in_with(&s, "t", g),
            never_replaced,
        )
        .unwrap();
        *BAD.lock().unwrap() = Some(old.path().to_path_buf());
        assert!(old.fresh_file("readme", "html").is_err());
        let mut seen = None;
        let new = reuse_or_create(
            &mut slot,
            || PrivateDir::create_in_with(&s, "t", g),
            |p, _| seen = Some(p.to_path_buf()),
        )
        .unwrap();
        assert_eq!(seen.as_deref(), Some(old.path()));
        assert_ne!(new.path(), old.path());
        assert_eq!(std::fs::read_dir(old.path()).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn the_unix_identity_check_refuses_a_different_inode_alone() {
        let then = UnixId {
            dev: 1,
            ino: 10,
            uid: 1000,
            mode: 0o040700,
        };
        let e = unix_identity_check(then, UnixId { ino: 11, ..then }).unwrap_err();
        assert!(
            e.to_string()
                .contains("different directory under the same name")
        );
        let e = unix_identity_check(then, UnixId { dev: 2, ..then }).unwrap_err();
        assert!(
            e.to_string()
                .contains("different directory under the same name")
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_unix_identity_check_refuses_a_different_owner_alone() {
        let then = UnixId {
            dev: 1,
            ino: 10,
            uid: 1000,
            mode: 0o040700,
        };
        let e = unix_identity_check(then, UnixId { uid: 0, ..then }).unwrap_err();
        assert!(e.to_string().contains("owner differs"));
        assert!(unix_identity_check(then, then).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_different_dir_renamed_into_place_is_caught_by_its_inode() {
        use std::os::unix::fs::DirBuilderExt;
        let s = scratch("renamed");
        let d = PrivateDir::create_in(&s, "t").unwrap();
        let other = s.join("other");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&other)
            .unwrap();
        std::fs::remove_dir(d.path()).unwrap();
        std::fs::rename(&other, d.path()).unwrap();
        let e = d.still_ours().unwrap_err();
        assert!(
            e.to_string()
                .contains("different directory under the same name")
        );
        assert!(d.fresh_file("readme", "html").is_err());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }
}

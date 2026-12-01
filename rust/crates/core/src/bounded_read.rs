// =============================================================================
// PinnacleCyPat - Bounded reads of files a user controls
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Capped, non-blocking reads for files any local user can plant.
//!
//! README discovery reads shortcuts from every `/home/*/Desktop`, which any
//! local user can write. A FIFO named `README.desktop` hung discovery. A
//! symlink to `/dev/zero` exhausted memory. One to `/dev/watchdog` got opened,
//! and opening that device can arm a reboot.
//!
//! Reads go in two stages:
//! 1. Stat by path. `std::fs::metadata` follows symlinks and never opens, so a
//!    directory, FIFO, socket, device or a symlink to one is refused without
//!    being opened. A regular file over the cap is refused. An empty file is
//!    returned as empty without being opened (`/proc` pseudo-files report 0).
//! 2. Open and check again. Only a small regular file is opened, non-blocking
//!    on unix, judged again by `fstat` on the handle, and read through
//!    `take(cap + 1)`.
//!
//! A file over the cap is refused, never truncated: a README cut short can
//! drop the second half of the authorised-user list, and a shorter list makes
//! more accounts look unauthorised.
//!
//! One race remains: a swap to a device between the stat and the open. Closing
//! it (`O_PATH` plus a `/proc/self/fd` reopen) isn't worth the cost here.
//!
//! This mirrors `pinnacle-linux`'s `read_key_file` (UG02e).

use std::path::Path;

/// `.url`, `.desktop` and `.lnk` files are a few hundred bytes to a few KB.
pub const SHORTCUT_CAP: u64 = 64 * 1024;
/// A README is tens of KB; saved with inlined images, a few MB.
pub const README_CAP: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The stat, open or read failed (NotFound for a missing path or a
    /// dangling symlink).
    Io(std::io::ErrorKind),
    /// A directory, FIFO, socket or device, or a symlink to one.
    NotRegular,
    /// A regular file over the cap. Refused rather than truncated.
    TooLarge { len: u64, cap: u64 },
    /// Read in full, but not UTF-8 (only from `read_utf8`).
    NotUtf8,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Io(kind) => write!(f, "{}", std::io::Error::from(*kind)),
            Refusal::NotRegular => {
                write!(
                    f,
                    "not a regular file (a directory, pipe, socket or device)"
                )
            }
            Refusal::TooLarge { len, cap } => {
                write!(f, "{len} bytes, over the {cap}-byte limit")
            }
            Refusal::NotUtf8 => write!(f, "not valid UTF-8"),
        }
    }
}

/// Decide from metadata alone. Shared by both stages.
fn judge(is_file: bool, len: u64, cap: u64) -> Result<u64, Refusal> {
    if !is_file {
        return Err(Refusal::NotRegular);
    }
    if len > cap {
        return Err(Refusal::TooLarge { len, cap });
    }
    Ok(len)
}

/// Stage 1 only: a stat of the path, never an open. Returns the length.
pub fn stat_by_path(path: &Path, cap: u64) -> Result<u64, Refusal> {
    let meta = std::fs::metadata(path).map_err(|e| Refusal::Io(e.kind()))?;
    judge(meta.is_file(), meta.len(), cap)
}

/// Both stages: the bytes of a regular file of at most `cap` bytes.
pub fn read(path: &Path, cap: u64) -> Result<Vec<u8>, Refusal> {
    use std::io::Read;
    if stat_by_path(path, cap)? == 0 {
        return Ok(Vec::new()); // never opened: /proc pseudo-files report 0
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK (0o4000) | O_NOCTTY (0o400): the Linux values on x86_64
        // and aarch64, the only unix this builds for. A FIFO swapped in after
        // the stat then fails the fstat below instead of blocking the open.
        options.custom_flags(0o4000 | 0o400);
    }
    let file = options.open(path).map_err(|e| Refusal::Io(e.kind()))?;
    let meta = file.metadata().map_err(|e| Refusal::Io(e.kind()))?;
    if judge(meta.is_file(), meta.len(), cap)? == 0 {
        return Ok(Vec::new());
    }
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| Refusal::Io(e.kind()))?;
    let len = buf.len() as u64;
    if len > cap {
        // Grew after the fstat. Refuse rather than hand back a prefix.
        return Err(Refusal::TooLarge { len, cap });
    }
    Ok(buf)
}

/// `read`, then strict UTF-8.
pub fn read_utf8(path: &Path, cap: u64) -> Result<String, Refusal> {
    String::from_utf8(read(path, cap)?).map_err(|_| Refusal::NotUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pinnacle-bounded-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_regular_file_within_the_cap_is_read_whole() {
        let dir = scratch("whole");
        let p = dir.join("a");
        std::fs::write(&p, b"hello").unwrap();
        assert_eq!(read(&p, 64), Ok(b"hello".to_vec()));
        let q = dir.join("b");
        std::fs::write(&q, [b'x'; 16]).unwrap();
        assert_eq!(read(&q, 16), Ok(vec![b'x'; 16]));
        assert_eq!(stat_by_path(&q, 16), Ok(16));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_over_the_cap_is_refused_not_truncated() {
        let dir = scratch("over");
        let p = dir.join("a");
        std::fs::write(&p, [b'x'; 17]).unwrap();
        assert_eq!(read(&p, 16), Err(Refusal::TooLarge { len: 17, cap: 16 }));
        assert_eq!(
            stat_by_path(&p, 16),
            Err(Refusal::TooLarge { len: 17, cap: 16 })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_file_reads_as_empty() {
        let dir = scratch("empty");
        let p = dir.join("a");
        std::fs::write(&p, b"").unwrap();
        assert_eq!(read(&p, 64), Ok(vec![]));
        assert_eq!(stat_by_path(&p, 64), Ok(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_path_is_not_found() {
        let dir = scratch("missing");
        assert_eq!(
            read(&dir.join("absent"), 64),
            Err(Refusal::Io(ErrorKind::NotFound))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn devices_fifos_and_directories_are_refused_by_their_stat() {
        use std::os::unix::fs::symlink;
        let dir = scratch("special");

        // This was the OOM case.
        let zero = dir.join("zero");
        symlink("/dev/zero", &zero).unwrap();
        // Stands in for /dev/watchdog: safe to stat, and never opened here.
        let null = dir.join("null");
        symlink("/dev/null", &null).unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let sublink = dir.join("sublink");
        symlink(&sub, &sublink).unwrap();

        for p in [&zero, &null, &sub, &sublink] {
            assert_eq!(stat_by_path(p, 64), Err(Refusal::NotRegular), "{p:?}");
            assert_eq!(read(p, 64), Err(Refusal::NotRegular), "{p:?}");
        }

        let dangling = dir.join("dangling");
        symlink(dir.join("nowhere"), &dangling).unwrap();
        assert_eq!(read(&dangling, 64), Err(Refusal::Io(ErrorKind::NotFound)));

        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert_eq!(stat_by_path(&fifo, 64), Err(Refusal::NotRegular));
            // On a thread with a timeout, so a regression fails, not hangs.
            let (tx, rx) = std::sync::mpsc::channel();
            let f = fifo.clone();
            std::thread::spawn(move || {
                let _ = tx.send(read(&f, 64));
            });
            let got = rx.recv_timeout(std::time::Duration::from_secs(10));
            assert_eq!(got, Ok(Err(Refusal::NotRegular)));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_utf8_refuses_invalid_utf8_and_reads_text() {
        let dir = scratch("utf8");
        let bad = dir.join("bad");
        std::fs::write(&bad, [0xFF, 0xFE, 0x41]).unwrap();
        assert_eq!(read_utf8(&bad, 64), Err(Refusal::NotUtf8));
        let good = dir.join("good");
        std::fs::write(&good, "abc").unwrap();
        assert_eq!(read_utf8(&good, 64), Ok("abc".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refusals_say_why_in_plain_words() {
        assert!(
            Refusal::NotRegular
                .to_string()
                .contains("not a regular file")
        );
        let big = Refusal::TooLarge { len: 17, cap: 16 }.to_string();
        assert!(big.contains("17") && big.contains("16-byte limit"));
        assert!(!Refusal::Io(ErrorKind::NotFound).to_string().is_empty());
    }
}

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! Where the controller runs, and connecting to it.
//!
//! - **Windows**: in this process. The exe's manifest asks for elevation, so
//!   by the time this runs the process is already an Administrator.
//! - **Linux, as root** (a developer, `sudo`, or the Xvfb screenshots): in
//!   this process as well. Starting a root helper from root through pkexec
//!   would only add a password prompt.
//! - **Linux, as the person**: in `pinnacle-cypat --helper`, started through
//!   pkexec. Root cannot open a window on Ubuntu's Wayland session, which is
//!   why the GUI and the privileged half are separate processes at all.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use pinnacle_core::platform::Platform;

use crate::{Host, HostClient};

/// The CLI binary that serves `--helper`.
pub const HELPER_NAME: &str = "pinnacle-cypat";

/// Where the install script puts it, and so what the polkit policy names.
pub const INSTALLED_HELPER: &str = "/usr/local/bin/pinnacle-cypat";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    InProcess,
    Helper,
}

/// The rule in the module comment, apart from how it is detected.
pub fn choose(windows: bool, privileged: bool) -> Choice {
    if windows || privileged {
        Choice::InProcess
    } else {
        Choice::Helper
    }
}

/// Where to look for the helper, in order: beside this exe (a release
/// unpacked into one folder, or `target/debug` in development), the installed
/// path, then `PATH`.
pub fn helper_candidates(exe_dir: Option<&Path>, path_var: Option<&OsStr>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = exe_dir {
        out.push(dir.join(HELPER_NAME));
    }
    out.push(PathBuf::from(INSTALLED_HELPER));
    if let Some(path) = path_var {
        out.extend(std::env::split_paths(path).map(|d| d.join(HELPER_NAME)));
    }
    out
}

pub fn find_helper(candidates: &[PathBuf], is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    candidates.iter().find(|p| is_file(p)).cloned()
}

/// Connect to the controller wherever [`choose`] says it is. An error is a
/// sentence to show the person beside a Retry button.
pub fn connect() -> Result<HostClient, String> {
    match choose(cfg!(windows), Host::is_privileged()) {
        Choice::InProcess => HostClient::in_process(),
        Choice::Helper => {
            let exe = std::env::current_exe().ok();
            let candidates = helper_candidates(
                exe.as_deref().and_then(Path::parent),
                std::env::var_os("PATH").as_deref(),
            );
            let helper = find_helper(&candidates, Path::is_file).ok_or_else(|| {
                format!(
                    "Could not find {HELPER_NAME} next to this program, at {INSTALLED_HELPER} \
                     or on PATH. It does the work as root; install it and try again."
                )
            })?;
            HostClient::spawn_helper(&helper)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_root_run_the_controller_in_process() {
        assert_eq!(choose(true, true), Choice::InProcess);
        // Windows never reaches the helper even if elevation were somehow
        // missing: there is no pkexec, and the session reports the missing
        // privilege itself.
        assert_eq!(choose(true, false), Choice::InProcess);
        assert_eq!(choose(false, true), Choice::InProcess);
    }

    #[test]
    fn a_linux_user_who_is_not_root_goes_through_the_helper() {
        assert_eq!(choose(false, false), Choice::Helper);
    }

    #[test]
    fn the_helper_is_looked_for_beside_the_exe_then_installed_then_on_path() {
        let path = std::env::join_paths(["/opt/a", "/opt/b"]).unwrap();
        let c = helper_candidates(Some(Path::new("/home/u/app")), Some(&path));
        assert_eq!(
            c,
            [
                "/home/u/app/pinnacle-cypat",
                "/usr/local/bin/pinnacle-cypat",
                "/opt/a/pinnacle-cypat",
                "/opt/b/pinnacle-cypat",
            ]
            .map(PathBuf::from)
        );
        let installed_and_path = |p: &Path| !p.starts_with("/home");
        assert_eq!(
            find_helper(&c, installed_and_path),
            Some(PathBuf::from(INSTALLED_HELPER))
        );
        assert_eq!(find_helper(&c, |_| false), None);
    }
}

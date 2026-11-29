// =============================================================================
// PinnacleCyPat - Security hardening (Linux)
// Author: Maxwell McCormick
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Applies the kernel, SSH and shadow-suite settings in
//! [`knowledge::HARDENING_SETTINGS`](crate::knowledge::HARDENING_SETTINGS).
//!
//! This is the Linux counterpart of the Windows registry-hardening task, and
//! the settings table plays the same role: the code here is a loop, and every
//! decision about *what* to set lives in one reviewable list.
//!
//! Two things are written to drop-in files rather than to the main
//! configuration, and both matter:
//!
//! - `sshd_config.d/00-pinnacle.conf`, because Ubuntu 22.04 and later put
//!   `Include /etc/ssh/sshd_config.d/*.conf` as the *first* line of
//!   `sshd_config` and sshd obeys the first definition of a keyword it sees,
//!   reading drop-ins in lexical order. `00-` sorts first, so this file wins
//!   over every other drop-in (`99-` lost to a stock `50-cloud-init.conf`).
//! - `sysctl.d/99-pinnacle.conf`, because those files are read in lexical order
//!   and later values win, so `99-` makes this the effective setting among the
//!   drop-ins.
//!
//! Neither drop-in is the whole story, and a scored check does not care which
//! file is "effective": it greps. `/etc/sysctl.conf` is read *after* every
//! `sysctl.d` file (so a contrary line there beats the drop-in), and a checker
//! reading `sshd_config` sees whatever that file says. So a contrary *active*
//! line for a managed key is also rewritten in the main file and in the other
//! drop-ins - never a key added to a file that lacked it.
//!
//! The one README-driven exception is remote access. An image whose scenario is
//! "this machine is administered remotely" scores SSH being *available*, and a
//! run that hardens `PermitRootLogin` while masking `ssh` loses that point -
//! the same failure the Windows port had with Remote Desktop.
//!
//! The kernel command line gets `KERNEL_BOOT_ARGS` in `/etc/default/grub`
//! itself, not a `grub.d` drop-in: the STIG greps that file, and a drop-in
//! would not satisfy it. `update-grub` runs only when a kernel entry in
//! `grub.cfg` lacks the argument, and if it fails the `/etc/default/grub` edit
//! is rolled back so the next kernel update is not the first to meet it. The
//! tool never sets a GRUB password (UBTU-22-212010): the image could no longer
//! reboot unattended.
//!
//! The desktop keys in `DESKTOP_SETTINGS` go to the dconf system database
//! through `dconf_ops`, and are locked. Each row applies only where its schema
//! exists (GNOME on Ubuntu, Cinnamon on Mint, nothing without a GUI). A missing
//! dconf-cli is a failure, never an install. The session-lock keys
//! (UBTU-22-271020, 271025) are left out, recorded Skipped once with the reason,
//! when a display-manager auto-login account has no usable password. A lock
//! there would leave the desktop locked with nothing that unlocks it.

use pinnacle_core::models::{SystemInfo, TaskResult};
use pinnacle_core::task::Task;
use pinnacle_core::{impl_task_meta, models::ReadmeData, ui};

use crate::file_ops::{self, Style};
use crate::knowledge::{
    DESKTOP_SETTINGS, DesktopSetting, HARDENING_SETTINGS, KERNEL_BOOT_ARGS, MODPROBE_DROPIN,
    MODULES_TO_BLOCK, SSHD_DROPIN, SSHD_LEGACY_DROPIN, SYSCTL_DROPIN,
};
use crate::tasks::account_permissions;
use crate::{dconf_ops, readme_services, systemd_ops, user_ops};
use async_trait::async_trait;
use pinnacle_core::remediation;

pub struct SecurityHardeningTask {
    name: String,
    description: String,
    dry_run: bool,
    readme_data: Option<ReadmeData>,
}

impl SecurityHardeningTask {
    pub fn new() -> Self {
        Self {
            name: "Security Hardening".to_string(),
            description: "Kernel, SSH and account-ageing hardening".to_string(),
            dry_run: false,
            readme_data: None,
        }
    }

    pub fn set_readme_data(&mut self, data: ReadmeData) {
        self.readme_data = Some(data);
    }

    /// Is SSH something the README wants kept working?
    fn ssh_is_required(&self) -> bool {
        readme_services::is_critical(self.readme_data.as_ref(), "ssh.service")
    }
}

impl Default for SecurityHardeningTask {
    fn default() -> Self {
        Self::new()
    }
}

/// The auto-login accounts whose password is not usable, as the reason the
/// screen lock must not be set, or `None`. `autologin` is `(account,
/// user_ops::password_state)`. Anything but `"set"` blocks, unreadable
/// included: a lock on an account with no password, or a locked one, leaves the
/// desktop locked with nothing that unlocks it, and an unreadable state can't
/// prove otherwise.
pub fn session_lock_blocker(autologin: &[(String, Option<String>)]) -> Option<String> {
    let list: Vec<String> = autologin
        .iter()
        .filter(|(_, state)| state.as_deref() != Some("set"))
        .map(|(name, state)| {
            let what = match state.as_deref() {
                Some("no password") => "no password".to_string(),
                Some("locked") => "its password is locked".to_string(),
                None => "its password could not be read from /etc/shadow".to_string(),
                Some(other) => other.to_string(),
            };
            format!("'{name}' ({what})")
        })
        .collect();
    if list.is_empty() {
        return None;
    }
    Some(format!(
        "the display manager logs {} in automatically with no usable password, so a screen lock would leave the desktop locked with nothing to unlock it; set a password by hand, then run again",
        list.join(", ")
    ))
}

/// The desktop rows for this machine: every row, or every row but the
/// session-lock ones when the lock is blocked.
pub fn desktop_rows_for(lock_blocked: bool) -> Vec<&'static DesktopSetting> {
    DESKTOP_SETTINGS
        .iter()
        .filter(|r| !(lock_blocked && r.session_lock))
        .collect()
}

/// `session_lock_blocker` for the machine as it stands.
async fn session_lock_blocker_now() -> Option<String> {
    let mut states = Vec::new();
    for name in account_permissions::autologin_accounts().await {
        let state = user_ops::password_state(&name).await;
        states.push((name, state));
    }
    // An unreadable display-manager config means auto-login is unknown, which
    // blocks just as an unusable password does.
    if let Some(why) = account_permissions::autologin_config_unreadable().await {
        return Some(why);
    }
    session_lock_blocker(&states)
}

/// The desktop rows this run enforces. This is called from
/// `read_system_state`, the dry run, the real run and `verify`, so it must not
/// record anything: the guard's Skipped is recorded by `enforce_desktop` (only
/// the `execute` paths), or each Skipped would be logged several times per run.
async fn desktop_rows() -> Vec<&'static DesktopSetting> {
    desktop_rows_for(session_lock_blocker_now().await.is_some())
}

/// Enforce the desktop rows. The auto-login guard's Skipped is recorded here,
/// once per run: this is the only caller that records.
async fn enforce_desktop() -> Result<(), String> {
    let blocker = session_lock_blocker_now().await;
    if let Some(why) = &blocker {
        ui::markup_line(&format!(
            "[yellow]⚠ Screen lock not set: {}[/]",
            ui::escape(why)
        ));
        remediation::record_skipped(
            "dconf:session lock",
            "screen lock on, immediate, after 10 minutes idle, and locked (UBTU-22-271020, 271025)",
            why,
        );
    }
    dconf_ops::enforce(&desktop_rows_for(blocker.is_some())).await
}

#[async_trait]
impl Task for SecurityHardeningTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let mut lines = Vec::new();
        for setting in HARDENING_SETTINGS {
            let state = file_ops::read(setting.path, setting.style, setting.key)
                .await
                .unwrap_or_else(|| "unreadable".to_string());
            lines.push(format!("{}:{} = {}", setting.path, setting.key, state));
        }
        lines.push(format!(
            "{GRUB_DEFAULT}: {}",
            grub_default_state()
                .await
                .unwrap_or_else(|| "unreadable".into())
        ));
        lines.push(format!(
            "dconf desktop settings: {}",
            dconf_ops::describe(&desktop_rows().await).await
        ));
        SystemInfo {
            raw_output: Some(lines.join("\n")),
            ..Default::default()
        }
    }

    async fn execute(&mut self) -> TaskResult {
        let mut result = TaskResult {
            task_name: self.name.clone(),
            success: true,
            items_attempted: HARDENING_SETTINGS.len() as i32,
            ..Default::default()
        };

        if self.dry_run {
            // `file_ops::set` records a Skipped entry per setting during a dry
            // run and writes nothing, so the ledger still shows what would have
            // happened - which is the point of the mode.
            for setting in HARDENING_SETTINGS {
                let _ = file_ops::set(
                    setting.path,
                    setting.style,
                    setting.key,
                    setting.value,
                    setting.why,
                )
                .await;
            }
            // Same code path as the real run: every write in it goes through
            // `remediation::apply`, which records and skips during a dry run.
            let _ = fix_sysctl_precedence().await;
            let _ = fix_sshd_precedence(true).await;
            let _ = remove_legacy_sshd_dropin().await;
            let _ = harden_apache().await;
            // update-grub sits inside remediation::apply's write, so it cannot run here.
            let _ = enable_boot_audit().await;
            // Every write is inside remediation::apply, so this records and skips.
            let _ = enforce_desktop().await;
            result.message = format!(
                "DRY RUN: would apply {} hardening settings.",
                HARDENING_SETTINGS.len()
            );
            return result;
        }

        let mut failures: Vec<String> = Vec::new();
        // What the drop-in held before this run, so a configuration sshd
        // rejects can be rolled back to it.
        let dropin_before = tokio::fs::read_to_string(SSHD_DROPIN).await.ok();
        for setting in HARDENING_SETTINGS {
            match file_ops::set(
                setting.path,
                setting.style,
                setting.key,
                setting.value,
                setting.why,
            )
            .await
            {
                Ok(()) => result.items_succeeded += 1,
                Err(e) => {
                    // Record it. A failure counted for the on-screen tally but
                    // never pushed anywhere never reaches the summary or the log.
                    failures.push(format!("{}:{} ({e})", setting.path, setting.key));
                    ui::markup_line(&format!(
                        "[red]✗ {}: {}[/]",
                        ui::escape(setting.key),
                        ui::escape(&e)
                    ));
                }
            }
        }

        // --- kernel modules ----------------------------------------------
        //
        // Written as a whole file rather than through `file_ops::set`: a
        // modprobe drop-in is a list of directives, not a set of key/value
        // pairs, and two lines per module both name the module rather than
        // being keyed by it.
        match write_module_blacklist().await {
            Ok(()) => result.items_succeeded += 1,
            Err(e) => failures.push(format!("{MODPROBE_DROPIN} ({e})")),
        }
        result.items_attempted += 1;

        // --- login banners --------------------------------------------------
        //
        // Scored, and trivially missed: the stock `/etc/issue` on Ubuntu prints
        // the distribution and kernel version, which tells an attacker exactly
        // which exploits to try before they have authenticated.
        for path in BANNER_FILES {
            match write_banner(path).await {
                Ok(()) => result.items_succeeded += 1,
                Err(e) => failures.push(format!("{path} ({e})")),
            }
        }
        result.items_attempted += BANNER_FILES.len() as i32;

        // --- precedence ---------------------------------------------------------
        //
        // The drop-ins are written; now take away the contrary lines that a
        // checker (or sysctl, for `/etc/sysctl.conf`) would still see.
        result.items_attempted += 1;
        match fix_sysctl_precedence().await {
            Ok(n) => {
                result.items_succeeded += 1;
                if n > 0 {
                    ui::markup_line(&format!(
                        "[green]✓ Rewrote {n} contrary sysctl line(s) in other files[/]"
                    ));
                }
            }
            Err(e) => failures.push(format!("sysctl precedence ({e})")),
        }

        result.items_attempted += 1;
        let mut ssh_rolled_back = false;
        match fix_sshd_precedence(false).await {
            Ok(mut snapshots) => {
                snapshots.push((SSHD_DROPIN.to_string(), dropin_before));
                if sshd_config_is_valid().await {
                    result.items_succeeded += 1;
                    if let Err(e) = remove_legacy_sshd_dropin().await {
                        failures.push(format!("{SSHD_LEGACY_DROPIN} ({e})"));
                    }
                } else {
                    // sshd that cannot parse its configuration refuses to start,
                    // and the next reboot (or reload) locks the machine out.
                    ssh_rolled_back = true;
                    restore_files(&snapshots).await;
                    failures.push("sshd -t rejected the new configuration; rolled back".into());
                    ui::markup_line(
                        "[red]✗ sshd -t rejected the new configuration. The SSH changes \
                         were rolled back.[/]",
                    );
                }
            }
            Err(e) => failures.push(format!("sshd precedence ({e})")),
        }

        // --- apache -------------------------------------------------------------
        result.items_attempted += 1;
        match harden_apache().await {
            Ok(()) => result.items_succeeded += 1,
            Err(e) => failures.push(format!("apache ({e})")),
        }

        // --- boot ---------------------------------------------------------------
        result.items_attempted += 1;
        match enable_boot_audit().await {
            Ok(()) => result.items_succeeded += 1,
            Err(e) => failures.push(format!("GRUB {} ({e})", args_text(KERNEL_BOOT_ARGS))),
        }

        // --- desktop ------------------------------------------------------------
        result.items_attempted += 1;
        match enforce_desktop().await {
            Ok(()) => result.items_succeeded += 1,
            Err(e) => failures.push(format!("dconf desktop settings ({e})")),
        }

        // A written sysctl file changes nothing until it is loaded. Without
        // this the settings are correct on the next boot and wrong right now,
        // and a scored check that reads the live value sees the old one.
        // `--system` rather than `-p <dropin>`: it reads every file in the
        // order the boot does, so the live value is what a reboot would give.
        if result.items_succeeded > 0 {
            let (loaded, _o, _e) =
                pinnacle_core::command::execute("sysctl", Some("--system")).await;
            if !loaded {
                ui::markup_line(
                    "[yellow]⚠ sysctl settings are written but could not be loaded; \
                     they take effect at the next boot.[/]",
                );
            }
        }

        // Restart sshd so the new configuration is live - but only if it was
        // already running. Starting it on an image where it was deliberately
        // off would open a service the round may well be scoring as closed.
        if ssh_rolled_back {
            // Nothing new to load; the running daemon still has what it had.
        } else if systemd_ops::is_active("ssh.service").await {
            let (ok, _o, _e) =
                pinnacle_core::command::execute("systemctl", Some("reload-or-restart ssh.service"))
                    .await;
            if ok {
                ui::markup_line("[green]✓ Reloaded ssh with the new configuration[/]");
            } else {
                // A reload that fails usually means the drop-in has a syntax
                // error, which would leave sshd refusing to start on reboot.
                ui::markup_line(&format!(
                    "[yellow]⚠ ssh did not reload. Check {SSHD_DROPIN} with `sshd -t`.[/]"
                ));
            }
        } else if self.ssh_is_required() {
            ui::markup_line(
                "[yellow]⚠ The README calls SSH critical, but the service is not running. \
                 Service Management will start it.[/]",
            );
        }

        result.success = failures.is_empty();
        result.message = if failures.is_empty() {
            format!("Applied {} hardening settings.", result.items_succeeded)
        } else {
            format!(
                "Applied {} of {} settings; {} failed.",
                result.items_succeeded,
                HARDENING_SETTINGS.len(),
                failures.len()
            )
        };
        if !failures.is_empty() {
            result.error_details = Some(failures.join("; "));
        }
        result
    }

    async fn verify(&mut self) -> bool {
        // Read every setting back out of the file rather than trusting that the
        // writes returned Ok. This is the step that catches a value written to
        // a drop-in that something later in the run overrode.
        for setting in HARDENING_SETTINGS {
            let state = file_ops::read(setting.path, setting.style, setting.key).await;
            if state.as_deref() != Some(setting.value) {
                return false;
            }
        }
        // ...and the files that could still contradict them.
        sysctl_conflicts_on_disk().await.is_empty()
            && sshd_conflicts_on_disk().await.is_empty()
            && boot_audit_holds().await
            && dconf_ops::holds(&desktop_rows().await).await
    }
}

// =============================================================================
// Precedence: contrary lines in the files a drop-in does not replace
// =============================================================================

/// The sysctl settings, as `(key, value)`.
fn sysctl_wanted() -> Vec<(&'static str, &'static str)> {
    HARDENING_SETTINGS
        .iter()
        .filter(|s| s.path == SYSCTL_DROPIN)
        .map(|s| (s.key, s.value))
        .collect()
}

/// The sshd settings, as `(key, value)`.
fn sshd_wanted() -> Vec<(&'static str, &'static str)> {
    HARDENING_SETTINGS
        .iter()
        .filter(|s| s.path == SSHD_DROPIN)
        .map(|s| (s.key, s.value))
        .collect()
}

/// Collapse runs of whitespace, so `1  ` and `1` compare as written rather than
/// as spaced.
fn squash(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Which `(path, key)` pairs carry an active value other than the wanted one.
///
/// Only keys already present are reported: a file that does not mention a key is
/// not contradicting it, and adding the key there would just be noise.
pub fn sysctl_conflicts(
    files: &[(String, String)],
    wanted: &[(&str, &str)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (path, text) in files {
        for (key, value) in wanted {
            let contrary = file_ops::active_values(text, Style::Equals, key)
                .iter()
                .any(|v| squash(v) != squash(value));
            if contrary {
                out.push((path.clone(), (*key).to_string()));
            }
        }
    }
    out
}

/// The part of an sshd config that applies to everyone: everything before the
/// first `Match` line. After it, keywords apply only to the matching
/// connections, which is a different decision from the server-wide one.
pub fn sshd_global_section(text: &str) -> &str {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if is_match_line(line) {
            return &text[..offset];
        }
        offset += line.len();
    }
    text
}

fn is_match_line(line: &str) -> bool {
    if !file_ops::is_active(line) {
        return false;
    }
    line.split_whitespace()
        .next()
        .is_some_and(|k| k.eq_ignore_ascii_case("Match"))
}

fn sshd_contrary(text: &str, wanted: &[(&str, &str)]) -> Vec<String> {
    wanted
        .iter()
        .filter(|(key, value)| {
            file_ops::active_values(text, Style::Space, key)
                .iter()
                .any(|v| !squash(v).eq_ignore_ascii_case(&squash(value)))
        })
        .map(|(key, _)| (*key).to_string())
        .collect()
}

/// `(path, key)` pairs whose *global* active value is contrary to the wanted one.
pub fn sshd_conflicts(
    files: &[(String, String)],
    wanted: &[(&str, &str)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (path, text) in files {
        for key in sshd_contrary(sshd_global_section(text), wanted) {
            out.push((path.clone(), key));
        }
    }
    out
}

/// `(path, key)` pairs overridden inside a `Match` block. Not rewritten - a
/// `Match` override is usually deliberate and scoped - but worth saying.
pub fn sshd_match_overrides(
    files: &[(String, String)],
    wanted: &[(&str, &str)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (path, text) in files {
        let scoped = &text[sshd_global_section(text).len()..];
        for key in sshd_contrary(scoped, wanted) {
            out.push((path.clone(), key));
        }
    }
    out
}

/// Rewrite every contrary *global* line for a wanted key, leaving `Match`
/// blocks, comments and other keys alone. The original line stays as a comment.
pub fn rewrite_sshd_conflicts(text: &str, wanted: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len() + 64);
    let mut in_match = false;
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_end_matches(['\n', '\r']);
        if is_match_line(line) {
            in_match = true;
        }
        let replacement = if in_match || !file_ops::is_active(line) {
            None
        } else {
            let mut parts = line.trim().splitn(2, char::is_whitespace);
            let key = parts.next().unwrap_or("");
            let current = squash(parts.next().unwrap_or(""));
            wanted
                .iter()
                .find(|(k, v)| {
                    k.eq_ignore_ascii_case(key) && !current.eq_ignore_ascii_case(&squash(v))
                })
                .copied()
        };
        match replacement {
            Some((key, value)) => {
                let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                out.push_str(&format!("# {line}    # superseded by PinnacleCyPat\n"));
                out.push_str(&format!("{indent}{key} {value}\n"));
            }
            None => out.push_str(raw),
        }
    }
    out
}

/// Every `*.conf` in a directory, sorted, as canonical paths. Canonical so that
/// `sysctl.d/99-sysctl.conf -> ../sysctl.conf` is edited at its target: writing
/// "through" the link by rename would replace the link with a regular file.
async fn conf_files(dir: &str) -> Vec<String> {
    let mut found = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "conf") {
                found.push(path);
            }
        }
    }
    found.sort();
    let mut canon: Vec<String> = Vec::new();
    for p in found {
        if let Ok(c) = tokio::fs::canonicalize(&p).await {
            let c = c.to_string_lossy().into_owned();
            if !canon.contains(&c) {
                canon.push(c);
            }
        }
    }
    canon
}

async fn read_all(paths: Vec<String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for path in paths {
        if let Ok(text) = tokio::fs::read_to_string(&path).await {
            out.push((path, text));
        }
    }
    out
}

async fn canonical_or(path: &str) -> String {
    tokio::fs::canonicalize(path)
        .await
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

/// The sysctl files other than our own drop-in.
async fn other_sysctl_files() -> Vec<(String, String)> {
    let mut paths = conf_files("/etc/sysctl.d").await;
    let main = canonical_or("/etc/sysctl.conf").await;
    if !paths.contains(&main) {
        paths.push(main);
    }
    let own = canonical_or(SYSCTL_DROPIN).await;
    paths.retain(|p| *p != own);
    read_all(paths).await
}

/// The sshd files other than our own drop-in and the legacy one.
async fn other_sshd_files() -> Vec<(String, String)> {
    let mut paths = conf_files("/etc/ssh/sshd_config.d").await;
    let main = canonical_or("/etc/ssh/sshd_config").await;
    if !paths.contains(&main) {
        paths.insert(0, main);
    }
    paths.retain(|p| p != SSHD_DROPIN && p != SSHD_LEGACY_DROPIN);
    read_all(paths).await
}

async fn sysctl_conflicts_on_disk() -> Vec<(String, String)> {
    sysctl_conflicts(&other_sysctl_files().await, &sysctl_wanted())
}

async fn sshd_conflicts_on_disk() -> Vec<(String, String)> {
    sshd_conflicts(&other_sshd_files().await, &sshd_wanted())
}

/// Rewrite contrary sysctl lines elsewhere. Returns how many keys were rewritten.
async fn fix_sysctl_precedence() -> Result<usize, String> {
    let wanted = sysctl_wanted();
    let conflicts = sysctl_conflicts(&other_sysctl_files().await, &wanted);
    let mut first_error = None;
    for (path, key) in &conflicts {
        let value = wanted
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
            .unwrap_or_default();
        let why = "another file must not contradict the hardened value";
        if let Err(e) = file_ops::set(path, Style::Equals, key, value, why).await {
            ui::markup_line(&format!(
                "[red]✗ {}:{}: {}[/]",
                ui::escape(path),
                ui::escape(key),
                ui::escape(&e)
            ));
            first_error.get_or_insert(e);
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(conflicts.len()),
    }
}

/// Rewrite contrary global sshd lines elsewhere. Returns the prior contents of
/// every file it changed, for rollback.
async fn fix_sshd_precedence(dry_run: bool) -> Result<Vec<(String, Option<String>)>, String> {
    let wanted = sshd_wanted();
    let files = other_sshd_files().await;

    for (path, key) in sshd_match_overrides(&files, &wanted) {
        ui::markup_line(&format!(
            "[yellow]⚠ {} sets {} inside a Match block; left alone, since it applies only to \
             matching connections.[/]",
            ui::escape(&path),
            ui::escape(&key)
        ));
    }

    let mut snapshots = Vec::new();
    let mut first_error = None;
    let paths: std::collections::BTreeSet<String> = sshd_conflicts(&files, &wanted)
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    for path in paths {
        let original = files
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, t)| t.clone())
            .unwrap_or_default();
        let wanted_ref = &wanted;
        let result = remediation::apply(
            &path,
            "no contrary SSH keyword before the hardened one is read",
            || async {
                let text = tokio::fs::read_to_string(&path).await.ok()?;
                let n = sshd_conflicts(&[(path.clone(), text)], wanted_ref).len();
                Some(format!("{n} contrary keyword(s)"))
            },
            |state| state == "0 contrary keyword(s)",
            "rewrote contrary global keywords, keeping the originals as comments",
            || async {
                let updated = rewrite_sshd_conflicts(&original, wanted_ref);
                file_ops::back_up(&path, &original).await?;
                file_ops::write_atomically(&path, &updated).await
            },
        )
        .await;
        match result {
            Ok(()) if !dry_run => snapshots.push((path.clone(), Some(original))),
            Ok(()) => {}
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        Some(e) => {
            // Partial edits are worse than none: put back what was changed.
            restore_files(&snapshots).await;
            Err(e)
        }
        None => Ok(snapshots),
    }
}

/// Does sshd accept its configuration? A host without sshd has nothing to break.
async fn sshd_config_is_valid() -> bool {
    let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());
    let Some(sshd) = sshd else {
        return true;
    };
    pinnacle_core::command::execute(sshd, Some("-t")).await.0
}

/// Put files back as they were: contents restored, or the file removed if it did
/// not exist before.
async fn restore_files(snapshots: &[(String, Option<String>)]) {
    for (path, original) in snapshots {
        match original {
            Some(text) => {
                let _ = file_ops::write_atomically(path, text).await;
            }
            None => {
                let _ = tokio::fs::remove_file(path).await;
            }
        }
    }
}

/// Remove the `99-pinnacle.conf` an earlier version wrote.
async fn remove_legacy_sshd_dropin() -> Result<(), String> {
    remediation::apply(
        SSHD_LEGACY_DROPIN,
        "no stale second copy of the SSH settings",
        || async {
            Some(
                if std::path::Path::new(SSHD_LEGACY_DROPIN).exists() {
                    "present"
                } else {
                    "absent"
                }
                .to_string(),
            )
        },
        |state| state == "absent",
        "removed the legacy drop-in; 00-pinnacle.conf replaces it",
        || async {
            tokio::fs::remove_file(SSHD_LEGACY_DROPIN)
                .await
                .map_err(|e| format!("could not remove {SSHD_LEGACY_DROPIN}: {e}"))
        },
    )
    .await
}

// =============================================================================
// Apache
// =============================================================================

const APACHE_DIR: &str = "/etc/apache2";
const APACHE_SECURITY_CONF: &str = "/etc/apache2/conf-available/security.conf";
const APACHE_SECURITY_ENABLED: &str = "/etc/apache2/conf-enabled/security.conf";

/// What stops Apache announcing its version and modules in headers and error
/// pages, as `(key, value, why)`.
pub const APACHE_SETTINGS: &[(&str, &str, &str)] = &[
    (
        "ServerSignature",
        "Off",
        "error pages do not print the server version",
    ),
    (
        "ServerTokens",
        "Prod",
        "the Server header says only 'Apache', not the version and modules",
    ),
];

/// Harden Apache if it is installed. Does nothing otherwise.
async fn harden_apache() -> Result<(), String> {
    if !std::path::Path::new(APACHE_DIR).is_dir() {
        return Ok(());
    }
    let mut first_error = None;
    for (key, value, why) in APACHE_SETTINGS {
        if let Err(e) = file_ops::set(APACHE_SECURITY_CONF, Style::Space, key, value, why).await {
            first_error.get_or_insert(e);
        }
    }

    // Settings in a conf-available file do nothing until it is enabled.
    let enabled = remediation::apply(
        APACHE_SECURITY_ENABLED,
        "the security configuration is enabled, so its settings are read",
        || async {
            Some(
                if std::path::Path::new(APACHE_SECURITY_ENABLED).exists() {
                    "enabled"
                } else {
                    "not enabled"
                }
                .to_string(),
            )
        },
        |state| state == "enabled",
        "ran a2enconf security",
        || async {
            let (ok, _o, e) = pinnacle_core::command::execute("a2enconf", Some("security")).await;
            if ok {
                Ok(())
            } else {
                Err(e.unwrap_or_else(|| "a2enconf failed".to_string()))
            }
        },
    )
    .await;
    if let Err(e) = enabled {
        first_error.get_or_insert(e);
    }

    if first_error.is_none()
        && !pinnacle_core::run_log::dry_run()
        && systemd_ops::is_active("apache2.service").await
    {
        let (ok, _o, _e) =
            pinnacle_core::command::execute("systemctl", Some("reload apache2.service")).await;
        if ok {
            ui::markup_line("[green]✓ Reloaded apache2 with ServerTokens Prod[/]");
        } else {
            ui::markup_line("[yellow]⚠ apache2 did not reload; check `apache2ctl configtest`.[/]");
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// =============================================================================
// Boot: the kernel command line
// =============================================================================

/// What `update-grub` builds the boot menu from.
const GRUB_DEFAULT: &str = "/etc/default/grub";
/// The generated menu. The same path on BIOS and UEFI Ubuntu and Mint: the EFI
/// stub only `configfile`s it.
const GRUB_CFG: &str = "/boot/grub/grub.cfg";
/// `_LINUX` reaches every kernel entry, recovery included; `_DEFAULT` only the
/// normal ones. UBTU-22-212015 checks both.
const GRUB_CMDLINE_KEYS: &[&str] = &["GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"];
/// The `/etc/default/grub` state that counts as compliant.
const BOOT_ARGS_OK: &str = "set on both kernel command lines";

/// One line of `/etc/default/grub`, as far as one command-line key goes.
#[derive(Debug, PartialEq)]
enum CmdlineLine<'a> {
    /// Not an active assignment of this key.
    Other,
    /// `head` runs through the `=`; `quote` is `"`/`'` or `None` when bare;
    /// `inner` is the arguments; `tail` follows the closing quote.
    Value {
        head: &'a str,
        quote: Option<char>,
        inner: &'a str,
        tail: &'a str,
    },
    /// Assigned in a form this tool will not rewrite.
    Unsupported,
}

/// The arguments as `name=value`, space separated.
fn args_text(args: &[(&str, &str, &str)]) -> String {
    args.iter()
        .map(|(n, v, _)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Is `name=value` present, with no token that contradicts it?
fn has_arg<'a>(tokens: impl Iterator<Item = &'a str>, name: &str, value: &str) -> bool {
    let prefix = format!("{name}=");
    let want = format!("{name}={value}");
    let mut found = false;
    for t in tokens {
        if t == want {
            found = true;
        } else if t.starts_with(&prefix) {
            return false;
        }
    }
    found
}

/// Does `line` name `key` as a whole shell word?
fn mentions_key(line: &str, key: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(key).any(|(i, _)| {
        !line[..i].chars().next_back().is_some_and(word)
            && !line[i + key.len()..].chars().next().is_some_and(word)
    })
}

fn parse_cmdline_line<'a>(line: &'a str, key: &str) -> CmdlineLine<'a> {
    if !file_ops::is_active(line) {
        return CmdlineLine::Other;
    }
    // Any mention of the key as a whole word counts, not just `KEY=`: `export
    // KEY=`, `KEY+=`, `if ...; then KEY=` and `$KEY` all change what the shell
    // ends up with, and appending a line after one of them would silently
    // replace the existing arguments. `GRUB_CMDLINE_LINUX_DEFAULT` is not a
    // mention of `GRUB_CMDLINE_LINUX`: the next char is `_`.
    if !mentions_key(line, key) {
        return CmdlineLine::Other;
    }
    // `export KEY=...` is a plain assignment that is also exported, so it is
    // edited in place like any other.
    let body = line.trim_start();
    let body = match body.strip_prefix("export") {
        Some(r) if r.starts_with(char::is_whitespace) => r.trim_start(),
        _ => body,
    };
    let Some(value) = body.strip_prefix(key).and_then(|r| r.strip_prefix('=')) else {
        return CmdlineLine::Unsupported;
    };
    let head = &line[..line.len() - value.len()];
    let (quote, inner, tail) = match value.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let rest = &value[1..];
            let Some(end) = rest.find(q) else {
                return CmdlineLine::Unsupported;
            };
            (Some(q), &rest[..end], &rest[end + 1..])
        }
        _ => {
            let end = value.find(char::is_whitespace).unwrap_or(value.len());
            let inner = &value[..end];
            if inner.contains(['"', '\'', '$']) {
                return CmdlineLine::Unsupported;
            }
            (None, inner, &value[end..])
        }
    };
    if inner.contains(['\\', '`', '$']) {
        return CmdlineLine::Unsupported;
    }
    let t = tail.trim_start();
    if !(t.is_empty() || t.starts_with('#')) {
        return CmdlineLine::Unsupported;
    }
    CmdlineLine::Value {
        head,
        quote,
        inner,
        tail,
    }
}

/// The arguments with every wanted one set, in place, and nothing else touched.
fn with_args(inner: &str, args: &[(&str, &str, &str)]) -> String {
    if args
        .iter()
        .all(|(n, v, _)| has_arg(inner.split_whitespace(), n, v))
    {
        return inner.to_string();
    }
    let mut tokens: Vec<String> = inner.split_whitespace().map(str::to_string).collect();
    for (name, value, _) in args {
        let prefix = format!("{name}=");
        let mut found = false;
        tokens.retain_mut(|t| {
            if !t.starts_with(&prefix) {
                return true;
            }
            if found {
                return false;
            }
            found = true;
            *t = format!("{name}={value}");
            true
        });
        if !found {
            tokens.push(format!("{name}={value}"));
        }
    }
    tokens.join(" ")
}

/// What is wrong with `/etc/default/grub`, empty when compliant.
fn boot_arg_problems(text: &str, args: &[(&str, &str, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    for key in GRUB_CMDLINE_KEYS {
        let parses: Vec<_> = text
            .lines()
            .map(|l| parse_cmdline_line(l, key))
            .filter(|p| *p != CmdlineLine::Other)
            .collect();
        if parses.is_empty() {
            problems.push(format!("{key} is absent"));
            continue;
        }
        if parses.len() > 1 || parses.contains(&CmdlineLine::Unsupported) {
            problems.push(format!("{key} has a value this tool will not edit"));
            continue;
        }
        let lacking = parses.iter().any(|p| match p {
            CmdlineLine::Value { inner, .. } => !args
                .iter()
                .all(|(n, v, _)| has_arg(inner.split_whitespace(), n, v)),
            _ => false,
        });
        if lacking {
            problems.push(format!("{key} lacks {}", args_text(args)));
        }
    }
    problems
}

/// `/etc/default/grub` with the arguments on both command lines. Anything it
/// cannot parse safely is refused rather than guessed at.
fn with_boot_args(text: &str, args: &[(&str, &str, &str)]) -> Result<String, String> {
    // One plain assignment per key, or nothing is written: a second assignment
    // or a form this tool does not understand needs a human.
    for key in GRUB_CMDLINE_KEYS {
        let parses: Vec<_> = text
            .lines()
            .map(|l| parse_cmdline_line(l, key))
            .filter(|p| *p != CmdlineLine::Other)
            .collect();
        if parses.len() > 1 || parses.contains(&CmdlineLine::Unsupported) {
            return Err(format!(
                "{key} in {GRUB_DEFAULT} is assigned in a form this tool will not rewrite \
                 (more than one assignment, export, +=, $ expansion, command substitution, \
                 a conditional or a multi-line value); it needs a manual edit"
            ));
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen = [false; GRUB_CMDLINE_KEYS.len()];
    for line in text.lines() {
        let mut rebuilt = None;
        for (i, key) in GRUB_CMDLINE_KEYS.iter().enumerate() {
            match parse_cmdline_line(line, key) {
                CmdlineLine::Other => {}
                CmdlineLine::Unsupported => unreachable!("refused above"),
                CmdlineLine::Value {
                    head,
                    quote,
                    inner,
                    tail,
                } => {
                    seen[i] = true;
                    let edited = with_args(inner, args);
                    if edited != inner {
                        let q = quote.unwrap_or('"');
                        rebuilt = Some(format!("{head}{q}{edited}{q}{tail}"));
                    }
                }
            }
        }
        out.push(rebuilt.unwrap_or_else(|| line.to_string()));
    }
    for (i, key) in GRUB_CMDLINE_KEYS.iter().enumerate() {
        if seen[i] {
            continue;
        }
        if out.last().is_some_and(|l| !l.trim().is_empty()) {
            out.push(String::new());
        }
        out.push("# set by PinnacleCyPat".to_string());
        out.push(format!("{key}=\"{}\"", args_text(args)));
    }
    Ok(out.join("\n") + "\n")
}

/// `(missing, total)` kernel entries in a generated `grub.cfg`. memtest86+
/// entries are not kernels and never get the command line.
fn kernel_entries_missing(cfg: &str, args: &[(&str, &str, &str)]) -> (usize, usize) {
    let (mut missing, mut total) = (0, 0);
    for line in cfg.lines() {
        let mut tokens = line.split_whitespace();
        if !matches!(tokens.next(), Some("linux" | "linuxefi" | "linux16")) {
            continue;
        }
        let is_kernel = tokens
            .next()
            .and_then(|image| image.rsplit('/').next())
            .is_some_and(|name| name.starts_with("vmlinuz"));
        if !is_kernel {
            continue;
        }
        total += 1;
        let rest: Vec<&str> = tokens.collect();
        if !args
            .iter()
            .all(|(n, v, _)| has_arg(rest.iter().copied(), n, v))
        {
            missing += 1;
        }
    }
    (missing, total)
}

fn update_grub_path() -> Option<&'static str> {
    ["/usr/sbin/update-grub", "/sbin/update-grub"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
}

async fn grub_default_state() -> Option<String> {
    let text = tokio::fs::read_to_string(GRUB_DEFAULT).await.ok()?;
    let problems = boot_arg_problems(&text, KERNEL_BOOT_ARGS);
    Some(if problems.is_empty() {
        BOOT_ARGS_OK.to_string()
    } else {
        problems.join("; ")
    })
}

async fn grub_cfg_state() -> Option<String> {
    let text = match tokio::fs::read_to_string(GRUB_CFG).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some("no grub.cfg".to_string());
        }
        Err(_) => return None,
    };
    let args = args_text(KERNEL_BOOT_ARGS);
    Some(match kernel_entries_missing(&text, KERNEL_BOOT_ARGS) {
        (_, 0) => "no kernel entries".to_string(),
        (0, t) => format!("all {t} kernel entries carry {args}"),
        (m, t) => format!("{m} of {t} kernel entries lack {args}"),
    })
}

/// Put `KERNEL_BOOT_ARGS` on the kernel command line and into the boot menu.
async fn enable_boot_audit() -> Result<(), String> {
    let args = args_text(KERNEL_BOOT_ARGS);
    let why = KERNEL_BOOT_ARGS
        .iter()
        .map(|(_, _, w)| *w)
        .collect::<Vec<_>>()
        .join("; ");
    let intent = format!("{args} on GRUB_CMDLINE_LINUX and GRUB_CMDLINE_LINUX_DEFAULT ({why})");
    if !std::path::Path::new(GRUB_DEFAULT).exists() {
        remediation::record_skipped(GRUB_DEFAULT, &intent, "this host does not boot with GRUB");
        return Ok(());
    }
    let Some(update_grub) = update_grub_path() else {
        remediation::record_skipped(
            GRUB_DEFAULT,
            &intent,
            "update-grub is not installed, so the setting could not reach the boot menu",
        );
        return Ok(());
    };
    let original = tokio::fs::read_to_string(GRUB_DEFAULT)
        .await
        .map_err(|e| format!("could not read {GRUB_DEFAULT}: {e}"))?;
    let updated = with_boot_args(&original, KERNEL_BOOT_ARGS);
    if let Err(why) = &updated {
        // Leave the file untouched and say so, in the ledger as well as on screen.
        remediation::record_finding(
            GRUB_DEFAULT,
            &intent,
            false,
            &format!("needs a manual edit: {why}"),
        );
        return Err(why.clone());
    }
    let (original_ref, updated_ref) = (&original, &updated);
    remediation::apply(
        GRUB_DEFAULT,
        &intent,
        grub_default_state,
        |s| s == BOOT_ARGS_OK,
        &format!("added {args} to both command lines, keeping the existing arguments"),
        || async move {
            let updated = updated_ref.clone()?;
            file_ops::back_up(GRUB_DEFAULT, original_ref).await?;
            file_ops::write_atomically(GRUB_DEFAULT, &updated).await
        },
    )
    .await?;
    let changed_default =
        !pinnacle_core::run_log::dry_run() && updated.as_ref().is_ok_and(|u| u != &original);

    // The setting does nothing until it is in the generated menu. Only
    // regenerated when an entry lacks it, so a compliant menu is never rebuilt.
    let update_grub_failed = std::sync::atomic::AtomicBool::new(false);
    let update_grub_failed_ref = &update_grub_failed;
    let regenerated = remediation::apply(
        GRUB_CFG,
        &format!("every kernel entry in the boot menu carries {args}"),
        grub_cfg_state,
        |s| s.starts_with("all "),
        "ran update-grub",
        || async move {
            let mode_before = file_ops::file_mode(GRUB_CFG).await;
            let (ok, _out, err) = pinnacle_core::command::execute(update_grub, None).await;
            if !ok {
                update_grub_failed_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                // grub-mkconfig narrates every image it finds; the error is last.
                return Err(err
                    .as_deref()
                    .and_then(|e| e.lines().rev().find(|l| !l.trim().is_empty()))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_else(|| "update-grub failed".to_string()));
            }
            // grub-mkconfig leaves grub.cfg 0444; File Permissions keeps it 0600
            // (CRITICAL_FILE_MODES), and a run of -H alone must not undo that.
            if let Some(mode) = mode_before
                && mode & 0o077 == 0
            {
                file_ops::set_file_mode(GRUB_CFG, mode & 0o7777)
                    .await
                    .map_err(|e| {
                        format!(
                            "update-grub ran, but {GRUB_CFG} could not be put back to {:o}: {e}",
                            mode & 0o777
                        )
                    })?;
            }
            Ok(())
        },
    )
    .await;
    if let (Err(e), true, true) = (
        &regenerated,
        changed_default,
        update_grub_failed.load(std::sync::atomic::Ordering::Relaxed),
    ) {
        // Leave the two files agreeing, so the next kernel update's
        // update-grub is not the first to meet the edit.
        let rolled_back = file_ops::write_atomically(GRUB_DEFAULT, &original).await;
        let now = grub_default_state()
            .await
            .unwrap_or_else(|| "unreadable".into());
        let (outcome_text, line) = match &rolled_back {
            Ok(()) => (
                format!("rolled back after update-grub failed ({e}); reads: {now}"),
                "[yellow]⚠ update-grub failed; /etc/default/grub was put back as it was.[/]"
                    .to_string(),
            ),
            Err(re) => (
                format!(
                    "update-grub failed ({e}) and the rollback also failed ({re}); reads: {now}"
                ),
                format!(
                    "[red]✗ update-grub failed and /etc/default/grub could not be put back \
                     ({}). The edit is still in place; the original is at \
                     /etc/default/grub.pinnacle.bak[/]",
                    ui::escape(re)
                ),
            ),
        };
        ui::markup_line(&line);
        // The earlier Fixed record no longer describes the disk.
        pinnacle_core::run_log::record_fix(
            GRUB_DEFAULT,
            &intent,
            Some(original.clone()),
            "restored the original contents",
            pinnacle_core::models::FixOutcome::Failed,
            &outcome_text,
        );
        if let Err(re) = rolled_back {
            return Err(format!("{e}; rollback of {GRUB_DEFAULT} failed: {re}"));
        }
    } else if regenerated.is_ok()
        && !pinnacle_core::run_log::dry_run()
        && let Some(state) = grub_cfg_state().await
        && !state.starts_with("all ")
    {
        if state.contains(" lack ") {
            ui::markup_line(&format!(
                "[yellow]⚠ {GRUB_CFG} still has kernel entries without {}; a file in \
                 /etc/default/grub.d/ may replace the command line.[/]",
                ui::escape(&args)
            ));
        } else {
            ui::markup_line(&format!(
                "[yellow]⚠ {GRUB_CFG} has no kernel entries to check ({}).[/]",
                ui::escape(&state)
            ));
        }
    }
    regenerated
}

/// Does the boot menu carry the arguments? A host without GRUB has nothing to hold.
async fn boot_audit_holds() -> bool {
    if !std::path::Path::new(GRUB_DEFAULT).exists() || update_grub_path().is_none() {
        return true;
    }
    grub_default_state().await.as_deref() == Some(BOOT_ARGS_OK)
        && grub_cfg_state()
            .await
            .is_some_and(|s| s.starts_with("all "))
}

/// The banner files a login shows, in order of when they are seen.
const BANNER_FILES: &[&str] = &["/etc/issue", "/etc/issue.net", "/etc/motd"];

/// What the banner says.
///
/// Deliberately free of `\\n`, `\\s`, `\\m`, `\\r` and `\\v` - the escapes the
/// stock Ubuntu `/etc/issue` uses, which print the hostname, distribution and
/// kernel version *before* anyone has authenticated. That tells an attacker
/// which exploits to try, and it is what the scored check is looking for the
/// absence of.
const BANNER_TEXT: &str = "\
Authorized users only. All activity may be monitored and reported.
Unauthorized access to this system is prohibited and will be prosecuted.
";

/// Write one banner file, and prove it.
async fn write_banner(path: &str) -> Result<(), String> {
    remediation::apply(
        path,
        "a legal notice with no system information in it",
        || async {
            Some(match tokio::fs::read_to_string(path).await {
                Ok(text) => {
                    // The escapes are what matters, not the wording: a banner
                    // that leaks the kernel version fails the check however
                    // sternly it is worded.
                    if text.contains('\\') {
                        "leaks system information".to_string()
                    } else if text.trim().is_empty() {
                        "empty".to_string()
                    } else {
                        "a plain notice".to_string()
                    }
                }
                Err(_) => "absent".to_string(),
            })
        },
        |state| state == "a plain notice",
        "wrote a legal notice with no escapes in it",
        || async {
            tokio::fs::write(path, BANNER_TEXT)
                .await
                .map_err(|e| format!("could not write {path}: {e}"))
        },
    )
    .await
}

/// The modprobe drop-in, as text.
pub fn module_blacklist_text() -> String {
    let mut out = String::from("# Written by PinnacleCyPat.\n");
    out.push_str(
        "# `install ... /bin/false` is what prevents loading; `blacklist` alone only\n\
         # stops automatic loading and is bypassed by an explicit modprobe.\n\n",
    );
    for (module, why) in MODULES_TO_BLOCK {
        out.push_str(&format!(
            "# {why}\ninstall {module} /bin/false\nblacklist {module}\n\n"
        ));
    }
    out
}

/// Write the modprobe drop-in, and prove it.
async fn write_module_blacklist() -> Result<(), String> {
    let wanted = module_blacklist_text();
    remediation::apply(
        MODPROBE_DROPIN,
        &format!(
            "{} unused kernel modules cannot be loaded",
            MODULES_TO_BLOCK.len()
        ),
        || async {
            Some(match tokio::fs::read_to_string(MODPROBE_DROPIN).await {
                Ok(text) => {
                    let blocked = MODULES_TO_BLOCK
                        .iter()
                        .filter(|(m, _)| text.contains(&format!("install {m} /bin/false")))
                        .count();
                    format!("{blocked} blocked")
                }
                Err(_) => "absent".to_string(),
            })
        },
        |state| state == format!("{} blocked", MODULES_TO_BLOCK.len()),
        &format!("wrote {MODPROBE_DROPIN}"),
        || async {
            if let Some(parent) = std::path::Path::new(MODPROBE_DROPIN).parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            tokio::fs::write(MODPROBE_DROPIN, &wanted)
                .await
                .map_err(|e| format!("could not write {MODPROBE_DROPIN}: {e}"))
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_dry_run_writes_nothing() {
        let _dry_run = pinnacle_core::run_log::dry_run_for_test();
        let mut task = SecurityHardeningTask::new();
        task.set_dry_run(true);
        let result = task.execute().await;

        assert!(result.success);
        assert!(
            result.message.starts_with("DRY RUN"),
            "message was: {}",
            result.message
        );
        // The drop-ins are what a real run would create. Their absence here is
        // the assertion that matters - a task that ignores dry-run and writes
        // anyway is the worst bug this codebase can have.
        assert!(
            !std::path::Path::new(SSHD_DROPIN).exists(),
            "the dry run created {SSHD_DROPIN}"
        );
        assert!(
            !std::path::Path::new(SYSCTL_DROPIN).exists(),
            "the dry run created {SYSCTL_DROPIN}"
        );
        assert!(
            !std::path::Path::new(dconf_ops::KEYFILE).exists(),
            "the dry run created {}",
            dconf_ops::KEYFILE
        );
        assert!(
            !std::path::Path::new(dconf_ops::LOCKFILE).exists(),
            "the dry run created {}",
            dconf_ops::LOCKFILE
        );
        // update-grub sits inside remediation::apply's write, so it can't run in
        // a dry run, and neither can the backup of /etc/default/grub.
        assert!(!std::path::Path::new("/etc/default/grub.pinnacle.bak").exists());
    }

    fn al(name: &str, state: Option<&str>) -> (String, Option<String>) {
        (name.to_string(), state.map(String::from))
    }

    #[test]
    fn no_auto_login_leaves_the_session_lock_on() {
        assert_eq!(session_lock_blocker(&[]), None);
    }

    #[test]
    fn an_auto_login_account_with_a_password_keeps_the_session_lock() {
        assert_eq!(session_lock_blocker(&[al("perry", Some("set"))]), None);
    }

    #[test]
    fn an_auto_login_account_without_a_usable_password_blocks_the_session_lock() {
        for state in [Some("no password"), Some("locked"), None] {
            let r = session_lock_blocker(&[al("perry", state)])
                .unwrap_or_else(|| panic!("{state:?} did not block"));
            assert!(r.contains("perry") && r.contains("set a password"), "{r}");
        }
    }

    #[test]
    fn only_the_passwordless_auto_login_account_is_named() {
        let r = session_lock_blocker(&[al("alice", Some("set")), al("bob", Some("no password"))])
            .unwrap();
        assert!(r.contains("bob") && !r.contains("alice"), "{r}");
    }

    #[test]
    fn a_blocked_session_lock_drops_only_the_lock_rows() {
        let all = desktop_rows_for(false);
        assert_eq!(all.len(), DESKTOP_SETTINGS.len());
        assert!(all.iter().any(|r| r.session_lock));
        let kept = desktop_rows_for(true);
        assert!(kept.iter().all(|r| !r.session_lock));
        assert_eq!(kept.iter().filter(|r| r.key == "logout").count(), 2);
    }

    const STOCK_GRUB: &str = "GRUB_DEFAULT=0\nGRUB_TIMEOUT_STYLE=hidden\nGRUB_TIMEOUT=0\n\
GRUB_DISTRIBUTOR=`lsb_release -i -s 2> /dev/null || echo Debian`\n\
GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"\"\n";

    fn boot_out(text: &str) -> String {
        with_boot_args(text, KERNEL_BOOT_ARGS).unwrap()
    }

    fn problems(text: &str) -> Vec<String> {
        boot_arg_problems(text, KERNEL_BOOT_ARGS)
    }

    #[test]
    fn audit_is_added_to_both_command_lines_keeping_the_existing_arguments() {
        let out = boot_out(STOCK_GRUB);
        assert!(out.contains("GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash audit=1\"\n"));
        assert!(out.contains("GRUB_CMDLINE_LINUX=\"audit=1\"\n"));
        for line in STOCK_GRUB.lines().take(4) {
            assert!(out.lines().any(|l| l == line), "{line} changed");
        }
        assert!(out.ends_with('\n'));
        assert!(problems(&out).is_empty());
        assert_eq!(problems(STOCK_GRUB).len(), 2);
    }

    #[test]
    fn a_compliant_file_is_left_byte_identical() {
        let out = boot_out(STOCK_GRUB);
        assert_eq!(boot_out(&out), out);
    }

    #[test]
    fn a_planted_audit_zero_is_replaced_not_duplicated() {
        let out = boot_out("GRUB_CMDLINE_LINUX=\"audit=0 quiet audit=0\"\n");
        assert!(
            out.contains("GRUB_CMDLINE_LINUX=\"audit=1 quiet\"\n"),
            "{out}"
        );
    }

    #[test]
    fn the_default_key_is_not_mistaken_for_the_shorter_one() {
        let text = "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n";
        assert!(problems(text).contains(&"GRUB_CMDLINE_LINUX is absent".to_string()));
        let out = boot_out(text);
        assert_eq!(out.matches("GRUB_CMDLINE_LINUX_DEFAULT=").count(), 1);
        assert!(out.contains("GRUB_CMDLINE_LINUX_DEFAULT=\"quiet audit=1\"\n"));
        assert!(out.ends_with("# set by PinnacleCyPat\nGRUB_CMDLINE_LINUX=\"audit=1\"\n"));
    }

    #[test]
    fn a_commented_command_line_is_not_edited() {
        let out = boot_out("#GRUB_CMDLINE_LINUX=\"single\"\n");
        assert!(out.contains("#GRUB_CMDLINE_LINUX=\"single\"\n"));
        assert!(out.contains("\nGRUB_CMDLINE_LINUX=\"audit=1\"\n"));
    }

    #[test]
    fn single_quoted_bare_and_empty_values_stay_valid_shell() {
        let cases = [
            (
                "GRUB_CMDLINE_LINUX='quiet'",
                "GRUB_CMDLINE_LINUX='quiet audit=1'",
            ),
            (
                "GRUB_CMDLINE_LINUX=quiet",
                "GRUB_CMDLINE_LINUX=\"quiet audit=1\"",
            ),
            ("GRUB_CMDLINE_LINUX=", "GRUB_CMDLINE_LINUX=\"audit=1\""),
            (
                "GRUB_CMDLINE_LINUX=\"quiet\" # note",
                "GRUB_CMDLINE_LINUX=\"quiet audit=1\" # note",
            ),
        ];
        for (input, want) in cases {
            let out = boot_out(&format!("{input}\n"));
            assert!(out.lines().any(|l| l == want), "{input} -> {out}");
        }
    }

    #[test]
    fn a_variable_reference_is_refused_not_rewritten() {
        let text = "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT splash\"\n";
        assert!(with_boot_args(text, KERNEL_BOOT_ARGS).is_err());
    }

    #[test]
    fn an_exported_command_line_is_edited_in_place_not_overridden() {
        let out = boot_out("export GRUB_CMDLINE_LINUX=\"nomodeset resume=UUID=x\"\n");
        assert!(
            out.contains("export GRUB_CMDLINE_LINUX=\"nomodeset resume=UUID=x audit=1\"\n"),
            "{out}"
        );
        assert_eq!(out.matches("GRUB_CMDLINE_LINUX=").count(), 1);
    }

    #[test]
    fn forms_the_parser_does_not_fully_understand_are_never_written() {
        let cases = [
            "GRUB_CMDLINE_LINUX+=\" nomodeset\"",
            "GRUB_CMDLINE_LINUX=\"$(cat /x)\"",
            "GRUB_CMDLINE_LINUX=\"quiet $EXTRA\"",
            "GRUB_CMDLINE_LINUX=\"quiet\nsplash\"",
            "if true; then GRUB_CMDLINE_LINUX=\"quiet\"; fi",
            "GRUB_CMDLINE_LINUX=\"a\"\nGRUB_CMDLINE_LINUX=\"b audit=0\"",
            "readonly GRUB_CMDLINE_LINUX=\"quiet\"",
            "X=1; GRUB_CMDLINE_LINUX=\"quiet\"",
        ];
        for bad in cases {
            let text = format!("{bad}\n");
            assert!(with_boot_args(&text, KERNEL_BOOT_ARGS).is_err(), "{bad}");
            assert!(
                problems(&text).iter().any(|p| p.contains("will not edit")),
                "{bad}"
            );
        }
    }

    #[test]
    fn leading_whitespace_is_edited_in_place_keeping_the_arguments() {
        let out = boot_out("  GRUB_CMDLINE_LINUX=\"nomodeset resume=UUID=x\"\n");
        assert!(
            out.contains("  GRUB_CMDLINE_LINUX=\"nomodeset resume=UUID=x audit=1\"\n"),
            "{out}"
        );
    }

    #[test]
    fn a_command_line_it_cannot_parse_is_refused_not_rewritten() {
        for bad in [
            "GRUB_CMDLINE_LINUX=\"quiet \\",
            "GRUB_CMDLINE_LINUX=\"$(cat /x)\"",
            "GRUB_CMDLINE_LINUX=\"quiet",
        ] {
            let text = format!("{bad}\n");
            assert!(with_boot_args(&text, KERNEL_BOOT_ARGS).is_err(), "{bad}");
            assert!(
                problems(&text)
                    .iter()
                    .any(|p| p.starts_with("GRUB_CMDLINE_LINUX ") && p.contains("will not edit")),
                "{bad}"
            );
        }
    }

    #[test]
    fn every_kernel_entry_in_grub_cfg_must_carry_audit() {
        let cfg = "\tlinux\t/boot/vmlinuz-5.15.0-91-generic root=UUID=x ro audit=1 quiet splash $vt_handoff\n\
\tlinux\t/boot/vmlinuz-5.15.0-91-generic root=UUID=x ro recovery nomodeset\n\
\tlinux16\t/boot/memtest86+.bin\n\
set linux_gfx_mode=keep\n\
if [ \"${linux_gfx_mode}\" != \"text\" ]; then load_video; fi\n";
        assert_eq!(kernel_entries_missing(cfg, KERNEL_BOOT_ARGS), (1, 2));
        let fixed = cfg.replace("ro recovery", "ro audit=1 recovery");
        assert_eq!(kernel_entries_missing(&fixed, KERNEL_BOOT_ARGS), (0, 2));
    }

    #[test]
    fn a_contrary_audit_on_a_kernel_line_does_not_count() {
        let cfg = "linux /vmlinuz-6.8 ro audit=1 audit=0\n";
        assert_eq!(kernel_entries_missing(cfg, KERNEL_BOOT_ARGS), (1, 1));
    }

    fn files(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect()
    }

    /// `/etc/sysctl.conf` is read after the drop-in, so a contrary line there
    /// wins (Ubuntu 22 T2: `net.ipv4.ip_forward=1` planted in sysctl.conf).
    #[test]
    fn a_contrary_sysctl_line_in_the_main_file_is_found() {
        let found = sysctl_conflicts(
            &files(&[
                ("/etc/sysctl.conf", "net.ipv4.ip_forward=1\n"),
                ("/etc/sysctl.d/10-x.conf", "net.ipv4.ip_forward = 0\n"),
                ("/etc/sysctl.d/20-y.conf", "vm.swappiness = 10\n"),
            ]),
            &sysctl_wanted(),
        );
        assert_eq!(
            found,
            vec![(
                "/etc/sysctl.conf".to_string(),
                "net.ipv4.ip_forward".to_string()
            )]
        );
    }

    /// Files that do not mention a key are not contradicting it, and a
    /// commented line is not a setting.
    #[test]
    fn sysctl_files_without_the_key_or_with_it_commented_are_left_alone() {
        let found = sysctl_conflicts(
            &files(&[
                ("/etc/sysctl.conf", "#net.ipv4.ip_forward=1\n"),
                ("/etc/sysctl.d/a.conf", "\n"),
            ]),
            &sysctl_wanted(),
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_contrary_global_sshd_line_is_found_and_rewritten() {
        let text = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPort 22\n";
        let wanted = sshd_wanted();
        let found = sshd_conflicts(&files(&[("/etc/ssh/sshd_config", text)]), &wanted);
        assert_eq!(
            found,
            vec![(
                "/etc/ssh/sshd_config".to_string(),
                "PermitRootLogin".to_string()
            )]
        );
        let out = rewrite_sshd_conflicts(text, &wanted);
        assert_eq!(
            file_ops::active_values(&out, Style::Space, "PermitRootLogin"),
            ["no"]
        );
        assert!(out.contains("# PermitRootLogin yes"), "{out}");
        assert!(out.contains("Port 22\n") && out.starts_with("Include"));
        assert!(sshd_conflicts(&files(&[("x", &out)]), &wanted).is_empty());
    }

    /// A `Match` block scopes a keyword to some connections; rewriting it
    /// would change a decision nobody asked this tool to make.
    #[test]
    fn sshd_lines_inside_a_match_block_are_not_rewritten() {
        let text = "PermitRootLogin no\nMatch User backup\n    PermitRootLogin yes\n";
        let wanted = sshd_wanted();
        let f = files(&[("/etc/ssh/sshd_config", text)]);
        assert!(sshd_conflicts(&f, &wanted).is_empty());
        assert_eq!(sshd_match_overrides(&f, &wanted).len(), 1);
        assert_eq!(rewrite_sshd_conflicts(text, &wanted), text);
    }

    #[test]
    fn sshd_values_compare_without_regard_to_case_or_spacing() {
        let f = files(&[("a", "PermitRootLogin   No\nLogLevel verbose\n")]);
        assert!(sshd_conflicts(&f, &sshd_wanted()).is_empty());
    }

    /// The renamed drop-in sorts before every other `*.conf`, and the legacy
    /// one sorts after them, which is why it lost.
    #[test]
    fn the_sshd_drop_in_sorts_first_and_the_legacy_one_last() {
        assert!(SSHD_DROPIN.ends_with("/00-pinnacle.conf"));
        assert!(SSHD_LEGACY_DROPIN.ends_with("/99-pinnacle.conf"));
        assert!(SSHD_DROPIN < "/etc/ssh/sshd_config.d/50-cloud-init.conf");
    }

    #[test]
    fn apache_is_told_to_hide_its_version() {
        assert!(APACHE_SETTINGS.contains(&(
            "ServerSignature",
            "Off",
            "error pages do not print the server version"
        )));
        assert!(
            APACHE_SETTINGS
                .iter()
                .any(|(k, v, _)| *k == "ServerTokens" && *v == "Prod")
        );
    }

    /// The README override that the Windows port got wrong twice.
    #[test]
    fn the_readme_can_mark_ssh_as_required() {
        let mut task = SecurityHardeningTask::new();
        assert!(!task.ssh_is_required());
        task.set_readme_data(ReadmeData {
            critical_services: vec!["SSH".to_string()],
            ..Default::default()
        });
        assert!(task.ssh_is_required());
    }

    /// Both directives are needed. `blacklist` alone only stops *automatic*
    /// loading, so `modprobe cramfs` still works and the check still fails.
    #[test]
    fn every_blocked_module_gets_both_directives() {
        let text = module_blacklist_text();
        for (module, why) in MODULES_TO_BLOCK {
            assert!(
                text.contains(&format!("install {module} /bin/false")),
                "{module} has no install directive"
            );
            assert!(
                text.contains(&format!("blacklist {module}")),
                "{module} has no blacklist directive"
            );
            assert!(text.contains(why), "{module} has no reason recorded");
        }
    }

    /// Blocking vfat would stop a UEFI machine mounting /boot/efi, and
    /// therefore booting. "Unused filesystem" has to mean unused.
    #[test]
    fn the_filesystem_a_uefi_machine_boots_from_is_not_blocked() {
        assert!(
            !MODULES_TO_BLOCK.iter().any(|(m, _)| *m == "vfat"),
            "blocking vfat can make the image unbootable"
        );
        assert!(!MODULES_TO_BLOCK.iter().any(|(m, _)| *m == "ext4"));
    }

    /// The escapes are the finding, not the wording. Ubuntu's stock /etc/issue
    /// is `Ubuntu 22.04 LTS \\n \\l`, which prints the distribution and the
    /// terminal before anyone has authenticated.
    #[test]
    fn the_banner_carries_no_system_information() {
        assert!(
            !BANNER_TEXT.contains('\\'),
            "an escape in the banner leaks system information: {BANNER_TEXT}"
        );
        assert!(BANNER_TEXT.to_lowercase().contains("authorized"));
        assert!(BANNER_TEXT.ends_with('\n'));
    }

    /// Hardening SSH is pointless if the settings land somewhere sshd does not
    /// read, and this is the mistake that is easy to make.
    #[test]
    fn ssh_settings_go_to_the_drop_in_not_the_main_config() {
        let ssh_settings: Vec<_> = HARDENING_SETTINGS
            .iter()
            .filter(|s| s.key.starts_with("Permit") || s.key == "X11Forwarding")
            .collect();
        assert!(!ssh_settings.is_empty());
        for setting in ssh_settings {
            assert_eq!(
                setting.path, SSHD_DROPIN,
                "{} is in the wrong file",
                setting.key
            );
        }
    }
}

// =============================================================================
// PinnacleCyPat - Software updates (Linux)
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Brings installed packages up to date, and turns on unattended security
//! updates.
//!
//! Reported as one operation rather than one per package. Splitting it up would
//! give better attribution, but it costs a full dependency resolution per
//! package and apt is far better than this tool at ordering the work - a
//! package-at-a-time upgrade routinely fails on dependencies that a single
//! `apt upgrade` resolves without comment.
//!
//! The upgrade runs with `--force-confold`, so a package that ships a newer
//! configuration file does not overwrite the hardening applied earlier in the
//! same run. Without it, upgrading `openssh-server` silently reverts
//! `sshd_config` - and the run reports both the hardening and the upgrade as
//! successes.
//!
//! Unsigned packages are refused (`APT::Get::AllowUnauthenticated "false"`),
//! and that is set before the upgrade so neither it nor the
//! unattended-upgrades install can bring in a package apt cannot verify.
//! `50unattended-upgrades` is edited only when it is present after that
//! install, never created.

use pinnacle_core::models::{SystemInfo, TaskResult};
use pinnacle_core::task::Task;
use pinnacle_core::{impl_task_meta, models::ReadmeData, remediation, ui};

use crate::apt;
use crate::file_ops::{self, Style};
use crate::systemd_ops;
use async_trait::async_trait;

/// Turning this on is what keeps the machine patched after the round starts.
const UNATTENDED_UPGRADES: &str = "unattended-upgrades";

/// Where apt keeps the periodic-task settings.
///
/// A drop-in named `20auto-upgrades` because that is the file
/// `unattended-upgrades` itself installs and the one the Software & Updates
/// dialog writes; using the same name means the dialog and this tool agree
/// rather than leaving two files that disagree.
const PERIODIC_CONF: &str = "/etc/apt/apt.conf.d/20auto-upgrades";

/// The periodic settings, as `(key, value, why)`.
///
/// `APT::Periodic::Update-Package-Lists "1"` is what the Software & Updates
/// dialog sets when its *Automatically check for updates* dropdown is set to
/// **Daily**, and it is scored: the Ubuntu 22.04 Exhibition Round answer key
/// gives six points for it. The value is a number of days, so `1` is daily and
/// `0` is never - which is the stock setting on a competition image.
pub const PERIODIC_SETTINGS: &[(&str, &str, &str)] = &[
    (
        "APT::Periodic::Update-Package-Lists",
        "1",
        "check for updates every day",
    ),
    (
        "APT::Periodic::Unattended-Upgrade",
        "1",
        "install security updates every day",
    ),
    (
        "APT::Periodic::Download-Upgradeable-Packages",
        "1",
        "download them ahead of installing, so a slow link does not delay the fix",
    ),
    (
        "APT::Periodic::AutocleanInterval",
        "7",
        "clear the downloaded package cache weekly so the disk does not fill",
    ),
];

/// Does this run refresh the package lists? Never in a dry run: the refresh
/// writes /var/lib/apt/lists.
pub fn refreshes_package_lists(dry_run: bool) -> bool {
    !dry_run
}

/// Our apt drop-in. `99` so it sorts after the vendor files.
// STIG: UBTU-22-214010
pub const APT_DROPIN: &str = "/etc/apt/apt.conf.d/99-pinnacle.conf";
const APT_CONF_DIR: &str = "/etc/apt/apt.conf.d";
/// Read after every apt.conf.d file, so a value here beats the drop-in. A
/// planted `AllowUnauthenticated "true"` here would silently undo ours.
const APT_MAIN_CONF: &str = "/etc/apt/apt.conf";
pub const ALLOW_UNAUTHENTICATED: &str = "APT::Get::AllowUnauthenticated";
const SIGNED_WHY: &str = "STIG UBTU-22-214010: apt refuses packages it cannot verify";
/// The only file the STIG checks for 214015.
pub const UNATTENDED_CONF: &str = "/etc/apt/apt.conf.d/50unattended-upgrades";
// STIG: UBTU-22-214015
pub const UNATTENDED_REMOVAL_SETTINGS: &[(&str, &str, &str)] = &[
    (
        "Unattended-Upgrade::Remove-Unused-Kernel-Packages",
        "true",
        "STIG UBTU-22-214015: old kernels are removed once a newer one is installed",
    ),
    (
        "Unattended-Upgrade::Remove-Unused-Dependencies",
        "true",
        "STIG UBTU-22-214015: packages nothing depends on any more are removed after an upgrade",
    ),
];

/// Would apt read this file name from `apt.conf.d`?
///
/// apt's `GetListOfFilesInDir(dir, "conf", AllowNoExt)` keeps a name only if
/// every character is in `[A-Za-z0-9_.-]` and the name either has no `.` or
/// ends in `.conf`. That excludes our own `.pinnacle.bak`,
/// `.pinnacle.partial.bak` and `.pinnacle.tmp` files, so we never edit a file
/// that cannot change apt's behaviour.
pub fn apt_reads_file(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && (!name.contains('.') || name.ends_with(".conf"))
}

/// apt's `StringToBool`: these read as false, whatever the case.
pub fn apt_false(value: &str) -> bool {
    let v = value.trim();
    ["false", "no", "0", "off", "without", "disable"]
        .iter()
        .any(|f| v.eq_ignore_ascii_case(f))
}

/// What to do about contrary `AllowUnauthenticated` lines in other apt files.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SigningPlan {
    /// Files holding an active contrary line in the form `Style::AptConf` parses.
    pub rewrite: Vec<String>,
    /// `(path, line)` in a form this tool does not edit (nested or scoped).
    pub by_hand: Vec<(String, String)>,
}

/// Decide which files re-allow unsigned packages. apt reads `apt.conf.d` in
/// order and then `/etc/apt/apt.conf`, and the last value wins, so a drop-in
/// alone loses to a planted line.
pub fn signing_plan(files: &[(String, String)]) -> SigningPlan {
    let mut plan = SigningPlan::default();
    for (path, text) in files {
        if file_ops::active_values(text, Style::AptConf, ALLOW_UNAUTHENTICATED)
            .iter()
            .any(|v| !apt_false(v))
        {
            plan.rewrite.push(path.clone());
        }
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            if !file_ops::is_active(line)
                || line.trim_start().starts_with("//")
                || !lower.contains("allowunauthenticated")
            {
                continue;
            }
            let first = line.split_whitespace().next().unwrap_or("");
            if first.eq_ignore_ascii_case(ALLOW_UNAUTHENTICATED) {
                continue;
            }
            let at =
                lower.rfind("allowunauthenticated").unwrap_or(0) + "allowunauthenticated".len();
            let value = line[at..]
                .trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | ';' | '}' | '{'));
            if !apt_false(value) {
                plan.by_hand.push((path.clone(), line.trim().to_string()));
            }
        }
    }
    plan
}

/// The apt files other than our drop-in, with their text, in apt's read order.
/// Paths are not canonicalized: `write_atomically` replaces a link instead of
/// following it, so a planted `apt.conf.d/x -> /etc/shadow` can't redirect a
/// write.
async fn other_apt_conf_files() -> Vec<(String, String)> {
    let mut found = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(APT_CONF_DIR).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path().to_string_lossy().to_string();
            if !apt_reads_file(&name) || path == APT_DROPIN {
                continue;
            }
            if !tokio::fs::metadata(&path).await.is_ok_and(|m| m.is_file()) {
                continue;
            }
            if let Ok(text) = tokio::fs::read_to_string(&path).await {
                found.push((path, text));
            }
        }
    }
    found.sort();
    if let Ok(text) = tokio::fs::read_to_string(APT_MAIN_CONF).await {
        found.push((APT_MAIN_CONF.to_string(), text));
    }
    found
}

/// UBTU-22-214010: refuse unsigned packages, in our drop-in and anywhere else
/// apt would read a contrary line.
async fn require_signed_packages(result: &mut TaskResult) {
    result.items_attempted += 1;
    set_signed(result, APT_DROPIN, SIGNED_WHY).await;
    let plan = signing_plan(&other_apt_conf_files().await);
    for path in &plan.rewrite {
        result.items_attempted += 1;
        set_signed(
            result,
            path,
            "another apt file must not re-allow unsigned packages",
        )
        .await;
    }
    for (path, line) in &plan.by_hand {
        result.items_attempted += 1;
        remediation::record_finding(
            &format!("{path}:{ALLOW_UNAUTHENTICATED}"),
            "apt refuses unsigned packages",
            false,
            &format!(
                "`{line}` is in a form this tool does not rewrite; set it to \"false\" by hand"
            ),
        );
        ui::markup_line(&format!(
            "[yellow]⚠ {}: {} must be set to \"false\" by hand[/]",
            ui::escape(path),
            ui::escape(line)
        ));
    }
}

async fn set_signed(result: &mut TaskResult, path: &str, why: &str) {
    match file_ops::set(path, Style::AptConf, ALLOW_UNAUTHENTICATED, "false", why).await {
        Ok(()) => result.items_succeeded += 1,
        Err(e) => {
            result.success = false;
            ui::markup_line(&format!(
                "[red]✗ {}: {}[/]",
                ui::escape(path),
                ui::escape(&e)
            ));
        }
    }
}

/// Update Manager's "Apply updates automatically" switch is two things, per
/// `usr/bin/mintupdate-automation` in github.com/linuxmint/mintupdate (what the
/// Preferences > Automation tab runs under pkexec): a flag file that
/// `system_automatic_upgrades.py` checks before doing anything, and the
/// `mintupdate-automation-upgrade.timer` unit being started and enabled. The
/// Preferences dialog shows the switch as on when the flag file exists.
pub const MINT_AUTOMATION_FLAG: &str = "/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled";
pub const MINT_AUTOMATION_TIMER: &str = "mintupdate-automation-upgrade.timer";
/// The helper the dialog calls; it also installs the default blacklist and
/// enables the cleanup service, so running it matches clicking the switch.
const MINT_AUTOMATION_TOOL: &str = "/usr/bin/mintupdate-automation";
const MINT_ON: &str = "flag present, timer enabled";

/// Is this `/etc/os-release` Linux Mint?
pub fn is_linux_mint(os_release: &str) -> bool {
    os_release.lines().any(|line| {
        line.trim().strip_prefix("ID=").is_some_and(|v| {
            v.trim()
                .trim_matches(['"', '\''])
                .eq_ignore_ascii_case("linuxmint")
        })
    })
}

async fn on_linux_mint() -> bool {
    tokio::fs::read_to_string("/etc/os-release")
        .await
        .is_ok_and(|text| is_linux_mint(&text))
}

/// The state of the switch, as text.
fn mint_state(flag_present: bool, timer: Option<&str>) -> String {
    format!(
        "flag {}, timer {}",
        if flag_present { "present" } else { "absent" },
        timer.unwrap_or("unknown")
    )
}

async fn read_mint_state() -> Option<String> {
    let flag = std::path::Path::new(MINT_AUTOMATION_FLAG).exists();
    Some(mint_state(
        flag,
        systemd_ops::enablement(MINT_AUTOMATION_TIMER)
            .await
            .as_deref(),
    ))
}

/// Turn on Update Manager's automatic updates (Linux Mint only), and prove it.
///
/// Report-only when `mintupdate-automation` is not installed: writing the flag
/// without the unit would show the switch on while nothing ever runs.
async fn enable_mint_automatic_updates() -> Result<(), String> {
    if !std::path::Path::new(MINT_AUTOMATION_TOOL).exists() {
        remediation::record_finding(
            "Update Manager automatic updates",
            "Apply updates automatically is on",
            false,
            "mintupdate-automation is not installed; nothing to enable",
        );
        return Ok(());
    }
    remediation::apply(
        MINT_AUTOMATION_FLAG,
        "Update Manager applies updates automatically (flag file and timer)",
        read_mint_state,
        |state| state == MINT_ON,
        "ran mintupdate-automation upgrade enable",
        || async {
            let (ok, out, err) =
                pinnacle_core::command::execute(MINT_AUTOMATION_TOOL, Some("upgrade enable")).await;
            if ok {
                Ok(())
            } else {
                Err(err.filter(|e| !e.is_empty()).unwrap_or(out))
            }
        },
    )
    .await
}

pub struct SoftwareUpdateTask {
    name: String,
    description: String,
    dry_run: bool,
    readme_data: Option<ReadmeData>,
}

impl SoftwareUpdateTask {
    pub fn new() -> Self {
        Self {
            name: "Software Updates".to_string(),
            description: "Upgrade installed packages and enable security updates".to_string(),
            dry_run: false,
            readme_data: None,
        }
    }

    pub fn set_readme_data(&mut self, data: ReadmeData) {
        self.readme_data = Some(data);
    }
}

impl Default for SoftwareUpdateTask {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Task for SoftwareUpdateTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let pending = apt::upgradable().await;
        SystemInfo {
            raw_output: Some(format!("{} packages have updates available", pending.len())),
            ..Default::default()
        }
    }

    async fn execute(&mut self) -> TaskResult {
        let mut result = TaskResult {
            task_name: self.name.clone(),
            success: true,
            ..Default::default()
        };

        if !apt::is_available().await {
            result.message = "apt is not available; nothing was updated.".to_string();
            return result;
        }

        if !refreshes_package_lists(self.dry_run) {
            // `apt-get update` rewrites /var/lib/apt/lists as root: a write.
            ui::markup_line(
                "[cyan]Would refresh the package lists (apt-get update); the count \
                 below uses the index as it is now[/]",
            );
        } else if !apt::update_lists().await {
            // Expected on an image with no network, and worth saying plainly:
            // "0 packages to upgrade" on an unpatched machine otherwise reads
            // as good news.
            ui::markup_line(
                "[yellow]⚠ Could not refresh the package lists. Anything below reflects \
                 the index as it already was, which on an offline image is stale.[/]",
            );
        }

        let pending = apt::upgradable().await;
        result.items_attempted = pending.len() as i32;

        for (name, current, candidate) in &pending {
            ui::markup_line(&format!(
                "[cyan]{}[/] [dim]{current} → {candidate}[/]",
                ui::escape(name)
            ));
        }

        // Scored on Mint (Update Manager > Automation). Dry-run safe: the write
        // goes through `remediation::apply`.
        if on_linux_mint().await {
            result.items_attempted += 1;
            match enable_mint_automatic_updates().await {
                Ok(()) => result.items_succeeded += 1,
                Err(e) => {
                    result.success = false;
                    ui::markup_line(&format!(
                        "[red]✗ Update Manager automatic updates: {}[/]",
                        ui::escape(&e)
                    ));
                }
            }
        }

        if self.dry_run {
            ui::markup_line(&format!(
                "[cyan]Would set {ALLOW_UNAUTHENTICATED} \"false\" in {APT_DROPIN}[/]"
            ));
            let plan = signing_plan(&other_apt_conf_files().await);
            for path in &plan.rewrite {
                ui::markup_line(&format!(
                    "[cyan]Would rewrite the contrary AllowUnauthenticated line in {}[/]",
                    ui::escape(path)
                ));
            }
            for (path, line) in &plan.by_hand {
                ui::markup_line(&format!(
                    "[yellow]⚠ {}: {} must be set to \"false\" by hand[/]",
                    ui::escape(path),
                    ui::escape(line)
                ));
            }
            ui::markup_line(
                "[cyan]Would set Remove-Unused-Kernel-Packages and Remove-Unused-Dependencies \
                 to \"true\" in 50unattended-upgrades (only if it exists after the \
                 unattended-upgrades install)[/]",
            );
            result.message = format!("DRY RUN: {} packages would be upgraded.", pending.len());
            return result;
        }

        // Before the upgrade and the unattended-upgrades install, so neither
        // can bring in a package apt cannot verify.
        require_signed_packages(&mut result).await;

        if pending.is_empty() {
            remediation::record_finding(
                "installed packages",
                "every package is at its latest available version",
                true,
                "apt reports nothing to upgrade",
            );
            result.message = "Everything is already up to date.".to_string();
        } else {
            match apt::upgrade_all().await {
                Ok(()) => {
                    let remaining = apt::upgradable().await;
                    result.items_succeeded = (pending.len() - remaining.len()) as i32;
                    remediation::record_finding(
                        "installed packages",
                        "every package is at its latest available version",
                        remaining.is_empty(),
                        &format!(
                            "{} of {} packages upgraded; {} still pending",
                            result.items_succeeded,
                            pending.len(),
                            remaining.len()
                        ),
                    );
                    result.message = format!("Upgraded {} packages.", result.items_succeeded);
                }
                Err(e) => {
                    result.success = false;
                    result.message = "The upgrade did not complete.".to_string();
                    result.error_details = Some(e);
                }
            }
        }

        // Security updates after the round starts matter more than the ones
        // applied during it.
        if !apt::is_installed(UNATTENDED_UPGRADES).await {
            match apt::install(
                UNATTENDED_UPGRADES,
                "security updates are applied automatically from now on",
            )
            .await
            {
                Ok(()) => ui::markup_line("[green]✓ Installed unattended-upgrades[/]"),
                Err(e) => ui::markup_line(&format!(
                    "[yellow]⚠ Could not install unattended-upgrades: {}[/]",
                    ui::escape(&e)
                )),
            }
        }

        // ...and the periodic settings, which are what actually decide whether
        // anything is checked. Installing the package without them leaves the
        // machine exactly as unpatched as before, and reports success.
        for (key, value, why) in PERIODIC_SETTINGS {
            match file_ops::set(PERIODIC_CONF, Style::AptConf, key, value, why).await {
                Ok(()) => result.items_succeeded += 1,
                Err(e) => {
                    result.success = false;
                    ui::markup_line(&format!(
                        "[red]✗ {}: {}[/]",
                        ui::escape(key),
                        ui::escape(&e)
                    ));
                }
            }
        }
        result.items_attempted += PERIODIC_SETTINGS.len() as i32;

        // After the install above, never before: a 50unattended-upgrades we
        // created first would be kept by dpkg under --force-confold, and the
        // package's Allowed-Origins would be lost - unattended-upgrades would
        // then do nothing.
        if std::path::Path::new(UNATTENDED_CONF).exists() {
            for (key, value, why) in UNATTENDED_REMOVAL_SETTINGS {
                match file_ops::set(UNATTENDED_CONF, Style::AptConf, key, value, why).await {
                    Ok(()) => result.items_succeeded += 1,
                    Err(e) => {
                        result.success = false;
                        ui::markup_line(&format!(
                            "[red]✗ {}: {}[/]",
                            ui::escape(key),
                            ui::escape(&e)
                        ));
                    }
                }
            }
            result.items_attempted += UNATTENDED_REMOVAL_SETTINGS.len() as i32;
        } else {
            remediation::record_skipped(
                UNATTENDED_CONF,
                "remove unused kernels and dependencies after upgrades (UBTU-22-214015)",
                "the file is absent (unattended-upgrades is not installed); creating it would replace the package's own copy",
            );
        }

        result
    }

    async fn verify(&mut self) -> bool {
        // The periodic settings are checked first because they are the part
        // that has to be exactly right: a scored check reads that file.
        for (key, value, _why) in PERIODIC_SETTINGS {
            if file_ops::read(PERIODIC_CONF, Style::AptConf, key)
                .await
                .as_deref()
                != Some(*value)
            {
                return false;
            }
        }
        if file_ops::read(APT_DROPIN, Style::AptConf, ALLOW_UNAUTHENTICATED)
            .await
            .as_deref()
            != Some("false")
        {
            return false;
        }
        if !signing_plan(&other_apt_conf_files().await)
            .rewrite
            .is_empty()
        {
            return false;
        }
        if std::path::Path::new(UNATTENDED_CONF).exists() {
            for (key, value, _why) in UNATTENDED_REMOVAL_SETTINGS {
                if file_ops::read(UNATTENDED_CONF, Style::AptConf, key)
                    .await
                    .as_deref()
                    != Some(*value)
                {
                    return false;
                }
            }
        }
        if on_linux_mint().await
            && std::path::Path::new(MINT_AUTOMATION_TOOL).exists()
            && read_mint_state().await.as_deref() != Some(MINT_ON)
        {
            return false;
        }
        // "Nothing left to upgrade" is the claim, so that is what is checked.
        // A package held back by a dependency legitimately fails this, which is
        // why verification failure is a warning rather than a task failure.
        apt::upgradable().await.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_dry_run_upgrades_nothing() {
        let _dry_run = pinnacle_core::run_log::dry_run_for_test();
        let mut task = SoftwareUpdateTask::new();
        task.set_dry_run(true);
        let result = pinnacle_core::ui::capture(task.execute()).await.0;
        assert!(result.success);
    }

    /// The answer key scores the *daily* check specifically. The value is a
    /// number of days, so 1 is daily and 0 - the stock setting on a competition
    /// image - is never.
    #[test]
    fn the_periodic_settings_ask_for_a_daily_check() {
        let daily = PERIODIC_SETTINGS
            .iter()
            .find(|(key, _, _)| *key == "APT::Periodic::Update-Package-Lists")
            .expect("the daily check must be configured");
        assert_eq!(daily.1, "1");
        for (key, value, why) in PERIODIC_SETTINGS {
            assert!(
                key.starts_with("APT::Periodic::"),
                "{key} is not a periodic key"
            );
            assert!(value.parse::<u32>().is_ok(), "{key} takes a number of days");
            assert!(!why.is_empty(), "{key} has no reason recorded");
        }
    }

    fn one(path: &str, text: &str) -> Vec<(String, String)> {
        vec![(path.to_string(), text.to_string())]
    }

    #[test]
    fn apt_reads_only_the_files_apt_itself_reads() {
        for ok in [
            "20auto-upgrades",
            "50unattended-upgrades",
            "99-pinnacle.conf",
            "01-vendor-ubuntu",
        ] {
            assert!(apt_reads_file(ok), "{ok}");
        }
        for bad in [
            "50unattended-upgrades.pinnacle.bak",
            "99-pinnacle.conf.pinnacle.tmp",
            "x.pinnacle.partial.bak",
            "20auto-upgrades.dpkg-old",
            "foo.save",
            "bad name",
            "",
        ] {
            assert!(!apt_reads_file(bad), "{bad}");
        }
    }

    #[test]
    fn a_contrary_allow_unauthenticated_is_found_in_the_main_file() {
        let plan = signing_plan(&one(
            "/etc/apt/apt.conf",
            "APT::Get::AllowUnauthenticated \"true\";\n",
        ));
        assert_eq!(plan.rewrite, ["/etc/apt/apt.conf"]);
        assert!(plan.by_hand.is_empty());
        let plan = signing_plan(&one("/x", "apt::get::allowunauthenticated \"1\";\n"));
        assert_eq!(plan.rewrite, ["/x"]);
    }

    #[test]
    fn a_false_or_absent_allow_unauthenticated_is_left_alone() {
        let mut files = Vec::new();
        for (i, v) in ["false", "no", "0", "Off"].iter().enumerate() {
            files.push((
                format!("/f{i}"),
                format!("APT::Get::AllowUnauthenticated \"{v}\";\n"),
            ));
        }
        files.push((
            "/c1".to_string(),
            "// APT::Get::AllowUnauthenticated \"true\";\n".to_string(),
        ));
        files.push((
            "/c2".to_string(),
            "# APT::Get::AllowUnauthenticated \"true\";\n".to_string(),
        ));
        files.push((
            "/none".to_string(),
            "APT::Get::Assume-Yes \"true\";\n".to_string(),
        ));
        assert_eq!(signing_plan(&files), SigningPlan::default());
    }

    #[test]
    fn a_nested_allow_unauthenticated_is_reported_not_edited() {
        let plan = signing_plan(&one(
            "/n",
            "APT { Get { AllowUnauthenticated \"true\"; }; };\n",
        ));
        assert!(plan.rewrite.is_empty());
        assert_eq!(plan.by_hand.len(), 1);
        let plan = signing_plan(&one(
            "/n",
            "APT { Get { AllowUnauthenticated \"false\"; }; };\n",
        ));
        assert_eq!(plan, SigningPlan::default());
    }

    #[test]
    fn the_stock_commented_removal_lines_are_not_settings() {
        let snippet = "// Remove unused automatically installed kernel-related packages\n//Unattended-Upgrade::Remove-Unused-Kernel-Packages \"true\";\n//Unattended-Upgrade::Remove-Unused-Dependencies \"false\";\n";
        for (key, _, _) in UNATTENDED_REMOVAL_SETTINGS {
            assert!(file_ops::active_values(snippet, Style::AptConf, key).is_empty());
            let out = file_ops::rewrite(snippet, Style::AptConf, key, "true");
            assert!(out.contains("//Unattended-Upgrade::"), "{out}");
            assert!(out.ends_with(&format!("{key} \"true\";\n")), "{out}");
        }
    }

    #[test]
    fn the_removal_settings_are_the_two_the_stig_checks() {
        let keys: Vec<_> = UNATTENDED_REMOVAL_SETTINGS.iter().map(|s| s.0).collect();
        assert_eq!(
            keys,
            [
                "Unattended-Upgrade::Remove-Unused-Kernel-Packages",
                "Unattended-Upgrade::Remove-Unused-Dependencies"
            ]
        );
        for (_, value, why) in UNATTENDED_REMOVAL_SETTINGS {
            assert_eq!(*value, "true");
            assert!(why.contains("UBTU-22-214015"));
        }
        assert!(UNATTENDED_CONF.ends_with("/50unattended-upgrades"));
    }

    #[test]
    fn the_signing_drop_in_sorts_last_and_apt_reads_it() {
        let name = APT_DROPIN.rsplit('/').next().unwrap();
        assert!(apt_reads_file(name));
        assert!(APT_DROPIN.starts_with("/etc/apt/apt.conf.d/99"));
        assert_eq!(ALLOW_UNAUTHENTICATED, "APT::Get::AllowUnauthenticated");
    }

    /// `apt-get update` rewrites /var/lib/apt/lists as root, so a dry run must
    /// not issue it. `execute` asks this function before calling
    /// `apt::update_lists`, and there is no other apt writer ahead of the
    /// dry-run return (`apt::upgradable` is `--just-print`).
    #[test]
    fn a_dry_run_issues_no_apt_update() {
        assert!(!refreshes_package_lists(true));
        assert!(refreshes_package_lists(false));
    }

    #[test]
    fn linux_mint_is_recognised_from_os_release() {
        let mint = "NAME=\"Linux Mint\"\nVERSION=\"21 (Vanessa)\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\n";
        assert!(is_linux_mint(mint));
        assert!(is_linux_mint("ID=\"linuxmint\"\n"));
    }

    /// Mint's ID_LIKE says ubuntu, and Ubuntu's says debian; only `ID=` decides.
    #[test]
    fn ubuntu_is_not_taken_for_mint() {
        assert!(!is_linux_mint(
            "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"
        ));
        assert!(!is_linux_mint("ID_LIKE=linuxmint\n"));
        assert!(!is_linux_mint(""));
    }

    /// Both halves of the switch are needed: the flag alone shows the dialog as
    /// on while no timer ever fires.
    #[test]
    fn automatic_updates_need_the_flag_and_the_timer() {
        assert_eq!(mint_state(true, Some("enabled")), MINT_ON);
        assert_ne!(mint_state(true, Some("disabled")), MINT_ON);
        assert_ne!(mint_state(false, Some("enabled")), MINT_ON);
        assert!(MINT_AUTOMATION_FLAG.starts_with("/var/lib/linuxmint/"));
        assert!(MINT_AUTOMATION_TIMER.ends_with(".timer"));
    }

    #[test]
    fn the_readme_is_accepted_even_though_the_task_does_not_need_it() {
        // Registered with `with_readme!` for consistency with the Windows task,
        // which uses it to skip packages the README pins to a version.
        let mut task = SoftwareUpdateTask::new();
        task.set_readme_data(ReadmeData::default());
        assert!(task.readme_data.is_some());
    }
}

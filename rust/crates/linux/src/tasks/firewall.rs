// =============================================================================
// PinnacleCyPat - Firewall (Linux)
// Author: Maxwell McCormick
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Enables `ufw`, sets it to deny inbound by default, and opens only what the
//! README asks for.
//!
//! **The order here is the whole task.** `ufw enable` with a default-deny
//! policy and no allow rule for SSH drops the connection the run is happening
//! over, on an image that is often administered remotely - and no further
//! command reaches the machine. So the allow rules go in *first*, and only then
//! is the firewall enabled. The Windows firewall task has the same hazard and
//! the same ordering.
//!
//! `ufw` rather than raw `nftables`: it is what a CyberPatriot Ubuntu image
//! ships with and what the scored checks look at, its rules survive a reboot
//! without extra work, and its status output is stable enough to parse.

use pinnacle_core::models::{SystemInfo, TaskResult};
use pinnacle_core::task::Task;
use pinnacle_core::{command, impl_task_meta, models::ReadmeData, remediation, ui};

use crate::apt;
use crate::readme_services;
use async_trait::async_trait;

/// Services the README may require, and the port that opens each. A unit with
/// several ports has several rows. Every network unit in `SERVICE_NAME_MAP`
/// must appear here, and a test checks it: a README-critical service with no
/// row would be reachable on a firewall that drops its connections.
const PORT_FOR_UNIT: &[(&str, &str)] = &[
    ("ssh.service", "22/tcp"),
    ("apache2.service", "80/tcp"),
    ("apache2.service", "443/tcp"),
    ("nginx.service", "80/tcp"),
    ("nginx.service", "443/tcp"),
    ("vsftpd.service", "21/tcp"),
    ("smbd.service", "139/tcp"),
    ("smbd.service", "445/tcp"),
    ("postgresql.service", "5432/tcp"),
    ("mysql.service", "3306/tcp"),
    ("mariadb.service", "3306/tcp"),
    ("xrdp.service", "3389/tcp"),
    ("vncserver.service", "5900/tcp"),
    ("cups.service", "631/tcp"),
    ("telnet.socket", "23/tcp"),
    ("bind9.service", "53/tcp"),
    ("bind9.service", "53/udp"),
    ("postfix.service", "25/tcp"),
    // NFSv4 needs only 2049. rpcbind (111) is what NFSv3 clients ask first;
    // it is opened because SERVICE_DEPENDENCIES makes it a requirement of
    // nfs-server, not because a README names it.
    ("nfs-server.service", "2049/tcp"),
    ("nfs-server.service", "2049/udp"),
    ("rpcbind.service", "111/tcp"),
    ("rpcbind.service", "111/udp"),
];

const UFW_WHY: &str = "STIG UBTU-22-251010: an application firewall controls remote access";

pub struct FirewallTask {
    name: String,
    description: String,
    dry_run: bool,
    readme_data: Option<ReadmeData>,
}

impl FirewallTask {
    pub fn new() -> Self {
        Self {
            name: "Firewall".to_string(),
            description: "Enable ufw, deny inbound, open what the README needs".to_string(),
            dry_run: false,
            readme_data: None,
        }
    }

    pub fn set_readme_data(&mut self, data: ReadmeData) {
        self.readme_data = Some(data);
    }

    /// The ports to open before enabling the firewall.
    ///
    /// SSH is always included, whether or not the README mentions it. Enabling
    /// a default-deny firewall over an SSH session without it ends the round on
    /// a remotely administered image, and an open port 22 on a machine that is
    /// not using it costs nothing that the service being masked does not
    /// already fix.
    ///
    /// A unit the README's services depend on gets its ports too (rpcbind for
    /// NFS): it is never README-critical by name, so `is_critical` alone would
    /// leave it closed.
    pub fn ports_to_open(&self) -> Vec<&'static str> {
        let mut ports = vec!["22/tcp"];
        let deps = readme_services::required_dependencies(self.readme_data.as_ref());
        for (unit, port) in PORT_FOR_UNIT {
            let wanted = readme_services::is_critical(self.readme_data.as_ref(), unit)
                || deps.iter().any(|d| d.eq_ignore_ascii_case(unit));
            if wanted && !ports.contains(port) {
                ports.push(port);
            }
        }
        ports
    }
}

impl Default for FirewallTask {
    fn default() -> Self {
        Self::new()
    }
}

/// Is ufw active, according to `ufw status`?
///
/// The first line is `Status: active` or `Status: inactive`, which has been
/// stable across every ufw release and is what the scored check reads too.
pub fn is_active(status_output: &str) -> bool {
    status_output
        .lines()
        .find_map(|l| l.trim().strip_prefix("Status:"))
        .is_some_and(|s| s.trim() == "active")
}

/// What to do about ufw itself before any rule is added.
// STIG: UBTU-22-251010
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UfwPrep {
    Present,
    Install,
    CannotInstall,
}

pub fn ufw_prep(ufw_present: bool, apt_available: bool) -> UfwPrep {
    if ufw_present {
        UfwPrep::Present
    } else if apt_available {
        UfwPrep::Install
    } else {
        UfwPrep::CannotInstall
    }
}

/// ufw is absent and could not be installed: record it and stop.
fn ufw_missing(mut result: TaskResult, evidence: &str) -> TaskResult {
    result.message =
        "ufw is not installed and could not be installed; the firewall was not changed."
            .to_string();
    remediation::record_finding(
        "ufw",
        "a host firewall is enabled and denying inbound traffic",
        false,
        evidence,
    );
    ui::markup_line("[yellow]⚠ ufw is not installed and could not be installed.[/]");
    result
}

async fn ufw_status() -> Option<String> {
    let (_ok, out, _e) = command::execute("ufw", Some("status")).await;
    (!out.trim().is_empty()).then(|| {
        if is_active(&out) {
            "active".to_string()
        } else {
            "inactive".to_string()
        }
    })
}

#[async_trait]
impl Task for FirewallTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let (_ok, out, _e) = command::execute("ufw", Some("status verbose")).await;
        SystemInfo {
            raw_output: Some(out),
            ..Default::default()
        }
    }

    async fn execute(&mut self) -> TaskResult {
        let mut result = TaskResult {
            task_name: self.name.clone(),
            success: true,
            ..Default::default()
        };

        let (present, _o, _e) = command::execute("ufw", Some("--version")).await;
        // Probe apt only when ufw is missing.
        let apt_ok = !present && apt::is_available().await;

        // The old refusal to install a firewall unasked was reversed for
        // UBTU-22-251010. Installing does not enable it (Debian ships
        // ENABLED=no), so the allow rules still land before the enable below.
        match ufw_prep(present, apt_ok) {
            UfwPrep::Present => {}
            UfwPrep::CannotInstall => {
                // Not a failure of this run: a non-apt image is legitimate.
                return ufw_missing(result, "ufw is not installed and apt is not available");
            }
            UfwPrep::Install if self.dry_run => {
                ui::markup_line(
                    "[cyan]Would install ufw (UBTU-22-251010), then configure it as below[/]",
                );
                result.items_attempted += 1;
            }
            UfwPrep::Install => {
                result.items_attempted += 1;
                if !apt::update_lists().await {
                    ui::markup_line(
                        "[yellow]⚠ could not refresh the package lists; trying the install \
                         from the existing index[/]",
                    );
                }
                let install = apt::install("ufw", UFW_WHY).await;
                if let Err(e) = &install {
                    ui::markup_line(&format!(
                        "[red]✗ Could not install ufw: {}[/]",
                        ui::escape(e)
                    ));
                }
                let (now_present, _o, _e) = command::execute("ufw", Some("--version")).await;
                if !now_present {
                    result.success = false;
                    result.error_details = Some(match install {
                        Err(e) => e,
                        Ok(()) => "ufw still absent after install".to_string(),
                    });
                    return ufw_missing(result, "ufw is not installed and the install failed");
                }
                result.items_succeeded += 1;
                ui::markup_line("[green]✓ Installed ufw[/]");
            }
        }

        let ports = self.ports_to_open();
        result.items_attempted += ports.len() as i32 + 3;

        if self.dry_run {
            for port in &ports {
                ui::markup_line(&format!("[cyan]Would allow: {port}[/]"));
            }
            ui::markup_line("[cyan]Would set default deny incoming, allow outgoing[/]");
            ui::markup_line("[cyan]Would enable ufw[/]");
            result.message = format!(
                "DRY RUN: would open {} ports and enable the firewall.",
                ports.len()
            );
            return result;
        }

        let mut failures: Vec<String> = Vec::new();

        // Allow rules FIRST - see the module comment. Getting this backwards
        // drops the administrator's own connection.
        for port in &ports {
            let (ok, _o, e) = command::execute("ufw", Some(&format!("allow {port}"))).await;
            if ok {
                result.items_succeeded += 1;
                ui::markup_line(&format!("[green]✓ Allowed: {port}[/]"));
            } else {
                failures.push(format!(
                    "allow {port}: {}",
                    e.unwrap_or_else(|| "ufw refused the rule".to_string())
                ));
            }
        }

        // If no allow rule landed, enabling would cut the machine off. Stop.
        if result.items_succeeded == 0 {
            result.success = false;
            result.message =
                "No allow rules could be added; the firewall was left as it was.".to_string();
            result.error_details = Some(failures.join("; "));
            ui::markup_line(
                "[red]✗ Refusing to enable the firewall with no allow rules - that would \
                 drop every inbound connection including SSH.[/]",
            );
            return result;
        }

        // Loopback before the default policy, for the same reason the allow
        // rules come first: a default-deny policy without an explicit loopback
        // allow breaks every service that talks to itself over 127.0.0.1, which
        // on a desktop image includes the display manager and the resolver.
        for rule in [
            "allow in on lo",
            "allow out on lo",
            // Traffic claiming to be from loopback but arriving on a real
            // interface is spoofed, whatever it says.
            "deny in from 127.0.0.0/8",
            "deny in from ::1",
        ] {
            let (ok, _o, _e) = command::execute("ufw", Some(rule)).await;
            if ok {
                result.items_succeeded += 1;
            } else {
                failures.push(format!("{rule}: ufw refused the rule"));
            }
        }
        result.items_attempted += 4;

        for (direction, policy) in [
            ("incoming", "deny"),
            ("outgoing", "allow"),
            // Routed traffic is what a router does; a workstation forwarding
            // packets is a bridge into whatever it can reach.
            ("routed", "deny"),
        ] {
            let (ok, _o, e) =
                command::execute("ufw", Some(&format!("default {policy} {direction}"))).await;
            if ok {
                result.items_succeeded += 1;
            } else {
                // `default deny routed` is rejected by older ufw builds, where
                // it is simply not a thing. Not a failure worth reporting.
                if direction != "routed" {
                    failures.push(format!(
                        "default {policy} {direction}: {}",
                        e.unwrap_or_default()
                    ));
                }
            }
        }

        // Logging, so a blocked connection leaves a record. Without it the
        // firewall is silent about everything it stops, and the audit trail has
        // a hole exactly where the interesting traffic is.
        let (logging_ok, _o, _e) = command::execute("ufw", Some("logging on")).await;
        if logging_ok {
            result.items_succeeded += 1;
        }
        result.items_attempted += 1;

        match remediation::apply(
            "ufw",
            "enabled, denying inbound traffic by default",
            ufw_status,
            |state| state == "active",
            "ufw --force enable",
            || async {
                // `--force` skips the interactive "this may disrupt existing
                // ssh connections" prompt, which with no console to answer it
                // would hang until the timeout.
                let (ok, _o, e) = command::execute("ufw", Some("--force enable")).await;
                if ok {
                    Ok(())
                } else {
                    Err(e.unwrap_or_else(|| "ufw enable failed".to_string()))
                }
            },
        )
        .await
        {
            Ok(()) => {
                result.items_succeeded += 1;
                ui::markup_line("[green]✓ Firewall enabled, inbound denied by default[/]");
            }
            Err(e) => failures.push(format!("enable: {e}")),
        }

        result.success = failures.is_empty();
        result.message = format!("Firewall enabled with {} allow rules.", ports.len());
        if !failures.is_empty() {
            result.error_details = Some(failures.join("; "));
        }
        result
    }

    async fn verify(&mut self) -> bool {
        ufw_status().await.as_deref() == Some("active")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readme(critical: &[&str]) -> ReadmeData {
        ReadmeData {
            critical_services: critical.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// The rule that stops the run locking itself out of a remotely
    /// administered image.
    #[test]
    fn ssh_is_always_opened_even_when_the_readme_is_silent() {
        assert_eq!(FirewallTask::new().ports_to_open(), ["22/tcp"]);
    }

    #[test]
    fn a_service_the_readme_requires_gets_its_port() {
        let mut task = FirewallTask::new();
        task.set_readme_data(readme(&["Apache", "PostgreSQL"]));
        let ports = task.ports_to_open();
        assert!(ports.contains(&"80/tcp"), "{ports:?}");
        assert!(ports.contains(&"5432/tcp"), "{ports:?}");
        assert!(ports.contains(&"22/tcp"), "{ports:?}");
    }

    /// Apache and nginx both map to 80. Opening it twice makes ufw print a
    /// "Skipping adding existing rule" that reads as a failure in the log.
    #[test]
    fn a_port_wanted_by_two_services_is_opened_once() {
        let mut task = FirewallTask::new();
        task.set_readme_data(readme(&["Apache", "Nginx"]));
        let ports = task.ports_to_open();
        assert_eq!(ports.iter().filter(|p| **p == "80/tcp").count(), 1);
    }

    /// Real `ufw status` output, both states.
    #[test]
    fn the_status_line_decides_whether_ufw_is_active() {
        assert!(is_active(
            "Status: active\n\nTo    Action  From\n--    ------  ----\n"
        ));
        assert!(!is_active("Status: inactive\n"));
        // No ufw at all, or a permission error, is not "active".
        assert!(!is_active(""));
        assert!(!is_active(
            "ERROR: You need to be root to run this script\n"
        ));
    }

    #[test]
    fn a_readme_that_needs_nfs_opens_nfs_and_rpcbind_ports() {
        let mut task = FirewallTask::new();
        task.set_readme_data(readme(&["NFS"]));
        let ports = task.ports_to_open();
        for p in ["2049/tcp", "2049/udp", "111/tcp", "111/udp", "22/tcp"] {
            assert!(ports.contains(&p), "{p} missing from {ports:?}");
        }
    }

    #[test]
    fn rpcbind_ports_stay_closed_unless_nfs_is_required() {
        let mut task = FirewallTask::new();
        task.set_readme_data(readme(&["Apache"]));
        let ports = task.ports_to_open();
        for p in ["111/tcp", "111/udp", "2049/tcp"] {
            assert!(!ports.contains(&p), "{p} opened without NFS: {ports:?}");
        }
        assert_eq!(FirewallTask::new().ports_to_open(), ["22/tcp"]);
    }

    #[test]
    fn every_network_service_a_readme_can_name_has_a_firewall_port() {
        let exempt = [
            "cron.service",
            "auditd.service",
            "ufw.service",
            "ccsclient.service",
        ];
        for (_, unit) in crate::knowledge::SERVICE_NAME_MAP {
            if exempt.contains(unit) {
                continue;
            }
            assert!(
                PORT_FOR_UNIT.iter().any(|(u, _)| u == unit),
                "{unit} has no firewall port row"
            );
        }
        for (i, row) in PORT_FOR_UNIT.iter().enumerate() {
            assert!(!PORT_FOR_UNIT[..i].contains(row), "duplicate row {row:?}");
            assert!(
                row.1.ends_with("/tcp") || row.1.ends_with("/udp"),
                "{row:?} has no protocol"
            );
        }
    }

    #[test]
    fn a_missing_ufw_is_installed_when_apt_is_there() {
        assert_eq!(ufw_prep(false, true), UfwPrep::Install);
        assert_eq!(ufw_prep(false, false), UfwPrep::CannotInstall);
        assert_eq!(ufw_prep(true, false), UfwPrep::Present);
    }

    /// Smoke test: on any host a dry run must return without reaching
    /// `apt::install` or `ufw --force enable` (both sit after the dry-run
    /// branch in `execute`).
    #[tokio::test]
    async fn a_dry_run_of_the_firewall_installs_and_enables_nothing() {
        let _g = pinnacle_core::run_log::dry_run_for_test();
        let mut task = FirewallTask::new();
        task.set_dry_run(true);
        let (result, _lines) = pinnacle_core::ui::capture(task.execute()).await;
        assert!(result.success);
    }
}

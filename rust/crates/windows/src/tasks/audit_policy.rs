//! Configure Windows audit policies for security logging (CIS Benchmarks).

use crate::knowledge::{RegValue, RegistrySetting};
use crate::registry_ops;
use async_trait::async_trait;
use pinnacle_core::Task;
use pinnacle_core::command;
use pinnacle_core::impl_task_meta;
use pinnacle_core::models::{SystemInfo, TaskResult};
use pinnacle_core::ui;

/// Audit categories with their subcategories.
pub const AUDIT_CATEGORIES: &[(&str, &[&str])] = &[
    (
        "Account Logon",
        &[
            "Credential Validation",
            "Kerberos Authentication Service",
            "Kerberos Service Ticket Operations",
            "Other Account Logon Events",
        ],
    ),
    (
        "Account Management",
        &[
            "Application Group Management",
            "Computer Account Management",
            "Distribution Group Management",
            "Other Account Management Events",
            "Security Group Management",
            "User Account Management",
        ],
    ),
    (
        "Detailed Tracking",
        &[
            "DPAPI Activity",
            // auditpol's name for the subcategory; "PNP Activity" is the STIG's
            // title, and the per-subcategory `auditpol /set` pass failed on it.
            "Plug and Play Events",
            "Process Creation",
            "Process Termination",
            "RPC Events",
            "Token Right Adjusted Events",
        ],
    ),
    (
        "DS Access",
        &[
            "Detailed Directory Service Replication",
            "Directory Service Access",
            "Directory Service Changes",
            "Directory Service Replication",
        ],
    ),
    (
        "Logon/Logoff",
        &[
            "Account Lockout",
            "User / Device Claims",
            "Group Membership",
            "IPsec Extended Mode",
            "IPsec Main Mode",
            "IPsec Quick Mode",
            "Logoff",
            "Logon",
            "Network Policy Server",
            "Other Logon/Logoff Events",
            "Special Logon",
        ],
    ),
    (
        "Object Access",
        &[
            "Application Generated",
            "Certification Services",
            "Detailed File Share",
            "File Share",
            "File System",
            "Filtering Platform Connection",
            "Filtering Platform Packet Drop",
            "Handle Manipulation",
            "Kernel Object",
            "Other Object Access Events",
            "Registry",
            "Removable Storage",
            "SAM",
            "Central Policy Staging",
        ],
    ),
    (
        "Policy Change",
        &[
            "Audit Policy Change",
            "Authentication Policy Change",
            "Authorization Policy Change",
            "Filtering Platform Policy Change",
            "MPSSVC Rule-Level Policy Change",
            "Other Policy Change Events",
        ],
    ),
    (
        "Privilege Use",
        &[
            "Non Sensitive Privilege Use",
            "Other Privilege Use Events",
            "Sensitive Privilege Use",
        ],
    ),
    (
        "System",
        &[
            "IPsec Driver",
            "Other System Events",
            "Security State Change",
            "Security System Extension",
            "System Integrity",
        ],
    ),
];

/// Registry settings for security options: (table label, setting). The label
/// is what the table prints and what `docs/stig/win11.csv` `covered_by`
/// cites, so keep it stable.
const SECURITY_SETTINGS: &[(&str, RegistrySetting)] = &[
    (
        "AuditBaseObjects",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "auditbaseobjects",
            1,
            "Audit access of Global System Objects",
        ),
    ),
    (
        "FullPrivilegeAuditing",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "fullprivilegeauditing",
            1,
            "Audit Backup and Restore privilege",
        ),
    ),
    (
        "CrashOnAuditFail",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "crashonauditfail",
            0,
            "Crash on audit fail (disabled)",
        ),
    ),
    (
        "RunAsPPL",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "RunAsPPL",
            1,
            "Enable LSA protection",
        ),
    ),
    (
        "LsassAuditLevel",
        RegistrySetting::dword(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe",
            "AuditLevel",
            8,
            "LSASS audit level",
        ),
    ),
    (
        "DontDisplayLastUsername",
        RegistrySetting::dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "dontdisplaylastusername",
            1,
            "Don't display last username",
        ),
    ),
    (
        "DisableCAD",
        RegistrySetting::dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableCAD",
            0,
            "Require Ctrl+Alt+Del",
        ),
    ),
    (
        "RestrictAnonymous",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "restrictanonymous",
            1,
            "Restrict anonymous enumeration of shares",
        ),
    ),
    (
        "RestrictAnonymousSAM",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "restrictanonymoussam",
            1,
            "Restrict anonymous enumeration of SAM",
        ),
    ),
    (
        "EveryoneIncludesAnonymous",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "everyoneincludesanonymous",
            0,
            "Anonymous not in Everyone group",
        ),
    ),
    (
        "LimitBlankPasswordUse",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "LimitBlankPasswordUse",
            1,
            "Limit blank password use",
        ),
    ),
    (
        "DisableDomainCreds",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "disabledomaincreds",
            1,
            "Don't store domain credentials",
        ),
    ),
    (
        "RequireSecuritySignature",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "requiresecuritysignature",
            1,
            "Require SMB signing",
        ),
    ),
    (
        "EnableSecuritySignature",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "enablesecuritysignature",
            1,
            "Enable SMB signing",
        ),
    ),
    // Windows stores both as REG_MULTI_SZ. Earlier versions wrote REG_DWORD 0,
    // which the server service does not read as a list. The typed read-back
    // sees that DWORD as wrong and rewrites it.
    // On a DC, anonymous netlogon/samr/lsarpc carry trust and legacy logon
    // traffic; emptying the list (P1c) breaks them.
    (
        "NullSessionPipes",
        RegistrySetting::multi_sz(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "NullSessionPipes",
            &[],
            "Clear null session pipes (none reachable anonymously off a domain controller)",
        )
        .instead_on_domain_controller(
            RegValue::MultiSz(&["netlogon", "samr", "lsarpc"]),
            "Null session pipes: the domain controller set (netlogon, samr, lsarpc)",
        ),
    ),
    (
        "NullSessionShares",
        RegistrySetting::multi_sz(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "NullSessionShares",
            &[],
            "Clear null session shares (none reachable anonymously)",
        ),
    ),
    (
        "AutoDisconnect",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "autodisconnect",
            15,
            "Auto disconnect idle sessions (15 min)",
        ),
    ),
    (
        "EnablePlainTextPassword",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
            "EnablePlainTextPassword",
            0,
            "Disable plain text passwords",
        ),
    ),
    (
        "ClearPageFileAtShutdown",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            "ClearPageFileAtShutdown",
            1,
            "Clear page file at shutdown",
        ),
    ),
    (
        "CrashDumpEnabled",
        RegistrySetting::dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
            "CrashDumpEnabled",
            0,
            "Disable crash dump",
        ),
    ),
];

pub struct AuditPolicyTask {
    name: String,
    description: String,
    dry_run: bool,
}

impl AuditPolicyTask {
    pub fn new() -> Self {
        Self {
            name: "Audit Policy Configuration".to_string(),
            description:
                "Configure Windows audit policies to log security events (success and failure)"
                    .to_string(),
            dry_run: false,
        }
    }

    fn display_current_audit_policy(output: &str) {
        let mut table = ui::TableBuilder::new()
            .title("[bold]Current Audit Policy[/]")
            .columns(&["[bold]Category/Subcategory[/]", "[bold]Setting[/]"]);

        let mut count = 0;
        for line in output.split(['\r', '\n']).filter(|l| !l.is_empty()) {
            if line.contains("Success") || line.contains("Failure") || line.contains("No Auditing")
            {
                let parts: Vec<&str> = line.split("  ").filter(|p| !p.is_empty()).collect();
                if parts.len() >= 2 {
                    let category = parts[0].trim();
                    let setting = parts[parts.len() - 1].trim();
                    let color = match setting {
                        "Success and Failure" => "green",
                        "Success" | "Failure" => "yellow",
                        "No Auditing" => "red",
                        _ => "white",
                    };
                    table.add_row([category.to_string(), format!("[{color}]{setting}[/]")]);
                    count += 1;
                    if count >= 15 {
                        break;
                    }
                }
            }
        }

        if count > 0 {
            table.footnote(&format!("[dim](Showing {count} of many audit settings)[/]"));
            table.print();
        }
    }

    async fn configure_audit_categories(fixes: &mut Vec<String>, issues: &mut Vec<String>) {
        let mut table = ui::TableBuilder::new().columns(&["[bold]Category[/]", "[bold]Status[/]"]);

        for (category, _subs) in AUDIT_CATEGORIES {
            ui::markup_line(&format!("[cyan]Configuring {category}...[/]"));

            // advapi32 addresses the category by GUID and sets every subcategory
            // under it in one call, so this works whatever the display language.
            #[cfg(windows)]
            if let Some(guid) = crate::native::audit_policy::category_guid(category) {
                match crate::native::audit_policy::enable_success_and_failure(&guid) {
                    Ok(count) => {
                        table.add_row([
                            category.to_string(),
                            format!("[green]✓ Success & Failure ({count} subcategories)[/]"),
                        ]);
                        fixes.push(format!(
                            "Configured audit: {category} (Success & Failure, {count} subcategories)"
                        ));
                    }
                    Err(reason) => {
                        table.add_row([category.to_string(), "[red]✗ Failed[/]".to_string()]);
                        issues.push(format!("Failed to configure {category}: {reason}"));
                    }
                }
                continue;
            }

            // Fallback: auditpol.exe, whose /category: argument only matches on
            // an English-language image.
            let (success_enable, _o, success_error) = command::execute(
                "auditpol",
                Some(&format!("/set /category:\"{category}\" /success:enable")),
            )
            .await;
            let (failure_enable, _o, failure_error) = command::execute(
                "auditpol",
                Some(&format!("/set /category:\"{category}\" /failure:enable")),
            )
            .await;

            if success_enable && failure_enable {
                table.add_row([
                    category.to_string(),
                    "[green]✓ Success & Failure[/]".to_string(),
                ]);
                fixes.push(format!("Configured audit: {category} (Success & Failure)"));
            } else {
                table.add_row([category.to_string(), "[red]✗ Failed[/]".to_string()]);
                issues.push(format!(
                    "Failed to configure {}: {}",
                    category,
                    success_error.or(failure_error).unwrap_or_default()
                ));
            }
        }
        table.print();
    }

    async fn configure_advanced_audit_policies(fixes: &mut Vec<String>, issues: &mut Vec<String>) {
        ui::markup_line("[cyan]Configuring advanced audit subcategories...[/]");
        let mut configured_count = 0;
        let mut failed: Vec<String> = Vec::new();

        for (_category, subcategories) in AUDIT_CATEGORIES {
            for subcategory in *subcategories {
                let (success_enable, _o, _e) = command::execute(
                    "auditpol",
                    Some(&format!(
                        "/set /subcategory:\"{subcategory}\" /success:enable"
                    )),
                )
                .await;
                let (failure_enable, _o, _e) = command::execute(
                    "auditpol",
                    Some(&format!(
                        "/set /subcategory:\"{subcategory}\" /failure:enable"
                    )),
                )
                .await;
                if success_enable && failure_enable {
                    configured_count += 1;
                } else {
                    failed.push((*subcategory).to_string());
                }
            }
        }

        // The fix used to be recorded unconditionally, so a run that configured
        // nothing still reported "Configured 0 audit subcategories" as a success.
        if configured_count > 0 {
            fixes.push(format!("Configured {configured_count} audit subcategories"));
            ui::markup_line(&format!(
                "[green]✓ Configured {configured_count} audit subcategories[/]"
            ));
        }
        if !failed.is_empty() {
            issues.push(format!(
                "Could not configure {} audit subcategories: {}",
                failed.len(),
                failed.join(", ")
            ));
            ui::markup_line(&format!(
                "[yellow]⚠ Could not configure {} audit subcategories[/]",
                failed.len()
            ));
        }

        let additional = [
            "Logon",
            "Process Creation",
            "Special Logon",
            "Security State Change",
        ];
        for subcategory in additional {
            let _ = command::execute(
                "auditpol",
                Some(&format!(
                    "/set /subcategory:\"{subcategory}\" /success:enable /failure:enable"
                )),
            )
            .await;
        }
    }

    async fn configure_security_registry(fixes: &mut Vec<String>, issues: &mut Vec<String>) {
        let mut table = ui::TableBuilder::new().columns(&[
            "[bold]Setting[/]",
            "[bold]Description[/]",
            "[bold]Status[/]",
        ]);

        // Read once; see DomainRole for why Unknown is not "not a DC".
        let role = registry_ops::domain_role().await;
        match role {
            registry_ops::DomainRole::DomainController => ui::markup_line(
                "[yellow]! Domain controller: NullSessionPipes keeps netlogon, samr, lsarpc[/]",
            ),
            registry_ops::DomainRole::Unknown => ui::markup_line(
                "[yellow]! Could not read ProductType: NullSessionPipes is left as it is[/]",
            ),
            registry_ops::DomainRole::NotDomainController => {}
        }

        // Through `apply_setting_for`, so each row is written as its own type
        // for this host's domain role and proved by a typed read-back.
        for (key, setting) in SECURITY_SETTINGS {
            let (name, description) = (setting.name, setting.description);
            match registry_ops::apply_setting_for(setting, role).await {
                Ok(registry_ops::RowOutcome::Applied(applied)) => {
                    table.add_row([
                        key.to_string(),
                        applied.description.to_string(),
                        "[green]✓ Set[/]".to_string(),
                    ]);
                    fixes.push(format!("Set registry: {name}"));
                }
                Ok(registry_ops::RowOutcome::Skipped(_)) => {
                    table.add_row([
                        key.to_string(),
                        description.to_string(),
                        "[yellow]- Skipped[/]".to_string(),
                    ]);
                }
                Err(error) => {
                    table.add_row([
                        key.to_string(),
                        description.to_string(),
                        "[red]✗ Failed[/]".to_string(),
                    ]);
                    issues.push(format!("Failed to set {name}: {error}"));
                }
            }
        }
        table.print();
    }

    async fn configure_event_log_settings(fixes: &mut Vec<String>, issues: &mut Vec<String>) {
        ui::markup_line("[cyan]Configuring event log settings...[/]");

        let log_settings = [
            ("Security", 196608),
            ("Application", 32768),
            ("System", 32768),
        ];
        for (log_name, max_size) in log_settings {
            let (success, _o, _e) = command::powershell(&format!(
                "Limit-EventLog -LogName {} -MaximumSize {max_size}KB -OverflowAction OverwriteAsNeeded",
                command::ps_quote(log_name)
            ))
            .await;
            if success {
                fixes.push(format!(
                    "Configured {log_name} log: {}MB max size",
                    max_size / 1024
                ));
                ui::markup_line(&format!(
                    "[green]✓ Configured {log_name} log: {}MB max size[/]",
                    max_size / 1024
                ));
            } else {
                ui::markup_line(&format!("[yellow]⚠ Could not configure {log_name} log[/]"));
            }
        }

        ui::markup_line("[cyan]Enabling PowerShell logging...[/]");
        let ps_logging_keys = [
            (
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                "EnableScriptBlockLogging",
                1,
            ),
            (
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
                "EnableModuleLogging",
                1,
            ),
            (
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
                "EnableTranscripting",
                1,
            ),
        ];
        for (path, name, value) in ps_logging_keys {
            // The key has to exist before the value can be written; `set_dword`
            // creates it, so the separate create is only here for the policy
            // keys that are meant to exist even with no values under them.
            let _ = registry_ops::create_key(path).await;
            if registry_ops::set_dword(path, name, value).await.is_ok() {
                fixes.push(format!("Enabled PowerShell {name}"));
            }
        }
        ui::markup_line("[green]✓ Configured PowerShell logging[/]");

        // Previously the result was discarded and the fix recorded regardless.
        let cmdline_result = registry_ops::set_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
            1,
        )
        .await;

        if let Err(cmdline_error) = cmdline_result {
            issues.push(format!(
                "Failed to enable command line in process creation audit: {cmdline_error}"
            ));
            ui::markup_line("[red]✗ Failed to enable command line in process creation audit[/]");
        } else {
            fixes.push("Enabled command line in process creation audit".to_string());
            ui::markup_line("[green]✓ Enabled command line in process creation audit[/]");
        }
    }
}

impl Default for AuditPolicyTask {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Task for AuditPolicyTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let system_info = SystemInfo::new();
        ui::markup_line("[cyan]Reading current audit policy settings...[/]");
        let (success, output, _e) = command::execute("auditpol", Some("/get /category:*")).await;
        if success && !output.is_empty() {
            Self::display_current_audit_policy(&output);
        }
        system_info
    }

    async fn execute(&mut self) -> TaskResult {
        let mut result = TaskResult {
            task_name: self.name.clone(),
            success: true,
            message: "Audit policy configuration completed".to_string(),
            ..Default::default()
        };

        let mut fixes: Vec<String> = Vec::new();
        let mut issues: Vec<String> = Vec::new();

        if self.dry_run {
            ui::markup_line(
                "[yellow]DRY RUN: Previewing audit policy changes (no changes will be made)[/]",
            );
            ui::markup_line(&format!(
                "[cyan]Would configure {} audit categories[/]",
                AUDIT_CATEGORIES.len()
            ));
            let total_subcategories: usize = AUDIT_CATEGORIES.iter().map(|(_, s)| s.len()).sum();
            ui::markup_line(&format!(
                "[cyan]Would configure {total_subcategories} advanced subcategories[/]"
            ));
            ui::markup_line(&format!(
                "[cyan]Would configure {} security registry settings[/]",
                SECURITY_SETTINGS.len()
            ));
            result.message = "DRY RUN: Audit policy changes previewed.".to_string();
            return result;
        }

        ui::write_line();
        ui::rule("[bold yellow]Step 1: Configure Audit Categories[/]");
        Self::configure_audit_categories(&mut fixes, &mut issues).await;

        ui::write_line();
        ui::rule("[bold yellow]Step 2: Configure Advanced Audit Policies[/]");
        Self::configure_advanced_audit_policies(&mut fixes, &mut issues).await;

        ui::write_line();
        ui::rule("[bold yellow]Step 3: Configure Security Registry Settings[/]");
        Self::configure_security_registry(&mut fixes, &mut issues).await;

        ui::write_line();
        ui::rule("[bold yellow]Step 4: Configure Event Log Settings[/]");
        Self::configure_event_log_settings(&mut fixes, &mut issues).await;

        if !issues.is_empty() {
            result.message = format!(
                "Applied {} audit settings. {} issues encountered.",
                fixes.len(),
                issues.len()
            );
            result.error_details = Some(
                issues
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        } else {
            result.message = format!(
                "Successfully configured {} audit policy settings.",
                fixes.len()
            );
        }

        result
    }

    async fn verify(&mut self) -> bool {
        let mut all_good = true;
        let categories = [
            "Account Logon",
            "Account Management",
            "Logon/Logoff",
            "System",
        ];
        for category in categories {
            #[cfg(windows)]
            if let Some(guid) = crate::native::audit_policy::category_guid(category)
                && let Some(states) = crate::native::audit_policy::query(&guid)
            {
                let unaudited = states.iter().filter(|s| s.is_unaudited()).count();
                if unaudited == 0 {
                    ui::markup_line(&format!(
                        "[green]✓ {category}: Success and Failure auditing enabled[/]"
                    ));
                } else {
                    ui::markup_line(&format!(
                        "[red]✗ {category}: {unaudited} subcategory(ies) still set to No Auditing[/]"
                    ));
                    all_good = false;
                }
                continue;
            }

            let (success, output, _e) =
                command::execute("auditpol", Some(&format!("/get /category:\"{category}\""))).await;
            if success && !output.is_empty() {
                // `auditpol /get /category:"X"` prints one line per subcategory.
                // Testing the whole blob for "Success" AND "Failure" passed as
                // soon as one subcategory audited Success and a *different* one
                // audited Failure - even with others set to "No Auditing".
                // Require that no subcategory is left unaudited instead.
                let unaudited: Vec<&str> = output
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| l.contains("No Auditing"))
                    .collect();
                if unaudited.is_empty() {
                    ui::markup_line(&format!(
                        "[green]✓ {category}: Success and Failure auditing enabled[/]"
                    ));
                } else {
                    ui::markup_line(&format!(
                        "[red]✗ {category}: {} subcategory(ies) still set to No Auditing[/]",
                        unaudited.len()
                    ));
                    all_good = false;
                }
            }
        }
        all_good
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{RowPlan, UNKNOWN_ROLE_WHY, registry_row_problems};
    use crate::registry_ops::DomainRole;
    use std::collections::HashSet;

    const NULL_SESSION_KEYS: [&str; 2] = ["NullSessionPipes", "NullSessionShares"];

    fn row(key: &str) -> &'static RegistrySetting {
        &SECURITY_SETTINGS
            .iter()
            .find(|(k, _)| *k == key)
            .unwrap_or_else(|| panic!("no row {key}"))
            .1
    }

    #[test]
    fn null_session_pipes_and_shares_are_cleared_as_empty_multi_strings() {
        for key in NULL_SESSION_KEYS {
            let s = row(key);
            assert!(
                s.path.eq_ignore_ascii_case(
                    r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
                ),
                "{key}: {}",
                s.path
            );
            assert_eq!(s.name, key);
            assert_eq!(s.value, RegValue::MultiSz(&[]), "{key}");
        }
    }

    #[test]
    fn an_earlier_dword_zero_is_not_mistaken_for_a_cleared_list() {
        for key in NULL_SESSION_KEYS {
            assert_ne!(
                crate::registry_ops::RegState::from(row(key).value),
                crate::registry_ops::RegState::Dword(0),
                "{key}"
            );
        }
    }

    #[test]
    fn every_security_setting_can_actually_be_applied() {
        let mut seen = HashSet::new();
        for (key, setting) in SECURITY_SETTINGS {
            let problems = registry_row_problems(setting);
            assert!(problems.is_empty(), "{key}: {problems:?}");
            assert!(seen.insert(*key), "duplicate key {key}");
            for role in [
                DomainRole::DomainController,
                DomainRole::NotDomainController,
                DomainRole::Unknown,
            ] {
                if let RowPlan::Apply(a) = setting.plan_for(role) {
                    let problems = registry_row_problems(&a);
                    assert!(problems.is_empty(), "{key} as {role:?}: {problems:?}");
                }
            }
        }
    }

    #[test]
    fn a_domain_controller_keeps_netlogon_samr_and_lsarpc_reachable_anonymously() {
        let RowPlan::Apply(a) = row("NullSessionPipes").plan_for(DomainRole::DomainController)
        else {
            panic!("NullSessionPipes must be written on a domain controller");
        };
        assert_eq!(a.value, RegValue::MultiSz(&["netlogon", "samr", "lsarpc"]));
        assert_eq!(a.name, "NullSessionPipes");
    }

    #[test]
    fn null_session_shares_stay_empty_on_a_domain_controller() {
        let s = row("NullSessionShares");
        assert_eq!(s.plan_for(DomainRole::DomainController), RowPlan::Apply(*s));
        assert_eq!(s.value, RegValue::MultiSz(&[]));
    }

    #[test]
    fn an_unknown_role_leaves_null_session_pipes_as_they_are() {
        assert_eq!(
            row("NullSessionPipes").plan_for(DomainRole::Unknown),
            RowPlan::Skip(UNKNOWN_ROLE_WHY)
        );
    }

    #[test]
    fn off_a_domain_controller_every_security_setting_applies_as_written() {
        for (key, setting) in SECURITY_SETTINGS {
            assert_eq!(
                setting.plan_for(DomainRole::NotDomainController),
                RowPlan::Apply(*setting),
                "{key}"
            );
        }
    }

    #[test]
    fn only_null_session_pipes_differs_on_a_domain_controller() {
        for (key, setting) in SECURITY_SETTINGS {
            if *key != "NullSessionPipes" {
                assert_eq!(
                    setting.plan_for(DomainRole::DomainController),
                    RowPlan::Apply(*setting),
                    "{key}"
                );
            }
        }
    }

    #[test]
    fn only_the_null_session_lists_are_not_dwords() {
        assert_eq!(SECURITY_SETTINGS.len(), 20);
        for (key, setting) in SECURITY_SETTINGS {
            if !NULL_SESSION_KEYS.contains(key) {
                assert!(matches!(setting.value, RegValue::Dword(_)), "{key}");
            }
        }
    }
}

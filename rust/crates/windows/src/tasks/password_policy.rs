//! Check and enforce secure password policies (NIST SP 800-63B / CIS).

use crate::policy_ops::{self, SystemAccessSetting};
use async_trait::async_trait;
use pinnacle_core::Task;
use pinnacle_core::impl_task_meta;
use pinnacle_core::models::{PasswordPolicyInfo, PasswordPolicyStandards, SystemInfo, TaskResult};
use pinnacle_core::ui;

/// The lowest threshold the scoring engine accepts. CyberPatriot penalises a
/// threshold of 1-4 (stricter than the standard, yet counted as a mistake), and
/// 0 means lockout is off, so only 5 up to the standard is compliant.
const MIN_SCORED_LOCKOUT_THRESHOLD: i32 = 5;

/// Is this lockout threshold acceptable? 0 (disabled) and 1-4 (penalised) are
/// not; anything above the standard is too lax.
pub fn lockout_threshold_compliant(threshold: i32) -> bool {
    (MIN_SCORED_LOCKOUT_THRESHOLD..=PasswordPolicyStandards::LOCKOUT_THRESHOLD).contains(&threshold)
}

// STIG: WN11-AC-000040
pub const PASSWORD_COMPLEXITY: SystemAccessSetting = SystemAccessSetting {
    key: "PasswordComplexity",
    value: 1,
    label: "Password must meet complexity requirements",
};

// STIG: WN11-AC-000045
pub const NO_REVERSIBLE_ENCRYPTION: SystemAccessSetting = SystemAccessSetting {
    key: "ClearTextPassword",
    value: 0,
    label: "Store passwords using reversible encryption: Disabled",
};

/// The `[System Access]` values to write. Each is decided on its own: reversible
/// encryption used to be cleared only inside the complexity branch, so an image
/// with complexity already on kept it.
pub fn system_access_writes(current: &PasswordPolicyInfo) -> Vec<SystemAccessSetting> {
    let mut writes = Vec::new();
    if !current.complexity_enabled {
        writes.push(PASSWORD_COMPLEXITY);
    }
    if !current.reversible_encryption_disabled {
        writes.push(NO_REVERSIBLE_ENCRYPTION);
    }
    writes
}

/// Fill the secedit-only fields from an exported policy. An absent key does not
/// read as compliant, so it gets written.
pub fn read_system_access_state(policy: &mut PasswordPolicyInfo, inf: &str) {
    policy.complexity_enabled =
        policy_ops::system_access_value(inf, "PasswordComplexity").as_deref() == Some("1");
    policy.reversible_encryption_disabled =
        policy_ops::system_access_value(inf, "ClearTextPassword").as_deref() == Some("0");
}

pub struct PasswordPolicyTask {
    name: String,
    description: String,
    dry_run: bool,
    current_policy: Option<PasswordPolicyInfo>,
}

impl PasswordPolicyTask {
    pub fn new() -> Self {
        Self {
            name: "Password Policy Enforcement".to_string(),
            description:
                "Check and enforce secure password policies according to professional security standards"
                    .to_string(),
            dry_run: false,
            current_policy: None,
        }
    }

    async fn get_current_password_policy() -> PasswordPolicyInfo {
        // Read through `policy_ops::read_policy` (native data first, so a
        // localised `net accounts` table cannot zero the policy), the same path
        // the run-log evidence uses.
        let mut policy = policy_ops::read_policy().await.unwrap_or_default();
        // The secedit read runs on the native path too; an early return used to
        // skip it, so complexity always read as off.
        if let Some(inf) = policy_ops::export_security_policy().await {
            read_system_access_state(&mut policy, &inf);
        }
        policy
    }

    fn display_policy_comparison(current: &PasswordPolicyInfo) {
        let mut table =
            ui::TableBuilder::new().columns(&["Setting", "Current", "Recommended", "Status"]);

        add_comparison_row(
            &mut table,
            "Min Password Length",
            &current.min_password_length.to_string(),
            &PasswordPolicyStandards::MIN_PASSWORD_LENGTH.to_string(),
            current.min_password_length >= PasswordPolicyStandards::MIN_PASSWORD_LENGTH,
        );
        add_comparison_row(
            &mut table,
            "Max Password Age (days)",
            &(if current.max_password_age == 0 {
                "Never".to_string()
            } else {
                current.max_password_age.to_string()
            }),
            &PasswordPolicyStandards::MAX_PASSWORD_AGE.to_string(),
            current.max_password_age > 0
                && current.max_password_age <= PasswordPolicyStandards::MAX_PASSWORD_AGE,
        );
        add_comparison_row(
            &mut table,
            "Min Password Age (days)",
            &current.min_password_age.to_string(),
            &PasswordPolicyStandards::MIN_PASSWORD_AGE.to_string(),
            current.min_password_age >= PasswordPolicyStandards::MIN_PASSWORD_AGE,
        );
        add_comparison_row(
            &mut table,
            "Password History",
            &current.password_history_count.to_string(),
            &PasswordPolicyStandards::PASSWORD_HISTORY_COUNT.to_string(),
            current.password_history_count >= PasswordPolicyStandards::PASSWORD_HISTORY_COUNT,
        );
        add_comparison_row(
            &mut table,
            "Complexity Enabled",
            if current.complexity_enabled {
                "Yes"
            } else {
                "No"
            },
            "Yes",
            current.complexity_enabled,
        );
        add_comparison_row(
            &mut table,
            "Reversible Encryption",
            if current.reversible_encryption_disabled {
                "Disabled"
            } else {
                "Enabled"
            },
            "Disabled",
            current.reversible_encryption_disabled,
        );
        add_comparison_row(
            &mut table,
            "Lockout Threshold",
            &(if current.lockout_threshold == 0 {
                "Disabled".to_string()
            } else {
                current.lockout_threshold.to_string()
            }),
            &PasswordPolicyStandards::LOCKOUT_THRESHOLD.to_string(),
            lockout_threshold_compliant(current.lockout_threshold),
        );
        add_comparison_row(
            &mut table,
            "Lockout Duration (min)",
            &current.lockout_duration.to_string(),
            &PasswordPolicyStandards::LOCKOUT_DURATION.to_string(),
            current.lockout_duration >= PasswordPolicyStandards::LOCKOUT_DURATION,
        );

        table.print();
    }

    async fn apply_password_policy(
        &self,
        current: &PasswordPolicyInfo,
    ) -> (Vec<String>, Vec<String>) {
        let mut fixes = Vec::new();
        let mut issues = Vec::new();

        if self.dry_run {
            ui::markup_line("[yellow]DRY RUN: Skipping password policy changes[/]");
            if current.min_password_length < PasswordPolicyStandards::MIN_PASSWORD_LENGTH {
                issues.push(format!(
                    "Would set minimum password length to {}",
                    PasswordPolicyStandards::MIN_PASSWORD_LENGTH
                ));
            }
            if current.password_history_count < PasswordPolicyStandards::PASSWORD_HISTORY_COUNT {
                issues.push(format!(
                    "Would set password history to {}",
                    PasswordPolicyStandards::PASSWORD_HISTORY_COUNT
                ));
            }
            for s in system_access_writes(current) {
                issues.push(format!("Would set {} ({} = {})", s.label, s.key, s.value));
            }
            return (fixes, issues);
        }

        if current.min_password_length < PasswordPolicyStandards::MIN_PASSWORD_LENGTH {
            ui::markup_line(&format!(
                "[yellow]Setting minimum password length to {}...[/]",
                PasswordPolicyStandards::MIN_PASSWORD_LENGTH
            ));
            match policy_ops::set_min_password_length(PasswordPolicyStandards::MIN_PASSWORD_LENGTH)
                .await
            {
                Ok(()) => fixes.push(format!(
                    "Set minimum password length to {}",
                    PasswordPolicyStandards::MIN_PASSWORD_LENGTH
                )),
                Err(e) => issues.push(format!("Failed to set minimum password length: {e}")),
            }
        }

        if current.max_password_age == 0
            || current.max_password_age > PasswordPolicyStandards::MAX_PASSWORD_AGE
        {
            ui::markup_line(&format!(
                "[yellow]Setting maximum password age to {} days...[/]",
                PasswordPolicyStandards::MAX_PASSWORD_AGE
            ));
            match policy_ops::set_max_password_age_days(PasswordPolicyStandards::MAX_PASSWORD_AGE)
                .await
            {
                Ok(()) => fixes.push(format!(
                    "Set maximum password age to {} days",
                    PasswordPolicyStandards::MAX_PASSWORD_AGE
                )),
                Err(e) => issues.push(format!("Failed to set maximum password age: {e}")),
            }
        }

        if current.min_password_age < PasswordPolicyStandards::MIN_PASSWORD_AGE {
            ui::markup_line(&format!(
                "[yellow]Setting minimum password age to {} day(s)...[/]",
                PasswordPolicyStandards::MIN_PASSWORD_AGE
            ));
            match policy_ops::set_min_password_age_days(PasswordPolicyStandards::MIN_PASSWORD_AGE)
                .await
            {
                Ok(()) => fixes.push(format!(
                    "Set minimum password age to {} day(s)",
                    PasswordPolicyStandards::MIN_PASSWORD_AGE
                )),
                Err(e) => issues.push(format!("Failed to set minimum password age: {e}")),
            }
        }

        if current.password_history_count < PasswordPolicyStandards::PASSWORD_HISTORY_COUNT {
            ui::markup_line(&format!(
                "[yellow]Setting password history to {}...[/]",
                PasswordPolicyStandards::PASSWORD_HISTORY_COUNT
            ));
            match policy_ops::set_password_history_length(
                PasswordPolicyStandards::PASSWORD_HISTORY_COUNT,
            )
            .await
            {
                Ok(()) => fixes.push(format!(
                    "Set password history to {}",
                    PasswordPolicyStandards::PASSWORD_HISTORY_COUNT
                )),
                Err(e) => issues.push(format!("Failed to set password history: {e}")),
            }
        }

        for s in system_access_writes(current) {
            ui::markup_line(&format!("[yellow]Setting {}...[/]", ui::escape(s.label)));
            match policy_ops::set_system_access(s).await {
                Ok(()) => fixes.push(format!("Set {} ({} = {})", s.label, s.key, s.value)),
                Err(e) => issues.push(format!("Failed to set {}: {e}", s.label)),
            }
        }

        (fixes, issues)
    }

    async fn apply_lockout_policy(
        &self,
        current: &PasswordPolicyInfo,
    ) -> (Vec<String>, Vec<String>) {
        let mut fixes = Vec::new();
        let mut issues = Vec::new();

        if self.dry_run {
            ui::markup_line("[yellow]DRY RUN: Skipping lockout policy changes[/]");
            return (fixes, issues);
        }

        if !lockout_threshold_compliant(current.lockout_threshold) {
            ui::markup_line(&format!(
                "[yellow]Setting account lockout threshold to {}...[/]",
                PasswordPolicyStandards::LOCKOUT_THRESHOLD
            ));
            match policy_ops::set_lockout_threshold(PasswordPolicyStandards::LOCKOUT_THRESHOLD)
                .await
            {
                Ok(()) => fixes.push(format!(
                    "Set account lockout threshold to {}",
                    PasswordPolicyStandards::LOCKOUT_THRESHOLD
                )),
                Err(e) => issues.push(format!("Failed to set lockout threshold: {e}")),
            }
        }

        if current.lockout_duration < PasswordPolicyStandards::LOCKOUT_DURATION {
            ui::markup_line(&format!(
                "[yellow]Setting lockout duration to {} minutes...[/]",
                PasswordPolicyStandards::LOCKOUT_DURATION
            ));
            match policy_ops::set_lockout_duration_minutes(
                PasswordPolicyStandards::LOCKOUT_DURATION,
            )
            .await
            {
                Ok(()) => fixes.push(format!(
                    "Set lockout duration to {} minutes",
                    PasswordPolicyStandards::LOCKOUT_DURATION
                )),
                Err(e) => issues.push(format!("Failed to set lockout duration: {e}")),
            }
        }

        if current.lockout_observation_window < PasswordPolicyStandards::LOCKOUT_OBSERVATION_WINDOW
        {
            ui::markup_line(&format!(
                "[yellow]Setting lockout observation window to {} minutes...[/]",
                PasswordPolicyStandards::LOCKOUT_OBSERVATION_WINDOW
            ));
            match policy_ops::set_lockout_observation_minutes(
                PasswordPolicyStandards::LOCKOUT_OBSERVATION_WINDOW,
            )
            .await
            {
                Ok(()) => fixes.push(format!(
                    "Set lockout observation window to {} minutes",
                    PasswordPolicyStandards::LOCKOUT_OBSERVATION_WINDOW
                )),
                Err(e) => issues.push(format!("Failed to set lockout observation window: {e}")),
            }
        }

        (fixes, issues)
    }
}

impl Default for PasswordPolicyTask {
    fn default() -> Self {
        Self::new()
    }
}

fn add_comparison_row(
    table: &mut ui::TableBuilder,
    setting: &str,
    current: &str,
    recommended: &str,
    is_compliant: bool,
) {
    let status = if is_compliant {
        "[green]✓ OK[/]"
    } else {
        "[red]✗ Fix[/]"
    };
    let current_formatted = if is_compliant {
        format!("[green]{current}[/]")
    } else {
        format!("[yellow]{current}[/]")
    };
    table.add_row([
        setting.to_string(),
        current_formatted,
        recommended.to_string(),
        status.to_string(),
    ]);
}

#[async_trait]
impl Task for PasswordPolicyTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let mut system_info = SystemInfo::new();
        let policy = Self::get_current_password_policy().await;

        system_info.registry_settings.insert(
            "MinPasswordLength".to_string(),
            policy.min_password_length.to_string(),
        );
        system_info.registry_settings.insert(
            "MaxPasswordAge".to_string(),
            policy.max_password_age.to_string(),
        );
        system_info.registry_settings.insert(
            "MinPasswordAge".to_string(),
            policy.min_password_age.to_string(),
        );
        system_info.registry_settings.insert(
            "PasswordHistoryCount".to_string(),
            policy.password_history_count.to_string(),
        );
        system_info.registry_settings.insert(
            "ComplexityEnabled".to_string(),
            policy.complexity_enabled.to_string(),
        );
        system_info.registry_settings.insert(
            "LockoutThreshold".to_string(),
            policy.lockout_threshold.to_string(),
        );
        system_info.registry_settings.insert(
            "LockoutDuration".to_string(),
            policy.lockout_duration.to_string(),
        );

        self.current_policy = Some(policy);
        system_info
    }

    async fn execute(&mut self) -> TaskResult {
        let mut result = TaskResult {
            task_name: self.name.clone(),
            success: true,
            message: "Password policy enforcement completed".to_string(),
            ..Default::default()
        };

        let mut issues: Vec<String> = Vec::new();
        let mut fixes: Vec<String> = Vec::new();

        ui::markup_line("[bold]Checking Password Policy Settings...[/]");

        if self.current_policy.is_none() {
            self.current_policy = Some(Self::get_current_password_policy().await);
        }
        let policy = self.current_policy.clone().unwrap();

        Self::display_policy_comparison(&policy);

        let (pf, pi) = self.apply_password_policy(&policy).await;
        fixes.extend(pf);
        issues.extend(pi);

        let (lf, li) = self.apply_lockout_policy(&policy).await;
        fixes.extend(lf);
        issues.extend(li);

        if !issues.is_empty() {
            result.message = format!(
                "Applied {} fixes. {} issues remain.",
                fixes.len(),
                issues.len()
            );
            result.error_details = Some(issues.join("\n"));
        } else {
            result.message = format!(
                "Successfully applied {} password policy settings.",
                fixes.len()
            );
        }

        result
    }

    async fn verify(&mut self) -> bool {
        let verified = Self::get_current_password_policy().await;
        let mut all_good = true;

        if verified.min_password_length < PasswordPolicyStandards::MIN_PASSWORD_LENGTH {
            ui::markup_line("[red]✗ Minimum password length not set correctly[/]");
            all_good = false;
        }
        if verified.max_password_age > PasswordPolicyStandards::MAX_PASSWORD_AGE
            || verified.max_password_age == 0
        {
            ui::markup_line("[red]✗ Maximum password age not set correctly[/]");
            all_good = false;
        }
        if !verified.complexity_enabled {
            ui::markup_line("[red]✗ Password complexity not enabled[/]");
            all_good = false;
        }
        if !verified.reversible_encryption_disabled {
            ui::markup_line("[red]✗ Reversible password encryption is not disabled[/]");
            all_good = false;
        }
        if !lockout_threshold_compliant(verified.lockout_threshold) {
            ui::markup_line("[red]✗ Account lockout threshold not set correctly[/]");
            all_good = false;
        }

        if all_good {
            ui::markup_line("[green]✓ All password policy settings verified[/]");
        }
        all_good
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_lockout_is_not_compliant() {
        assert!(!lockout_threshold_compliant(0));
    }

    #[test]
    fn threshold_one_to_four_is_a_penalty() {
        for t in 1..=4 {
            assert!(!lockout_threshold_compliant(t), "{t} is penalised");
        }
    }

    #[test]
    fn the_standard_threshold_is_compliant() {
        assert!(lockout_threshold_compliant(5));
        assert!(lockout_threshold_compliant(
            PasswordPolicyStandards::LOCKOUT_THRESHOLD
        ));
    }

    #[test]
    fn a_threshold_above_the_standard_is_not_compliant() {
        assert!(!lockout_threshold_compliant(10));
        assert!(!lockout_threshold_compliant(60));
    }

    #[test]
    fn the_standard_is_within_the_scored_range() {
        assert!((5..=50).contains(&PasswordPolicyStandards::LOCKOUT_THRESHOLD));
    }

    fn policy(complexity: bool, reversible_off: bool) -> PasswordPolicyInfo {
        PasswordPolicyInfo {
            complexity_enabled: complexity,
            reversible_encryption_disabled: reversible_off,
            ..Default::default()
        }
    }

    #[test]
    fn reversible_encryption_is_cleared_when_complexity_is_already_on() {
        assert_eq!(
            system_access_writes(&policy(true, false)),
            vec![NO_REVERSIBLE_ENCRYPTION]
        );
    }

    #[test]
    fn complexity_and_reversible_encryption_are_both_written_when_both_are_wrong() {
        assert_eq!(
            system_access_writes(&policy(false, false)),
            vec![PASSWORD_COMPLEXITY, NO_REVERSIBLE_ENCRYPTION]
        );
    }

    #[test]
    fn complexity_alone_is_written_when_reversible_encryption_is_already_off() {
        assert_eq!(
            system_access_writes(&policy(false, true)),
            vec![PASSWORD_COMPLEXITY]
        );
    }

    #[test]
    fn a_compliant_policy_writes_nothing_to_system_access() {
        assert!(system_access_writes(&policy(true, true)).is_empty());
    }

    #[test]
    fn system_access_state_is_read_from_the_export() {
        let mut p = PasswordPolicyInfo::default();
        read_system_access_state(
            &mut p,
            "[System Access]\r\nPasswordComplexity = 1\r\nClearTextPassword = 1\r\n",
        );
        assert!(p.complexity_enabled);
        assert!(!p.reversible_encryption_disabled);
    }

    #[test]
    fn an_export_missing_cleartextpassword_does_not_read_as_disabled() {
        let mut p = PasswordPolicyInfo::default();
        read_system_access_state(&mut p, "[System Access]\r\nPasswordComplexity = 1\r\n");
        assert!(!p.reversible_encryption_disabled);
    }
}

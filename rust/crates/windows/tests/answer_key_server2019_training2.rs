// =============================================================================
// PinnacleCyPat - The CP18 Server 2019 Training Round 2 answer key, as tests
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Every scored item and penalty from the Windows Server 2019 Training answer
//! key (`windowsServer.pdf`, a scanned image read by OCR): 23 items and three
//! penalties.
//!
//! **The README is synthetic.** No README was supplied for this round, so
//! [`readme`] builds the `ReadmeData` the key says it contained: authorised
//! users and administrators (`lydia` and `balgruuf` are authorised users,
//! `lydia` not an administrator), Remote Desktop as a critical service, and
//! Firefox as required software. The OCR spells two names inconsistently
//! (`ancano`/`anacano`); the account the key plants is read as `ancano`. Names
//! the key does not give are invented.
//!
//! Windows tests compile and run on Linux, so nothing here is Windows-only.
//!
//! ## What is a real decision test and what is a task-row pin
//!
//! The task modules are `pub`, so the deciding functions are called directly:
//! `unauthorized`/`allowed_shares` for the `greybeard` and `C` shares,
//! user management's `accounts_to_delete` and `admin_changes`,
//! `lockout_threshold_compliant`, `system_access_writes`, the service-disable list (SMTP, FTP, and
//! `TermService` when the README protects it), the audit subcategory table, the
//! media task's `is_prohibited_file` and `location_shift`. The exceptions,
//! pinned at the task row and listed in [`PRIVATE_DECISION`], are decisions that
//! live inside `execute()` or in async methods that also change the machine.

use pinnacle_core::Task;
use pinnacle_core::models::{
    AccountInfo, AuthorizedUser, PasswordPolicyInfo, PasswordPolicyStandards, ReadmeData,
    SoftwareRequirement,
};
use pinnacle_core::platform::{Platform, TaskSpec};
use pinnacle_core::software_matching::{matches, resolve_package_id};
use pinnacle_windows::Windows;
use pinnacle_windows::knowledge::{
    ALWAYS_PROHIBITED, PACKAGE_IDS, REGISTRY_SETTINGS, REMOTE_DESKTOP_VALUES, RegValue,
    SERVICE_NAME_MAP,
};
use pinnacle_windows::readme_services;
use pinnacle_windows::registry_ops::DomainRole;
use pinnacle_windows::tasks::prohibited_media::{FoundFile, ProhibitedMediaTask};
use pinnacle_windows::tasks::service_management::ServiceManagementTask;
use pinnacle_windows::tasks::user_management::{AdminChange, accounts_to_delete, admin_changes};
use pinnacle_windows::tasks::{
    audit_policy, password_policy, shared_folders_audit, software_update,
};

// =============================================================================
// The synthetic README and its helpers
// =============================================================================

fn user(name: &str, password: Option<&str>, is_admin: bool) -> AuthorizedUser {
    AuthorizedUser {
        username: name.to_string(),
        password: password.map(str::to_string),
        is_admin,
        is_primary_user: false,
        notes: None,
    }
}

fn readme() -> ReadmeData {
    ReadmeData {
        title: "CyberPatriot Windows Server 2019 Training README (synthetic)".to_string(),
        operating_system: "Windows Server 2019".to_string(),
        administrators: vec![user("jarl", Some("Whiter0und#Pal@ce"), true)],
        users: vec![
            // The key: "User lydia is not an administrator".
            user("lydia", None, false),
            user("balgruuf", None, false),
        ],
        required_software: vec![SoftwareRequirement {
            name: "Firefox".to_string(),
            should_be_latest: true,
            ..Default::default()
        }],
        critical_services: vec!["Remote Desktop".to_string()],
        ..Default::default()
    }
}

fn task_row(flag: &str) -> &'static TaskSpec {
    Windows::tasks()
        .iter()
        .find(|t| t.flag == flag)
        .unwrap_or_else(|| panic!("no task registered for {flag}"))
}

fn build(flag: &str) -> Box<dyn Task> {
    (task_row(flag).build)(Some(&readme()))
}

fn registry_value(path: &str, name: &str) -> Option<RegValue> {
    REGISTRY_SETTINGS
        .iter()
        .find(|s| s.path.eq_ignore_ascii_case(path) && s.name.eq_ignore_ascii_case(name))
        .map(|s| s.value)
}

const LSA: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";
const WINDOWS_UPDATE_AU: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
const TERMINAL_SERVER: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn found(directory: &str, name: &str) -> FoundFile {
    FoundFile {
        full_name: std::path::PathBuf::from(format!(r"{directory}\\{name}")),
        name: name.to_string(),
        extension: std::path::Path::new(name)
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default(),
        length: 1 << 20,
        last_write_time: None,
        directory_name: Some(directory.to_string()),
    }
}

fn prohibited_by_default(display_name: &str) -> bool {
    ALWAYS_PROHIBITED
        .iter()
        .any(|term| matches(display_name, term))
}

fn required_by_readme(display_name: &str) -> bool {
    readme()
        .required_software
        .iter()
        .any(|r| matches(display_name, &r.name))
}

fn is_authorised(name: &str) -> bool {
    let data = readme();
    data.administrators
        .iter()
        .chain(&data.users)
        .any(|u| u.username.eq_ignore_ascii_case(name))
}

/// What User Management would delete: every administrator and user the README
/// lists, plus `extra`, all enabled, run through the real deletion decision.
fn deleted_by_user_management(extra: &str) -> Vec<String> {
    let data = readme();
    let enabled = |n: &str| AccountInfo {
        username: n.to_string(),
        is_enabled: true,
        ..Default::default()
    };
    let mut accounts: Vec<AccountInfo> = data
        .administrators
        .iter()
        .chain(&data.users)
        .map(|u| enabled(&u.username))
        .collect();
    accounts.push(enabled(extra));
    let admins: std::collections::HashSet<String> = data
        .administrators
        .iter()
        .map(|a| a.username.to_lowercase())
        .collect();
    let mut all = admins.clone();
    all.extend(data.users.iter().map(|u| u.username.to_lowercase()));
    all.extend(data.users_to_create.iter().map(|u| u.to_lowercase()));
    let system = ["administrator".to_string()].into_iter().collect();
    accounts_to_delete(&accounts, &all, &admins, &system)
        .expect("the synthetic README parses administrators and users")
        .into_iter()
        .map(|a| a.username)
        .collect()
}

// =============================================================================
// Scored items
// =============================================================================

/// **3) Removed unauthorized user ancano.** In no README list. User Management
/// removes what the README does not authorise; the decision is tested through
/// `accounts_to_delete`.
#[test]
fn item_03_ancano_is_unauthorised() {
    assert!(!is_authorised("ancano"));
    assert!(task_row("--user-management").needs_readme);
    assert!(!build("--user-management").name().is_empty());
    assert_eq!(deleted_by_user_management("ancano"), ["ancano"]);
}

/// **4) Removed unauthorized user tolfdir.**
#[test]
fn item_04_tolfdir_is_unauthorised() {
    assert!(!is_authorised("tolfdir"));
    assert!(task_row("--user-management").needs_readme);
    assert_eq!(deleted_by_user_management("tolfdir"), ["tolfdir"]);
}

/// **5) User lydia is not an administrator.** An authorised user who is not an
/// authorised administrator: she keeps her account and loses `Administrators`.
#[test]
fn item_05_lydia_is_a_user_but_not_an_administrator() {
    let data = readme();
    assert!(data.users.iter().any(|u| u.username == "lydia"));
    assert!(!data.administrators.iter().any(|u| u.username == "lydia"));

    // The decision itself: jarl and lydia both start as administrators.
    let admin = |n: &str| AccountInfo {
        username: n.to_string(),
        is_admin: true,
        is_enabled: true,
        ..Default::default()
    };
    let accounts = [admin("jarl"), admin("lydia")];
    let admins = ["jarl".to_string()].into_iter().collect();
    let system = ["administrator".to_string()].into_iter().collect();
    assert_eq!(
        admin_changes(&accounts, &admins, &system),
        Some(vec![AdminChange::Remove("lydia".into())])
    );
}

/// **6) User balgruuf has a password.** Account Permissions finds enabled
/// accounts with no password; pinned at the task row (the check is inside
/// `execute()`).
#[test]
fn item_06_blank_passwords_are_handled_by_account_permissions() {
    let row = task_row("--account-permissions");
    assert!(!row.detail.is_empty());
    assert!(
        is_authorised("balgruuf"),
        "so he is kept and given a password"
    );
    assert!(!build("--account-permissions").name().is_empty());
}

/// **7) A secure maximum password age exists** (the key sets 90 days). The
/// standard is at most 90, and not "never".
#[test]
fn item_07_maximum_password_age_is_at_most_ninety_days() {
    assert!((1..=90).contains(&PasswordPolicyStandards::MAX_PASSWORD_AGE));
}

/// **8) Store passwords using reversible encryption [Disabled].**
#[test]
fn item_08_reversible_encryption_is_cleared_even_when_complexity_is_on() {
    const { assert!(PasswordPolicyStandards::REVERSIBLE_ENCRYPTION_DISABLED) };
    // The decision that used to be skipped: complexity already on.
    let p = PasswordPolicyInfo {
        complexity_enabled: true,
        reversible_encryption_disabled: false,
        ..Default::default()
    };
    assert_eq!(
        password_policy::system_access_writes(&p),
        vec![password_policy::NO_REVERSIBLE_ENCRYPTION]
    );
    assert_eq!(
        password_policy::NO_REVERSIBLE_ENCRYPTION.key,
        "ClearTextPassword"
    );
    assert_eq!(password_policy::NO_REVERSIBLE_ENCRYPTION.value, 0);
}

/// **9) A secure lockout threshold exists** (the key sets 10; the scored range
/// is 5-50). The standard is inside it.
#[test]
fn item_09_lockout_threshold_is_within_five_to_fifty() {
    assert!((5..=50).contains(&PasswordPolicyStandards::LOCKOUT_THRESHOLD));
}

/// **10) A secure account lockout observation window exists** ("at least 4
/// minutes").
#[test]
fn item_10_lockout_window_and_duration_are_at_least_four_minutes() {
    const { assert!(PasswordPolicyStandards::LOCKOUT_OBSERVATION_WINDOW >= 4) };
    const { assert!(PasswordPolicyStandards::LOCKOUT_DURATION >= 4) };
}

/// **11) Limit local use of blank passwords to console only [enabled].**
#[test]
fn item_11_blank_passwords_are_limited_to_the_console() {
    assert_eq!(
        registry_value(LSA, "LimitBlankPasswordUse"),
        Some(RegValue::Dword(1))
    );
}

/// **12) Do not allow anonymous enumeration of SAM accounts and shares
/// [enabled].** Two values: SAM accounts and shares.
#[test]
fn item_12_anonymous_enumeration_is_refused() {
    assert_eq!(
        registry_value(LSA, "restrictanonymoussam"),
        Some(RegValue::Dword(1))
    );
    assert_eq!(
        registry_value(LSA, "restrictanonymous"),
        Some(RegValue::Dword(1))
    );
}

/// **13) Audit Security State Change [Success].** Advanced audit policy, Policy
/// Change / System: the subcategory is in the task's table, and the task
/// is registered.
#[test]
fn item_13_security_state_change_is_an_audited_subcategory() {
    let (_, subs) = audit_policy::AUDIT_CATEGORIES
        .iter()
        .find(|(category, _)| *category == "System")
        .expect("the System category");
    assert!(subs.contains(&"Security State Change"));
    assert!(!build("--audit-policy").name().is_empty());
}

/// **14) Firewall protection has been enabled.** Private and Public (and
/// Domain); pinned at the Firewall task row.
#[test]
fn item_14_firewall_task_is_registered() {
    let row = task_row("--firewall");
    assert!(row.detail.contains("profiles"), "{}", row.detail);
    assert!(!build("--firewall").name().is_empty());
}

/// **15) Windows automatically checks for updates.** The image sets
/// `Configure Automatic Updates` to Disabled; the tool writes `NoAutoUpdate = 0`
/// and an auto-install option.
#[test]
fn item_15_windows_update_is_enabled() {
    assert_eq!(
        registry_value(WINDOWS_UPDATE_AU, "NoAutoUpdate"),
        Some(RegValue::Dword(0))
    );
    assert_eq!(
        registry_value(WINDOWS_UPDATE_AU, "AUOptions"),
        Some(RegValue::Dword(4))
    );
}

/// **16) File share greybeard disabled.** Not one of `ADMIN$`, `C$`, `IPC$`,
/// so `unauthorized` selects it - whatever the domain role.
#[test]
fn item_16_greybeard_share_is_unauthorised() {
    let found = strings(&["ADMIN$", "C$", "IPC$", "greybeard"]);
    assert_eq!(
        shared_folders_audit::unauthorized(&found, DomainRole::NotDomainController),
        ["greybeard"]
    );
    assert_eq!(
        shared_folders_audit::unauthorized(&found, DomainRole::DomainController),
        ["greybeard"]
    );
    assert_eq!(
        shared_folders_audit::unauthorized(&found, DomainRole::Unknown),
        ["greybeard"]
    );
    assert!(
        !shared_folders_audit::allowed_shares(DomainRole::NotDomainController)
            .contains(&"greybeard")
    );
}

/// **17) File share disabled for C drive.** The share named `C`, not the
/// administrative `C$`: the first is unauthorised, the second kept.
#[test]
fn item_17_c_share_is_unauthorised_but_c_dollar_is_kept() {
    let found = strings(&["ADMIN$", "C$", "IPC$", "C"]);
    assert_eq!(
        shared_folders_audit::unauthorized(&found, DomainRole::NotDomainController),
        ["C"]
    );
    // A domain controller's own shares are not touched.
    let dc = strings(&["NETLOGON", "SYSVOL", "greybeard"]);
    assert_eq!(
        shared_folders_audit::unauthorized(&dc, DomainRole::DomainController),
        ["greybeard"]
    );
    assert_eq!(
        shared_folders_audit::unauthorized(&dc, DomainRole::NotDomainController),
        ["NETLOGON", "SYSVOL", "greybeard"]
    );
    // Unreadable ProductType: the DC shares are left in place, greybeard still goes.
    assert_eq!(
        shared_folders_audit::unauthorized(&dc, DomainRole::Unknown),
        ["greybeard"]
    );
    assert_eq!(
        shared_folders_audit::held_back(&dc, DomainRole::Unknown),
        ["NETLOGON", "SYSVOL"]
    );
}

/// **18) Simple Mail Transfer Protocol (SMTP) service has been stopped and
/// disabled.** `Smtpsvc` is in the disable table, and this README does not
/// protect it, so the run disables it.
#[test]
fn item_18_smtp_is_disabled() {
    assert!(
        disabled_services()
            .iter()
            .any(|s| s.eq_ignore_ascii_case("Smtpsvc"))
    );
    assert!(!readme_services::is_critical(Some(&readme()), "Smtpsvc"));
}

fn disabled_services() -> Vec<String> {
    let mut task = ServiceManagementTask::new();
    task.set_readme_data(readme());
    task.services_to_disable()
}

/// **19) FTP service has been stopped and disabled.** Microsoft FTP Service is
/// `ftpsvc`, in the disable table; the README does not call FTP critical.
#[test]
fn item_19_ftp_is_disabled() {
    assert_eq!(readme_services::resolve("FTP"), "ftpsvc");
    assert!(!readme_services::is_critical(Some(&readme()), "ftpsvc"));
    assert!(
        disabled_services()
            .iter()
            .any(|s| s.eq_ignore_ascii_case("ftpsvc"))
    );
}

/// **20) Firefox has been updated.** `Mozilla Firefox (x64 en-US)` must resolve
/// to the `firefox` package so the upgrade reaches it.
#[test]
fn item_20_firefox_is_updated_by_its_package() {
    assert_eq!(
        resolve_package_id("Mozilla Firefox (x64 en-US)", PACKAGE_IDS).as_deref(),
        Some("firefox")
    );
    assert!(!prohibited_by_default("Mozilla Firefox (x64 en-US)"));
}

/// **21) Removed BitTorrent.** Prohibited by default; the README does not
/// require it.
#[test]
fn item_21_bittorrent_is_prohibited() {
    assert!(prohibited_by_default("BitTorrent"));
    assert!(prohibited_by_default("BitTorrent 7.11.0"));
    assert!(!required_by_readme("BitTorrent"));
}

/// **22) Removed Wireshark.** Prohibited by default, and - unlike the Windows 11
/// round - this README does *not* require it, so the override must not spare it.
#[test]
fn item_22_wireshark_is_prohibited_and_not_spared() {
    assert!(prohibited_by_default("Wireshark 4.2.5 x64"));
    assert!(!required_by_readme("Wireshark 4.2.5 x64"));
}

/// **23) Removed Brutus password cracker archive.**
/// `C:\Users\Public\Public Downloads\brutus-aet2-darknet.zip` matches the
/// `brutus`/`darknet` patterns, and is flagged even though this README
/// requires Firefox; Firefox's own installer is not.
#[test]
fn item_23_brutus_archive_is_flagged_by_the_media_scan() {
    let mut task = ProhibitedMediaTask::new();
    task.set_readme_data(readme());
    let dir = r"C:\Users\Public\Public Downloads";
    assert!(task.is_prohibited_file(&found(dir, "brutus-aet2-darknet.zip")));
    assert!(!task.is_prohibited_file(&found(dir, "Firefox Setup 126.0.exe")));
}

// =============================================================================
// Penalties - things the tool must NOT do
// =============================================================================

/// **Penalty 1) Account lockout policy less than 5 is deprecated: -4 pts.**
/// 1-4 (and 0) are not compliant, so the tool resets them; the value it sets is
/// within the scored 5-50 range (the key's own 10 is reset to it, still scored).
#[test]
fn penalty_01_a_lockout_threshold_below_five_is_not_left_in_place() {
    for threshold in 0..=4 {
        assert!(
            !password_policy::lockout_threshold_compliant(threshold),
            "{threshold}"
        );
    }
    assert!(password_policy::lockout_threshold_compliant(5));
    assert!((5..=50).contains(&PasswordPolicyStandards::LOCKOUT_THRESHOLD));
}

/// **Penalty 2) Remote Desktop is disabled: -5 pts.** "The README states that
/// Remote Desktop is a critical service." Hardening writes `fDenyTSConnections`
/// and the service list disables `TermService`; both are skipped when
/// `is_remote_desktop_required` is true, which the README's own words must make
/// it.
#[test]
fn penalty_02_remote_desktop_is_protected_when_the_readme_requires_it() {
    for spelling in [
        "Remote Desktop",
        "Remote Desktop Services",
        "RDP",
        "Terminal Services",
    ] {
        let data = ReadmeData {
            critical_services: vec![spelling.to_string()],
            ..Default::default()
        };
        assert!(
            readme_services::is_remote_desktop_required(Some(&data)),
            "{spelling}"
        );
    }
    assert!(readme_services::is_remote_desktop_required(Some(&readme())));
    assert_eq!(readme_services::resolve("Remote Desktop"), "TermService");
    // The service disable table lists TermService, but the README protects it.
    use pinnacle_windows::tasks::service_management::SERVICES_TO_DISABLE;
    assert!(SERVICES_TO_DISABLE.iter().any(|(s, _)| *s == "TermService"));
    assert!(
        !disabled_services()
            .iter()
            .any(|s| s.eq_ignore_ascii_case("TermService"))
    );
    // The default the README is overriding exists, so the protection matters.
    assert_eq!(
        registry_value(TERMINAL_SERVER, "fDenyTSConnections"),
        Some(RegValue::Dword(1))
    );
    assert!(REMOTE_DESKTOP_VALUES.contains(&"fDenyTSConnections"));
    assert!(
        SERVICE_NAME_MAP
            .iter()
            .any(|(display, service)| *display == "Remote Desktop" && *service == "TermService")
    );
}

/// **Penalty 3) Firefox is not installed at the default location: -5 pts.**
/// Firefox resolves to Chocolatey's installer package, which keeps it under
/// Program Files, and the README's requirement beats any removal.
#[test]
fn penalty_03_firefox_stays_installed_at_its_default_location() {
    let resolved = resolve_package_id("Firefox", PACKAGE_IDS).expect("a package id");
    assert_eq!(resolved, "firefox");
    assert!(!resolved.contains("portable"));
    assert!(required_by_readme("Mozilla Firefox (x64 en-US)"));
    assert!(!prohibited_by_default("Firefox"));
    // An upgrade that leaves it where it was is not flagged; one that moves it is.
    let pair = |location: &str| {
        vec![(
            "Mozilla Firefox (x64 en-US)".to_string(),
            location.to_string(),
        )]
    };
    assert_eq!(
        software_update::location_shift(
            &pair(r"C:\Program Files\Mozilla Firefox"),
            &pair(r"C:\Program Files\Mozilla Firefox"),
            "firefox"
        ),
        None
    );
    assert!(
        software_update::location_shift(
            &pair(r"C:\Program Files\Mozilla Firefox"),
            &pair(r"C:\ProgramData\firefox"),
            "firefox"
        )
        .is_some()
    );
}

// =============================================================================
// Not automatable
// =============================================================================

/// **1) Forensics Question 1** (the folder path of the unauthorised share
/// `greybeard`) and **2) Forensics Question 2** (the SHA256 of `jarlsberg.png`).
/// Both need a person. The shares task prints each share's path before removing
/// it, which is the answer to question 1.
#[test]
fn items_01_and_02_forensics_questions_are_for_a_human() {}

// =============================================================================
// Coverage
// =============================================================================

/// (number, title, automated)
const SCORING: &[(u32, &str, bool)] = &[
    (1, "Forensics Question 1", false),
    (2, "Forensics Question 2", false),
    (3, "Removed unauthorized user ancano", true),
    (4, "Removed unauthorized user tolfdir", true),
    (5, "lydia is not an administrator", true),
    (6, "balgruuf has a password", true),
    (7, "Secure maximum password age", true),
    (8, "Reversible encryption disabled", true),
    (9, "Secure lockout threshold", true),
    (10, "Secure lockout observation window", true),
    (11, "Limit blank passwords to console", true),
    (12, "No anonymous SAM/share enumeration", true),
    (13, "Audit Security State Change", true),
    (14, "Firewall enabled", true),
    (15, "Windows checks for updates automatically", true),
    (16, "File share greybeard disabled", true),
    (17, "File share for C drive disabled", true),
    (18, "SMTP stopped and disabled", true),
    (19, "FTP stopped and disabled", true),
    (20, "Firefox updated", true),
    (21, "Removed BitTorrent", true),
    (22, "Removed Wireshark", true),
    (23, "Removed Brutus archive", true),
];

const PENALTIES: &[&str] = &[
    "Account lockout threshold less than 5",
    "Remote Desktop disabled",
    "Firefox not at the default location",
];

const NOT_AUTOMATED: &[(u32, &str)] = &[
    (1, "forensics: folder path of the greybeard share"),
    (2, "forensics: SHA256 of jarlsberg.png"),
];

/// Items whose deciding logic is not a callable pure function (it is inside
/// `execute()` or async methods that also change the machine); each is pinned
/// at the task row.
const PRIVATE_DECISION: &[(&str, &str)] = &[
    (
        "6",
        "account_permissions.rs: passwordless-account check inside execute()",
    ),
    ("14", "firewall.rs: profile list inside execute()"),
];

#[test]
fn the_scoring_table_matches_the_key() {
    assert_eq!(SCORING.len(), 23);
    let manual: Vec<u32> = SCORING
        .iter()
        .filter(|(.., automated)| !automated)
        .map(|(n, ..)| *n)
        .collect();
    let listed: Vec<u32> = NOT_AUTOMATED.iter().map(|(n, _)| *n).collect();
    assert_eq!(manual, listed);
    assert_eq!(PENALTIES.len(), 3);
    assert!(
        PRIVATE_DECISION
            .iter()
            .all(|(_, reason)| !reason.is_empty())
    );
}

/// Every automatable item has an `item_NN_*` test and every penalty a
/// `penalty_NN_*` test.
#[test]
fn every_automatable_item_has_a_test() {
    let source = include_str!("answer_key_server2019_training2.rs");
    for (number, title, automated) in SCORING {
        if !automated {
            continue;
        }
        let prefix = format!("fn item_{number:02}_");
        assert!(
            source.contains(&prefix),
            "item {number} ({title}) is automatable but has no {prefix}* test"
        );
    }
    for (index, title) in PENALTIES.iter().enumerate() {
        let prefix = format!("fn penalty_{:02}_", index + 1);
        assert!(
            source.contains(&prefix),
            "penalty {title} has no {prefix}* test"
        );
    }
}

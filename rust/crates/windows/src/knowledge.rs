//! The tool's fixed knowledge about Windows, in one place.
//!
//! These tables are *data*, not logic: which registry values harden a machine,
//! which Windows feature names are worth disabling, what a README means when it
//! says "RDP", and which Chocolatey package installs a given program. They live
//! here rather than next to the task that happens to use them because more than
//! one task uses most of them, and a second copy is a second thing to keep
//! right.
//!
//! That is not hypothetical. Before this module existed the service-name table
//! was written out twice — once here for the README readers and once inside
//! service management — and the two had already drifted: the service-management
//! copy was missing `"Remote Desktop Service"` and `"Terminal Services"`, so a
//! README using either spelling was understood by security hardening and group
//! policy but *not* by the task responsible for keeping the service running.
//! The feature list had drifted the same way, by two entries.
//!
//! The tests at the bottom check the tables themselves — duplicate keys,
//! contradictory mappings, malformed registry paths, values that do not parse.
//! A table is the one kind of code where a typo compiles perfectly.

use crate::registry_ops::DomainRole;
use std::fmt;

/// The data and type of one registry value.
///
/// Typed because the old `"REG_DWORD"`/`"1"` string pair let a type and a value
/// disagree, and the apply loop had to re-parse the value at run time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegValue {
    /// A `REG_DWORD`.
    Dword(u32),
    /// A `REG_SZ`.
    Sz(&'static str),
    /// A `REG_MULTI_SZ`, one string per item.
    MultiSz(&'static [&'static str]),
}

impl RegValue {
    /// The registry's name for this value's type.
    pub const fn type_name(&self) -> &'static str {
        match self {
            RegValue::Dword(_) => "REG_DWORD",
            RegValue::Sz(_) => "REG_SZ",
            RegValue::MultiSz(_) => "REG_MULTI_SZ",
        }
    }
}

impl fmt::Display for RegValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegValue::Dword(v) => write!(f, "REG_DWORD {v}"),
            RegValue::Sz(s) => write!(f, "REG_SZ \"{s}\""),
            RegValue::MultiSz(items) => {
                write!(f, "REG_MULTI_SZ [")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "\"{item}\"")?;
                }
                write!(f, "]")
            }
        }
    }
}

/// What a row does on a domain controller. Almost every row is `Same`; the
/// exceptions are settings DISA scopes to member servers, or values a DC
/// needs for its own protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDomainController {
    /// Write the row's value on every host.
    Same,
    /// Leave the value alone on a DC, for this reason (it lands in the ledger).
    Skip(&'static str),
    /// Write this value on a DC instead, with its own ledger description.
    Use {
        value: RegValue,
        description: &'static str,
    },
}

/// What to do with one row on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowPlan {
    Apply(RegistrySetting),
    Skip(&'static str),
}

/// Why a domain-controller-sensitive row is left alone when the role is
/// unknown: writing the member value could break a DC, and writing the DC
/// value could open anonymous pipes on a workstation.
pub const UNKNOWN_ROLE_WHY: &str =
    "could not read ProductType, so this host may be a domain controller; left as it is";

/// One registry value that security hardening sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrySetting {
    pub path: &'static str,
    pub name: &'static str,
    pub value: RegValue,
    /// The description is not decoration - it rides along into the remediation
    /// ledger so a reader does not have to know what `fDenyTSConnections` means.
    pub description: &'static str,
    /// What the row does on a domain controller. `Same` unless a builder
    /// below says otherwise.
    pub domain_controller: OnDomainController,
}

impl RegistrySetting {
    /// A `REG_DWORD` row.
    pub const fn dword(
        path: &'static str,
        name: &'static str,
        value: u32,
        description: &'static str,
    ) -> Self {
        Self {
            path,
            name,
            value: RegValue::Dword(value),
            description,
            domain_controller: OnDomainController::Same,
        }
    }

    /// A `REG_SZ` row.
    pub const fn sz(
        path: &'static str,
        name: &'static str,
        value: &'static str,
        description: &'static str,
    ) -> Self {
        Self {
            path,
            name,
            value: RegValue::Sz(value),
            description,
            domain_controller: OnDomainController::Same,
        }
    }

    /// A `REG_MULTI_SZ` row.
    pub const fn multi_sz(
        path: &'static str,
        name: &'static str,
        values: &'static [&'static str],
        description: &'static str,
    ) -> Self {
        Self {
            path,
            name,
            value: RegValue::MultiSz(values),
            description,
            domain_controller: OnDomainController::Same,
        }
    }

    /// Leave this row alone on a domain controller, for `why`.
    pub const fn skip_on_domain_controller(self, why: &'static str) -> Self {
        Self {
            domain_controller: OnDomainController::Skip(why),
            ..self
        }
    }

    /// Write `value` (described as `description`) on a domain controller instead.
    pub const fn instead_on_domain_controller(
        self,
        value: RegValue,
        description: &'static str,
    ) -> Self {
        Self {
            domain_controller: OnDomainController::Use { value, description },
            ..self
        }
    }

    /// Resolve the row for a host with this role. Off a DC the row is
    /// applied exactly as written. With an unknown role a row that differs on
    /// a DC is skipped rather than guessed at (see `UNKNOWN_ROLE_WHY`).
    pub fn plan_for(&self, role: DomainRole) -> RowPlan {
        match (role, self.domain_controller) {
            (_, OnDomainController::Same) | (DomainRole::NotDomainController, _) => {
                RowPlan::Apply(*self)
            }
            (DomainRole::Unknown, _) => RowPlan::Skip(UNKNOWN_ROLE_WHY),
            (DomainRole::DomainController, OnDomainController::Skip(why)) => RowPlan::Skip(why),
            (DomainRole::DomainController, OnDomainController::Use { value, description }) => {
                RowPlan::Apply(RegistrySetting {
                    value,
                    description,
                    domain_controller: OnDomainController::Same,
                    ..*self
                })
            }
        }
    }
}

/// Registry settings applied by security hardening, one [`RegistrySetting`] per value.
///
pub const REGISTRY_SETTINGS: &[RegistrySetting] = &[
    // UAC Settings
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
        1,
        "Enable UAC",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "ConsentPromptBehaviorAdmin",
        5,
        "UAC prompt for admins",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "PromptOnSecureDesktop",
        1,
        "UAC on secure desktop",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableInstallerDetection",
        1,
        "Enable installer detection",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "DisableCAD",
        0,
        "Require Ctrl+Alt+Del",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "dontdisplaylastusername",
        1,
        "Don't display last username",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "undockwithoutlogon",
        0,
        "Disable undocking without logon",
    ),
    // AutoRun/AutoPlay
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoAutorun",
        1,
        "Disable AutoRun",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
        255,
        "Disable AutoRun for all drives",
    ),
    // STIG: WN11-CC-000180
    // MTP devices (phones, cameras), which NoDriveTypeAutoRun does not cover.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer",
        "NoAutoplayfornonVolume",
        1,
        "Disable AutoPlay for non-volume devices",
    ),
    // Remote Desktop Disable
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
        1,
        "Deny RDP connections",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fAllowToGetHelp",
        0,
        "Disable Remote Assistance",
    ),
    // STIG: WN11-CC-000155
    // The policy form, which the STIG reads and which wins over the row
    // above. Remote Assistance, not Remote Desktop: it is deliberately not
    // in REMOTE_DESKTOP_VALUES, so it applies even when the README requires
    // RDP.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
        "fAllowToGetHelp",
        0,
        "Disable solicited Remote Assistance (policy)",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
        "AllowTSConnections",
        0,
        "Disable TS connections",
    ),
    // Auto Admin Logon Disable
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "AutoAdminLogon",
        0,
        "Disable auto admin logon",
    ),
    // Windows Defender
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
        "DisableAntiSpyware",
        0,
        "Enable Windows Defender",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
        "ServiceKeepAlive",
        1,
        "Keep Defender alive",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
        0,
        "Enable real-time monitoring",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "DisableIOAVProtection",
        0,
        "Enable IOAV protection",
    ),
    // Windows Update
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "NoAutoUpdate",
        0,
        "Enable auto update",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "AUOptions",
        4,
        "Auto download and install",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "AutoInstallMinorUpdates",
        1,
        "Auto install minor updates",
    ),
    // LSA Protection
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL",
        1,
        "Enable LSA protection",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "LimitBlankPasswordUse",
        1,
        "Limit blank password use",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "restrictanonymous",
        1,
        "Restrict anonymous enumeration",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "restrictanonymoussam",
        1,
        "Restrict anonymous SAM",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "everyoneincludesanonymous",
        0,
        "Anonymous not in Everyone",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "disabledomaincreds",
        1,
        "Disable domain credential storage",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "auditbaseobjects",
        1,
        "Audit global system objects",
    ),
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "fullprivilegeauditing",
        1,
        "Audit backup/restore",
    ),
    // Anonymous access, LM/NTLM and domain protocols (STIG WG01). Not
    // README-gated: these change how a peer authenticates, not whether SMB
    // or RDP runs, and every client since Windows Vista already meets them.
    // Most are the Windows 11 default and only undo a value the image
    // author weakened. See docs/ARCHITECTURE.md §4.7. Two rows are skipped
    // on a domain controller (P2): RestrictRemoteSAM and Kerberos AES-only.
    // STIG: WN11-SO-000165
    // Anonymous only; authenticated access to a required share is
    // unaffected. The audit task empties NullSessionShares/Pipes.
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "RestrictNullSessAccess",
        1,
        "Restrict anonymous access to named pipes and shares",
    ),
    // STIG: WN11-SO-000167
    // The descriptor Windows already enforces when the value is absent
    // (Administrators only); written so a planted, looser one is replaced.
    // DISA scopes it to member servers (WN19/22-MS-000060).
    RegistrySetting::sz(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "RestrictRemoteSAM",
        "O:BAG:BAD:(A;;RC;;;BA)",
        "Restrict remote SAM calls to Administrators",
    )
    .skip_on_domain_controller(
        "DISA scopes RestrictRemoteSAM to member servers (WN22-MS-000060); on a DC it refuses non-admin SAMR lookups",
    ),
    // STIG: WN11-SO-000195
    // Takes effect at each account's next password change.
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "NoLMHash",
        1,
        "Do not store LAN Manager password hashes",
    ),
    // STIG: WN11-SO-000205
    // Windows 11 already sends only NTLMv2 (level 3 when absent); 5 also
    // refuses LM and NTLMv1 replies, which only pre-Vista clients send.
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "LmCompatibilityLevel",
        5,
        "Send NTLMv2 only; refuse LM and NTLM",
    ),
    // STIG: WN11-SO-000180
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0",
        "allownullsessionfallback",
        0,
        "No NTLM fallback to a null session",
    ),
    // STIG: WN11-SO-000215
    // 0x20000000 (128-bit) is the Windows default; the STIG adds
    // 0x00080000 (NTLMv2 session security).
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0",
        "NTLMMinClientSec",
        0x2008_0000,
        "NTLM clients require NTLMv2 session security and 128-bit encryption",
    ),
    // STIG: WN11-SO-000220
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0",
        "NTLMMinServerSec",
        0x2008_0000,
        "NTLM servers require NTLMv2 session security and 128-bit encryption",
    ),
    // STIG: WN11-SO-000185
    // Online identities only (Microsoft/Azure AD); images use local accounts.
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\pku2u",
        "AllowOnlineID",
        0,
        "Refuse PKU2U authentication with online identities",
    ),
    // STIG: WN11-SO-000060
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
        "RequireStrongKey",
        1,
        "Require a strong Netlogon session key",
    ),
    // STIG: WN11-SO-000210
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LDAP",
        "LDAPClientIntegrity",
        1,
        "LDAP client negotiates signing",
    ),
    // STIG: WN11-SO-000190
    // AES128, AES256 and future types; no DES or RC4. Kerberos runs only in a
    // domain, so a standalone image sees no change. Skipped on a DC, where an
    // account with only RC4 keys (an old krbtgt, an upgraded domain) would
    // stop getting tickets.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters",
        "SupportedEncryptionTypes",
        0x7fff_fff8,
        "Kerberos: AES only (no DES or RC4)",
    )
    .skip_on_domain_controller(
        "Kerberos AES-only would refuse tickets to RC4-only accounts on a domain controller",
    ),
    // Credential protection (STIG WG02).
    // STIG: WN11-CC-000038
    // The Windows default since 8.1: LSASS keeps no plaintext copy of the
    // logon password for WDigest. A planted 1 is how credential dumpers
    // get cleartext passwords.
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential",
        0,
        "WDigest: do not keep plaintext logon credentials",
    ),
    // LSASS Auditing
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe",
        "AuditLevel",
        8,
        "LSASS audit level",
    ),
    // Memory Protection
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
        "ClearPageFileAtShutdown",
        1,
        "Clear page file at shutdown",
    ),
    // STIG: WN11-00-000150
    // Read at boot, so it takes effect after a restart; the ledger proves
    // the value, which is what the STIG checks.
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
        "DisableExceptionChainValidation",
        0,
        "Enable SEHOP (exception handler overwrite protection)",
    ),
    // Crash Dump Disable
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
        "CrashDumpEnabled",
        0,
        "Disable crash dumps",
    ),
    // CD/Floppy Access
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "AllocateCDRoms",
        1,
        "Restrict CD-ROM access",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "AllocateFloppies",
        1,
        "Restrict floppy access",
    ),
    // SMB Security
    RegistrySetting::dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        "EnablePlainTextPassword",
        0,
        "Disable plain text passwords",
    ),
    // Explorer Settings
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "Hidden",
        1,
        "Show hidden files",
    ),
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "ShowSuperHidden",
        1,
        "Show super hidden files",
    ),
    // IE/Edge Security
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Internet Explorer\PhishingFilter",
        "EnabledV9",
        1,
        "Enable SmartScreen",
    ),
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "DisablePasswordCaching",
        1,
        "Disable password caching",
    ),
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "WarnonBadCertRecving",
        1,
        "Warn on bad certificates",
    ),
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "WarnOnPostRedirect",
        1,
        "Warn on POST redirect",
    ),
    RegistrySetting::dword(
        r"HKCU\Software\Microsoft\Internet Explorer\Main",
        "DoNotTrack",
        1,
        "Enable Do Not Track",
    ),
    // Windows Installer (STIG WG02). All three are the defaults when absent;
    // written so a planted policy cannot turn MSI installs into SYSTEM.
    // STIG: WN11-CC-000315
    // Installer elevates only when both HKLM and HKCU say 1, so HKLM 0
    // closes it whatever the user hive holds.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
        "AlwaysInstallElevated",
        0,
        "Windows Installer: never install with elevated privileges",
    ),
    // STIG: WN11-CC-000310
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
        "EnableUserControl",
        0,
        "Windows Installer: users cannot change install options",
    ),
    // STIG: WN11-CC-000320
    // The STIG also accepts the value absent; 0 is the policy's Disabled.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
        "SafeForScripting",
        0,
        "Windows Installer: keep the prompt for web-based installs",
    ),
    // Disable Remote Shell. README-gated through WINRM_SHELL_VALUES: skipped
    // when the README lists WinRM as critical.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS",
        "AllowRemoteShellAccess",
        0,
        "Disable remote shell",
    ),
    // WinRM: no cleartext, no Basic auth, on either side of the connection;
    // no stored RunAs credentials, no client Digest (STIG WG02). Not
    // README-gated: none of these stops WinRM running or listening.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service",
        "AllowUnencryptedTraffic",
        0,
        "Disallow unencrypted WinRM traffic (service)",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service",
        "AllowBasic",
        0,
        "Disallow Basic authentication (service)",
    ),
    // STIG: WN11-CC-000355
    // Refuses to keep RunAs credentials for WinRM plug-ins; the service
    // keeps running.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service",
        "DisableRunAs",
        1,
        "WinRM service does not store RunAs credentials",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client",
        "AllowUnencryptedTraffic",
        0,
        "Disallow unencrypted WinRM traffic (client)",
    ),
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client",
        "AllowBasic",
        0,
        "Disallow Basic authentication (client)",
    ),
    // STIG: WN11-CC-000360
    // Client side only: this host does not offer Digest when it connects
    // out. The WinRM service here does not accept Digest anyway.
    RegistrySetting::dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client",
        "AllowDigest",
        0,
        "Disallow Digest authentication (client)",
    ),
];

/// Windows optional features worth removing from a competition image.
///
/// Used by both security hardening and service management. Disabling an
/// already-disabled feature is a no-op, so the overlap costs a process spawn
/// rather than correctness - but the two lists having drifted by two entries is
/// why they are no longer written out separately.
pub const FEATURES_TO_DISABLE: &[&str] = &[
    "TelnetClient",
    "TelnetServer",
    "TFTP",
    "SMB1Protocol",
    "SMB1Protocol-Client",
    "SMB1Protocol-Server",
    "MicrosoftWindowsPowerShellV2",
    "MicrosoftWindowsPowerShellV2Root",
];

/// Windows display names mapped to the Chocolatey package that installs them.
///
/// The `.install` packages run the vendor installer, which puts the program
/// under Program Files. The bare ids are portable packages that unpack under
/// ProgramData instead - and the CP19 answer key deducts points when 7-Zip,
/// Notepad++, Chrome or Wireshark are "not installed at the default location".
pub const PACKAGE_IDS: &[(&str, &str)] = &[
    ("Mozilla Firefox", "firefox"),
    ("Firefox", "firefox"),
    ("Google Chrome", "googlechrome"),
    ("Chrome", "googlechrome"),
    ("7-Zip", "7zip.install"),
    ("7Zip", "7zip.install"),
    ("Notepad++", "notepadplusplus.install"),
    ("VLC", "vlc"),
    ("VLC media player", "vlc"),
    ("Wireshark", "wireshark"),
    ("PuTTY", "putty"),
    ("Python", "python"),
    ("Adobe Acrobat Reader DC", "adobereader"),
    ("Adobe Reader", "adobereader"),
    ("Microsoft Edge", "microsoft-edge"),
    ("Thunderbird", "thunderbird"),
    ("Mozilla Thunderbird", "thunderbird"),
    ("LibreOffice", "libreoffice-fresh"),
    ("Git", "git"),
    ("Malwarebytes", "malwarebytes"),
    // Prohibited by default, and listed here so the update step can exclude
    // them by id. Without an entry they resolve to nothing, and software this
    // run just removed cannot be kept out of `choco upgrade`.
    ("CCleaner", "ccleaner"),
    ("Jellyfin", "jellyfin-media-player"),
    ("Jellyfin Media Player", "jellyfin-media-player"),
    ("BitTorrent", "bittorrent"),
    ("uTorrent", "utorrent"),
    ("Burp Suite", "burp-suite-free-edition"),
    ("Nmap", "nmap"),
];

/// Services a protected service cannot run without. When the README marks the
/// key critical, its prerequisites are protected too. Without this, a README
/// that requires IIS got W3SVC started and then `WAS` stopped with
/// `Stop-Service -Force` (which stops W3SVC as a dependent) and disabled, so IIS
/// could not run again after a reboot. `IISADMIN` is left out: it is the IIS 6
/// metabase-compatibility service, not a dependency of W3SVC on IIS 7+, so it
/// stays disabled.
pub const SERVICE_DEPENDENCIES: &[(&str, &[&str])] = &[("W3SVC", &["WAS"])];

/// Display names a README might use, mapped to the Windows service name.
///
/// A README writes display names ("Remote Desktop"), not service names
/// ("TermService"), and is inconsistent about which - the same document may say
/// "Remote Desktop Services" in one line and "RDP" in another.
pub const SERVICE_NAME_MAP: &[(&str, &str)] = &[
    ("CCS Client", "CCSClient"),
    ("Remote Desktop", "TermService"),
    ("Remote Desktop Services", "TermService"),
    ("Remote Desktop Service", "TermService"),
    ("RDP", "TermService"),
    ("Terminal Services", "TermService"),
    ("FTP", "ftpsvc"),
    ("Telnet", "TlntSvr"),
    ("SSH", "sshd"),
    ("OpenSSH", "sshd"),
    ("OpenSSH SSH Server", "sshd"),
    ("Remote Registry", "RemoteRegistry"),
    ("Windows Update", "wuauserv"),
    ("Windows Defender", "WinDefend"),
    ("Windows Firewall", "MpsSvc"),
    ("Print Spooler", "Spooler"),
    ("ICS", "SharedAccess"),
    ("Internet Connection Sharing", "SharedAccess"),
    // IIS. A generic "Web Server" or "HTTP" is deliberately absent: Windows
    // images also ship Apache, and a critical entry is *started*, so mapping
    // those words would start IIS when the README means Apache.
    ("IIS", "W3SVC"),
    ("Internet Information Services", "W3SVC"),
    ("IIS Web Server", "W3SVC"),
    ("World Wide Web Publishing Service", "W3SVC"),
    // SMB / file sharing.
    ("SMB", "LanmanServer"),
    ("SMB Server", "LanmanServer"),
    ("File Sharing", "LanmanServer"),
    ("Windows File Sharing", "LanmanServer"),
    ("File and Printer Sharing", "LanmanServer"),
    // WinRM.
    ("Windows Remote Management", "WinRM"),
    ("Windows Remote Management (WS-Management)", "WinRM"),
    ("WS-Management", "WinRM"),
];

/// The registry values that turn Remote Desktop off.
///
/// Named rather than filtered by path: the Terminal Server key also carries
/// `fAllowToGetHelp`, which disables Remote *Assistance* - a different feature,
/// never required by a README, and still worth turning off.
pub const REMOTE_DESKTOP_VALUES: &[&str] = &["fDenyTSConnections", "AllowTSConnections"];

/// The registry values that stop Windows Remote Management doing its job,
/// skipped when the README lists WinRM as a critical service.
///
/// `AllowRemoteShellAccess=0` refuses every remote shell (`Enter-PSSession`,
/// `winrs`), which is most of what WinRM is used for, so on an image whose
/// README requires WinRM it breaks the service while leaving it running.
/// The authentication rows (no Basic, no cleartext, no stored RunAs, no
/// client Digest) are deliberately not here: they change how WinRM
/// authenticates, not whether it works, and the Windows 11 Training Round 2
/// key scores `AllowUnencryptedTraffic=0` (item 15).
pub const WINRM_SHELL_VALUES: &[&str] = &["AllowRemoteShellAccess"];
// --- User rights (WN11-UR) ---

pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub const USERS_SID: &str = "S-1-5-32-545";
pub const GUESTS_SID: &str = "S-1-5-32-546";
pub const LOCAL_SERVICE_SID: &str = "S-1-5-19";
pub const NETWORK_SERVICE_SID: &str = "S-1-5-20";
pub const SERVICE_SID: &str = "S-1-5-6";
/// NT VIRTUAL MACHINE\Virtual Machines, present where Hyper-V is installed.
pub const VIRTUAL_MACHINES_SID: &str = "S-1-5-83-0";

/// Display names for the SIDs USER_RIGHTS lists, for intent and refusal text.
pub const RIGHT_SID_NAMES: &[(&str, &str)] = &[
    (ADMINISTRATORS_SID, "Administrators"),
    (USERS_SID, "Users"),
    (GUESTS_SID, "Guests"),
    (LOCAL_SERVICE_SID, "LOCAL SERVICE"),
    (NETWORK_SERVICE_SID, "NETWORK SERVICE"),
    (SERVICE_SID, "SERVICE"),
    (VIRTUAL_MACHINES_SID, "Virtual Machines"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RightRule {
    /// A ceiling: holders outside the list are removed (unless protected);
    /// the listed SIDs are never granted. Granting would widen access on the
    /// strength of a STIG "only X" sentence, which is a ceiling, not a floor.
    OnlyThese(&'static [&'static str]),
    /// A floor, for deny rights: the listed SIDs are added; nothing is removed.
    /// Dropping a deny entry could let someone log on.
    MustInclude(&'static [&'static str]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserRight {
    pub right: &'static str,
    pub label: &'static str,
    pub rule: RightRule,
    /// CAT I in the STIG: a direct grant to a user account is removed even
    /// when the README authorises that user (manager decision, WG04b).
    pub cat_i: bool,
}

/// The WG04 user-rights rows. UR-010 (`SeNetworkLogonRight`) is absent: it is
/// WG06 and ReadmeGated. The domain-account parts of the deny rows are
/// domain-only and not listed.
pub const USER_RIGHTS: &[UserRight] = &[
    // STIG: WN11-UR-000005
    UserRight {
        right: "SeTrustedCredManAccessPrivilege",
        label: "Access Credential Manager as a trusted caller",
        rule: RightRule::OnlyThese(&[]),
        cat_i: false,
    },
    // STIG: WN11-UR-000015
    UserRight {
        right: "SeTcbPrivilege",
        label: "Act as part of the operating system",
        rule: RightRule::OnlyThese(&[]),
        cat_i: true,
    },
    // STIG: WN11-UR-000025 (guarded by the logon lock-out check in `user_rights`)
    UserRight {
        right: "SeInteractiveLogonRight",
        label: "Allow log on locally",
        rule: RightRule::OnlyThese(&[ADMINISTRATORS_SID, USERS_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000030
    UserRight {
        right: "SeBackupPrivilege",
        label: "Back up files and directories",
        rule: RightRule::OnlyThese(&[ADMINISTRATORS_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000035
    UserRight {
        right: "SeSystemtimePrivilege",
        label: "Change the system time",
        rule: RightRule::OnlyThese(&[ADMINISTRATORS_SID, LOCAL_SERVICE_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000040
    UserRight {
        right: "SeCreatePagefilePrivilege",
        label: "Create a pagefile",
        rule: RightRule::OnlyThese(&[ADMINISTRATORS_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000045
    UserRight {
        right: "SeCreateTokenPrivilege",
        label: "Create a token object",
        rule: RightRule::OnlyThese(&[]),
        cat_i: true,
    },
    // STIG: WN11-UR-000050
    UserRight {
        right: "SeCreateGlobalPrivilege",
        label: "Create global objects",
        rule: RightRule::OnlyThese(&[
            ADMINISTRATORS_SID,
            SERVICE_SID,
            LOCAL_SERVICE_SID,
            NETWORK_SERVICE_SID,
        ]),
        cat_i: false,
    },
    // STIG: WN11-UR-000055
    UserRight {
        right: "SeCreatePermanentPrivilege",
        label: "Create permanent shared objects",
        rule: RightRule::OnlyThese(&[]),
        cat_i: false,
    },
    // STIG: WN11-UR-000060 (the check text allows NT VIRTUAL MACHINE\Virtual
    // Machines where Hyper-V is in use)
    UserRight {
        right: "SeCreateSymbolicLinkPrivilege",
        label: "Create symbolic links",
        rule: RightRule::OnlyThese(&[ADMINISTRATORS_SID, VIRTUAL_MACHINES_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000065
    UserRight {
        right: "SeDebugPrivilege",
        label: "Debug programs",
        rule: RightRule::OnlyThese(&[ADMINISTRATORS_SID]),
        cat_i: true,
    },
    // STIG: WN11-UR-000070 (the "all systems" Guests part only)
    UserRight {
        right: "SeDenyNetworkLogonRight",
        label: "Deny access to this computer from the network",
        rule: RightRule::MustInclude(&[GUESTS_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000085 (the "all systems" Guests part only)
    UserRight {
        right: "SeDenyInteractiveLogonRight",
        label: "Deny log on locally",
        rule: RightRule::MustInclude(&[GUESTS_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000090 (the "all systems" Guests part only)
    UserRight {
        right: "SeDenyRemoteInteractiveLogonRight",
        label: "Deny log on through Remote Desktop Services",
        rule: RightRule::MustInclude(&[GUESTS_SID]),
        cat_i: false,
    },
    // STIG: WN11-UR-000095
    UserRight {
        right: "SeEnableDelegationPrivilege",
        label: "Enable computer and user accounts to be trusted for delegation",
        rule: RightRule::OnlyThese(&[]),
        cat_i: false,
    },
];

/// Software treated as prohibited even when the README does not name it.
///
/// Scoring images routinely include software that is not a hacking tool but is
/// not authorised either - a media player, a scripting runtime, a registry
/// cleaner. The CP19 exhibition answer key scored removing Jellyfin Media
/// Player and Python 3 as separate items and the README named neither, so they
/// are prohibited by default and only spared when the README explicitly
/// requires them.
///
/// BitTorrent, uTorrent, Burp Suite, Nmap and Wireshark come from the CP18 Windows
/// 11 and Server 2019 round-2 keys, which score their removal. A README that
/// requires one of them (the Windows 11 key penalises removing Wireshark) still
/// wins, through the same override as Python.
pub const ALWAYS_PROHIBITED: &[&str] = &[
    "Python",
    "CCleaner",
    "Jellyfin",
    "BitTorrent",
    "uTorrent",
    "Burp Suite",
    "Nmap",
    "Wireshark",
];

/// Prohibited software that competition images also leave as a portable or
/// second copy on a user's Desktop. Such a copy has no uninstall entry, so the
/// registry pass reports the program removed while a working copy stays on the
/// Desktop for the scorer to find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopPortable {
    /// The `ALWAYS_PROHIBITED` term this copy belongs to; the hunt runs only
    /// while that term is on the task's prohibited list.
    pub term: &'static str,
    /// Lower-case name prefixes the vendor ships under another name.
    pub aliases: &'static [&'static str],
}

pub const DESKTOP_PORTABLE_SOFTWARE: &[DesktopPortable] = &[
    // CCleaner's installer and portable zip are both `ccsetup<version>`, and
    // the zip extracts to a folder of the same name holding CCleaner64.exe.
    DesktopPortable {
        term: "CCleaner",
        aliases: &["ccsetup"],
    },
];

/// Why a registry row could not be written and proved, or nothing if it can.
/// Shared by the table tests here and in `tasks::audit_policy`. The proof
/// compares the decoded read-back with the row's value, so a row that cannot
/// round-trip, or that reg.exe's fallback cannot carry, could never be proved.
#[cfg(test)]
pub(crate) fn registry_row_problems(s: &RegistrySetting) -> Vec<String> {
    let mut problems = Vec::new();
    if !(s.path.starts_with("HKLM\\") || s.path.starts_with("HKCU\\")) {
        problems.push("path must name a hive".to_string());
    }
    if s.description.trim().is_empty() {
        problems.push("the ledger prints this, so the description cannot be blank".to_string());
    }
    match s.value {
        RegValue::Sz(v) if v.contains('"') => {
            problems.push("reg.exe's fallback quotes /d with double quotes".to_string())
        }
        RegValue::MultiSz(items) => {
            if let Err(e) = crate::registry_ops::reg_add_multi_sz_data(items) {
                problems.push(e);
            }
        }
        _ => {}
    }
    let (kind, data) = crate::registry_ops::encode_value(&s.value);
    let decoded = crate::registry_ops::decode_value(kind, &data);
    if decoded != crate::registry_ops::RegState::from(s.value) {
        problems.push(format!("would read back as {decoded}, not as written"));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Every row, rendered. A row added, removed or changed shows up as a
    /// snapshot diff, so a table edit is reviewed as data rather than lost in
    /// a large hunk. Taken before the tuple-to-struct conversion, and
    /// unchanged by it. A domain-controller rule is appended only for rows
    /// that have one.
    #[test]
    fn every_registry_row_is_pinned_by_the_snapshot() {
        let mut rendered = format!("{} rows\n", REGISTRY_SETTINGS.len());
        for s in REGISTRY_SETTINGS {
            let dc = match s.domain_controller {
                OnDomainController::Same => String::new(),
                OnDomainController::Skip(_) => " | on a DC: skipped".to_string(),
                OnDomainController::Use { value, .. } => format!(" | on a DC: {value}"),
            };
            rendered.push_str(&format!(
                "{}\\{} = {} | {}{dc}\n",
                s.path, s.name, s.value, s.description
            ));
        }
        insta::assert_snapshot!("registry_settings", rendered);
    }

    /// Two rows writing the same value are a merge artefact, and the loser is
    /// silently dead.
    #[test]
    fn no_registry_value_is_set_twice() {
        let mut seen: HashMap<(String, String), RegValue> = HashMap::new();
        for s in REGISTRY_SETTINGS {
            let key = (s.path.to_lowercase(), s.name.to_lowercase());
            if let Some(previous) = seen.insert(key, s.value) {
                assert_eq!(
                    previous, s.value,
                    "{}\\{} is set twice, to {previous} and {}",
                    s.path, s.name, s.value
                );
                panic!("{}\\{} appears twice", s.path, s.name);
            }
        }
    }

    /// Every row must be writable on both paths and read back as exactly what
    /// the table says, because the proof compares the read-back text with the
    /// row's text. A row that can never be proved should not be in the table.
    #[test]
    fn every_registry_row_can_actually_be_applied() {
        for s in REGISTRY_SETTINGS {
            let p = registry_row_problems(s);
            assert!(p.is_empty(), "{}\\{}: {}", s.path, s.name, p.join("; "));
            for role in ALL_ROLES {
                if let RowPlan::Apply(a) = s.plan_for(role) {
                    let p = registry_row_problems(&a);
                    assert!(
                        p.is_empty(),
                        "{}\\{} as {role:?}: {}",
                        s.path,
                        s.name,
                        p.join("; ")
                    );
                }
            }
        }
    }

    const ALL_ROLES: [DomainRole; 3] = [
        DomainRole::DomainController,
        DomainRole::NotDomainController,
        DomainRole::Unknown,
    ];

    /// Pins "off a DC, nothing changes".
    #[test]
    fn off_a_domain_controller_every_row_applies_exactly_as_written() {
        for s in REGISTRY_SETTINGS {
            assert_eq!(
                s.plan_for(DomainRole::NotDomainController),
                RowPlan::Apply(*s),
                "{}\\{}",
                s.path,
                s.name
            );
        }
    }

    #[test]
    fn on_a_domain_controller_only_remote_sam_and_kerberos_are_skipped() {
        let mut skipped: Vec<&str> = Vec::new();
        for s in REGISTRY_SETTINGS {
            match s.plan_for(DomainRole::DomainController) {
                RowPlan::Skip(_) => skipped.push(s.name),
                plan => assert_eq!(plan, RowPlan::Apply(*s), "{}", s.name),
            }
        }
        skipped.sort_unstable();
        assert_eq!(skipped, ["RestrictRemoteSAM", "SupportedEncryptionTypes"]);
    }

    #[test]
    fn an_unknown_role_skips_exactly_the_rows_that_differ_on_a_domain_controller() {
        for s in REGISTRY_SETTINGS {
            let plan = s.plan_for(DomainRole::Unknown);
            if s.domain_controller == OnDomainController::Same {
                assert_eq!(plan, RowPlan::Apply(*s), "{}", s.name);
            } else {
                assert_eq!(plan, RowPlan::Skip(UNKNOWN_ROLE_WHY), "{}", s.name);
            }
        }
    }

    #[test]
    fn a_domain_controller_value_is_written_only_on_a_domain_controller() {
        let row = RegistrySetting::multi_sz(r"HKLM\K", "P", &[], "none")
            .instead_on_domain_controller(RegValue::MultiSz(&["x"]), "dc set");
        assert_eq!(
            row.plan_for(DomainRole::NotDomainController),
            RowPlan::Apply(row)
        );
        assert_eq!(
            row.plan_for(DomainRole::Unknown),
            RowPlan::Skip(UNKNOWN_ROLE_WHY)
        );
        let RowPlan::Apply(a) = row.plan_for(DomainRole::DomainController) else {
            panic!("a DC row with a DC value must apply");
        };
        assert_eq!(a.value, RegValue::MultiSz(&["x"]));
        assert_eq!(a.description, "dc set");
        assert_eq!((a.path, a.name), (row.path, row.name));
        assert_eq!(a.domain_controller, OnDomainController::Same);
    }

    #[test]
    fn kerberos_allows_aes_and_refuses_des_and_rc4() {
        let v = dword_named("SupportedEncryptionTypes");
        assert_eq!(
            v & 0x7,
            0,
            "DES_CBC_CRC, DES_CBC_MD5 and RC4_HMAC must be off"
        );
        assert_eq!(v & 0x18, 0x18, "AES128 and AES256 must stay allowed");
    }

    /// The WG01 rows as the Windows 11 V2R11 check text states them: STIG id,
    /// path and name in the STIG's own spelling (so the lookup must ignore
    /// case, as Windows does), and the value the check gives. WN11-SO-000190
    /// was added by P2, and is skipped on a domain controller.
    const WG01_STIG_ROWS: &[(&str, &str, &str, RegValue)] = &[
        (
            "WN11-SO-000060",
            r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
            "RequireStrongKey",
            RegValue::Dword(1),
        ),
        (
            "WN11-SO-000165",
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters",
            "RestrictNullSessAccess",
            RegValue::Dword(1),
        ),
        (
            "WN11-SO-000167",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "RestrictRemoteSAM",
            RegValue::Sz("O:BAG:BAD:(A;;RC;;;BA)"),
        ),
        (
            "WN11-SO-000180",
            r"HKLM\SYSTEM\CurrentControlSet\Control\LSA\MSV1_0",
            "allownullsessionfallback",
            RegValue::Dword(0),
        ),
        (
            "WN11-SO-000185",
            r"HKLM\SYSTEM\CurrentControlSet\Control\LSA\pku2u",
            "AllowOnlineID",
            RegValue::Dword(0),
        ),
        (
            "WN11-SO-000190",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters",
            "SupportedEncryptionTypes",
            RegValue::Dword(2147483640),
        ),
        (
            "WN11-SO-000195",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "NoLMHash",
            RegValue::Dword(1),
        ),
        (
            "WN11-SO-000205",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "LmCompatibilityLevel",
            RegValue::Dword(5),
        ),
        (
            "WN11-SO-000210",
            r"HKLM\SYSTEM\CurrentControlSet\Services\LDAP",
            "LDAPClientIntegrity",
            RegValue::Dword(1),
        ),
        (
            "WN11-SO-000215",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0",
            "NTLMMinClientSec",
            RegValue::Dword(537395200),
        ),
        (
            "WN11-SO-000220",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0",
            "NTLMMinServerSec",
            RegValue::Dword(537395200),
        ),
    ];

    fn row(path: &str, name: &str) -> Option<&'static RegistrySetting> {
        REGISTRY_SETTINGS
            .iter()
            .find(|s| s.path.eq_ignore_ascii_case(path) && s.name.eq_ignore_ascii_case(name))
    }

    fn dword_named(name: &str) -> u32 {
        let s = REGISTRY_SETTINGS
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("{name} is not in the table"));
        match s.value {
            RegValue::Dword(v) => v,
            _ => panic!("{name} is not a DWORD row"),
        }
    }

    #[test]
    fn every_wg01_stig_rule_is_set_to_the_value_its_check_reads() {
        assert_eq!(WG01_STIG_ROWS.len(), 11);
        let mut ids: Vec<_> = WG01_STIG_ROWS.iter().map(|r| r.0).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 11, "STIG ids must be unique");
        for (id, path, name, want) in WG01_STIG_ROWS {
            assert_eq!(
                row(path, name).map(|s| s.value),
                Some(*want),
                "{id}: {path}\\{name}"
            );
        }
    }

    #[test]
    fn the_lm_and_ntlm_rows_still_apply_when_the_readme_requires_remote_desktop() {
        for (_, _, name, _) in WG01_STIG_ROWS {
            assert!(
                !REMOTE_DESKTOP_VALUES
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(name)),
                "{name} would be skipped when the README requires RDP, but WG01 rows are not README-gated"
            );
        }
    }

    #[test]
    fn ntlm_minimum_session_security_keeps_the_128_bit_default_and_adds_ntlmv2() {
        for name in ["NTLMMinClientSec", "NTLMMinServerSec"] {
            let v = dword_named(name);
            assert!(v & 0x2000_0000 != 0, "{name}: 128-bit bit missing");
            assert!(
                v & 0x0008_0000 != 0,
                "{name}: NTLMv2 session security missing"
            );
        }
    }

    /// The WG02 rows as the Windows 11 V2R11 check text states them: STIG id,
    /// path and name in the STIG's own spelling (so the lookup must ignore case,
    /// as Windows does), and the value the check gives.
    const WG02_STIG_ROWS: &[(&str, &str, &str, RegValue)] = &[
        (
            "WN11-00-000150",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
            "DisableExceptionChainValidation",
            RegValue::Dword(0),
        ),
        (
            "WN11-CC-000038",
            r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest",
            "UseLogonCredential",
            RegValue::Dword(0),
        ),
        (
            "WN11-CC-000155",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
            "fAllowToGetHelp",
            RegValue::Dword(0),
        ),
        (
            "WN11-CC-000180",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer",
            "NoAutoplayfornonVolume",
            RegValue::Dword(1),
        ),
        (
            "WN11-CC-000310",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
            "EnableUserControl",
            RegValue::Dword(0),
        ),
        (
            "WN11-CC-000315",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
            "AlwaysInstallElevated",
            RegValue::Dword(0),
        ),
        (
            "WN11-CC-000320",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
            "SafeForScripting",
            RegValue::Dword(0),
        ),
        (
            "WN11-CC-000355",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service",
            "DisableRunAs",
            RegValue::Dword(1),
        ),
        (
            "WN11-CC-000360",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client",
            "AllowDigest",
            RegValue::Dword(0),
        ),
    ];

    #[test]
    fn every_wg02_stig_rule_is_set_to_the_value_its_check_reads() {
        assert_eq!(WG02_STIG_ROWS.len(), 9);
        let mut ids: Vec<_> = WG02_STIG_ROWS.iter().map(|r| r.0).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 9, "STIG ids must be unique");
        for (id, path, name, want) in WG02_STIG_ROWS {
            assert_eq!(
                row(path, name).map(|s| s.value),
                Some(*want),
                "{id}: {path}\\{name}"
            );
        }
    }

    #[test]
    fn remote_assistance_stays_off_on_both_keys_when_the_readme_requires_remote_desktop() {
        for path in [
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
        ] {
            assert_eq!(
                row(path, "fAllowToGetHelp").map(|s| s.value),
                Some(RegValue::Dword(0)),
                "{path}"
            );
        }
        for (_, _, name, _) in WG02_STIG_ROWS {
            assert!(
                !REMOTE_DESKTOP_VALUES
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(name)),
                "{name} would be skipped when the README requires RDP, but WG02 rows are not README-gated"
            );
        }
    }

    #[test]
    fn the_wg02_rows_apply_the_same_on_every_domain_role() {
        for (id, path, name, _) in WG02_STIG_ROWS {
            let s = row(path, name).unwrap();
            assert_eq!(s.domain_controller, OnDomainController::Same, "{id}");
            for role in ALL_ROLES {
                assert_eq!(s.plan_for(role), RowPlan::Apply(*s), "{id} as {role:?}");
            }
        }
    }

    #[test]
    fn the_row_check_catches_rows_that_could_not_be_written() {
        let good = [
            RegistrySetting::sz(
                r"HKLM\K",
                "RestrictRemoteSAM",
                "O:BAG:BAD:(A;;RC;;;BA)",
                "d",
            ),
            RegistrySetting::multi_sz(r"HKLM\K", "NullSessionPipes", &[], "d"),
            RegistrySetting::multi_sz(r"HKLM\K", "M", &["netlogon", "samr"], "d"),
            RegistrySetting::sz(r"HKLM\K", "S", "", "d"),
            RegistrySetting::dword(r"HKCU\K", "D", 1, "d"),
        ];
        for s in &good {
            assert!(registry_row_problems(s).is_empty(), "{}", s.name);
        }
        let bad = [
            RegistrySetting::sz(r"HKLM\K", "Q", "say \"hi\"", "d"),
            RegistrySetting::sz(r"HKLM\K", "Nul", "a\0b", "d"),
            RegistrySetting::multi_sz(r"HKLM\K", "E", &["a", ""], "d"),
            RegistrySetting::multi_sz(r"HKLM\K", "Sep", &["a\\0b"], "d"),
            RegistrySetting::dword(r"SOFTWARE\K", "D", 1, "d"),
            RegistrySetting::dword(r"HKLM\K", "D", 1, "  "),
        ];
        for s in &bad {
            assert!(!registry_row_problems(s).is_empty(), "{}", s.name);
        }
    }

    /// The display text is what the snapshot and the ledger's read-back show.
    #[test]
    fn reg_value_renders_its_type_and_data() {
        assert_eq!(RegValue::Dword(255).to_string(), "REG_DWORD 255");
        assert_eq!(
            RegValue::Sz("O:BAG:BAD:(A;;RC;;;BA)").to_string(),
            r#"REG_SZ "O:BAG:BAD:(A;;RC;;;BA)""#
        );
        assert_eq!(
            RegValue::MultiSz(&["a", "b c"]).to_string(),
            r#"REG_MULTI_SZ ["a", "b c"]"#
        );
        assert_eq!(RegValue::MultiSz(&[]).to_string(), "REG_MULTI_SZ []");
        assert_eq!(RegValue::Dword(0).type_name(), "REG_DWORD");
        assert_eq!(RegValue::Sz("").type_name(), "REG_SZ");
        assert_eq!(RegValue::MultiSz(&[]).type_name(), "REG_MULTI_SZ");

        let sz = RegistrySetting::sz("HKLM\\K", "N", "v", "d");
        assert_eq!(
            (sz.path, sz.name, sz.value, sz.description),
            ("HKLM\\K", "N", RegValue::Sz("v"), "d")
        );
        let multi = RegistrySetting::multi_sz("HKLM\\K", "M", &["x", "y"], "e");
        assert_eq!(
            (multi.path, multi.name, multi.value, multi.description),
            ("HKLM\\K", "M", RegValue::MultiSz(&["x", "y"]), "e")
        );
    }

    /// The skip list is matched against the table by value name, so a typo in
    /// either one silently stops skipping and Remote Desktop gets denied on an
    /// image that needs it.
    #[test]
    fn every_remote_desktop_value_exists_in_the_table() {
        for wanted in REMOTE_DESKTOP_VALUES {
            assert!(
                REGISTRY_SETTINGS.iter().any(|s| s.name == *wanted),
                "{wanted} is in the skip list but nothing in the table sets it"
            );
        }
    }

    /// A typo in the skip list silently stops the skip, and remote shells get
    /// refused on an image that needs WinRM.
    #[test]
    fn every_winrm_shell_value_exists_in_the_table() {
        for wanted in WINRM_SHELL_VALUES {
            assert!(
                REGISTRY_SETTINGS.iter().any(|s| s.name == *wanted),
                "{wanted} is in the skip list but nothing in the table sets it"
            );
        }
    }

    /// A typo in either column fails silently (a key that never matches puts IIS
    /// back to being stopped by the WAS disable), so pin the table's shape.
    #[test]
    fn service_dependencies_are_well_formed() {
        use crate::tasks::service_management::SERVICES_TO_DISABLE;
        let mut keys: Vec<String> = Vec::new();
        for (service, deps) in SERVICE_DEPENDENCIES {
            assert!(
                SERVICE_NAME_MAP
                    .iter()
                    .any(|(_, v)| v.eq_ignore_ascii_case(service)),
                "{service} is not a service a README can name"
            );
            let key = service.to_lowercase();
            assert!(!keys.contains(&key), "{service} appears twice");
            keys.push(key);
            let mut seen: Vec<String> = Vec::new();
            for dep in *deps {
                assert!(
                    !dep.eq_ignore_ascii_case(service),
                    "{service} depends on itself"
                );
                assert!(
                    SERVICES_TO_DISABLE
                        .iter()
                        .any(|(s, _)| s.eq_ignore_ascii_case(dep)),
                    "{dep} is not on the disable list, so protecting it is dead data"
                );
                let d = dep.to_lowercase();
                assert!(!seen.contains(&d), "{dep} listed twice under {service}");
                seen.push(d);
            }
        }
    }

    /// Two spellings of one service must not resolve to different services.
    #[test]
    fn no_display_name_maps_to_two_services() {
        let mut seen: HashMap<String, &str> = HashMap::new();
        for (display, service) in SERVICE_NAME_MAP {
            if let Some(previous) = seen.insert(display.to_lowercase(), service) {
                assert_eq!(
                    previous, *service,
                    "\"{display}\" maps to both {previous} and {service}"
                );
            }
        }
    }

    /// The spellings a real README has used. This is the table that had already
    /// drifted once, and every entry here was in the copy that survived.
    #[test]
    fn the_readme_spellings_that_matter_are_all_present() {
        for spelling in [
            "Remote Desktop",
            "Remote Desktop Service",
            "Remote Desktop Services",
            "RDP",
            "Terminal Services",
        ] {
            let found = SERVICE_NAME_MAP
                .iter()
                .find(|(display, _)| display.eq_ignore_ascii_case(spelling));
            assert_eq!(
                found.map(|(_, service)| *service),
                Some("TermService"),
                "{spelling} does not resolve to TermService"
            );
        }
        assert!(
            SERVICE_NAME_MAP
                .iter()
                .any(|(d, s)| *d == "CCS Client" && *s == "CCSClient")
        );
    }

    #[test]
    fn no_package_name_maps_to_two_ids() {
        let mut seen: HashMap<String, &str> = HashMap::new();
        for (name, id) in PACKAGE_IDS {
            if let Some(previous) = seen.insert(name.to_lowercase(), id) {
                assert_eq!(previous, *id, "\"{name}\" maps to both {previous} and {id}");
            }
        }
    }

    /// A package id with a space would need quoting everywhere it is used.
    #[test]
    fn package_ids_are_shaped_like_chocolatey_ids() {
        for (name, id) in PACKAGE_IDS {
            assert!(!id.is_empty(), "{name} maps to an empty id");
            assert_eq!(*id, id.to_lowercase(), "{id} is not lower-case");
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'),
                "{id} has characters Chocolatey ids do not use"
            );
        }
    }

    /// Every default prohibition needs a package id, because that id is what
    /// the update step keys its exclusion on. Without one, a program can be
    /// removed and then reinstalled by `choco upgrade` in the same run.
    #[test]
    fn every_default_prohibition_resolves_to_a_package_id() {
        for name in ALWAYS_PROHIBITED {
            assert!(
                PACKAGE_IDS
                    .iter()
                    .any(|(key, _)| key.eq_ignore_ascii_case(name)),
                "{name} is prohibited by default but has no package id to exclude from updates"
            );
        }
    }

    /// The hunt is gated by the prohibited list the README can override, so a
    /// term outside `ALWAYS_PROHIBITED` would never be turned off by a README.
    #[test]
    fn every_desktop_portable_term_is_a_default_prohibition() {
        for form in DESKTOP_PORTABLE_SOFTWARE {
            assert!(
                ALWAYS_PROHIBITED.contains(&form.term),
                "{} is hunted on the Desktop but not prohibited by default",
                form.term
            );
        }
    }

    #[test]
    fn desktop_portable_aliases_are_specific_lowercase_prefixes() {
        let protected = [
            "forensic",
            "cyberpatriot",
            "unique identifier",
            "scoring report",
            "ccsclient",
            "pinnacle",
        ];
        for form in DESKTOP_PORTABLE_SOFTWARE {
            for alias in form.aliases {
                assert_eq!(*alias, alias.to_lowercase(), "{alias} must be lower-case");
                assert!(alias.len() >= 5, "{alias} is too short to be a safe prefix");
                assert!(
                    !protected.iter().any(|p| alias.contains(p)),
                    "{alias} overlaps a protected name"
                );
            }
        }
    }

    #[test]
    fn feature_names_are_not_duplicated() {
        let mut seen = Vec::new();
        for feature in FEATURES_TO_DISABLE {
            let lower = feature.to_lowercase();
            assert!(!seen.contains(&lower), "{feature} is listed twice");
            seen.push(lower);
        }
    }

    /// Catches a right listed twice (copy-paste) so one would shadow the other.
    #[test]
    fn every_user_right_is_listed_once() {
        let mut seen = Vec::new();
        for r in USER_RIGHTS {
            let lower = r.right.to_lowercase();
            assert!(!seen.contains(&lower), "{} is listed twice", r.right);
            seen.push(lower);
        }
    }

    /// Catches a typo in a right name, which LSA would never receive.
    #[test]
    fn user_right_names_are_privilege_or_logon_constants() {
        for r in USER_RIGHTS {
            assert!(
                crate::native::user_rights::is_right_name(r.right),
                "{} is not a privilege or logon-right name",
                r.right
            );
        }
    }

    /// Catches a malformed SID, or one with no display name for ledger text.
    #[test]
    fn every_listed_sid_is_well_formed_and_named() {
        for r in USER_RIGHTS {
            let (RightRule::OnlyThese(l) | RightRule::MustInclude(l)) = r.rule;
            for sid in l {
                assert!(
                    crate::native::private_dir::is_sid_string(sid),
                    "{sid} is not a SID"
                );
                assert!(
                    RIGHT_SID_NAMES.iter().any(|(s, _)| s == sid),
                    "{sid} has no display name"
                );
            }
        }
    }

    /// Catches a deny row that would grant, or an allow row that would deny.
    #[test]
    fn deny_rows_only_ever_add_guests() {
        for r in USER_RIGHTS {
            let must = matches!(r.rule, RightRule::MustInclude(_));
            assert_eq!(must, r.right.starts_with("SeDeny"), "{}", r.right);
            if let RightRule::MustInclude(l) = r.rule {
                assert_eq!(l, &[GUESTS_SID], "{}", r.right);
            }
        }
    }

    /// Catches an allow list that would grant a right to everyone, to Guests
    /// or to a specific user account.
    #[test]
    fn no_allow_list_grants_everyone_guests_or_a_user_account() {
        for r in USER_RIGHTS {
            if let RightRule::OnlyThese(l) = r.rule {
                for sid in l {
                    assert!(
                        !["S-1-1-0", "S-1-5-11", "S-1-5-7", GUESTS_SID].contains(sid)
                            && !sid.starts_with("S-1-5-21-"),
                        "{} allows {sid}",
                        r.right
                    );
                }
            }
        }
    }

    /// Catches a CAT I flag set or dropped on the wrong row.
    #[test]
    fn the_cat_i_rows_are_exactly_tcb_create_token_and_debug() {
        let mut cat_i: Vec<&str> = USER_RIGHTS
            .iter()
            .filter(|r| r.cat_i)
            .map(|r| r.right)
            .collect();
        cat_i.sort();
        assert_eq!(
            cat_i,
            [
                "SeCreateTokenPrivilege",
                "SeDebugPrivilege",
                "SeTcbPrivilege"
            ]
        );
    }

    /// Catches scope creep: UR-010 is WG06 and ReadmeGated.
    #[test]
    fn wg04_covers_exactly_fifteen_rights() {
        assert_eq!(USER_RIGHTS.len(), 15);
        assert!(!USER_RIGHTS.iter().any(|r| r.right == "SeNetworkLogonRight"));
    }
}

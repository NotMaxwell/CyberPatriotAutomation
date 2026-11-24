# STIG work queue (AssemblyLine)

The manager session maintains this file, and `al-git` sets `merged`. The
workflow is in `CLAUDE.md` § AssemblyLine and the settings are in
`.claude/assembly-line.md`. Status is one of
`todo · planned · coding · review · approved · merged · blocked · split`.

Sources: Windows 11 STIG V2R11 (257 rules: 27 CAT I, 215 CAT II, 15 CAT III).
Canonical Ubuntu 22.04 STIG V2R10 (191 rules: 16 CAT I, 158 CAT II, 17
CAT III), applied to Mint 21 and Ubuntu 22.04. The zips are in
`ReferenceMaterial/stig/` (gitignored).

The S4 briefs are provisional. The manager rewrites them from the triage
output of A2/A3 before planning. Rules triaged `SkipDoD`, `SkipRisky` or
`Manual` are never chunked.

## S1: importer and triage

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| A1 | tooling | — | merged `78bf485` | `scripts/stig_import.py`: Python 3, stdlib only, a dev-only importer. Reads a DISA STIG zip (or a bare `*_Manual-xccdf.xml`) and writes or updates `docs/stig/<os>.csv` with columns `vuln_id,rule_id,stig_id,severity,title,status,covered_by,issue,note`, where severity is CAT I/II/III. Re-running keeps the hand-written columns (`status,covered_by,issue,note`), adds new rules with an empty status, and marks dropped rules `Removed`. Output is sorted by stig_id for stable diffs. A `--self-test` flag runs on a tiny inline XCCDF fixture. Generate `win11.csv` (from `U_MS_Windows_11_V2R11_STIG.zip`) and `ubuntu2204.csv` (from `U_CAN_Ubuntu_22-04_LTS_V2R10_STIG.zip`). Add `docs/stig/README.md` covering usage, the status vocabulary (from `docs/STIG_ROADMAP.md`), and the rule that the zips are never committed. Spec: roadmap § S1, issue #9. |
| A2 | win | A1 | merged `921a6f2` | Triage every row of `docs/stig/win11.csv`: set `status` (Covered/Gap/ReadmeGated/SkipDoD/SkipRisky/Manual), plus `covered_by` (table entry or task, as `crate::module::item`) for Covered rows and `note` for every Skip*/Manual/ReadmeGated row. Check against `crates/windows/src/knowledge.rs`, `tasks/`, and the `*_ops.rs` tables. CSV only, no code. Then add `docs/stig/win11-gaps.md`: Gap rows grouped into chunks of at most 15 rules that touch the same table or task, CAT I first. Every CAT I row needs a non-empty status and a justification. |
| A3 | linux | A1 | merged `5832c59` | The same as A2 for `docs/stig/ubuntu2204.csv`, against `crates/linux/src/knowledge.rs` and `tasks/`. Each `note` records Mint 21 differences (Cinnamon/LightDM vs GNOME/GDM, and any path that differs). Output `docs/stig/ubuntu2204-gaps.md`. Time-source, FIPS, PIV/SSSD and DoD-banner rules are Skip*. |

## S4: close the gaps (provisional; rewritten after A2/A3)

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| W1 | win | A2 | todo | Security Options CAT I/II: anonymous SID/SAM/share/pipe restrictions (SO-000140..000180), LM hash storage, LmCompatibilityLevel 5, SMB client/server signing, NTLM SSP minimum session security, PKU2U. Registry table entries plus tests. |
| W2 | win | W1 | todo | Computer-config CAT I registry: AutoPlay/autorun (CC-000180/185/190), AlwaysInstallElevated, WinRM client/service Basic/unencrypted/Digest/RunAs, solicited Remote Assistance (gated on the README's remote-support needs), SEHOP, WDigest. |
| W3 | win | W2 | todo | User rights assignment (UR-*): the CAT I rights (Act as OS, Create token, Debug programs) and then CAT II, through `policy_ops`. Rights that RDP/SMB need are ReadmeGated. |
| W4 | win | W3 | todo | Advanced audit policy subcategories (AU-0000xx, AU-0005xx), plus event log minimum sizes and log ACLs. Extend the audit table; don't add a second audit path. |
| W5 | win | W4 | todo | Optional features and services: IIS (ReadmeGated web), SNMP, Simple TCP/IP, Telnet/TFTP clients, PowerShell 2.0, SMBv1 (server/client/feature), Secondary Logon, Internet Explorer, netsh portproxy entries (audit plus removal). |
| W6 | win | W5 | todo | The remaining CAT II registry rules: UAC (SO-000245..275), lock screen and camera, IP source routing, insecure SMB guest logons, PowerShell script-block logging and transcription, RDP client/host settings (gated), RSS, telemetry, SmartScreen, Copilot. The planner will likely split this. |
| W7 | win | W6 | todo | Account rules: Administrators membership (00-000070 CAT I, README-driven), Backup Operators, password expiration, guest disabled and renamed, administrator renamed, blank passwords restricted to console. Many are likely already Covered; close only the gaps. |
| L1 | linux | A3 | todo | Packages: purge telnet, rsh-server, nfs-kernel-server (ReadmeGated); ensure libpam-pwquality, apparmor and auditd are installed. Leave the time-sync packages alone (SkipDoD). |
| L2 | linux | L1 | todo | Kernel and boot: mask ctrl-alt-del.target, including the GUI path (CAT I 211015/271030; Mint and Cinnamon differ), single-user authentication, kernel.dmesg_restrict, core dumps off, ASLR, tcp_syncookies, using sysctl drop-ins. |
| L3 | linux | L2 | todo | PAM and passwords: pwquality settings, faillock, faildelay, remove `nullok` (CAT I 611060), detect blank passwords (CAT I 611065), login.defs password ages. Don't force SHA512 over yescrypt (FIPS → SkipRisky). |
| L4 | linux | L3 | todo | SSH drop-in, all ReadmeGated on SSH: PermitEmptyPasswords/PermitUserEnvironment no (CAT I 255025), X11Forwarding no (CAT I 255040), X11UseLocalhost, ClientAlive interval and count, a strong non-FIPS-only cipher/MAC policy. |
| L5 | linux | L4 | todo | Ownership and modes (232xxx): system command and library dirs and files, /var/log and syslog, journal files, audit tools, sticky bit on public dirs. Audit, then fix through file_ops. |
| L6 | linux | L5 | todo | auditd: a rules drop-in in `/etc/audit/rules.d/` for the 654xxx command, syscall and file watches, auditd.conf settings (653xxx) and audit file permissions. The planner will likely split this. |
| L7 | linux | L6 | todo | Accounts and session: direct root login, sudo NOPASSWD and `!authenticate` (432010/432011/654224), TMOUT 900, umask 077, no interactive shell for system accounts, APT `Remove-Unused-Dependencies`. |
| L8 | linux | L7 | todo | Desktop (Mint Cinnamon/LightDM first, GNOME second): session lock after 10 minutes, lock enabled, USB storage automount off. |

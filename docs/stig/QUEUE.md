# STIG work queue (AssemblyLine)

The manager session maintains this file, and `al-git` sets `merged`. The
workflow is in `CLAUDE.md` § AssemblyLine and the settings are in
`.claude/assembly-line.md`. Status is one of
`todo · planned · coding · review · approved · merged · blocked · split`.

Sources: Windows 11 STIG V2R11 (257 rules: 27 CAT I, 215 CAT II, 15 CAT III).
Canonical Ubuntu 22.04 STIG V2R10 (191 rules: 16 CAT I, 158 CAT II, 17
CAT III), applied to Mint 21 and Ubuntu 22.04. The zips are in
`ReferenceMaterial/stig/` (gitignored).

S4 below was rewritten from the A2/A3 triage output (`win11-gaps.md`, `ubuntu2204-gaps.md`).
Rules triaged `SkipDoD`, `SkipRisky` or `Manual` are never chunked.

## S1: importer and triage

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| A1 | tooling | — | merged `78bf485` | `scripts/stig_import.py`: Python 3, stdlib only, a dev-only importer. Reads a DISA STIG zip (or a bare `*_Manual-xccdf.xml`) and writes or updates `docs/stig/<os>.csv` with columns `vuln_id,rule_id,stig_id,severity,title,status,covered_by,issue,note`, where severity is CAT I/II/III. Re-running keeps the hand-written columns (`status,covered_by,issue,note`), adds new rules with an empty status, and marks dropped rules `Removed`. Output is sorted by stig_id for stable diffs. A `--self-test` flag runs on a tiny inline XCCDF fixture. Generate `win11.csv` (from `U_MS_Windows_11_V2R11_STIG.zip`) and `ubuntu2204.csv` (from `U_CAN_Ubuntu_22-04_LTS_V2R10_STIG.zip`). Add `docs/stig/README.md` covering usage, the status vocabulary (from `docs/STIG_ROADMAP.md`), and the rule that the zips are never committed. Spec: roadmap § S1, issue #9. |
| A2 | win | A1 | merged `921a6f2` | Triage every row of `docs/stig/win11.csv`: set `status` (Covered/Gap/ReadmeGated/SkipDoD/SkipRisky/Manual), plus `covered_by` (table entry or task, as `crate::module::item`) for Covered rows and `note` for every Skip*/Manual/ReadmeGated row. Check against `crates/windows/src/knowledge.rs`, `tasks/`, and the `*_ops.rs` tables. CSV only, no code. Then add `docs/stig/win11-gaps.md`: Gap rows grouped into chunks of at most 15 rules that touch the same table or task, CAT I first. Every CAT I row needs a non-empty status and a justification. |
| A3 | linux | A1 | merged `5832c59` | The same as A2 for `docs/stig/ubuntu2204.csv`, against `crates/linux/src/knowledge.rs` and `tasks/`. Each `note` records Mint 21 differences (Cinnamon/LightDM vs GNOME/GDM, and any path that differs). Output `docs/stig/ubuntu2204-gaps.md`. Time-source, FIPS, PIV/SSSD and DoD-banner rules are Skip*. |

## S4: close the gaps

Order within each lane: safety fixes first, then the bug fixes the triage
found, then gap chunks with CAT I first. Each gap chunk's rule list,
settings and notes are in its section of the gaps file. The planner reads
that section and the CSV rows; the queue holds only order and dependencies.

### Fixes found during triage

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| F1 | win | A2 | merged `df3aac4` | **Safety.** `fix_user_permissions` demotes every enabled admin when the parsed README admin set is empty. Add a guard modelled on `delete_unauthorized_users`, plus a decision test. Also check Linux sudo/adm demotion for the same hole. Patch bump. |
| F2 | win | F1 | merged `ca42a81` | `SERVICE_NAME_MAP`: add IIS/web, SMB/file-sharing and WinRM spellings (WG05, WG06 and WG16 gate on them). `AUDIT_CATEGORIES`: `PNP Activity` should be `Plug and Play Events`. Patch bump. |
| F3 | linux | A3 | merged `06b1608` | `ClientAliveCountMax 0` → `1` (`knowledge.rs:128`; 0 disables the timeout on OpenSSH ≥ 8.2). `sudo_ops::rewrite` comment lines must not contain the literal tokens `NOPASSWD` or `!authenticate` (the STIG's egrep matches comments). Patch bump. |

### Core (lane core, runs alone)

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| C1 | core | UG02e, WG02 | merged `47912be` | **Safety.** `core/src/app_config.rs` `read_text_lenient` (≈:537) reads `.desktop`/`.url` shortcut files from every `/home/*/Desktop` with no type check or size cap: a user-planted FIFO hangs README discovery (CLI, GUI, web UI) and a `/dev/zero` symlink can OOM it. Stat by path first, open only small regular files (non-blocking open + fstat on the handle), cap the read; also cap the README file read (C2). Windows `.lnk`/`.url` paths go through the same helper. Found by the UG02e planner (`.assemblyline/plans/UG02e.md`). Patch bump. |
| C3 | core | C1 | merged `fa91c33` | **Safety.** `download_readme` (core `app_config.rs`) writes, as root, to the fixed path `/tmp/pinnaclecypat_readme.html`. A local user can pre-create that file or plant a symlink with its name: with default Ubuntu/Mint `fs.protected_symlinks`/`protected_regular` that only breaks the download, but without them the user controls the README the run trusts (authorised users, admins, critical services). Download into a freshly created private temp file or directory (create-exclusive, 0600/0700, unpredictable name) and never follow an existing path. Decision tests for a pre-planted file and a planted symlink. Windows `%TEMP%` path goes through the same helper. Patch bump. Found by the C1 planner. |

### Windows 11 (lane win, serial)

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| WG03 | win | F2 | merged `dccd34c` | See `docs/stig/win11-gaps.md` § WG03. secedit `[System Access]` writer, including the AC-000045 reversible-encryption **fix** (CAT I; the answer keys score it, so the git agent bumps the patch version). |
| P1 | win | WG03 | split | Split by the planner into P1a/P1b/P1c (~900 lines). |
| P1a | win | WG03 | merged `2c0fdfa` | Turn the REGISTRY_SETTINGS 5-tuple into a `RegistrySetting` struct with a `RegValue` enum (Dword/Sz/MultiSz) and const-fn constructors. No behaviour change: an insta snapshot of every row, taken before conversion, must not change. No `stig` field yet (S2). |
| P1b | win | P1a | merged `11b0bd9` | (Read half; split by the planner.) REG_SZ/REG_MULTI_SZ through registry_ops with read-back proof: a typed `read_value` (Absent is readable), native `get_raw`/`set_multi_string`, `apply_setting` dispatcher; bound native `get_string` to its buffer (reads past end today); extend `every_registry_row_can_actually_be_applied`. |
| P1b2 | win | P1b | merged `168bd4b` | REG_SZ/REG_MULTI_SZ writers with read-back proof, an `apply_setting` dispatcher used by `apply_registry_settings`, and an extended `every_registry_row_can_actually_be_applied` (brief: `.assemblyline/plans/P1b.md` § Open questions). |
| P1c | win | P1b2 | merged `afcfe1c` | NullSessionPipes/NullSessionShares written as REG_MULTI_SZ (empty), not REG_DWORD 0; existing DWORD values are repaired. Empty everywhere (CyberPatriot images aren't DCs). Patch bump. |
| WG01 | win | P1c | merged `c782f15` | See `docs/stig/win11-gaps.md` § WG01.  |
| P2 | win | WG01 | merged `4010a60` | **Domain-controller safety.** Detect a DC natively (`HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions\ProductType` = `LanmanNT`) as a pure, tested decision. On a DC: (a) keep `NullSessionPipes` at the DC set (`netlogon`, `samr`, `lsarpc`) instead of P1c's empty list, which P1c made effective for the first time; (b) skip WN11-SO-000190 (Kerberos AES-only), which WG01 deferred; (c) skip WG01's RestrictRemoteSAM row (DISA scopes it to member servers, WN19/22-MS-000060; on a DC it refuses non-admin SAMR lookups). Update the SO-000190 CSV note to name P2. Off a DC, nothing changes. Minor bump (SO-000190 becomes a real row, skipped on a DC or unknown role). |
| P3 | win | P2 | merged `0399773` | **Domain-controller safety.** `shared_folders_audit.rs` treats an unreadable `ProductType` as "not a DC" and could remove NETLOGON/SYSVOL on a DC. Reuse P2's pure `domain_role_from` (DC / NotDC / Unknown); on DC or Unknown never remove NETLOGON or SYSVOL (report instead). Decision tests for all three roles. Also the P2 r1 minors: reflow two hand-wrapped comments in `knowledge.rs`; optional DC banner in Audit Policy to match Security Hardening (`.assemblyline/reviews/P2-r1.md`). Patch bump. Found by the P2 planner. |
| WG02 | win | P3 | merged `0b8661e` | See `docs/stig/win11-gaps.md` § WG02.  |
| P5 | win | C3 | split | Split by the planner into P5a/P5b (~450 lines, 10 files); split proposal and checked design in `.assemblyline/plans/P5.md`. |
| P5a | win | C3 | merged `e33067b` | secedit export/apply files onto `core::private_temp`, export read through `core::bounded_read` (1 MiB cap); C3 r1 minor 2 (re-verify the cached private dir before each use, fresh one if it changed). Deferred: a README path the GUI/web UI already holds inside a since-replaced dir is still read as-is (needs an engine/`app_config` change). Brief: `.assemblyline/plans/P5.md`. |
| P5b | win | P5a | merged `7d5a09c` | Owner-only protected DACL on the private temp dir: core `DirGuard {create, verify}` hook installed at startup from a provided `Platform::PRIVATE_DIR` const; Win32 in `crates/windows/src/native/private_dir.rs`. Needs a Windows VM `--dry-run` with a `.url` README (as Administrator and as SYSTEM) before release. Also the P5a r1 minors (`.assemblyline/reviews/P5a-r1.md`): reword the awkward `docs/ARCHITECTURE.md` sentence; give the unix dev/ino/uid re-verify checks tests of their own (today the 0755 mode check fires first). Brief: `.assemblyline/plans/P5.md`. |
| P4 | win | WG02, P5b | merged `9d6e7a1` | **README gate.** The existing `AllowRemoteShellAccess=0` row (WinRS, `knowledge.rs` ≈:573) is ungated: on an image whose README requires WinRM it still refuses remote shells. Apply it only when `readme_services::is_critical(readme, "WinRM")` is false (same mechanism as `REMOTE_DESKTOP_VALUES`); record a Skipped with the reason otherwise. Decision tests for README-requires-WinRM / not / no README; answer-key item 15 (WinRM) must keep passing. Also the WG02 r1 minors in `docs/ARCHITECTURE.md` (`.assemblyline/reviews/WG02-r1.md`): reflow the hand-wrapped line, and reword "WinRM rows apply whatever the README says" once the WinRS row is gated. Also P5b r1 minor 1 (`.assemblyline/reviews/P5b-r1.md`): a test that fails if a front end (cli, gui, web) can reach `private_temp` without the platform `DirGuard` installed. Patch bump. Found by the WG02 planner. |
| WG04 | win | P4 | split | Split by the planner into WG04a/b/c (~950 lines, 13 files); design and per-chunk briefs in `.assemblyline/plans/WG04.md`. |
| WG04a | win | P4 | merged `c7371af` | LSA user-rights reader/writer: new `native/user_rights.rs` plus `policy_ops` wrappers proving each write through `remediation::apply`. No caller yet, no bump. Brief: `.assemblyline/plans/WG04.md`. |
| WG04b | win | WG04a | merged `a1f8b01` | `knowledge::USER_RIGHTS` (15 rights) and a pure planner with the safety rules in new `user_rights.rs`. Manager decision: CAT I rights assigned **directly** to an individual user account (README-authorised or not) are stripped — the user keeps any right held through a group, and service accounts/service SIDs are never stripped. No caller yet, no bump. Use WG04a's `HolderKind` `is_group()`/`is_user_account()`; `LookupFailed` holders are never treated as orphans. Brief: `.assemblyline/plans/WG04.md`. |
| WG04c | win | WG04b | split | Split by the planner into WG04c1/WG04c2 (~510 lines, 9 files); design and briefs in `.assemblyline/plans/WG04c.md`. |
| WG04c1 | win | WG04b | planned | Native service logon-account reader (`native/services.rs`, QueryServiceConfigW; any unreadable service → Err → `None`), `service_ops` wrapper, pure `user_rights::service_logon_set` (drops per-user services), the WG04b r1 #4 logon guard, the r3 empty-running-SID test. No bump. Brief: `.assemblyline/plans/WG04c.md`. |
| WG04c2 | win | WG04c1 | todo | Wire into `GroupPolicyTask::apply_user_rights`: pure `step_refusal` (DC / unknown role / unreadable running SID → skip all), pure `ledger_skips` (every refusal and kept holder → Skipped), `set_user_right` with read-back; SYSTEM runs skip the 3 Guests deny rows; dry run keeps its early return; help text, docs, 15 CSV rows Covered. Windows VM checks (Administrator, SYSTEM, DC) listed in the plan are a release gate. Minor bump. Brief: `.assemblyline/plans/WG04c.md`. |
| P7 | win | WG04c2 | todo | CAT II user rights held through Users/Administrators (or other groups) outside the STIG allow list are never removed by the WG04b planner (WG04b r1 minor 3). Decide per right whether removing a non-allowed group is safe (e.g. SeLoadDriver, SeTakeOwnership: yes) or could break a README-required service (network logon/RDP rights: README-gated or report only), and implement with decision tests. Minor bump. |
| P6 | win | P7 | todo | Windows `service_management.rs` and `knowledge.rs` resolve `SERVICE_DEPENDENCIES` with inline loops; switch them to the core `readme_services` dependency helper UG04a adds (table passed as a parameter, per CLAUDE.md), so the logic exists once. No behaviour change; decision tests stay green. No bump. Found by the UG04a planner. |
| WG05 | win | P6 | todo | See `docs/stig/win11-gaps.md` § WG05.  |
| WG16 | win | WG05 | todo | See `docs/stig/win11-gaps.md` § WG16.  |
| WG06 | win | WG16 | todo | See `docs/stig/win11-gaps.md` § WG06.  |
| WG07 | win | WG06 | todo | See `docs/stig/win11-gaps.md` § WG07. The planner chooses the AU-000505 size for a competition VM. |
| WG08 | win | WG07 | todo | See `docs/stig/win11-gaps.md` § WG08.  |
| WG09 | win | WG08 | todo | See `docs/stig/win11-gaps.md` § WG09. Resolve the SO-000250 conflict with the current ConsentPromptBehaviorAdmin=5 row. |
| WG10 | win | WG09 | todo | See `docs/stig/win11-gaps.md` § WG10.  |
| WG11 | win | WG10 | todo | See `docs/stig/win11-gaps.md` § WG11.  |
| WG12 | win | WG11 | todo | See `docs/stig/win11-gaps.md` § WG12.  |
| WG13 | win | WG12 | todo | See `docs/stig/win11-gaps.md` § WG13.  |
| WG14 | win | WG13 | todo | See `docs/stig/win11-gaps.md` § WG14.  |
| WG15 | win | WG14 | todo | See `docs/stig/win11-gaps.md` § WG15.  |

### Ubuntu 22.04 / Mint 21 (lane linux, serial)

| id | lane | deps | status | brief |
|----|------|------|--------|-------|
| UG01 | linux | F3 | merged `fcf2cbd` | See `docs/stig/ubuntu2204-gaps.md` § UG01.  |
| UG02 | linux | UG01 | split | Split by the planner into UG02a/b/c (~850 lines). |
| UG02a | linux | UG01 | merged `ff140ef` | 654224: comment out active `ALL ALL=(ALL[:ALL]) ALL` sudoers rules (NOPASSWD-tagged too), only while a usable sudo admin remains; shared checked-edit helper (visudo -c, backup, write, visudo -c, restore); pure usable-admin helper. |
| UG02b | linux | UG02a | merged `a50f638` | 611065: lock every empty-hash shadow entry (people via `lock`, others via a new `lock_password` without expiry); never lock SUDO_USER or the auto-login account; report shadow-only orphans. Root policy unchanged (the Mint answer key wins; the always-lock-root part of 411010 is SkipRisky). |
| UG02d | linux | UG02b | merged `7e4fce3` | Account Permissions reads the README (`with_readme!`). When a README lists admins, the privilege guards and the shell exemption count only README admins; with no README or an empty admin list, behaviour is unchanged. Brief: end of `.assemblyline/plans/UG02c.md`. Runs before UG02c. |
| UG02c | linux | UG02d | merged `d9fb0a4` | 412040 nologin for uid 1-999 (exempt halt/sync/shutdown, hidden humans, admins, SUDO_USER, auto-login, restricted shells, and README-authorised names, via UG02d); 411035 `useradd -D -f 35`; 411015 report shared uids, row → Manual; plus the UG02b r2 minors. Plan: `.assemblyline/plans/UG02c.md` (re-anchor after UG02d). |
| UG02e | linux | UG02c | merged `2f5cf76` | **Safety.** UG02c's `read_key_file` opens `~/.ssh/authorized_keys` before checking its type, so a symlink to a device (e.g. `/dev/watchdog`, which can arm a reboot) reaches the driver's open. Check the path with `std::fs::metadata` (follows symlinks) first and never open anything that isn't a regular file (count it as keys); keep the post-open fstat for the race. Audit every other place the Linux crate reads a path taken from passwd or another machine-controlled source for the same hole. Patch bump. From `.assemblyline/reviews/UG02c-r3.md`. |
| UG03 | linux | UG02e, C3 | split | Split by the planner into UG03a/UG03b (~750 lines); split note and shared research in `.assemblyline/plans/UG03.md`. |
| UG03a | linux | UG02e, C3 | merged `5e86e76` | New `dconf_ops.rs` (system dconf database: profile, keyfile, locks, `dconf update`, read-back proof), `knowledge::DESKTOP_SETTINGS`, Security Hardening wiring; only 271030 (Ctrl-Alt-Del logout binding, GNOME and Cinnamon rows). Missing dconf-cli → Failed, no install. Settings are locked. Brief: `.assemblyline/plans/UG03.md`. |
| UG03b | linux | UG03a | merged `9e8256d` | 271020/271025 (lock-enabled, lock-delay, idle-delay; GNOME and Cinnamon) on UG03a's table, locked; skip the session lock only when the auto-login account has no usable password (record Skipped with the reason). **Must fix** UG03a r2 minor 1 (`.assemblyline/reviews/UG03a-r2.md`): `dconf_ops` follows a profile symlink to any regular file and copies its content into world-readable files (a planted link to `/etc/shadow` would publish the hashes); refuse profile/keyfile symlinks whose target is outside `/etc/dconf`, with a decision test. Also the other r2 minors. Brief: `.assemblyline/plans/UG03.md`. |
| F4 | linux | UG03b | merged `41485d3` | **Safety.** UG03b r2 minors (`.assemblyline/reviews/UG03b-r2.md`) in the shared `file_ops` writers: `back_up` still writes through a dangling (or live) `*.bak` symlink — create the backup exclusively and never follow an existing path, same as UG03b's `write_atomically` fix; `write_atomically` sets the temp file's mode by chmod after creation — create it with the final mode instead (`OpenOptionsExt::mode`), so it is never briefly wider; and dconf `holds`/`describe` should report a stale keyfile/lock when no row applies. Audit the other `file_ops`/`sudo_ops` writers for the same pattern. Decision tests with planted links in a temp dir. Backups become 0600. Deferred by the planner (`.assemblyline/plans/F4.md`): path-based chmods that follow links (GRUB_CFG, dconf `ensure_mode_bits`, sudo backup dirs) and fsync before rename. Patch bump. |
| UG04 | linux | F4 | split | Split by the planner into UG04a/UG04b (~660 lines, 11 files); split note, briefs and research in `.assemblyline/plans/UG04.md`. |
| UG04a | linux | F4 | merged `7e53784` | 255010 (CAT I), 215040, 412025, 431010, 431015: openssh-server installed only when the README marks SSH critical (in Service Management, before firewall/hardening); NFS purge README-gated; vlock + apparmor installed, apparmor.service enabled, enforced profiles reported only. **Bug fixes:** a README requiring NFS must also protect `nfs-kernel-server.service` (alias) **and `rpcbind`** (today both are still masked). Answer-key decision test for the OpenSSH item. Brief: `.assemblyline/plans/UG04.md`. |
| UG04b | linux | UG04a | merged `3675cae` | 214010, 214015, 251010: APT AllowUnauthenticated false (drop-in + contrary lines rewritten); Remove-Unused-Dependencies in 50unattended-upgrades only if the file exists; Firewall installs ufw if missing (ports opened before enable). Answer-key decision test for UFW enabled. Plus the F4 r1 minors (`.assemblyline/reviews/F4-r1.md`). **Also:** when the README requires NFS, open its firewall ports (2049, 111 tcp/udp) before enabling ufw (UG04a planner open question 1). **Also:** Software Updates runs `apt-get update` during a dry run (`software_update.rs` ≈:206), which writes `/var/lib/apt/lists` — dry run must never write; fix it here. Brief: `.assemblyline/plans/UG04.md`. |
| UG05 | linux | UG04b | planned | See `docs/stig/ubuntu2204-gaps.md` § UG05. Also the UG04b r1 minors (`.assemblyline/reviews/UG04b-r1.md`): `software_update.rs` ≈:471 assigns `items_succeeded` with `=` (drops the signing-step count); `apt_reads_file` must skip dotfiles like apt does; strengthen the dry-run no-apt test if cheap. |
| UG06 | linux | UG05 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG06.  |
| UG07 | linux | UG06 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG07. Except 255030, which F3 fixes. |
| UG08 | linux | UG07 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG08.  |
| UG09 | linux | UG08 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG09.  |
| UG10 | linux | UG09 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG10.  |
| UG11 | linux | UG10 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG11.  |
| UG12 | linux | UG11 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG12.  |
| UG13 | linux | UG12 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG13.  |
| UG14 | linux | UG13 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG14.  |
| UG15 | linux | UG14 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG15.  |
| UG16 | linux | UG15 | todo | See `docs/stig/ubuntu2204-gaps.md` § UG16. AIDE: the planner first decides whether initialising AIDE on a competition VM is SkipRisky, given the time and disk it takes. |

# PinnacleCyPat — Reference

Copyright 2026 Maxwell McCormick. Licensed under Apache 2.0 — see [LICENSE](../LICENSE).

This is the long-form reference: what every task does, why it exists, and how it
does it; then every utility, and how the pieces fit together. [README.md](../README.md)
is the short version — start there if you only want to run the thing.

---

## Contents

- [1. What the tool is](#1-what-the-tool-is)
- [2. Run pipeline](#2-run-pipeline)
- [3. The implementation, and where it came from](#3-the-implementation-and-where-it-came-from)
- [3.1 The workspace, and the platform seam](#31-the-workspace-and-the-platform-seam)
- [3.2 Linux](#32-linux)
- [4. Tasks](#4-tasks)
  - [4.1 Password Policy](#41-password-policy)
  - [4.2 Account Permissions](#42-account-permissions)
  - [4.3 User Management](#43-user-management)
  - [4.4 Service Management](#44-service-management)
  - [4.5 Audit Policy](#45-audit-policy)
  - [4.6 Firewall Configuration](#46-firewall-configuration)
  - [4.7 Security Hardening](#47-security-hardening)
  - [4.8 Prohibited Media](#48-prohibited-media)
  - [4.9 Software Management](#49-software-management)
  - [4.10 Software Updates](#410-software-updates)
  - [4.11 Shared Folders Audit](#411-shared-folders-audit)
  - [4.12 Hosts File Audit](#412-hosts-file-audit)
  - [4.13 DNS Settings Audit](#413-dns-settings-audit)
  - [4.14 Suspicious Scheduled Tasks Audit](#414-suspicious-scheduled-tasks-audit)
  - [4.15 Group Policy](#415-group-policy)
  - [4.16 Backdoor Listeners (Linux)](#416-backdoor-listeners-linux)
  - [4.17 Changes for the CP18 Training Round 2 keys](#417-changes-for-the-cp18-training-round-2-keys)
- [5. Utilities](#5-utilities)
  - [5.2 ReadmeParser](#52-readmeparser)
  - [5.8 knowledge — the tables](#58-knowledge--the-tables)
  - [5.9 The README corpus](#59-the-readme-corpus)
  - [5.10 Directives — what this round does differently](#510-directives--what-this-round-does-differently)
- [6. Native layer](#6-native-layer)
- [7. Models](#7-models)
- [8. The GUI and the web UI](#8-the-gui-and-the-web-ui)
- [9. Reporting and the run log](#9-reporting-and-the-run-log)
- [10. Safety design](#10-safety-design)
- [11. Build, test, publish](#11-build-test-publish)

---

## 1. What the tool is

A CyberPatriot round hands you a Windows image and a README. The README names the
authorised users, which of them are administrators, which services must stay
running, and what software is required. Scoring is automated: an agent on the
image checks a fixed list of conditions and awards points as you satisfy them.

Most of that list is the same every round — the Guest account should be off, SMB1
should be gone, the firewall should be on, audit policy should log both success
and failure. That part is mechanical, and doing it by hand costs most of the
clock. PinnacleCyPat does the mechanical part, driven by the round's own README
for the parts that vary, and leaves the competitor with the forensics questions
and the judgement calls.

**It is not a scoring engine and it does not talk to one.** It reads the README,
changes the machine, and reports what it changed.

---

## 2. Run pipeline

Every run is the same five phases.

```
  argv  ──▶  ①  Parse and validate flags
             │      unknown flag       → exit 2, nothing runs
             │      no task named      → front end (GUI / web UI) or help; nothing runs
             │
             ▼
             ②  Locate and parse the README
             │      shortcut → shortcut → document, downloading if remote
             │      display everything extracted, before acting on it
             │
             ▼
             ③  Build the task list  ── from the flags given, in fixed order
             │
             ▼
             ④  For each task:   ReadSystemState → Execute → Verify
             │                       ▲                          │
             │                       └─ dry run stops here ─────┘
             ▼
             ⑤  Summary table, per-task statistics, write the run log
```

**Phase order is a correctness property, not a presentation choice.** The README
is parsed before any task runs because user management deletes accounts the
README does not authorise. Within service management, critical services are
protected before insecure ones are disabled, so a service on both lists survives.

### The three task methods

Every task implements the same three, defined by `BaseTask` (C#) / the `Task`
trait (Rust):

| Method | Purpose | Must not |
|---|---|---|
| `ReadSystemStateAsync` | Capture the current state; display it | Change anything |
| `ExecuteAsync` | Apply remediation; return a `TaskResult` | Throw past its own catch |
| `VerifyAsync` | Re-read the system and confirm | Trust `Execute`'s own report |

`Verify` deliberately re-reads the machine rather than trusting what `Execute`
believed it did. A `reg add` that exits 0 having written to `Wow6432Node`, or an
`auditpol` call that matched no category on a non-English image, both report
success; only reading the value back catches them.

Verification failure is not fatal. It reduces the task's confidence score by 30
points and prints a warning, because a task can genuinely succeed while
verification cannot confirm it — a service that will not stop until reboot, for
instance.

---

## 3. The implementation, and where it came from

The tool is the Rust program under `rust/`, a seven-crate workspace (§3.1), and
it is the only implementation. It began as a port of a C# implementation
(.NET 10, CsWin32, Spectre.Console, regex-based HTML parsing, ~42 MB
self-contained). The two ran side by side until 2026-08-23, when the C# one was
frozen under `archive/csharp/`. It was later removed from the tree in commit
`39e381d`.

**Why one was retired.** Keeping two implementations at parity meant every
behavioural change landed twice, in two languages, and drift was silent — it
surfaced only when someone read both files side by side. The last instance
before the archive: security hardening consulted the README before denying
Remote Desktop in C# and did not in Rust, so on an image whose scenario required
RDP the Rust port denied it while service management kept the service running,
and every connection to it was refused. The same duplication tax applied to the
knowledge tables, which is why they now live in one module (§5.8).

The Rust port survived because it had already run ahead: an extra task
(Software Updates), concurrent independent audits, and a scheduled-task audit
that parses per-task records rather than matching keywords line by line. Those
divergences are noted against each task below.

Code comments that mention "the C# original" refer to that implementation. When
Rust behaviour is unclear, that is what it was mirroring. Its source, and its
comments recording why several non-obvious decisions were made, are still in
git history: `git show 39e381d^:archive/csharp/<path>`.

---

## 3.1 The workspace, and the platform seam

`rust/` is a Cargo workspace of seven crates, split along the line that already
existed in the code:

```
rust/
├── Cargo.toml                     workspace root; the release profile lives here
├── vendor/gpui-pre-windows/       patched upstream crate ([patch.crates-io]); see VENDORED.md
└── crates/
    ├── core/                      pinnacle-core - no operating system named
    │   ├── src/
    │   │   ├── platform.rs        the seam: TaskSpec, Concurrency, Platform
    │   │   ├── task.rs            the Task trait and impl_task_meta!
    │   │   ├── readme_parser.rs   README prose -> ReadmeData
    │   │   ├── engine.rs          RunPlan in, RunEvent stream out
    │   │   ├── session.rs         AppState, Action, real_run_gate (GUI and web)
    │   │   ├── files.rs           directory listing for both file browsers
    │   │   ├── html.rs            HTML structure, via html5ever
    │   │   ├── readme_services.rs "is this service critical?", table as a parameter
    │   │   ├── remediation.rs     prove-and-record wrapper for every change
    │   │   ├── run_log.rs         transcript, diagnostics, remediation ledger
    │   │   ├── software_matching.rs
    │   │   ├── app_config.rs      README discovery, defaults, version
    │   │   ├── bounded_read.rs    capped, non-blocking reads of user-writable files
    │   │   ├── private_temp.rs    private per-process temp directory (README download)
    │   │   ├── command.rs         process execution
    │   │   ├── ui.rs              console output
    │   │   └── models/            data models
    │   └── tests/                 corpus fixtures and snapshots
    ├── windows/                   pinnacle-windows
    │   ├── src/
    │   │   ├── platform.rs        the fifteen Windows tasks, one row each
    │   │   ├── readme_services.rs the Windows service-name table
    │   │   ├── native/            Win32 APIs (#[cfg(windows)] only)
    │   │   ├── {account,policy,registry,service}_ops.rs   proved writes
    │   │   ├── knowledge.rs       registry settings, packages, service names, user rights
    │   │   ├── user_rights.rs     who keeps a user right (pure planner, WN11-UR)
    │   │   ├── chocolatey.rs
    │   │   └── tasks/
    │   └── tests/
    ├── linux/                     pinnacle-linux
    │   └── src/
    │       ├── platform.rs        the sixteen Linux tasks, one row each
    │       ├── file_ops.rs        proved writes to /etc - see §3.2
    │       ├── systemd_ops.rs     proved systemctl operations
    │       ├── user_ops.rs        /etc/passwd, shadow, group; useradd, chage
    │       ├── apt.rs             package installs and upgrades
    │       ├── knowledge.rs       sysctl and sshd settings, units, packages
    │       ├── readme_services.rs the unit-name table
    │       └── tasks/
    ├── gui/                       pinnacle-cypat-gui - the Windows desktop GUI
    │   └── src/                   app.rs, screens/, theme.rs, backend.rs
    ├── frontend/                  pinnacle-frontend - the session shared by the web UI, --helper and desktop
    │   └── src/                   controller.rs, api.rs, protocol.rs, helper.rs, client.rs
    ├── desktop/                   pinnacle-cypat-desktop - the GPUI desktop app (in development, §8.5)
    │   └── src/                   app.rs, backend.rs, session.rs, hooks.rs, motion.rs, tabs/, overlays/
    └── cli/                       pinnacle-cypat - the binary
        └── src/
            ├── main.rs            argument parsing; bare launch opens a front end
            └── web/               the Linux web UI: HTTP server, index.html
```

**Why a workspace rather than `#[cfg]` inside one crate.** Two implementations
kept in one place drift silently — that is exactly how the C# port came to
disagree with the Rust one about Remote Desktop, and it is the lesson §3 records.
`#[cfg(windows)]` and `#[cfg(unix)]` arms of the same function are the same
mistake in miniature: they sit next to each other, they look symmetrical, and
nothing checks that they still mean the same thing. Two crates cannot pretend to
be one, and each is compiled and tested on its own.

It is also what keeps the binaries honest. The platform crates are `cfg`-gated
dependencies of the CLI, so a Windows build never compiles the Linux tasks and a
Linux build never compiles the Win32 bindings.

### The seam

A platform crate's entire public surface is one implementation of
`pinnacle_core::platform::Platform`:

```rust
pub trait Platform {
    const NAME: &'static str;               // "Windows" / "Linux"
    const PRIVILEGED_ROLE: &'static str;    // "Administrator" / "root"
    const PRIVATE_DIR: DirGuard = DirGuard::STD; // provided; Windows: owner-only DACL
    fn tasks() -> &'static [TaskSpec];
    fn is_privileged() -> bool;
}
```

and `TaskSpec` describes one task **once**: its flag, its short flag, its
`--help` line, its GUI/web label and detail, whether it needs a README, whether it
may run concurrently, and how to construct it.

That single-row rule closed a known wart. Adding a task used to mean editing a
flag table in `main.rs`, a registration block a few hundred lines below it, and a
menu table in the old `tui.rs` — three places for one fact, free to disagree, and
they did: a task could reach the CLI without reaching the menu, which made it
invisible to anyone who double-clicks `RUN.bat`. That state is now
unrepresentable, and two tests pin it (`every_platform_task_is_accepted_by_the_validator`,
`no_task_flag_shadows_a_global_one`).

`main.rs` and the web UI name no operating system, and the GUI, which only builds
for Windows, reads the same table. They read `Host::tasks()`, where `Host` is
selected by one `cfg` at the top of `main.rs` (and of the GUI's and the desktop app's `lib.rs`).

---

## 3.2 Linux

The Linux platform ships **sixteen tasks**, built on the same contract as the
Windows ones: read the state, skip if it is already right, write, read it back
as proof.

A task appears in `crates/linux/src/platform.rs` only once it is implemented and
proved. An entry whose task did nothing would be worse than its absence: the run
would report success having changed nothing, which is the single failure mode
this codebase is built to prevent. Group Policy has no Linux analogue, so there
is no row for it — and a test asserts that.

| Flag | Task | Mechanism |
|---|---|---|
| `--password-policy`, `-p` | Password Policy | `pwquality.conf`, `faillock.conf`; `pam_faillock` and `pam_pwhistory` as `pam-auth-update` profiles (`pam_ops`); then `nullok` stripped and `minlen`/`remember` set on the `common-password` lines |
| `--account-permissions`, `-a` | Account Permissions | `/etc/shadow`, `chage`, sudoers `NOPASSWD` and `ALL ALL=…` rules (`sudo_ops`), system-account shells (`usermod --shell`), `useradd -D -f 35`, duplicate-uid and display-manager audit; locks every blank-password shadow entry (root only when blank, never expired); reads the README's administrator list when given, only to narrow who counts as the admin who keeps sudo |
| `--user-management`, `-u` | User Management | `useradd`, `userdel`, `groupadd`, `gpasswd`; README group requirements; people hidden below uid 1000; refuses to delete or demote when the README parsed no accounts / administrators |
| `--service-management`, `-s` | Service Management | `systemctl` mask/enable |
| `--audit-policy`, `-t` | Audit Policy | `auditd`, `rsyslog`, `rules.d` |
| `--firewall`, `-f` | Firewall | `ufw` (installed via `apt` if missing) |
| `--security-hardening`, `-H` | Security Hardening | `sysctl.d`, `sshd_config.d/00-pinnacle.conf`, `login.defs`, `modprobe.d`, banners; contrary lines in `sysctl.conf`, `sshd_config` and other drop-ins rewritten; Apache `security.conf`; `audit=1` in `/etc/default/grub`, then `update-grub`; dconf `local.d/00-pinnacle` plus lock and `dconf update` (desktop keys) |
| `--media-scan`, `-m` | Prohibited Media | filesystem scan of `/home`, `/root`, `/srv`, `/opt`, `/tmp`; hacking-tool names also under `/usr/games` and `/usr/local`; critical services' data report-only |
| `--software-updates` | Software Updates | `apt upgrade`, `unattended-upgrades`; `mintupdate-automation upgrade enable` on Linux Mint; apt.conf.d/99-pinnacle.conf (AllowUnauthenticated "false", contrary lines rewritten); 50unattended-upgrades removal keys |
| `--backdoors` | Backdoor Listeners | `ss -Htlnup`, `/proc/<pid>`, `dpkg -S`; kill, delete, cron and unit clean-up (§4.16) |
| `--software-management` | Software Management | `apt purge` / `apt install` |
| `--hosts-file` | Hosts File Audit | `/etc/hosts` |
| `--dns-settings` | DNS Settings Audit | `resolv.conf`, `resolvectl` |
| `--file-permissions` | File Permissions Audit | 16 scored modes; `find` for the rest |
| `--shared-folders` | Shared Folders Audit | `smb.conf`, `/etc/exports` |
| `--scheduled-tasks` | Scheduled Tasks Audit | six cron locations, systemd timers |

The flags and short flags match the Windows ones wherever the concept exists, so
a run log from a Linux round reads next to a Windows one and muscle memory does
not become a hazard. Two tests pin that.

**What carried over unchanged.** The README parser and its corpus, the
remediation ledger, the run log, the models, the console layer, the CLI, the
menu, `--dry-run`, and the whole run pipeline. The hardest component in the
project needed no work at all: CyberPatriot's Ubuntu READMEs are the same HTML
in the same shape, and the parser already recognised `ubuntu`, `debian`,
`fedora` and `linux` as operating systems.

**The tables are CIS Ubuntu 22.04 derived, and now match the Windows ones:**

| Table | Linux | Windows |
|---|--:|--:|
| Hardening settings | 72 | 66 |
| Prohibited services | 60 | 55 |
| Audit rules | 34 | 9 categories |
| Kernel modules blocked | 14 | n/a |
| Scored file modes | 16 | n/a |

Two of those are worth calling out, because both were nearly got wrong:

- **`vfat` is deliberately not blocked**, as it is not in CIS either. A UEFI
  machine mounts `/boot/efi` as vfat, and blocking the module there stops the
  image booting. "Unused filesystem" has to mean unused, not merely unfamiliar.
- **`auditd`'s full-disk action is `single`, not the `halt` CIS asks for.**
  Halting is right for a server with an administrator watching and wrong for a
  competition image: a disk that fills mid-round would power the machine off and
  end the round with whatever score it had.

**What is deliberately reported rather than fixed.** Several findings are
surfaced and left alone, each because acting automatically would be worse than
not:

- **A second uid 0 account.** It may be the only account anyone can log in as.
- **Suspicious cron jobs.** A cron line's meaning depends entirely on context —
  `apt-get update` at 3am is routine, and the same line under a rewritten `PATH`
  is not. The task's job is making sure all six cron locations are seen.
- **The resolvers in use.** What the *correct* resolver is depends on the
  network the image is on; rewriting it to a public one breaks a corporate
  scenario that scores internal name resolution.
- **World-writable, unowned and unexpected setuid files.** A world-writable file
  under `/opt` may be a vendor's installer doing something ugly but necessary,
  and a setuid binary may be the one the round requires. Breaking working
  software to score nothing is the worse trade.
- **Every Samba share and NFS export.** A share may be exactly what the round
  requires — a README naming Samba as critical means the machine is a file
  server — so the options are graded and the definitions left alone.
- **PAM lines that skip the password check** (a planted
  `auth sufficient pam_permit.so`). Removing the wrong `auth` line can lock
  everyone out, so the file and line are reported for a person to remove.
- **Display-manager auto-login.** The README usually makes the primary account
  auto-login on purpose, and the README parser doesn't read that wording
  (Account Permissions uses only the README's administrator list).
  LightDM guest sessions are reported too.

**PAM lockout and history are fixed, through `pam-auth-update`.** They were
reported-only until 1.21.0, because a hand-inserted line in the ordered PAM
stack can make a correct password land on `pam_deny` and lock out every account,
root's included. `pam_ops` installs the CIS Ubuntu 22.04 profiles and lets
`pam-auth-update` compute the order, never with `--force` (an image whose files
carry edits it cannot merge is refused, not overwritten); it then checks the
result structurally — a successful `pam_unix` must jump past `authfail` and
`pam_deny` — and rolls everything back if the check fails.

**sudo `NOPASSWD` is fixed by removing the tag, not the rule.** The usual plant
is the stock `%sudo` line with `NOPASSWD:` added; commenting it out would take
sudo away from every administrator. Every edit is checked with `visudo -c` and
reverted if it fails, and a configuration that already fails is not touched.
The comments it leaves in place of a changed line spell neither `NOPASSWD` nor
`!authenticate`, and the backup of each original goes to
`/var/backups/pinnacle-cypat/<original path>` (0700/0600, written once, kept across
runs) rather than beside the file,
because the STIG's check (`egrep -iR` over `/etc/sudoers.d`) also matches
comments and backup files.

**A rule that gives every account full sudo is commented out, but not at the
cost of the last admin.** `ALL ALL=(ALL) ALL` and `ALL ALL=(ALL:ALL) ALL`
(UBTU-22-654224, tags and spacing ignored) go through the same `visudo -c` and
backup path. The removal is refused and reported when, after the edit, no person
account with a password would keep full sudo, the operator would lose it,
`/etc/shadow` can't be read, or sudoers holds a continued line, an alias
definition or a `!` outside `Defaults` (sudo's last-match-wins rule means the
tool can then not tell who keeps sudo; this applies to every file at once).
Root is locked on Ubuntu and Mint, so losing the last full-sudo rule is
unrecoverable.

**Every blank password is locked, but never the way back in.** UBTU-22-611065
checks every `/etc/shadow` entry, so the plan (`empty_hash_plan`) covers system
and service accounts as well as people. There are two lock flavours. People get
`usermod --lock` plus an expiry, because `--lock` alone leaves SSH-key logins
open. Root and service accounts get `--lock` only (`user_ops::lock_password`,
like `passwd -l`): an expiry makes pam_unix's account stage reject them, which
stops their cron jobs, and daemons never authenticate with a password anyway.
The operator (`$SUDO_USER`, or under the desktop app's pkexec helper the
account `$PKEXEC_UID` names, resolved through `/etc/passwd` by
`user_ops::operator_name`) and a display-manager auto-login account (GDM or
LightDM) are never locked, only reported with a "set a password by hand" note.
Root, any other uid-0 account and any account with full sudo are locked only
while `usable_sudo_admins` confirms a person with a password keeps sudo, the
same guard as the everyone rule; an empty set, an unreadable `/etc/shadow` or
untrusted sudoers all mean "report, don't lock". A shadow entry with no
`/etc/passwd` record is reported (check with `pwck`), and a name `usermod`
can't take safely is reported too.
Both guards count `/etc/sudoers.d/*` only when `/etc/sudoers` includes the
directory (`sudo_ops::read_by_sudo`), since an admin found in a file sudo never
reads would over-count. Locking a root that has a password stays SkipRisky.

**The README's administrators are the only admins that count.** Account
Permissions runs before User Management, so an admin the README doesn't name
is about to be demoted or deleted; if the guards counted it, the run could
lock root and the README admins' blank accounts and then leave nobody with
sudo. When a README names administrators (`readme_accounts`, through
`user_management::authorised_from`), `usable_sudo_admins` counts only them,
for both the everyone rule and the blank-password gate. With no README, or a
README whose administrator list parsed empty (a failed parse, as User
Management treats it), both guards count the machine's admins as before. The
README only removes evidence: it never makes this task lock, delete or
demote anything it otherwise wouldn't.

**System accounts lose their shells; people keep theirs.** UBTU-22-412040
selects with the STIG's own awk: uid 1 to 999, shell not ending in `nologin`
or `false` (so `/bin/bash`, `/bin/sh`, `/bin/true` and an empty field all
count), names other than `halt`, `sync` and `shutdown`. Those get
`/usr/sbin/nologin` through `usermod --shell`, proved by reading
`/etc/passwd` back (`user_ops::set_shell`). Every account a human may log in
through is reported instead: people hiding below uid 1000
(`Account::is_hidden_human`, which User Management decides with the README),
admins (`ADMIN_GROUPS` members and full sudo), the operator and
auto-login accounts, names `usermod` can't take safely, and restricted shells
a service may rely on (`git-shell`, `rssh`, `scponly`, `sftp-server`).
Accounts with a non-blank `authorized_keys` or `authorized_keys2` are
reported too, since sshd runs even a forced command through the login
shell (a Gitea or GitLab `git` user). The home comes from /etc/passwd and
a service can write its own, so a key file is judged by a stat of its
path before anything opens it. A directory, FIFO or device (or a symlink
to one) counts as keys and is never opened, an empty file counts as no
keys, and only a regular file of at most 64 KiB is read, through a
non-blocking open checked again with `fstat`. Names
the README authorises (`readme_accounts`) are exempt too, since a README may
list an account below uid 1000 whose home is outside `/home`. The admin
exemption is deliberately not narrowed to README admins: narrowing an
exemption would give nologin to more accounts, so the README can only stop a
shell change, never cause one. `postgres` gets nologin on purpose: it keeps
`sudo -u postgres` and its systemd unit, but not `su - postgres`, which is the
STIG's intent. UBTU-22-411035 runs `useradd -D -f 35`, the STIG's own fix,
not the generic writer: `file_ops` would write `INACTIVE = 35`, which useradd's
parser ignores, so the read-back parses the way useradd does (`INACTIVE=` with
no spaces). Several definitions are never compliant: `useradd -D` rewrites only
the first, so the extra line must be removed by hand and the run reports
Failed until then. It only affects accounts created later. Duplicate uids
(UBTU-22-411015) are reported, never renumbered, since that orphans every file
the account owns.

**The boot changes leave reboot and the GUI login alone.** Masking
`ctrl-alt-del.target` shadows the alias name only, so `reboot.target` (used by
`systemctl reboot` and the desktop menu) still loads, and under X the key never
reaches PID 1 at all. `audit=1` goes into `/etc/default/grub` itself, because the
STIG greps that file, keeping every existing argument. `update-grub` runs only
when a kernel entry lacks it, the edit is rolled back if `update-grub` fails, and
`grub.cfg`'s 0600 mode is restored afterwards. No GRUB password is ever set
(UBTU-22-212010): with `set superusers`, Ubuntu's menu entries ask for it at
every boot, and the image can't reboot unattended.

**Packages the STIG wants, gated on the README.** When the README marks
SSH critical, Service Management installs `openssh-server` before it
protects anything (UBTU-22-255010), because Firewall and Security
Hardening run next and an sshd installed by Software Management at the
end of the run would miss the `sshd_config.d` drop-in on Mint. Without
that README line no SSH server is installed. `nfs-kernel-server` is
purged unless the README needs NFS (UBTU-22-215040; `apt purge`, never
`autoremove`). A README that needs NFS also keeps the
`nfs-kernel-server.service` alias and `rpcbind` unmasked and running
(`SERVICE_DEPENDENCIES`, resolved by `core::readme_services::required_dependencies`
with the Linux table passed in). Before this fix both were masked under a
README that required NFS. `apparmor` and `vlock` are installed and never
purged (UBTU-22-431010, 412025). `apparmor.service` is enabled, and the
`aa-status` enforce-mode count is reported but never changed
(UBTU-22-431015): forcing profiles to enforce mode is per-site work and can
break a README service. Software Management needs a README, so a run
without one installs neither package.

**APT and the firewall (UG04b).** apt reads `apt.conf.d` in order and then
`/etc/apt/apt.conf`, and the last value wins, so Software Updates writes
`APT::Get::AllowUnauthenticated "false"` to `99-pinnacle.conf` and also
rewrites any contrary active line in the other files apt reads (chosen the way
apt chooses them, so our own `.pinnacle.bak`/`.tmp` files are ignored). Nested
forms such as `APT { Get { ... } }` are reported for hand fixing, never edited
(UBTU-22-214010). This runs before the upgrade and the unattended-upgrades
install. The two `Remove-Unused-*` keys are set in `50unattended-upgrades` only
when it exists after that install: creating it first would make dpkg keep our
copy under `--force-confold` and lose the package's `Allowed-Origins`
(UBTU-22-214015). A missing `ufw` is installed through `apt::install` before any
rule; the install leaves it disabled (UBTU-22-251010). Firewall ports now cover
every README-critical service plus its `SERVICE_DEPENDENCIES` (NFS gets 2049
and rpcbind's 111); NFSv3 dynamic-port daemons are not opened. A dry run of
Software Updates no longer runs `apt-get update`.

**Desktop keys go through the dconf system database, and are locked.**
Masking `ctrl-alt-del.target` covers only the console; under GNOME or Cinnamon
the key opens the logout dialog (UBTU-22-271030). Four pieces are written
together because none works alone: `/etc/dconf/profile/user` must name
`system-db:local` (Ubuntu ships no profile, so the STIG's own fix is inert),
`local.d/00-pinnacle` holds the value, `local.d/locks/00-pinnacle` locks it (a
value planted in the user's own dconf database would otherwise win), and `dconf
update` compiles them. Each row is gated on `gsettings range` reporting the
expected type, so Ubuntu gets the GNOME row, Mint gets the Cinnamon row and a
machine without a GUI is recorded Skipped. The screen lock (UBTU-22-271020/271025:
`lock-enabled`, `lock-delay=uint32 0`, `idle-delay=uint32 600`, typed because the
keys are uint32) goes the same way. Contrary lines in other `local.d`
files are commented out in place with no backup beside them, because dconf
compiles every file in that directory and a `.bak` would bring the value back.
Symlinks and non-regular files there are never opened. The proof is structural
(files, locks, a compiled database not older than its sources) and effective
(`gsettings get`). The lock rows are left out, recorded Skipped once, when a
GDM or LightDM auto-login account has no usable password (no password, locked or
unreadable): a lock there would leave the desktop locked with nothing that
unlocks it, the same accounts Account Permissions refuses to lock. Our keyfile
and lock file must hold exactly the enforced rows, so a lock from an earlier run
is withdrawn, and is still reported by the verify check and the state dump
when no row applies any more. A path under `/etc/dconf` that resolves outside it through a
symbolic link is refused (Failed, nothing written), so a planted `profile/user ->
/etc/shadow` is never copied into a world-readable file. Only `/etc/dconf`,
`profile` and `db` are made o+rx; compiled databases rebuilt by `dconf update`
are made o+r. A missing dconf-cli is Failed and never installed.

Media files are also reported rather than deleted unless the README's scenario
text actually prohibits them — a round set at a media production company does
not, and deleting the company's files there loses points.

**`file_ops` — what `registry_ops` is on Windows.** Almost every Linux hardening
setting is a keyword and a value in a text file under `/etc`, in one of two
spellings:

```text
PermitRootLogin no                 # sshd_config, login.defs — separated by space
net.ipv4.ip_forward = 0            # sysctl.conf — separated by '='
```

Two details make writing those by hand unreliable, and both are handled in one
place:

- **Duplicates change the meaning, and the rule differs per file.** `sshd` takes
  the *first* value for a keyword and ignores the rest; `sysctl` applies them in
  order, so the *last* wins. A tool that appends its setting to the end of the
  file is therefore correct for one and silently wrong for the other. A write
  replaces the first active definition and comments out every later one, leaving
  exactly one — after which both rules agree.
- **A file with two active definitions is already broken**, whichever way the
  parser resolves it. Reading reports *every* active value rather than picking
  one, so a duplicate reads as non-compliant and gets cleaned up.

Writes are atomic — a temporary file in the same directory, renamed over the
original, with the original's mode preserved. The temp file is created
exclusively at that mode (never briefly wider), and a link planted at the temp
name is removed, never written through. The naive path leaves a zero-length
`/etc/shadow` or `sshd_config` if it is interrupted, which locks the machine out
of the very thing being hardened. The pre-change contents are kept once per file
as `<path>.pinnacle.bak`, at 0600, created exclusively and linked into place. A
regular file already there is kept, a symbolic link there is replaced by a real
copy (never followed), and any other file type stops the edit (sudoers files
excepted; see above). Banners, audit rules, the modprobe drop-in and
pam-configs profiles are written the same atomic way.

**`systemd_ops` — what `service_ops` is on Windows.** `systemctl` is the whole
interface; unlike `net` and `sc` its query subcommands answer in stable,
unlocalised tokens (`active`, `enabled`, `masked`), so the parsing problem that
forced the Win32 path on Windows does not arise. Disabling is stop, disable
*and mask*: disable alone is not enough, because socket activation and a
`Wants=` from another unit will both start a disabled service again.

**Two ordering hazards, both of which end a round if got backwards.**

- **The firewall opens ports before it is enabled.** `ufw enable` with a
  default-deny policy and no allow rule drops the SSH connection the run is
  happening over, and no further command reaches the machine. Port 22 is opened
  whether or not the README mentions SSH, and the task refuses to enable the
  firewall at all if no allow rule landed. A missing ufw is installed first;
  the install leaves it disabled, so the order is unchanged.
- **Service protection runs before anything is masked.** The prohibited list and
  the README's critical list overlap by design — a round may require Apache or
  Samba — and resolving that after the fact means the service is masked and then
  unmasked, with a window in between where a scored check sees it down.

**Where the platforms differ in substance**, rather than in mechanism:

| Windows | Linux |
|---|---|
| Registry (`registry_ops`) | `/etc` config files, `sysctl` (`file_ops`) |
| Service control manager (`sc`, netapi32) | systemd (`systemctl`) |
| `net user`, `net localgroup` | `/etc/passwd`, `/etc/group`, `useradd`, `usermod` |
| `net accounts`, `secedit` | `/etc/login.defs`, PAM (`pam_pwquality`, `faillock`) |
| `auditpol` | `auditd` |
| `netsh advfirewall` | `ufw` / `nftables` |
| Chocolatey, uninstall registry | `apt` / `dpkg` |
| Local Security Policy | *no equivalent — deliberately absent* |

That last row is the seam earning its keep: Group Policy has no Linux analogue,
and rather than a stub that reports success, the Linux task list simply does not
contain the row.

**Two thousand lines that did not need porting.** `crates/windows/src/native/` is
Win32 FFI. Linux has no counterpart to write: configuration is files and
`systemctl`, both reachable without bindings.

---

## 4. Tasks

Fourteen tasks. Each section below covers: why the task exists, what it
changes, how it does it, and what it refuses to touch.

### 4.1 Password Policy

`--password-policy`, `-p` · `rust/crates/windows/src/tasks/password_policy.rs`

**Why.** Password and lockout policy is scored on essentially every Windows
image, and it is scored as individual settings — minimum length, maximum age,
history depth, lockout threshold — so each one is worth doing even if the others
fail.

**Target values** (`PasswordPolicyStandards`), from NIST SP 800-63B and the CIS
benchmarks:

| Setting | Value | Why that value |
|---|---|---|
| Minimum length | 14 | The CIS Level 1 figure and the usual answer-key value |
| Maximum age | 60 days | Non-zero matters more than the exact number; 0 means "never expires" and scores nothing |
| Minimum age | 1 day | Stops a user cycling straight back to the old password |
| History | 24 | CIS Level 1 |
| Complexity | enabled | |
| Reversible encryption | disabled | CAT I (WN11-AC-000045); scored by both Windows T2 keys |
| Lockout threshold | 5 attempts | |
| Lockout duration | 30 minutes | |
| Observation window | 30 minutes | |

**How it reads the current policy.** On Windows it calls `NetUserModalsGet`
through the native layer — levels 0 and 3, for the password and lockout halves
respectively, through `policy_ops::read_policy`. It falls back to parsing
`net accounts` only when that call fails.

> The fallback is a fallback for a reason. `net accounts` prints a localised
> table, so on a non-English image every line match fails, the policy stays at
> its zero defaults, and zero reads as "already compliant" — the tool would
> report success having changed nothing. The API returns numbers.

Complexity and reversible encryption are the exception: there is no API for
them, so they are read from `secedit /export` (on the native path too), decoded
from UTF-16, looking for `PasswordComplexity = 1` and `ClearTextPassword = 0`.
The export is written to the run's private temp directory and read with a
1 MiB cap: over it is refused (complexity then reads as unreadable), never
truncated.

**How it applies changes.** One `policy_ops` setter per numeric value (netapi32,
with a `net accounts` fallback), each issued only when the current value falls
short. Complexity and reversible encryption have no setter, so
`policy_ops::set_system_access` imports a one-key secedit template
(`/overwrite`) into a fresh database in the run's private temp directory
(`secedit_apply-<n>.sdb`, next to its `.inf`; a pre-existing `.sdb` or `.jfm`
under that name aborts the write) and proves it with a new `secedit /export`:

```
[Unicode] Unicode=yes / [System Access] ClearTextPassword = 0 / [Version] ...
secedit /configure /db <fresh.sdb> /cfg <template.inf> /areas SECURITYPOLICY /overwrite
```

Each `[System Access]` key is decided on its own (`system_access_writes`):
reversible encryption used to be cleared only when complexity was off. The
temp files are deleted afterwards, on the success and failure paths.

**Verify.** Re-reads the policy and checks minimum length, maximum age (non-zero
*and* within target), complexity, reversible encryption, and lockout threshold
(non-zero *and* within target). The non-zero checks matter: 0 means "no limit" for both, which would
otherwise pass a naive `<=` comparison.

---

### 4.2 Account Permissions

`--account-permissions`, `-a` · `rust/crates/windows/src/tasks/account_permissions.rs`

**Why.** The per-account settings that are scored regardless of what the README
says: Guest disabled, no blank-password accounts, passwords that expire, no
surplus administrators.

**What it changes.**

1. **Disables Guest** — `net user Guest /active:no`, if enabled.
2. **Turns off "password never expires"** — `Set-LocalUser -PasswordNeverExpires
   $false`, for every enabled account except `Administrator` and the built-in
   service accounts.

**What it only reports**, because acting would do more harm than good:

- *Accounts with no password required.* Setting one would lock a user out of an
  account they may need. Reported for a human to decide.
- *Administrator count.* More than two admins is flagged for review, not fixed —
  the README is the authority on who should be an admin, and that is user
  management's job (§4.3).
- *The default `Administrator` name.* Renaming it is suggested, never done.
- *Inactive accounts* — no logon in 90 days (`AccountSecurityStandards.MaxInactiveDays`).

**How it reads accounts.** One `Get-LocalUser | ConvertTo-Csv` call, parsed with
a quote-aware CSV splitter. Administrators membership is read **once**, through
`LocalAccounts.GetGroupMembersAsync`, and matched exactly.

> Matching exactly is the point. The original substring-searched the whole
> `net localgroup Administrators` output, so an account named `admin` matched the
> word "Administrators" in the header and was treated as an administrator — and
> then had its privileges "corrected" accordingly.

**Dry run.** Fully honoured: it prints what it would disable and whose expiry it
would change, then runs only the reporting steps.

**Protected always:** `Guest` (from expiry changes), `DefaultAccount`,
`WDAGUtilityAccount`, `Administrator`.

---

### 4.3 User Management

`--user-management`, `-u` · `rust/crates/windows/src/tasks/user_management.rs` · **requires a README**

The most destructive task in the tool, and the one most directly worth points.

**Why.** Unauthorised accounts, wrong administrator membership and missing
required accounts are each scored, and all three are stated in the README rather
than being derivable from the machine.

**Five steps, in this order:**

**Step 1 — Delete unauthorised users.** Every enabled account that is neither in
the README's authorised set nor a built-in system account is deleted with
`net user <name> /delete`.

> **The guard that matters.** If the authorised set comes back *empty*, the task
> refuses to delete anything and says why. An empty set means the README failed
> to parse, not that every account on the machine is unauthorised — a real README
> always names at least one administrator. Without this guard a parsing failure
> wipes every account on a scored image. The guard also covers an empty
> *administrator* set when users did parse (deleting then would remove the
> competitor's own admin account). The refusal is recorded as Skipped in the
> ledger and the task is marked failed so the run summary shows it.

**Step 2 — Fix permissions.** Accounts the README lists as administrators are
added to `Administrators`; accounts that are administrators but shouldn't be are
removed. Both go through `LocalAccounts`, which uses the `*-LocalGroupMember`
cmdlets and treats "already a member" as success.

> **Same guard.** If the README produced no authorised administrators, the task
> changes nobody's `Administrators` membership and says why; the ledger records
> a Skipped entry and the task fails. Previously it removed every enabled
> non-system administrator, the competitor's own account included.

**Step 3 — Reset passwords.** Every authorised, enabled, non-system account gets
a freshly generated strong password.

> Administrators included, and the README's own passwords deliberately ignored.
> The README lists the passwords an audit *found*, not passwords to keep — several
> are trivial ("root", "data"), and setting one would both weaken the machine and
> be rejected outright by the length and complexity policy this run enforced
> minutes earlier.

The generated passwords are **printed to the console and written to the run log**.
That is deliberate: they are the only way back into the accounts, and the log
stays on the competitor's own desktop.

The exception is the **primary auto-login account**, the one the README marks
"(you)". READMEs state plainly that changing its password can lock you out of the
machine, so it is skipped and the skip is announced.

**Step 4 — Create required users.** Accounts named in `UsersToCreate` are created
with `New-LocalUser`, and added to `Administrators` if the README says so.

**Step 5 — Configure groups.** For each `GroupRequirement`: create the group if
absent, then add each member.

**Never touched:** `Administrator`, `DefaultAccount`, `WDAGUtilityAccount`,
`SYSTEM`, `LocalService`, `NetworkService`, `Guest`.

**Dry run** reports the counts (authorised admins, authorised users, users to
create) and returns without touching anything. When the README's administrator
or user list parsed empty, the dry run also warns that the real run will delete
nobody and change no `Administrators` membership; the warning comes from the
same `accounts_to_delete`/`admin_changes` functions the real run uses.

---

### 4.4 Service Management

`--service-management`, `-s` · `rust/crates/windows/src/tasks/service_management.rs`

**Why.** Insecure services are scored individually — Remote Registry, Telnet,
FTP, SNMP — and so is the *failure* to keep a critical service running. Disabling
one the README names as critical is one of the costliest mistakes available.

**Three lists, built before anything runs** (`BuildServiceLists`):

```
doNotTouch  =  20 hard-coded critical services  +  everything the README calls critical
toEnable    =  the README's critical services   (so they are actively started)
toDisable   =  60 hard-coded insecure services  +  the README's prohibited services
                  ── minus anything in doNotTouch ──
```

The subtraction is the safety property: a service on both lists always ends up
protected. The parser enforces the same invariant independently (§5.2).

**The default disable list** (60+), grouped by why:

| Group | Services |
|---|---|
| Remote access | `TermService`, `SessionEnv`, `UmRdpService`, `RemoteRegistry`, `RemoteAccess`, `RasMan`, `RasAuto` |
| Insecure protocols | `TlntSvr`, `ftpsvc`, `Msftpsvc`, `Smtpsvc`, `simptcp`, `SNMP`, `SNMPTRAP` |
| Discovery | `SSDPSRV`, `upnphost` |
| Sharing | `SharedAccess` (ICS), `HomeGroupProvider`, `HomeGroupListener`, `LanmanServer` |
| Web/IIS | `W3SVC`, `IISADMIN`, `WAS` |
| Peer networking | `p2pimsvc`, `p2psvc`, `PNRPsvc`, `NetTcpPortSharing` |
| Xbox | `XblAuthManager`, `XblGameSave`, `XboxGipSvc`, `XboxNetApiSvc` |
| Telemetry | `DiagTrack`, `dmwappushservice`, `RetailDemo` |
| Legacy/other | `Messenger`, `mnmsrvc`, `Fax`, `IPRIP`, `Dfs`, `MSDTC`, `ERSvc`, `WerSvc`, `helpsvc`, `seclogon`, `SENS`, `SCardSvr`, `SCPolicySvc`, `TapiSrv`, `TabletInputService`, `WMPNetworkSvc`, `icssvc`, `lfsvc`, `MapsBroker`, `PhoneSvc`, `WalletService` |

**The default protect list** (20): `wuauserv`, `WinDefend`, `SecurityHealthService`,
`wscsvc`, `MpsSvc`, `EventLog`, `Schedule`, `Winmgmt`, `CryptSvc`, `DcomLaunch`,
`RpcSs`, `RpcEptMapper`, `Dhcp`, `Dnscache`, `NlaSvc`, `nsi`, `BFE`, `BITS`,
`TrustedInstaller`, `Spooler`.

**Display-name mapping.** A README says "Remote Desktop"; the service is
`TermService`. `MapServiceName` covers the common ones, including `CCS Client →
CCSClient` — the scoring engine, which must never be stopped. IIS spellings
resolve to `W3SVC`, SMB/file-sharing spellings to `LanmanServer` and Windows
Remote Management to `WinRM`. A generic "Web Server" is deliberately unmapped:
Windows images also ship Apache, and a critical entry is started. A critical
service's prerequisites (`SERVICE_DEPENDENCIES`: `W3SVC` needs `WAS`) are
protected and started with it, because disabling `WAS` with `Stop-Service
-Force` stops W3SVC as a dependent.

**Four execution steps:**

1. **Protect** — for every service in `doNotTouch` that is installed and not
   running: set start type to automatic, then start it. Setting the start type
   first matters, because a disabled service cannot be started.
2. **Enable** — the README's critical services, set automatic and started.
3. **Disable** — stop, then set start type to disabled. A service that will not
   stop is still disabled, so it does not come back after a reboot; the stop
   failure is recorded as an issue rather than aborting.
4. **Disable Windows features** — `TelnetClient`, `TelnetServer`, `TFTP`,
   `SMB1Protocol` and its client/server halves, plus
   `Set-SmbServerConfiguration -EnableSMB1Protocol $false`.

**How it stops services.** Through the service control manager, which enumerates
dependents and stops them explicitly.

> `net stop` asks "Do you want to continue this operation? (Y/N)" when a service
> has dependents. Standard output is redirected, so the question is captured
> instead of shown and the tool simply appears to hang. The non-Windows fallback
> uses `Stop-Service -Force` for the same reason.

**State queries are bulk.** `GetServiceStatusesAsync` reads every service in one
call. Spawning a PowerShell process per service is why the original only ever
sampled the first five and reported that partial result as a full verification.

**Verify.** Every protected service must be running, and every disabled service
must be stopped — all of them, from the same single bulk query.

---

### 4.5 Audit Policy

`--audit-policy`, `-t` · `rust/crates/windows/src/tasks/audit_policy.rs`

**Why.** "Audit policy is configured to log success and failure" is a scored
item, usually per category. PowerShell logging and event-log sizing are scored
separately again.

**Four steps:**

**1. Configure the nine audit categories.** System, Logon/Logoff, Object Access,
Privilege Use, Detailed Tracking, Policy Change, Account Management, DS Access,
Account Logon — each set to Success **and** Failure.

On Windows this goes through advapi32, addressing each category by its GUID and
setting every subcategory beneath it in a single `AuditSetSystemPolicy` call.

> The GUIDs are fixed in `ntsecapi.h` and identical on every Windows install in
> every language. `auditpol /set /category:"Account Logon"` addresses the
> category by *display name*, and both the name it accepts and the "No Auditing"
> text it prints are localised — so on a non-English image the set matches
> nothing and the verify reads the absence of an English string as "audited". The
> tool reported success having configured nothing.

`auditpol.exe` remains the fallback.

**2. Advanced subcategories.** On the native path, step 1 already set all ~50
subcategories, so this step *reads back* what is actually audited and reports the
count, rather than re-issuing ~120 `auditpol` processes that would change
nothing. On the fallback path it does issue them.

**3. Security registry settings** (20 values):

| Area | Values |
|---|---|
| Auditing | `auditbaseobjects=1`, `fullprivilegeauditing=1`, `crashonauditfail=0` |
| LSA protection | `RunAsPPL=1`, LSASS `AuditLevel=8` |
| Logon | `dontdisplaylastusername=1`, `DisableCAD=0` |
| Anonymous | `restrictanonymous=1`, `restrictanonymoussam=1`, `everyoneincludesanonymous=0` |
| Credentials | `LimitBlankPasswordUse=1`, `disabledomaincreds=1` |
| SMB | `requiresecuritysignature=1`, `enablesecuritysignature=1`, `NullSessionPipes=[]` (on a domain controller: `netlogon`, `samr`, `lsarpc`), `NullSessionShares=[]` (empty REG_MULTI_SZ) |
| Sessions | `autodisconnect=15`, `EnablePlainTextPassword=0` |
| Memory | `ClearPageFileAtShutdown=1`, `CrashDumpEnabled=0` |

Note `DisableCAD = 0` and `crashonauditfail = 0` — for both, zero *is* the
hardened value. `DisableCAD=0` means Ctrl+Alt+Del **is** required;
`crashonauditfail=1` would halt the machine when the audit log fills.

`NullSessionPipes` and `NullSessionShares` are lists (REG_MULTI_SZ). Earlier
versions wrote REG_DWORD 0, which the typed read-back now sees as wrong and
rewrites. On a domain controller (`ProductType` `LanmanNT`), `NullSessionPipes`
is the DC set instead, because emptying it breaks anonymous
netlogon/samr/lsarpc. When `ProductType` cannot be read, it is left as it is
and recorded as Skipped.

**4. Event logs and PowerShell logging.** Security log to 192 MB, Application and
System to 32 MB, all `OverwriteAsNeeded`. Then script-block logging, module
logging and transcription, and `ProcessCreationIncludeCmdLine_Enabled=1` so
process-creation events carry the command line.

**Verify.** Four representative categories are re-read, and a category passes
only when **no** subcategory is left unaudited.

> The original tested the whole `auditpol` blob for "Success" *and* "Failure",
> which passed as soon as one subcategory audited Success and a different one
> audited Failure — with others still at "No Auditing".

---

### 4.6 Firewall Configuration

`--firewall`, `-f` · `rust/crates/windows/src/tasks/firewall.rs`

**Why.** "Firewall enabled on all profiles" is scored, and so are individual
blocked ports on some images.

**Five steps:**

**1. Enable all three profiles.** Through the `INetFwPolicy2` COM object, which
addresses profiles by enum value — language-independent, reports a real HRESULT,
and avoids a PowerShell launch that dominated this task's runtime. Falls back to
`Set-NetFirewallProfile`.

**2. Default actions.** Block inbound, allow outbound, on all profiles. Then
`Set-NetConnectionProfile -NetworkCategory Public`, because the Public profile is
the most restrictive.

**3. Block 26 ports.** One inbound Block rule each, named
`PinnacleCyPat_Block_<service>_<proto>_<port>` so the tool's own rules are
identifiable. If the rule exists already it is enabled instead of recreated.

| Port(s) | Proto | Service |
|---|---|---|
| 20, 21 | TCP | FTP data, FTP control |
| 22 | TCP | SSH |
| 23 | TCP | Telnet |
| 25 | TCP | SMTP |
| 69 | UDP | TFTP |
| 110 | TCP | POP3 |
| 135 | TCP | RPC |
| 137, 138 | UDP | NetBIOS name, datagram |
| 139 | TCP | NetBIOS session |
| 143 | TCP | IMAP |
| 161, 162 | UDP | SNMP, SNMP trap |
| 389 | TCP | LDAP |
| 445 | TCP | SMB |
| 512, 513, 514 | TCP | rexec, rlogin, rsh/syslog |
| 1433 | TCP | MS SQL |
| 1434 | UDP | MS SQL Browser |
| 3306 | TCP | MySQL |
| 3389 | TCP | RDP |
| 5900–5902 | TCP | VNC |

**4. Disable risky rules and groups.** Eight named rules (the Remote Assistance
family, Telnet Server, netcat) and eight rule groups (Network Discovery, File and
Printer Sharing, Remote Desktop, Remote Assistance, Remote Event Log/Service/
Volume Management, WinRM). Then explicit in and out block rules bound to the
`RemoteRegistry` service.

**5. Logging.** Dropped connections logged to
`%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log`, 32 MB cap, allowed
connections not logged. `netsh advfirewall` is the fallback.

**Verify.** All three profiles report enabled.

---

### 4.7 Security Hardening

`--security-hardening`, `-H` · `rust/crates/windows/src/tasks/security_hardening.rs`

> `-H`, not `-h`. `-h` is help. `--security-hardening` is unchanged.

**Why.** The long tail of individually-scored registry settings.

**66 registry values**, applied under a progress bar:

| Area | Values |
|---|---|
| UAC | `EnableLUA=1`, `ConsentPromptBehaviorAdmin=5`, `PromptOnSecureDesktop=1`, `EnableInstallerDetection=1` |
| Logon | `DisableCAD=0`, `dontdisplaylastusername=1`, `undockwithoutlogon=0`, `AutoAdminLogon=0` |
| AutoRun | `NoAutorun=1`, `NoDriveTypeAutoRun=255`, policy `NoAutoplayfornonVolume=1` (STIG) |
| Remote Desktop | `fDenyTSConnections=1`, `fAllowToGetHelp=0`, `AllowTSConnections=0`, and the policy-key `fAllowToGetHelp=0` (Remote Assistance, STIG) |
| Defender | `DisableAntiSpyware=0`, `ServiceKeepAlive=1`, `DisableRealtimeMonitoring=0`, `DisableIOAVProtection=0` |
| Windows Update | `NoAutoUpdate=0`, `AUOptions=4`, `AutoInstallMinorUpdates=1` |
| LSA | `RunAsPPL=1`, `LimitBlankPasswordUse=1`, `restrictanonymous=1`, `restrictanonymoussam=1`, `everyoneincludesanonymous=0`, `disabledomaincreds=1`, `auditbaseobjects=1`, `fullprivilegeauditing=1`, LSASS `AuditLevel=8`, WDigest `UseLogonCredential=0` (STIG) |
| Anonymous / LM / NTLM (STIG) | `RestrictNullSessAccess=1`, `RestrictRemoteSAM="O:BAG:BAD:(A;;RC;;;BA)"` (REG_SZ), `NoLMHash=1`, `LmCompatibilityLevel=5`, `allownullsessionfallback=0`, `NTLMMinClientSec=0x20080000`, `NTLMMinServerSec=0x20080000`, pku2u `AllowOnlineID=0` |
| Domain protocols (STIG) | Netlogon `RequireStrongKey=1`, `LDAPClientIntegrity=1`, Kerberos `SupportedEncryptionTypes=0x7ffffff8` (AES only) |
| Memory | `ClearPageFileAtShutdown=1`, `CrashDumpEnabled=0`, SEHOP `DisableExceptionChainValidation=0` (STIG) |
| Removable media | `AllocateCDRoms=1`, `AllocateFloppies=1` |
| SMB | `EnablePlainTextPassword=0` |
| Explorer | `Hidden=1`, `ShowSuperHidden=1` — show hidden and system files, so a later manual sweep can see them |
| Browser | SmartScreen `EnabledV9=1`, `DisablePasswordCaching=1`, `WarnonBadCertRecving=1`, `WarnOnPostRedirect=1`, `DoNotTrack=1` |
| Windows Installer (STIG) | `AlwaysInstallElevated=0`, `EnableUserControl=0`, `SafeForScripting=0` |
| WinRM | `AllowRemoteShellAccess=0` (README-gated, below); `AllowUnencryptedTraffic=0` and `AllowBasic=0` on service and client; service `DisableRunAs=1`, client `AllowDigest=0` (STIG) |

Several overlap with the audit-policy task deliberately. Both are idempotent, and
running either alone should leave the machine in the hardened state.

**README-gated.** `readme_gate` skips two sets of rows, by value name.
`REMOTE_DESKTOP_VALUES` (`fDenyTSConnections`, `AllowTSConnections`) is skipped
when the README calls Remote Desktop critical, and `WINRM_SHELL_VALUES`
(`AllowRemoteShellAccess`) when it calls WinRM critical, under any spelling
`readme_services` resolves to `WinRM`. Each skipped row goes into the ledger as
Skipped with the reason. Without a README, both apply. Denying the service while
service management keeps it running would leave it up with every connection
refused.

**Not README-gated.** The anonymous-access, LM/NTLM, domain-protocol, Remote
Assistance and WinRM authentication rows apply whatever the README says:

- Most are already the Windows 11 defaults and only undo a weakened value.
- `LmCompatibilityLevel=5` only adds refusing LM/NTLMv1 replies (Windows 11
  already sends only NTLMv2), which no client since Vista, and no Samba or
  FreeRDP at its defaults, sends.
- The NTLM minimums add NTLMv2 session security to the 128-bit default.
- None of them stops SMB or RDP, and CyberPatriot scores locally.
- SMB signing is already required ungated by Audit Policy and Group Policy
  (§4.15).
- Remote Assistance (`fAllowToGetHelp`, both keys) is not Remote Desktop: it is
  not in `REMOTE_DESKTOP_VALUES`, so it is turned off even when the README
  requires RDP.
- The WinRM rows (no Basic, no cleartext, no stored RunAs credentials, no client
  Digest) change how WinRM authenticates, not whether it runs. Only
  `AllowRemoteShellAccess`, which refuses remote shells outright, is
  README-gated.

**Domain controllers.** `ProductType` is read once per run as
`DomainController`, `NotDomainController` or `Unknown`.

- On a DC, `RestrictRemoteSAM` (DISA scopes it to member servers,
  WN22-MS-000060) and Kerberos AES-only (RC4-only accounts would stop getting
  tickets) are skipped and recorded as Skipped.
- When `ProductType` can't be read, those rows are skipped too, not written as
  for a workstation.
- Off a DC, every row applies as written.

**Windows features disabled:** Telnet client and server, TFTP, all three SMB1
features, and PowerShell v2 (`MicrosoftWindowsPowerShellV2`,
`MicrosoftWindowsPowerShellV2Root`) — v2 is a downgrade path around v5's script
block logging.

**System settings:** flush DNS cache, re-enable Defender real-time monitoring,
update Defender definitions, start `wuauserv`.

**Startup review.** Enumerates `Win32_StartupCommand` and the four Run/RunOnce
keys and logs them. It **reports only** — deciding what belongs in a Run key
needs judgement the tool does not have.

**Verify.** Spot-checks UAC (`EnableLUA=0x1`) and RDP (`fDenyTSConnections=0x1`).

---

### 4.8 Prohibited Media

`--media-scan`, `-m` · `rust/crates/windows/src/tasks/prohibited_media.rs`

**Why.** Removing prohibited media and hacking tools from user directories is
scored per file on most images.

> **This task deletes files permanently.** Not to the recycle bin, not to a backup
> folder. A backup left the content on the machine — just moved — which does not
> clear the finding it was flagged for, and doubled the disk written during a
> scan. Every deletion is recorded in the run log with its path, size and
> modification time.

**What counts as prohibited:**

*Media extensions* — audio (`.mp3 .wav .wma .aac .flac .ogg .m4a .m4p .aiff .ac3
.midi .mid .vqf`), video (`.mp4 .avi .mkv .mov .wmv .flv .mpeg .mpg .mpeg4 .m4v
.webm .3gp`), `.gif`, playlists (`.m3u .m3u8 .pls .wpl`), `.torrent`.

`.wav` files under 10 KB are skipped — those are system sounds.

*Hacking-tool name patterns* (40+) — `cain`, `abel`, `wireshark`, `nmap`,
`metasploit`, `burp`, `sqlmap`, `hydra`, `john`, `hashcat`, `aircrack`,
`ettercap`, `nikto`, `netcat`, `nc.exe`, `nc64.exe`, `mimikatz`, `pwdump`,
`fgdump`, `wce`, `gsecdump`, `lsadump`, `procdump`, `keylogger`, `keylog`,
`trojan`, `backdoor`, `rootkit`, `exploit`, `payload`, `hack`, `crack`, `keygen`,
`patch`, `loader`, `injector`, `cheat`, `aimbot`, `wallhack`, `speedhack`,
`godmode`, `trainer`.

*Game patterns* — `steam`, `minecraft`, `fortnite`, `valorant`, `csgo`, `riot`,
and similar, but **only** for `.exe` and `.msi` files under `C:\Users`.

*README additions* — anything in `ProhibitedSoftware`.

**Where it scans.** `C:\Users`, recursively, skipping `Windows`, `Program Files`,
`Program Files (x86)`, `ProgramData`, `$Recycle.Bin`, `System Volume
Information`, `Recovery`, `AppData\Local\Microsoft`, `AppData\Local\Packages`,
and any hidden or system directory. Access-denied directories are skipped
silently.

**Self-protection.** The scanner never deletes its own executable or anything in
the same folder.

> Not hypothetical: the game list contains `riot`, which is a substring of
> `cyberPATRIOTautomation.exe`. Run from a folder under `C:\Users` — which is
> exactly where a competitor runs it — the scanner classified its own binary as a
> game and queued it for deletion. Windows locks a running executable so the
> delete would have failed and been reported as an error, but the sibling check
> also protects the run log and anything shipped alongside.

**Flow.** `ReadSystemState` scans and displays a summary by category (count and
total size) plus the first 20 files. `Execute` deletes. `Verify` re-scans and
passes only when nothing matches.

`ItemsAttempted` / `ItemsSucceeded` are populated here, so this task contributes
real numbers to the completion rate rather than a bare pass/fail.

---

### 4.9 Software Management

`--software-management` · `rust/crates/windows/src/tasks/software_management.rs`

**Why.** Prohibited software removal, required software installation and a
malware scan are three separate scored items on most images.

**Prohibited by default**, even when the README is silent: **Python**,
**CCleaner**, **Jellyfin**. These are seeded in the constructor, so they apply
whether or not a README was parsed.

> They used to be applied only inside `SetReadmeData`, behind an early return on
> a null README — so a run without one, or with one that failed to parse, left
> the prohibited list empty and removed nothing at all. A default that only
> applies when the README is present is not a default.

> From the CP19 exhibition answer key, which scored removing Jellyfin Media
> Player and Python 3 as separate items while the README named neither. A README
> that *requires* one of them wins — an image that legitimately needs Python must
> not have it uninstalled.

**Reading the inventory.** The Windows uninstall registry keys — 64-bit, 32-bit
(`WOW6432Node`) and per-user — skipping `SystemComponent` entries and patches
(those with a `ParentKeyName`).

> This replaced `wmic product get name`, which was wrong three ways: it is
> deprecated and already disabled by default on current Windows 11 images; it
> only ever saw MSI-installed products, missing everything installed by an EXE
> bundle; and enumerating `Win32_Product` makes the installer service
> *reconfigure every installed product*, which takes minutes and has been known
> to re-trigger repairs. The uninstall keys are what Add/Remove Programs itself
> lists.

**Removal.** Three mechanisms, in order of reliability:

1. **Chocolatey**, when it owns the package — silent, with real error messages.
2. **The uninstaller the program registered**, made unattended. This is what
   actually removes NSIS and Inno software.
3. **`msiexec` by product name**, only when the inventory came from the `wmic`
   fallback and so carries no uninstall string.

Silent switches are derived per installer family:

| Family | Detected by | Switch |
|---|---|---|
| MSI | `msiexec` in the program name | rewritten to `/x {code} /qn /norestart` |
| Inno Setup | `unins000.exe`, numbered | `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` |
| Bundle | `/uninstall` already in the arguments (Python) | `/quiet /norestart` |
| NSIS | everything else | `/S` |

A `QuietUninstallString` is used verbatim — the publisher has already made it
unattended, and adding a switch can break it.

> **`wmic product call uninstall` used to be the fallback, and it never worked.**
> `Win32_Product` lists only MSI-installed software, and CCleaner, Notepad++ and
> Jellyfin Media Player all ship NSIS installers — none of them were ever in it.
> Worse, `wmic` exits **0** when its `where` clause matches nothing, so the run
> printed "Removed: CCleaner" while CCleaner sat untouched on disk. The MSI
> rewrite matters for the same reason: the registered string uses `/I`, which is
> *install*, so passing it through opens the repair dialog rather than removing
> anything.

Removals are then **verified against a fresh inventory**. An uninstaller that
exits 0 having shown a dialog nobody answered, or that needs a reboot to finish,
both report success; only re-reading the registry catches it.

**Desktop copies.** A portable or second copy of CCleaner has no uninstall
entry, so the registry pass can report it removed while a copy still runs from a
Desktop. After the registry and leftover passes, each
`C:\Users\<profile>\Desktop` (Public and Default included, profile entries that
are links or junctions (`All Users`, `Default User`) skipped as aliases, top
level only, OneDrive-redirected Desktops not scanned) is searched for a folder,
or an `.exe`, `.zip` or `.lnk` file, whose name contains `CCleaner` anywhere and
in any case (`Portable CCleaner.zip` counts; the match is
`software_matching::matches` on the normalised name) or starts with `ccsetup`.
The hunt is gated on CCleaner being on the prohibited list, so a README that
requires it turns it off, and it runs even when the registry had an entry, or
could not be read at all (the task still fails then, but Desktop copies are
removed). Never touched: names containing forensic, cyberpatriot, unique
identifier, scoring report, ccsclient or pinnacle; a matched folder holding such
a name (or too deep or unreadable to check), recorded as Skipped; and the
running tool (paths compared without regard to case or a `\\?\` prefix, both as
given and canonicalised). A Desktop that cannot be listed is not clean: the run
reports it as a failure and verification fails. Deletion goes through
`remediation::apply`, so each copy is read back as absent. A dry run only lists
what it would remove. `DESKTOP_PORTABLE_SOFTWARE` in `knowledge.rs` is the table
to extend.

**Installation.** Through Chocolatey, bootstrapping it if absent. Display names
are mapped to package ids — a README says "Mozilla Firefox", the package is
`firefox`:

| README name | Package |
|---|---|
| Mozilla Firefox / Firefox | `firefox` |
| Google Chrome / Chrome | `googlechrome` |
| 7-Zip | `7zip.install` |
| Notepad++ | `notepadplusplus.install` |
| VLC | `vlc` |
| Wireshark | `wireshark` |
| PuTTY | `putty` |
| Adobe Acrobat Reader DC | `adobereader` |
| Thunderbird | `thunderbird` |
| LibreOffice | `libreoffice-fresh` |
| Microsoft Edge, Git, Python, Malwarebytes | `microsoft-edge`, `git`, `python`, `malwarebytes` |

Names not listed fall through to a lower-cased, unspaced form of the display
name, which is right often enough to be worth trying before reporting a failure.

> The `.install` suffixes are not cosmetic. Those packages run the vendor
> installer, which puts the program under `Program Files`; the bare ids are
> portable packages that unpack under `ProgramData`. The CP19 answer key deducts
> points when 7-Zip, Notepad++, Chrome or Wireshark are "not installed at the
> default location".

**Updating.** Every README-required package plus every installed package with a
recognised id is upgraded **by name**, then `choco upgrade all` catches the rest.

Chocolatey is **ensured** here, not merely detected.

> It used to be only detected, while the bootstrap lived in the install branch —
> which runs only when something is missing. On the common image, where the
> required software is present and merely out of date, nothing was missing, so
> Chocolatey was never installed and the whole update step was skipped in
> silence. That is why Chrome and Notepad++ were never updated.

Display names are matched to package ids **fuzzily**, stripping version, bitness
and locale decoration.

> An exact dictionary lookup on the full display name matched `Google Chrome`,
> whose registered name happens to carry no suffix, and essentially nothing else.
> `Notepad++ (64-bit x64)`, `Mozilla Firefox (x64 en-US)` and `7-Zip 23.01 (x64)`
> all missed. The longest matching key wins, so a short key cannot shadow a more
> specific one.

> Upgrading by name matters because `choco upgrade all` only touches packages
> Chocolatey itself installed — so software that came with the image, which is
> exactly what a competition asks you to update, is never considered. `choco
> upgrade <name>` runs the newer vendor installer over the top regardless of how
> the software got there.

**Malware scan.** Update definitions, run a Defender QuickScan (one-hour
timeout), count `Get-MpThreatDetection` results, and attempt `Remove-MpThreat` if
anything is found.

**Success** means removals and installs succeeded, the scan ran, and no threats
remain — not that there was nothing to do.

---

### 4.10 Software Updates

`--software-updates` · `rust/crates/windows/src/tasks/software_update.rs`

A dedicated version-checking task with no C# equivalent. Out-of-date third-party
software is scored separately from missing software, and answering it needs two
different sources:

- **What is installed, and at what version?** The uninstall registry keys. Works
  offline; covers far more than `wmic product`.
- **What is the latest version?** A package catalogue — Chocolatey. `choco
  outdated --limit-output` prints `name|current|available|pinned` per line, which
  is exactly the comparison needed.

Software the README marks as needing the latest version is updated **first**, so
if a run is cut short the scored items are the ones already done. Each package is
upgraded individually, so one failure does not abort the rest.

**Dry run.** It reports a preview and never installs Chocolatey or counts attempts:
"would install Chocolatey, then check K packages" when Chocolatey is absent, and
"would update N" otherwise. An unreadable inventory or a failed `choco outdated`
is reported as unknown (and fails the dry run), never as "up to date".

> The dry run used to fall into the Chocolatey-missing failure, reporting every
  inventoried application as tried and failed ("44 tried / 0 ok") and saying an
  install had been attempted.

OS patches are deliberately out of scope — Windows Update settings belong to the
audit-policy task.

> Chocolatey rather than winget because winget ships as the "App Installer"
> package, which is absent from the LTSC images CyberPatriot uses and awkward to
> add offline, whereas Chocolatey installs from a script on any supported
> Windows. And `--limit-output` is delimited, where the winget path needed
> fixed-width column parsing measured in terminal display width so a CJK package
> name would not shift every following field.

---

### 4.11 Shared Folders Audit

`--shared-folders` · `rust/crates/windows/src/tasks/shared_folders_audit.rs`

**Why.** "Only the default administrative shares exist" is a standard checklist
item (`fsmgmt.msc`). Anything else is a file-sharing exposure.

**Allowed:** `ADMIN$`, `C$`, `IPC$`. Everything else is deleted with
`net share <name> /delete /y`.

**Domain controllers.** The role comes from `registry_ops::domain_role()` (see
§ registry_ops). On a DC, `NETLOGON` and `SYSVOL` are allowed. When
`ProductType` can't be read they are never removed: they are reported as "left
in place" and recorded as Skipped, and `verify` doesn't pass while any is held.
Off a DC they are removed like any other share.

> The old check treated an unreadable `ProductType` as "not a DC" and would have
> deleted `NETLOGON` and `SYSVOL` from a domain controller.

> The `/y` answers "There are open files ... force them closed? (Y/N)", which the
> command asks when the share is in use. Without it the command waits on a
> keypress that never arrives.

**Parsing.** `ParseShares` reads only the rows between the dashed separator and
the trailing status line.

> Taking the first token of every line containing a space also picked up "Share"
> from the header and "The" from "The command completed successfully.", so the
> task tried to `net share Share /delete` on things that were never shares.

**Success** means every removal succeeded — not that there was nothing to remove.
The original returned `unauthorized.Count == 0`, which reported failure precisely
when the task had found and fixed something.

---

### 4.12 Hosts File Audit

`--hosts-file` · `rust/crates/windows/src/tasks/hosts_file_audit.rs`

**Why.** A modified `hosts` file is a common planted misconfiguration: it can
redirect update servers or security vendors to nowhere.

**Allowed:** `127.0.0.1 localhost` and `::1 localhost`, plus comments and blanks.
Everything else is removed and the file rewritten.

**Whitespace-normalised comparison.** Entries are compared as content, not
formatting.

> The allowed entries are written with a fixed run of spaces. Comparing raw
> strings meant a hosts file using a tab, or a different number of spaces —
> entirely normal — failed to match, so the *legitimate* localhost mapping was
> classified as unauthorised and deleted.

If nothing needs removing the file is not rewritten at all: there is no reason to
touch a system file for no change.

---

### 4.13 DNS Settings Audit

`--dns-settings` · `rust/crates/windows/src/tasks/dns_settings_audit.rs`

**Why.** A resolver pointed at an attacker-controlled or unexpected public server
is a planted misconfiguration.

**Report only.** It never changes DNS — replacing a resolver can disconnect the
machine from the scoring engine, and the correct value depends on the network the
image is on.

**How.** Reads `NetworkInterface.GetAllNetworkInterfaces()` for every operational
non-loopback adapter and compares each `IPAddress` against `8.8.8.8`, `8.8.4.4`,
`1.1.1.1`, `1.0.0.1`.

> This replaced parsing `netsh interface ip show dns`, whose layout and headings
> are localised, and fixed a subtler bug: the old check ran
> `output.Contains("1.1.1.1")` over the whole blob, so a resolver at `11.1.1.10`
> matched the substring and was reported as public DNS. Comparing `IPAddress`
> values makes the match exact.

---

### 4.14 Suspicious Scheduled Tasks Audit

`--scheduled-tasks` · `rust/crates/windows/src/tasks/suspicious_scheduled_tasks_audit.rs`

**Why.** Scheduled tasks are a standard persistence mechanism, and a planted one
is worth points to find.

**How.** `schtasks /query /fo LIST /v`, matched against `hack`, `malware`,
`bitcoin`, `crypto`, `miner`, `backdoor`, `remote`, `powershell`, `cmd.exe`.
Matching tasks are disabled with `schtasks /Change /TN "<name>" /Disable`.

> **The C# version matches keywords against any line of output** and is therefore
> noisy — `powershell` and `cmd.exe` appear in the command line of legitimate
> built-in tasks. **This parses per-task records and skips anything
> under `\Microsoft\`**, which is the behaviour to prefer. Review this task's
> output rather than trusting it.

**Success** means every suspicious task was disabled successfully — including the
case where there were none.

---

### 4.15 Group Policy

`rust/crates/windows/src/tasks/group_policy.rs` — implemented and tested; not currently wired
to a CLI flag in either port. Its settings are covered by the audit-policy and
security-hardening tasks, which is why it does not run separately.

What it sets:

| Setting | Value | Meaning |
|---|---|---|
| `dontdisplaylastusername` | 1 | Don't show the last user on the logon screen |
| `DisableCAD` | 0 | Ctrl+Alt+Del **is** required |
| `restrictanonymous` | 1 | Restrict anonymous enumeration |
| `LSAAnonymousNameLookup` (secedit `[System Access]`) | 0 | Anonymous SID/Name translation off (WN11-SO-000140) |
| `SharedAccess` start type | disabled | ICS off, via `sc config` |
| Workstation `RequireSecuritySignature` | 1 | SMB client signing (always) |
| Server `RequireSecuritySignature` | 1 | SMB server signing (always) |
| `fDenyTSConnections` (local + policy key) | 1 | Remote Desktop refused |

Two details worth carrying over:

- **Both SMB signing halves are set.** They are a pair in every hardening
  benchmark; signing one side leaves the other able to negotiate an unsigned
  session, which is what makes SMB relay work.
- **RDP is denied in the local key *and* the policy key.** A policy value
  overrides the local one, so an image with the policy set to "allow" would keep
  RDP listening no matter what the local setting said.

**Verify** confirms each value equals its expected number.

> Not just that it exists. These checks previously only asserted that `reg query`
> exited 0, which is true whenever the value is *present* — so a setting left at
> the wrong value verified as correct.

---

### 4.16 Backdoor Listeners (Linux)

`rust/crates/linux/src/tasks/backdoor_listeners.rs` · `--backdoors` · Linux only

Finds processes listening on a network port that are backdoors, and removes
them. Added for the CP18 Training Round 2 keys: Ubuntu 22 planted
`nc.traditional -l -p 1337` started from `/etc/crontab` (5 pts), and Mint 21
planted `/usr/share/zod/kneelB4zod.py` listening on 1337 (6 pts).

**Detection.** `ss -Htlnup` gives each listener's pid. `/proc/<pid>/exe`,
`cmdline`, `cwd` and `cgroup` give the program, its script and its unit. A
listener is a backdoor when:

- **(a)** the program is a raw listener: `nc`, `nc.traditional`, `nc.openbsd`,
  `ncat`, `netcat`, `socat`;
- **(b)** the program is an interpreter (`python*`, `perl`, `ruby`, `php*`,
  `node`, `bash`, `sh`, `dash`) running a script file that no package owns; or
- **(c)** the program itself is not owned by any package, outside
  `/opt/CyberPatriot`, `/snap` and `/usr/local/lib/node_modules`.

The port number is never a reason. `sshd`, the scoring engine and any unit the
README marks critical (or that is on the never-disable list) are exempt before
classification.

**Package ownership is three-state:** owned, not owned, or unknown. `dpkg -S`
answers "not owned" only with exit 1 and "no path found matching pattern". Every
other failure is unknown. The scan first probes `dpkg -S /usr/bin/dpkg`. If that
fails, the package database can't be trusted, so only rule (a) applies, nothing
is deleted, and the run says so. A failed lookup must never read as "not owned",
or a broken dpkg would make every service look like a backdoor.

**Actions (real run only, each through `remediation::apply`):**

1. Kill the process (TERM, then KILL after 3 s), proving `/proc/<pid>` is gone.
2. Delete the script or binary only when it is *not owned* and outside the
   system binary directories (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`,
   `/usr/lib`, `/lib`, `/usr/libexec`). A package-owned `nc.traditional` is left
   for Software Management to purge.
3. Comment out cron lines that start it (prefix `# disabled by pinnacle: `).
4. Stop, disable and mask its systemd unit, only if the unit file is under
   `/etc/systemd/system/` and not owned by a package.

The task reminds the competitor to answer forensics questions first. Mint's
Forensics Question 1 asked for the backdoor's directory.

**Verify** re-scans and passes only when no backdoor remains.

---

### 4.17 Changes for the CP18 Training Round 2 keys

Version 1.24.0 closed the gaps the four CP18 Training Round 2 answer keys
exposed (Ubuntu 22, Mint 21, Windows 11, Server 2019; the list is in
`docs/TASK_ANALYSIS.md`). Each change is pinned by an answer-key test in
`crates/*/tests/answer_key_*_training2.rs`.

**Linux**

- *Password Policy:* after the last `pam-auth-update`, `nullok` is stripped from
  the `pam_unix` lines, and `minlen` goes on the `pam_pwquality` and `pam_unix`
  lines and `remember` on `pam_unix`. `pam-auth-update` regenerates the files
  without them, so the order matters. Checkers read the PAM line, not only
  `pwquality.conf`.
- *Account Permissions:* root is locked when its password is blank. Minimum
  password age is 2 days (`PASS_MIN_DAYS` and `chage -m`). The key requires 1–3.
- *User Management:* README group requirements are applied. A missing group is
  created and the named members are added, without removing anyone else. Admin
  groups stay with the admin logic. An account with uid 1–999, a login shell and
  a home under `/home/` that isn't a system account is treated as a person, so an
  unauthorised user hidden below uid 1000 is removed.
- *Security Hardening:* `/etc/sysctl.conf` is read after `sysctl.d` (and
  `99-sysctl.conf` sorts after `99-pinnacle.conf`), so contrary active lines there
  and in other `sysctl.d` files are rewritten, and settings load with
  `sysctl --system`. sshd keeps the *first* value it reads, so the drop-in is now
  `00-pinnacle.conf` (the legacy `99-` file is removed). Contrary global lines in
  `sshd_config` and other drop-ins are rewritten, `Match` blocks are left alone
  and reported, and `sshd -t` failure rolls everything back. Apache gets
  `ServerSignature Off` and `ServerTokens Prod`.
- *Prohibited Media:* a curated list of hacking-tool names, matched on word
  boundaries, finds archives, scripts and executables, also under `/usr/games`
  and `/usr/local`. Package-owned files and README-required software are skipped.
  Data directories of README-critical vsftpd, Samba, Apache and nginx are
  report-only. Mint penalised deleting files from the public FTP directory.
- *Software Updates:* on Linux Mint, Update Manager's automatic updates are turned
  on with `mintupdate-automation upgrade enable`, the same command its Preferences
  switch runs. That sets the flag file
  `/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled` and the
  `mintupdate-automation-upgrade.timer`.
- *Tables:* `aisleriot`, `doona` and `xprobe` are always prohibited. README
  "X2Go" maps to `x2goserver`.

**Windows**

- *Password Policy:* a lockout threshold of 1–4 is non-compliant and is raised to
  5. Both Windows keys penalise thresholds under 5.
- *Security Hardening:* WinRM Service and Client policies refuse unencrypted
  traffic and basic authentication (`AllowUnencryptedTraffic=0`, `AllowBasic=0`).
  `httpd.conf` is found (`C:\Apache24`, XAMPP, Program Files, or an Apache
  service's `ImagePath`) and given `ServerSignature Off` and `ServerTokens Prod`.
  A backup is made first, and the service restarts only if it was running.
- *Shared Folders Audit:* on a domain controller (`ProductType` `LanmanNt`),
  `NETLOGON` and `SYSVOL` are allowed; when `ProductType` can't be read they're
  left in place and reported.
- *Software Management:* BitTorrent, uTorrent, Burp Suite, Nmap and Wireshark are
  prohibited by default, and a README that requires one keeps it. Windows 11
  requires Wireshark; Server 2019 scores its removal. When a prohibited program
  has no uninstall entry, matching top-level Program Files folders and desktop or
  Start Menu shortcuts are removed. A deny-list protects Windows, Microsoft and
  CyberPatriot folders. Portable CCleaner copies on any Desktop are removed even
  when an uninstall entry exists; forensics and CyberPatriot items are never
  touched.
- *Software Updates:* apps Chocolatey did not install (Chrome, Notepad++,
  Firefox) are version-checked with `choco search` and upgraded in place. The
  install location is read before and after, and a move is reported in red,
  because "not installed at the default location" is a penalty.
- *Prohibited Media:* `brutus`, `pyrdp` and `darknet` patterns. Files matching
  README-required software are never flagged by a pattern.

---

## 5. Utilities

### 5.1 AppConfig — README discovery

`rust/crates/core/src/app_config.rs`

The single hardest thing the tool does, and the reason `--auto-readme` works at
all.

> **On a standard competition image the README is not a file on disk.**
> `C:\CyberPatriot\README.url` is an *Internet Shortcut* naming an `https://`
> document, which is what the competitor's browser opens. `C:\CyberPatriot\`
> contains no `README.html`.

**Search order:**

1. A README shortcut on the current user's desktop, then the public desktop
2. `C:\CyberPatriot\README.url`, then `README.html`
3. `C:\Users\Public\Desktop\README.*`, `C:\Users\Public\Documents\README.html`
4. The current user's desktop
5. `C:\Users\*\Desktop\README.*` — every profile

**Shortcuts chain and are followed to the end.** On a real image: desktop `.lnk`
→ `C:\CyberPatriot\README.url` → the document. Bounded at 5 hops, which also
terminates a shortcut that points at itself.

> Stopping after one hop returns the `.url` itself, and parsing that INI file as
> HTML yields a README with no title and no detectable OS — the "Unknown /
> Unknown" symptom.

- `.url` is parsed as INI (the `URL=` key), needing no shell interop, which is
  why it is unit-testable.
- `.lnk` is resolved through the `WScript.Shell` COM object.
- A remote target is downloaded into a private directory the run creates under
  the temp directory (`pinnaclecypat-<random>\readme-<n>.html`). The directory
  is created exclusively, with an unpredictable name (0700 on Linux; on Windows
  an owner-only, protected access list: the run's account is owner and sole
  grantee, and nothing is inherited from the temp folder), and an existing file
  or symlink under a candidate name is skipped, never followed. The directory is
  checked again before each use (still a plain directory, the same one, 0700 and
  the same owner on Linux; on Windows still owned by the run's account with only
  that access list). If it changed, the run warns and makes a new one instead of
  writing into it. The secedit export and template use the same directory. The
  Windows guard is `pinnacle_windows::native::private_dir`, installed at startup
  from `Platform::PRIVATE_DIR` (a test in each app's `lib.rs` fails if
  `run` stops installing it before the app starts); a directory that fails the
  check right after creation is removed and the download or secedit read fails
  closed. The old fixed `/tmp/pinnaclecypat_readme.html` let any local user
  choose the README a root run trusted. **The URL is read from the shortcut at
  run time and never hard-coded** — it is unique per image and changes every
  competition.
- Files are read leniently: UTF-16 LE/BE and UTF-8 BOMs are all handled, because
  Windows tools routinely write UTF-16.
- Shortcuts come from every user's desktop, which any local user can write, so
  they are read through `bounded_read`. A stat of the path comes first, and
  anything that isn't a regular file (a FIFO, device or directory, or a symlink
  to one) is refused without being opened. A FIFO there once hung discovery and
  a `/dev/zero` link could exhaust memory. Only a regular file of at most 64 KiB
  is opened, non-blocking, and checked again on the handle. The README document
  is capped at 16 MiB. Over the cap is refused, never truncated, because a
  cut-off README can lose authorised users.

**Wildcard expansion** enumerates the starred position only.

> Stripping the `*` and searching recursively — as this once did — turned
> `C:\Users\*\Desktop\README.html` into a search under `C:\Users\Desktop`, which
> does not exist, so the fallback silently never matched. Had it existed,
> recursing all of `C:\Users` would have been worse: it would return the first
> `README.html` found anywhere in any profile, downloads included.

**Failure reporting.** Every location examined is recorded, distinguishing "not
found" from "exists but could not be resolved" — and in the latter case, saying
what the shortcut actually points at.

Also here: `SecurePasswords` (10 complexity-compliant base passwords),
`CCSClientServiceName`, and the version string, which reads the assembly version
and stamps the executable's build date.

### 5.2 ReadmeParser

`rust/crates/core/src/readme_parser.rs` · `rust/crates/core/src/html.rs`

Turns competition README HTML into the `ReadmeData` that drives every
README-aware task.

The work splits in two, and the split matters. **Structure** — the title, the
`<h2>` sections, the paragraphs, the list items, where one line ends — is read
by `html.rs` with a real HTML parser. **Prose** — "make a group called X and add
the users …" — stays regex, because there is no parser for how a person writes
English.

> Both halves used to be regex, and the markup half kept losing. `<[^>]+>` does
> not know that `<b>` inside `Windows <b>10</b>` is not a word boundary, that
> `&nbsp;` is a space, that an unclosed `<p>` ends at the next one, or that an
> unclosed `<li>` still ends where the next begins. Every one of those is
> ordinary in hand-written HTML, and each was found the same way: a README
> parsed to nothing and someone went looking. `scraper` (html5ever) applies the
> HTML5 parsing algorithm including its error recovery, so malformed markup
> produces the tree a browser would show. It costs ~470 KB in the shipped
> binary — the largest single dependency, and deliberate.

**`html.rs` answers exactly the structural questions the parser asks:**
`text` (visible text, whitespace collapsed), `text_with_breaks` (block elements
and `<br>` as line breaks), `title`, `headline_texts`, `sections`, `texts_of`.

> `text_with_breaks` is what makes a user list parse whatever markup wrote it.
> Only a `<pre>` block carries real newlines; a list written with `<br>`, or one
> `<p>` per user, collapses to a single line if tags are simply removed — and
> the whole block is then rejected as one over-long "username", so such a README
> yielded no users at all.

**What it extracts:**

| Field | How |
|---|---|
| `Title` | `<h1>`, falling back to `<title>` |
| `OperatingSystem` | Needle list, most specific first |
| `Sections` | `<h2>` headers and the content up to the next one |
| `Administrators` / `Users` | The "Authorized Administrators/Users" block |
| `RequiredSoftware` | Four phrasing patterns |
| `CriticalServices` / `ProhibitedServices` | "do not disable X" vs "disable X" |
| `GroupRequirements` | "Make a new group called X and add ..." |
| `UsersToCreate` | "Make a new account named X" |
| `ActionableItems` | Per-`<p>` classification into 11 types |
| `Guidelines`, `Scenario` | List items and the scenario section |

**OS detection** consults `<title>` and `<h1>` *before* the body.

> A whole-document scan matches prose such as "do not go back to Windows 10" in a
> Windows 11 image. Markup and whitespace are also normalised first, because
> `Windows&nbsp;10` decodes to a U+00A0 that never equals a plain space, and
> `Windows <b>10</b>` has a tag in the middle — both ordinary in hand-written
> HTML, and both produced "Unknown". Server 2012–2025, Windows 7/8.1, Ubuntu,
> Debian, Fedora are recognised.

**User-block parsing** converts `<br>`, `</p>`, `</li>`, `</div>`, `</tr>` and
`</hN>` to newlines *before* stripping tags.

> Only a `<pre>` block carries real newlines. A list written with `<br>`, or one
> `<p>` per user, collapses to a single line once tags are removed — and the
> whole block is then rejected as one over-long "username", so such a README
> yielded no users at all.

`(you)` marks the primary auto-login account. Any parenthetical is stripped
before validation, so `bob (Admin)` yields `bob`.

**Username validation** is deliberately permissive:

- 20 characters maximum — the Windows limit. (Allowing 50 let whole sentences be
  recorded as users.)
- No characters Windows forbids in an account name
- Not containing "password" or "authorized"
- At most two words, none of them a common English word
- At least one letter

> Erring permissive is deliberate. A real user wrongly rejected is absent from the
> authorised set and gets **deleted**; a junk entry only ever protects an account
> that would otherwise be removed.

**Group members** are extracted from prose, so the connective words around the
list are stripped before the names are validated: a trailing "into the group" /
"to the X group" clause, and a leading "the users" / "the following accounts:"
lead-in. What survives is then filtered against a small membership vocabulary
(`user`, `users`, `group`, `members`, `add`, `to`, …).

> A README reading *"make a group called allsafe and add the users ggoddard,
> ealderson, amoss, and lchong into the group"* parsed as
> `Members: users, ggoddard, ealderson, amoss, lchong, group`. The optional
> regex prefix only knew the phrasing "add the following users to the X group:",
> so against this sentence it did not match and the connectives were captured
> with the names. `the`, `and` and `into` were rejected as common words; "users"
> and "group" were not, and the run issued `net localgroup allsafe "group" /add`.
> That vocabulary is kept **separate** from the common-word list above, because
> the permissive rule that is right for account names is exactly wrong here — a
> junk member is a command that cannot succeed.

**Service classification** is the highest-stakes part:

```
"disable the X service"                 → prohibited
"do not stop or disable the X service"  → CRITICAL
"X service should be disabled"          → prohibited
"do not stop" + "ccs client"            → CRITICAL, and scrubbed from prohibited
```

The negation regex allows an intervening verb (`(?:\w+\s+or\s+)?`).

> The original lookbehind only covered a literal "do not " immediately before
> "disable", so the very common phrasing "do not stop **or** disable the X
> service" slipped through and queued a critical service for disabling.

Critical services are collected **before** any prohibited entry is added, and a
final pass removes anything from the prohibited list that also appears in the
critical list — whichever pattern matched first. Disabling a scored critical
service is the costliest mistake in competition, so the invariant is enforced
twice.

**Software-name plausibility.** Real product names are proper nouns, so a
candidate must start with a capital, not be a common word, not be one of ~25
generic nouns (`tool`, `browser`, `application`, `system`...), and have every word
capitalised if multi-word.

> The broad "access to ... ." pattern happily captures ordinary prose: "access to
> administrative tools." was being recorded as required software named
> "administrative tools".

`ShouldBeLatest` is decided from **the matched phrase**, not the whole document.

> Testing the document meant one mention of "latest" anywhere flagged every
> package as needing the latest version.

**Group requirements** iterate every match.

> A single `Regex.Match` meant a README asking for two groups only ever produced
> the first.

### 5.3 CommandExecutor

`rust/crates/core/src/command.rs`

Every external process goes through here.

**Standard input is redirected and closed immediately.**

> Without it the child inherits the console, and any tool that asks a question
> waits for a human forever — `net stop` prompts when a service has dependents,
> and because stdout is redirected the prompt is *captured* rather than shown, so
> the tool simply appears to freeze. Closing the handle makes the prompt read EOF
> and the command abort.

**Both output streams are read concurrently**, to avoid the deadlock where one
stream fills its buffer while the other is being read.

**The timeout covers the wait for exit, and only that.**

> The read tasks finish when the child's pipes close, which happens when it
> exits — so a child that never exits keeps them pending forever. Including them
> in the same `Task.WhenAll` meant cancelling the exit-wait left the whole await
> pending, the catch block never ran, and the timeout did nothing in precisely
> the case it exists for.

On timeout the process tree is killed, and the stream reads are then bounded at
5 s each, because a grandchild that inherited the handle can still hold the pipes
open.

**Default timeout: 2 minutes.** Overridable, and overridden where it matters — a
Defender scan gets an hour, Chocolatey installs 20 minutes, `choco upgrade all`
60 minutes, downloads 10 minutes, `wmic product` 10 minutes.

**`ExecuteForExitCodeAsync` reports the code, not just success.**

> Some tools use a non-zero exit to mean "done, with a caveat" — Chocolatey
> returns 3010 and 1641 for "succeeded, reboot pending". A caller treating those
> as failure rolls back work that actually completed.

**Two PowerShell helpers**, replacing ad-hoc `-ErrorAction SilentlyContinue`:

- `PowerShellAsync` — for state changes. Runs under `$ErrorActionPreference =
  'Stop'` inside try/catch, so any cmdlet error becomes a non-zero exit **with
  the message on stderr**.

  > The old form suppressed the error record entirely, so the process exited
  > non-zero but wrote nothing to stderr and callers formatting the reason
  > produced an empty explanation. And PowerShell's exit code reflects only the
  > final statement, so an error part-way through a multi-statement script still
  > exited 0.

- `PowerShellQueryAsync` — for reads. Ends with `exit 0`, so a missing object
  yields empty output rather than a process failure.

**`PsQuote`** doubles embedded `'` for single-quoted PowerShell strings. An
account named `O'Brien` would otherwise close the string early and corrupt the
rest of the script.

**`DownloadFileAsync`** shells out rather than using `HttpClient`, so TLS, the
certificate store and any configured proxy stay with the OS. TLS 1.2 is selected
explicitly because Windows PowerShell 5.1 still negotiates older protocols that
most hosts now refuse. `curl.exe` is the fallback; both follow redirects.

### 5.4 RunLog

`rust/crates/core/src/run_log.rs`

> The console narrative already describes the run in full — which services were
> queued, which users were created, which passwords were set — but it scrolls
> away, and on a competition image there is rarely a chance to read it as it
> goes.

**Default location:** the desktop of the user running the tool,
`PinnacleCyPat_RunLog_v<version>_<timestamp>.txt`. The version is in the file
name so logs from different builds are distinguishable without opening them.
`--log <path>` overrides.

**How it captures everything.** The `ui` module tees every line it prints into
the log: buffered to a newline, ANSI escapes stripped, timestamped, appended.

> Hooking output once is far less error-prone than editing every one of the
> hundreds of `markup_line` call sites, and it cannot fall out of sync as tasks
> change. It captures the *rendered* text, from which markup has already been
> resolved, so the log holds exactly what the operator saw — table contents
> included.

**Diagnostics.** Every external command is recorded with its arguments, exit code
and elapsed time, and on failure the first 600 characters of stderr and stdout.
Tasks add their own: the software task records what it matched, which uninstall
mechanism it chose, and what survived removal.

> This is what a failure investigation needs and did not have. The console said
> `✗ Failed to remove: CCleaner ()` — with an empty reason, because the tool
> reported failure only through an exit code — and there was nothing else to go
> on. Diagnostics go to the log only, never the console: putting them on screen
> would bury the narrative the operator has to follow live.

Passwords interpolated into `ConvertTo-SecureString` are redacted from the
command echo. The log still records each generated password once, where the task
announces it — a considered disclosure in one place, not a reason to scatter the
same secret through every command line.

Grep a log for `[cmd]` to see every command, or `[software]` for the software
task's own reasoning.

**Structure:** a header (version, start time, full command line), the timestamped
narrative interleaved with diagnostics, then a structured per-task block — outcome, verified, item counts,
confidence, message, issues — so the outcome of each task is greppable without
reading the whole run.

Written on the normal exit path **and** on the `--parse-readme` path.

### 5.5 LocalAccounts

`rust/crates/windows/src/account_ops.rs`

Account and group operations, shared by the account-related tasks. **These go
through PowerShell rather than `net`.**

> `net user` interactively confirms any password longer than 14 characters ("Do
> you want to continue this operation? (Y/N)"), and these commands run without a
> console to answer it, so the prompt reaches EOF and `net` aborts. Every
> generated password is longer than that, so **every password change and every
> account creation failed**. The `*-LocalUser` cmdlets have no prompt and report a
> real reason on failure.

- `GetGroupMembersAsync` — netapi32 where available, `net localgroup` parsing
  otherwise
- `ParseGroupMembers` — reads only the rows between the dashed separator and the
  status line
- `IsGroupMember` — exact match, handling the `DOMAIN\user` form
- `GeneratePassword(index)` — cycles `AppConfig.SecurePasswords` with an index
  suffix, so no two accounts share a password even past the tenth
- `SetPasswordAsync`, `CreateUserAsync`, `AddToGroupAsync`, `RemoveFromGroupAsync`
  — all return `null` on success or the reason as a string. "Already a member" is
  treated as success, being the desired end state.
- `PrimaryUsers(readme)` — the accounts marked `(you)`, which must not have their
  passwords changed

### 5.6 RegistryOps and ServiceOps

`rust/crates/windows/src/registry_ops.rs`, `rust/crates/windows/src/service_ops.rs`, `rust/crates/windows/src/policy_ops.rs`

Thin façades that pick the native path where available and the shell-out path
otherwise, so tasks read as plain intent and there is one place that knows about
the fallback.

Both return **the reason on failure** rather than a bare boolean, because
"access denied" and "the key does not exist" need different responses and
`reg.exe`/`sc.exe` exit codes cannot tell them apart.

`RegistryOps` also exposes `ParseRegDword`, shared by the fallback and the tests
so the two cannot drift.

`RegistryOps.read_value` returns a typed `RegState` (`Absent`, `Dword`, `Sz`,
`MultiSz`, `Other`). `Absent` is an answer; `None` means the value could not be
read. The native path can tell the two apart, but reg.exe's exit code cannot, so
the fallback reports a failed query as `None`. The REG_SZ/REG_MULTI_SZ codec and
the `reg query` parser are pure functions tested on Linux, and the native path
calls them, so the tested code is the code that runs. A `RegState` displays
exactly like the matching table `RegValue`, so the ledger shows them side by
side; compliance compares the decoded values, because the display does not
escape quotes.

`set_string_because`, `set_multi_string_because` and
`apply_setting(&RegistrySetting)` prove REG_SZ and REG_MULTI_SZ writes by
reading them back typed. A value of the wrong type (an old REG_DWORD 0 where a
REG_MULTI_SZ belongs) or an absent value is rewritten. DWORD rows still use
`set_dword_because`, so their ledger text is unchanged. The reg.exe fallback
refuses data it cannot quote (a double quote, or an empty, NUL or `\0` item in
a multi-string) rather than writing a wrong value.

`domain_role()` reads `ProductType` through `read_value`, and the pure
`domain_role_from` decides. Unknown (unreadable, absent, wrong type,
unrecognised) is never treated as "not a DC". `apply_setting_for(setting,
role)` resolves a row with `RegistrySetting::plan_for` and records any skip
with `remediation::record_skipped`.

`ServiceOps` exposes a `ServiceState` enum — `Absent`, `Stopped`, `Running`,
`Other` — where `Absent` is explicitly *not* a failure: a service that is not
installed is already in the state the caller wanted.

### 5.7 Chocolatey

`rust/crates/windows/src/chocolatey.rs`

> Chocolatey is the default package source because it is scriptable without a
> console prompt, installable onto every supported image, and its package names
> are stable across Windows editions. If it is missing it is bootstrapped from
> the official install script rather than leaving required software uninstalled.

**The one sharp edge is PATH.**

> The bootstrap adds Chocolatey to the machine PATH, but an already-running
> process keeps the environment block it started with, so `choco` stays
> unresolvable in this process until it restarts. Every call therefore resolves
> the executable by absolute path (`%ProgramData%\chocolatey\bin\choco.exe`) as
> well as by name.

**Success exit codes:** `0, 1605, 1614, 1641, 3010` — the last three mean
"succeeded, reboot pending".

`list_installed` uses `--limit-output`, which prints `name|version` per line
and nothing else, so there is no banner to skip and no localised text to match.

---

### 5.8 knowledge — the tables

`rust/crates/windows/src/knowledge.rs`

Everything the tool knows about Windows as *data* rather than logic: the 66
hardening registry settings (`RegistrySetting` rows with a typed `RegValue`; a row can say what it does on a domain controller (same, skip, or another value), and a test proves every row applies unchanged off a DC), the Windows features worth disabling, the display
names a README might use for a service, the Chocolatey package for a given
program, the software prohibited by default, and the registry values that turn
Remote Desktop off.

They live in one module because more than one task uses most of them, and a
second copy is a second thing to keep right.

> That is not hypothetical. The service-name table was written out twice — once
> for the README readers and once inside service management — and the two had
> already drifted: the service-management copy was missing `"Remote Desktop
> Service"` and `"Terminal Services"`, so a README using either spelling was
> understood by security hardening and group policy but **not** by the task
> responsible for keeping the service running. The feature list had drifted the
> same way, by two entries.

**The tables are tested, which is the other reason to centralise them.** A table
is the one kind of code where a typo compiles perfectly. The checks: no registry
value set twice, every row applicable (hive-qualified path, non-empty
description, data that reg.exe can carry and that reads back exactly as
written, for REG_DWORD, REG_SZ or REG_MULTI_SZ), every name in the Remote
Desktop skip list actually present in the settings table, no display name mapping to two
services, no package name mapping to two ids, package ids shaped like Chocolatey
ids, and every default prohibition having a package id. Every registry row is also
pinned by an insta snapshot (`src/snapshots/…registry_settings.snap`), so a table
edit is a reviewed diff.

> The last one failed the moment it was written. `ALWAYS_PROHIBITED` lists
> Python, CCleaner and Jellyfin; only Python had a package id. The update step
> excluded prohibited software from `choco upgrade` by resolving it to an id, so
> CCleaner and Jellyfin resolved to nothing and the `choco upgrade all` guard —
> which exists precisely to avoid upgrading software that survived removal — saw
> an empty exclusion list and ran anyway. Fixed on both sides: the ids were
> added, and the guard now asks the post-removal inventory whether anything
> prohibited survived rather than trusting the table to be complete.

---

### 5.9 The README corpus

`rust/crates/core/tests/corpus/` · `rust/crates/core/tests/corpus_tests.rs` · `rust/crates/core/tests/snapshots/`

Every README in `tests/corpus/` is parsed and the whole result snapshotted with
[`insta`](https://insta.rs). The unit of test is a *document*, not an assertion.

```bash
cargo test --test corpus_tests                       # check
INSTA_UPDATE=always cargo test --test corpus_tests   # accept new output
cargo insta review                                   # or step through diffs
```

> The parser is a pile of heuristics about how a person writes English and
> always will be. What it lacked was any way to tell whether a change to one
> heuristic quietly broke another — the phrasings are only discovered by reading
> real documents, and each fix had been made against a single sentence with
> nothing checking the rest. Now any change that alters what a README produces
> is a reviewable diff instead of silence.

**Adding a README is the highest-value contribution to this parser.** Real
documents have found bugs that no amount of reading the code did.

The five seeded fixtures each pin a distinct path: the real training-round
README; a `<br>`-separated user list; both phrasings of the group sentence;
malformed markup (unclosed `<p>`, `<li>` and `<h2>`, a stray close tag, an
unquoted attribute, no `<html>`); and software named in prose alongside a
"do not disable" sentence.

> The corpus found two real bugs on its first run. `Notepad++` parsed as
> `Notepad`, because the software-name pattern was `[A-Za-z0-9]+` — which also
> made `7-Zip` into `7` — and the truncated name resolves to the wrong
> Chocolatey package or none at all. And an unclosed `<h2>` swallowed its entire
> section: HTML5 nests the following paragraphs *inside* the heading, so the
> heading came out as the whole section and the scenario came out empty.

---

## 5.10 Directives — what this round does differently

`rust/crates/core/src/directives.rs` · `--directives`

**Why.** Most of a hardening run is the same every round, and the tasks handle
that part. What loses points is the other part: the sentence in paragraph four
saying this machine is administered over SSH, or that Firefox must come from a
PPA rather than a snap, or that the display manager must stay as it is. A
generic script does the standard thing and quietly gets those wrong.

The parser already extracts what the tool can *act* on — critical services,
required software, group requirements. Everything it could not act on used to
vanish silently, which is precisely the material a competitor most needs and
most often misses.

**What it does.** Reads the README's plain text, splits it into sentences, and
matches each against a table of patterns anchored on wording that has actually
appeared in a competition README. Each match is classified into one of three
groups:

| Group | Meaning |
|---|---|
| `AUTOMATED` | A task acts on it, and the entry names which task and how |
| `NOT TOUCHED` | The tool has no code that would violate it — worth stating, because *"we do not do that"* is only reassuring when it is written down and checkable |
| `BY HAND` | A person has to do it, and the entry says what |

The last group is the point of the module.

**How the sentence splitting works, and the trap in it.** Split on sentence
punctuation only, never on a line break. READMEs wrap prose mid-sentence — the
Ubuntu 22.04 one breaks *Please add the / user "candace"* across two lines — so
treating a newline as a boundary would cut exactly the sentences worth matching
in half.

Excerpts are centred on the phrase that matched rather than taken from the start
of the sentence. That is not cosmetic: the `<pre>` block of usernames has no
punctuation, so it merges with the guideline that follows, and the instruction
about the primary user's password was being displayed as twenty-four usernames
and an ellipsis.

**One directive per sentence.** Two patterns can describe the same instruction
from different angles — the PPA requirement and the "not a snap" requirement are
one sentence — and printing it twice makes a short report look padded.

**Where it runs.** `--directives` on its own is a read-only report. It also runs
automatically at the start of every real run, immediately after the parsed
README is displayed and *before* any task executes, because the by-hand list is
no use at the end. Every directive is recorded in the remediation ledger, with
the by-hand ones marked non-compliant — they are outstanding work, and a ledger
that marked them done would be lying about the state of the machine.

**What it deliberately does not do.** The patterns are conservative. A pattern
that fires on prose it does not understand produces a confident, wrong
classification, which is read and believed — worse than the sentence going
unmentioned. A README with no such prose produces an empty report.

---

## 6. Native layer

`rust/crates/windows/src/native/` (the `windows` crate)

Windows-only; compiled for `net10.0-windows` / `#[cfg(windows)]`. The non-Windows
build falls back to shell-out paths, which is what lets the parser and model
tests run on a Linux dev box.

**The reason for all of it:**

> The command-line tools print localised, human-formatted tables. A parser
> written against the English output returns nothing on a non-English image, and
> "nothing" reads to the caller as *"the group is empty"* or *"the policy is
> already compliant"* rather than as a failure — so the tool reports success
> having done nothing. These APIs return structured data and a status code.

| Module | Replaces | API | Notes |
|---|---|---|---|
| `NativeAccounts` | `net localgroup`, `net accounts` | netapi32 | `NetLocalGroupGetMembers` level 3 returns `DOMAIN\user` directly. `NetUserModalsGet` levels 0 and 3 for password and lockout policy; seconds normalised to days/minutes |
| `NativeAuditPolicy` | `auditpol.exe` | advapi32 | Category GUIDs from `ntsecapi.h`. **Enables `SeSecurityPrivilege` explicitly** — an elevated token carries it *present but disabled*, which is what `auditpol.exe` does internally |
| `NativeFirewall` | `Set-NetFirewallProfile` | `INetFwPolicy2` COM | Profiles addressed by enum; real HRESULTs |
| `NativeInstalledSoftware` | `wmic product get name` | uninstall keys | Four hives (HKLM/HKCU × 64-bit/WOW). Returns `null` only if *nothing* could be read, so an empty machine stays distinguishable from a failure |
| `NativeRegistry` | `reg.exe` | Registry API | **Opens the 64-bit view explicitly** |
| `NativeServices` | `sc.exe`, `net start/stop` | SCM | Enumerates and stops dependents explicitly, so nothing prompts; 30-second stop timeout |
| `native::user_rights` | `secedit [Privilege Rights]`, `ntrights` | advapi32 LSA | `LsaEnumerateAccountsWithUserRight` / `LsaAdd`/`LsaRemoveAccountRights`, SIDs resolved with `LookupAccountSidW`. An empty right (`STATUS_NO_MORE_ENTRIES`) reads as `(none)`, not a failure. A failed lookup is kept apart from an orphaned SID |

Two of those deserve their own note:

**WOW64 redirection.** `reg add` from a 32-bit process is silently redirected to
`Wow6432Node`, so a hardening value written there has no effect on the 64-bit
system it was meant to configure — and the command still exits 0.

**`AdjustTokenPrivileges` lies.** It reports success even when it enabled
nothing; the real answer is in `GetLastError() == ERROR_NOT_ALL_ASSIGNED`, which
is checked.

Every native call returns `null`/`Err` on failure rather than an empty result,
and the shell-out path remains as the fallback.

---

## 7. Models

`rust/crates/core/src/models/`

| Type | Purpose |
|---|---|
| `ReadmeData` | Everything parsed from the README |
| `AuthorizedUser` | Username, password, `IsAdmin`, `IsPrimaryUser` |
| `SoftwareRequirement` | Name, version, `ShouldBeLatest`, notes |
| `GroupRequirement` | Group name and members |
| `ActionableItem` | Type, description, raw text, details — 11 `ActionableItemType` values |
| `AccountInfo` | One local account's state and group memberships |
| `PasswordPolicyInfo` | The eight policy values |
| `SystemInfo` | Pre-change state captured by `ReadSystemState` |
| `TaskResult` | Outcome, message, error details, item counts, confidence, verified |

Two constant blocks live with the models: `PasswordPolicyStandards` (§4.1) and
`AccountSecurityStandards` (Guest disabled, passwords required and expiring, 90-day
inactivity threshold, the insecure-username list).

**`TaskResult.CompletionRate`** falls back to the task's own success when no
per-item counts were reported.

> Returning a flat 100% in that case reported full completion for tasks that had
> failed outright — and since almost no task populates `ItemsAttempted`, that was
> almost every task.

---

## 8. The GUI and the web UI

A bare launch opens a front end instead of running anything: on Windows,
`pinnacle-cypat-gui.exe` if it sits next to the CLI exe; on Linux, the web UI when
there is a desktop session (`DISPLAY`, `WAYLAND_DISPLAY`, or a `sudo` from a user
whose `/run/user/<uid>/bus` exists — `sudo` strips `DISPLAY`, so that is the usual
case); otherwise help. See `open_front_end` and `has_desktop_session` in `main.rs`.
An earlier terminal menu (`--tui`) was removed once both front ends covered what it
did. A fourth front end, the GPUI desktop app (§8.5), is in development and not yet
shipped.

### 8.1 The shared engine and session

```
  CLI ───────┐
  GUI ───────┼──▶  engine::run(RunPlan) ──▶ stream of RunEvent ──▶ front end draws it
  web UI ────┘            │
                          └─▶ run log (every line recorded as it is emitted)
```

The desktop app (§8.5) reaches the engine through `pinnacle_frontend::Controller`,
the same object the web UI uses, so it is a fourth front end on the same path.

- `pinnacle_core::engine` is the run pipeline of §2 behind an event stream. A
  `RunPlan` names the README, the tasks, dry run or real, and optionally an edited
  `ReadmeData`; console output becomes `RunEvent::Line`. The CLI, GUI and web UI
  are all consumers, so the run log a GUI run writes is the one a CLI run writes.
  The pipeline used to live in `main.rs` and print straight to the terminal, which
  left a second front end the choice of duplicating it or scraping stdout.
- `pinnacle_core::session` holds `AppState`, `Action` and `real_run_gate`. The GUI
  and the web UI share one state machine and one definition of when a real run is
  allowed; only the drawing differs.
- `pinnacle_core::files` lists one directory at a time for both file browsers,
  folders first, README-like files marked, hidden entries left out. One listing
  means "which files look like a README" is decided once.
- `app_config::find_readme_candidates` returns every README found, for the picker.
- The `serde` feature of core exists for the web UI's JSON and is off for every
  other build.

Neither front end runs tasks itself, for the same reason the old menu did not: the
pipeline holds every ordering guarantee the run depends on, and a second copy would
drift.

### 8.2 The workflow

Both front ends follow one sequence:

```
  README locations   every README found │ type a path │ browse │ continue without
        │
        ▼
  README tab         everything parsed, every field editable;
        │            edits go in the run log (passwords as a fingerprint only)
        ▼
  Run tab            select tasks ─▶ dry run ─▶ real run
        │                                         ▲
        │            locked until a dry run of the SAME selection and README has
        │            finished and was not cancelled; then a confirmation with an
        │            "I have answered the forensics questions" tick
        ▼
  live monitor       per-task status, output, cancel between tasks
        ▼
  Results tab        dry/real toggle, stats, comparison, searchable ledger,
                     copy summary, open the run log
```

A sidebar "Do by hand" checklist lists what the README asks for that the tool will
not do, forensics questions first.

**The real-run gate** (`AppState::real_run_gate`) refuses, with a reason shown
beside the disabled button, when: the process is not running as the privileged
role; a run is in progress; there was no dry run, or it has not finished, or it was
cancelled; the task selection changed since; or the README (including edits)
changed since. Starting the run additionally requires the confirmation tick. The
reason: the dry run is the only look the competitor gets at what a real run will
do, so the real run must be the one that was previewed.

**Editing.** Because the run uses the edited data instead of re-parsing, a bad parse
can be fixed on screen. The log records that the data was edited and how it
differs from the parse, so a log still explains its own run.

### 8.3 The Windows GUI

`rust/crates/gui` — `pinnacle-cypat-gui.exe`, a separate binary because the GUI
subsystem removes the console the CLI needs. eframe/egui 0.37 on the **wgpu**
renderer (Direct3D 12) with WARP, Windows' software renderer, as the fallback:
`glow` would get only OpenGL 1.1 on a VM's basic display adapter. Light theme
(`theme.rs`), system font. The embedded manifest requests Administrator. It
goes on the bin only: the code is in `src/lib.rs` and the bin is `test = false`,
because embed-manifest's link arguments also reach a bin's test harness, which
then needs elevation to start (see `crates/gui/build.rs`). If UAC is off,
Windows starts the process elevated without a prompt, so the top-right pill
shows whether the process is actually elevated.

Layout, dialogs and the carrying out of `Action`s are in `app.rs`. Because a GUI
nobody can look at is checked by screenshot, the top of `app.rs` documents a set of
`PINNACLE_GUI_*` environment hooks that drive the app to a given state and save a
PNG. No hook can start a real run.

### 8.4 The Linux web UI

`--web [--port N]`, in `rust/crates/cli/src/web/`: `server.rs` (HTTP) and
`index.html` (the page, embedded with `include_str!`). The JSON contract
(`api.rs`) and the controller that owns the session and the run
(`controller.rs`) are in `rust/crates/frontend/`, shared with `--helper`: the
same controller served over stdin/stdout to a native GUI that runs as the person
and starts the helper as root through `pkexec`
([helper-protocol.md](helper-protocol.md)). It is a page and not a
window because the shipping binary is static musl, which cannot load X11, Wayland
or GL, and because Ubuntu's Wayland session refuses a window opened by root. The
server is hand-rolled on tokio's `TcpListener`, so the binary stays static musl
and gains no framework.

It makes root changes, so the request checks matter more than the routing:

| Guard | What it prevents |
|---|---|
| Binds `127.0.0.1` only | anyone off the machine reaching a root-capable port |
| Random per-run token on every request | any web page in the browser reaching loopback |
| `Host` header check | DNS rebinding turning a hostile domain into `127.0.0.1` |
| `Origin` check on POST | a cross-site form post |
| Content-Security-Policy | script and connections from anywhere but the page's own origin |

Live updates are server-sent events, throttled to a few snapshots a second. The
server exits on Ctrl+C, on the page's quit, or after 120 seconds with no page
connected and no run; it never exits mid-run (a quit during one cancels it after
the current task, and a second Ctrl+C leaves at once).

**The task list.** Both front ends list tasks from `Host::tasks()`. Tasks that need
a README are flagged when none is loaded, because the failure is otherwise silent:
the task runs, finds no instructions, and reports success having done nothing.
`--software-management`, `--shared-folders`, `--hosts-file`, `--dns-settings` and
`--scheduled-tasks` have their own flags so every task can be chosen individually;
they previously ran only under `--all`.

### 8.5 The GPUI desktop app (in development)

`rust/crates/desktop` — `pinnacle-cypat-desktop`, binary `pinnacle-desktop`. A thin
GPUI client of the frontend controller, meant to replace the egui GUI (§8.3) at
parity. `publish.sh` builds it beside the CLI and egui exes, but the launchers still
start the egui GUI until parity.

- **Where the controller runs.** `backend.rs` `choose`: in process on Windows and
  on Linux as root, otherwise in `pkexec pinnacle-cypat --helper`. The helper is
  looked for beside the exe, then at `/usr/local/bin/pinnacle-cypat`, then on `PATH`.
- **Why Linux needs `--helper`.** Root cannot open a window on Ubuntu's Wayland
  session, so the window runs as the person and the privileged half is a separate
  process speaking [helper-protocol.md](helper-protocol.md) over stdio. The polkit
  action in `packaging/linux/` is pinned to `/usr/local/bin/pinnacle-cypat` with
  argv1 `--helper` and has no `allow_gui` (see `packaging/linux/README.md`).
- **The manifest.** requireAdministrator, as the egui GUI. gpui's own `asInvoker`
  manifest is shadowed (GNU: an empty `libgpui.a`; MSVC: a null-entry `.res` as
  `gpui.lib`, because otherwise link.exe fails with CVT1100 duplicate resource).
  See `crates/desktop/build.rs` `shadow_gpui_manifest`. As in the egui GUI the
  code is in `src/lib.rs` and the bin is `test = false`, so the tests run
  unelevated; the lib harness carries no manifest at all, which works only while
  no test reaches gpui's `TaskDialogIndirect` (see the comment in `build.rs`).
- **The vendored renderer patch.** `gpui-pre-windows` is vendored and patched so
  shaders are compiled from embedded HLSL at start-up. A second patch replaces
  ICU's `u_strlen` (see "Server 2019" below). The reason is in the comment in
  `rust/Cargo.toml` at `[patch.crates-io]`; provenance and how to check it are
  in `rust/vendor/gpui-pre-windows/VENDORED.md`.
- **Server 2019 (1809).** The exe must start on a clean Windows Server 2019 with
  Desktop Experience. Three things make that so. The vendored gpui called ICU's
  `u_strlen`, which links from icuuc.dll (Windows 10 1903+); it is replaced by
  `wide_str_len`, a bounded scan, and `crates/desktop/tests/vendored_gpui.rs`
  fails if an ICU call comes back. `rust/.cargo/config.toml` turns on `+crt-static`
  for MSVC, so there is no vcruntime140.dll or api-ms-win-crt-* import. And
  `publish.sh` fails the build if any exe imports ICU, the VC++ or mingw runtime,
  or the UCRT forwarders (§11). The newest runtime requirement is DXGI 1.6
  (`IDXGIFactory6` by QueryInterface, shipped in 1803); the dark title bar
  attribute is unsupported before 20H1, is only logged, and leaves the title bar
  light.
- **Hooks.** The same `PINNACLE_GUI_*` set as §8.3 (`src/hooks.rs`), driven by
  `shoot.sh` (Xvfb; run as root to get the in-process backend) and `shoot.ps1`
  (Windows, RunAsInvoker, so no UAC prompt and a preview-only session). No hook
  can start a real run; the test
  `the_full_hook_chain_stops_at_the_confirmation_and_never_starts_a_real_run`
  pins it.
- **Motion.** Every animation goes through `motion.rs`; the spec is the table in
  `tabs/mod.rs`. Reduced motion is forced under any hook. Run lines are keyed by
  `RunView.output_start + i` (`frontend/src/api.rs`), so only new lines fade in.
- **The operator under pkexec.** Account tasks take the operator from
  `SUDO_USER`, or from `PKEXEC_UID` resolved through `/etc/passwd`
  (`user_ops::operator_name`, G04). README search order and the browser start
  directory are still `SUDO_USER`-only (core); see
  [helper-protocol.md](helper-protocol.md).

---

## 9. Reporting and the run log

After every run:

**Per-task summary table** — task, status, completion rate, confidence, message,
time, with error details on a continuation row. Colour-coded at 90% and 70%.

**Overall statistics** — tasks passed, tasks verified, item totals, and two bar
charts.

**How confidence is computed:**

```
per task:     starts at 100, −30 if verification failed          (floor 50)
overall:      weighted by items attempted, else the plain average
              then scaled by (0.7 + 0.3 × fraction of tasks verified)
```

So a run where nothing verified caps out at 70%, and the closing tip recommends
manual verification below 90%.

**Completion rate** is `(succeeded + skipped) / attempted`, falling back to the
task's own success where no counts were reported.

---

## 10. Safety design

Collected in one place, because most of it exists in response to something that
actually went wrong.

| Guard | What it prevents |
|---|---|
| **Bare launch does nothing destructive** | "No task flag" used to mean "run every task", so double-clicking the executable began a full destructive run. It now opens a front end (the GUI or the web UI), or prints help. |
| **Unknown arguments are rejected (exit 2)** | Combined with the above, a typo — or `--help`, which was not a flag — started that same run. |
| **Empty authorised set aborts user deletion and admin demotion** | A README that failed to parse would otherwise delete every account, or strip every administrator, on the image. Both platforms; an empty administrator set also refuses deletion. Recorded as Skipped in the ledger and the task fails. |
| **Unreadable ProductType is not "not a DC"** | Domain-controller-sensitive registry rows (RestrictRemoteSAM, Kerberos AES-only, NullSessionPipes) are left alone and recorded as Skipped, because the member value can break a DC and the DC value opens anonymous pipes on a workstation. The Shared Folders Audit likewise never removes `NETLOGON`/`SYSVOL` (left in place, recorded as Skipped). |
| **Critical ∩ prohibited = ∅** | Enforced in the parser *and* when the service lists are built. Disabling a scored critical service is the costliest available mistake. |
| **CCS Client is never stopped** | Special-cased by name in the parser and the service-name map. It is the scoring engine. |
| **The primary `(you)` account keeps its password** | READMEs state plainly that changing it can lock you out of the machine. |
| **System accounts are never modified** | `Administrator`, `DefaultAccount`, `WDAGUtilityAccount`, `SYSTEM`, `LocalService`, `NetworkService`, `Guest`. |
| **The scanner will not delete itself** | The game pattern `riot` matches `cyberPATRIOTautomation.exe`. |
| **`--dry-run` is honoured by every task** | The account-permissions task once ignored it entirely and still disabled Guest. |
| **Verification re-reads the machine** | A `reg add` that exits 0 having written to the wrong hive reports success. |
| **Every generated password is logged** | They are the only way back into the accounts. |
| **DNS is reported, never changed** | Replacing a resolver can disconnect the machine from the scoring engine. |
| **The root helper has no listening surface** | `--helper` talks only over the pipe its parent holds: no port and no token. Its stdout is moved to a close-on-exec fd so child processes cannot inject protocol lines, and it never exits mid-task (the run is cancelled after the current task and its log is written). |

**The recommended sequence** — and the order the GUI and web UI present:

```
1.  --auto-readme --parse-readme      read-only; confirms the README parsed
2.  --auto-readme --all --dry-run     preview; changes nothing
3.  --auto-readme --all               apply
```

Step 1 is not optional in spirit. If it lists no administrators or users, the
README did not parse, and user management will refuse to act rather than treat
every account on the image as unauthorised.

---

## 11. Build, test, publish

```bash
./scripts/check.sh      # fmt, clippy, tests, and the cross-platform type-check
./scripts/publish.sh    # -> publish-win-x64/pinnacle-cypat.exe, pinnacle-cypat-gui.exe,
                        #    pinnacle-desktop.exe
                        # -> publish-linux-x64/pinnacle-cypat
```

`check.sh` is everything CI runs, ordered so it fails fastest. Run it before
committing; `check.ps1` is the same on Windows.

### By hand

```bash
cd rust
cargo test --workspace                  # 1223 tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
cargo build --release -p pinnacle-cypat
```

`--workspace` matters: without it cargo builds only the crate whose directory
you are in, and a change to `pinnacle-core` that breaks a platform crate goes
unnoticed. Individual crates are addressable with `-p pinnacle-linux` and so on.

**Which crates a host actually compiles.** A Linux host builds `pinnacle-core`,
`pinnacle-linux` and the CLI in full, and `pinnacle-windows` only against its
non-Windows fallbacks — the whole of `crates/windows/src/native` is
`#[cfg(windows)]` and is never seen. A Windows host is the mirror image:
`pinnacle-linux` carries `#![cfg(unix)]` on its `lib.rs` and its answer-key
tests, and its dependencies are `cfg(unix)` too, so there it compiles as an
empty crate, `cargo --workspace` still builds, and its tests do not run.
`check.sh` covers each gap with a clippy pass for the other platform's target:
`x86_64-pc-windows-gnu` on Linux, `x86_64-unknown-linux-gnu` on Windows, each
skipped when the target is not installed. On Windows that pass also covers
`pinnacle-windows`, whose `#[cfg(unix)]` tests no Windows host build sees. The desktop
crate is left out of the Linux-target pass because its build scripts compile C,
and a Windows host has no Linux C compiler.

**The Linux artefact is musl, not glibc.** A glibc build links against whatever
the build machine has, and a binary built on a current distribution requires
`GLIBC_2.39` while Ubuntu 22.04 — the image a round runs on — ships 2.35. It
refuses to start, with an error naming a symbol version rather than the problem,
and it does so on the competition image rather than here.

glibc cannot be upgraded past what an Ubuntu release ships, so the fix has to be
on this side. musl links statically: no libc dependency, and the same binary
runs on any Linux. `publish.sh` checks the artefact for glibc symbol versions
and fails the build if it finds any, because that failure is otherwise invisible
until the worst possible moment.

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release -p pinnacle-cypat --target x86_64-unknown-linux-musl
```

**Cross-compiling for Windows from Linux** needs the GNU target —
`x86_64-pc-windows-msvc` requires Microsoft's linker:

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install -y mingw-w64
cargo build --release -p pinnacle-cypat --target x86_64-pc-windows-gnu
```

> Run `cargo clippy --target x86_64-pc-windows-gnu -p pinnacle-windows -p pinnacle-cypat`
> after touching any Windows code; it type-checks the `#[cfg(windows)]` paths
> and needs no linker. `check.sh` does this and it is not optional — a clean
> `cargo test` on Linux proves nothing about them.

**Building on Windows.** On a Windows host (Git Bash) `publish.sh` builds the MSVC
target. `rust/.cargo/config.toml` sets `+crt-static` for that target only, so the
exes do not import vcruntime140.dll, which a fresh Server 2019 or Windows 10 image
lacks. The `RUSTFLAGS` environment variable replaces that setting, and cargo reads
the file only when run from inside `rust/`. The musl build is skipped, because a
Windows host has no musl linker; the glibc check runs only on Linux. Every Windows
exe is then checked for imports a clean Server 2019 lacks (`icu*`, `vcruntime*`,
`msvcp*`, `api-ms-win-crt-*`, `libgcc_s*`, `libwinpthread*`, `libstdc++*`), before
it is copied to `publish-win-x64/`. The imports come from the first tool found:
`dumpbin` on PATH, `dumpbin` through `vswhere.exe`, then
`x86_64-w64-mingw32-objdump`, `llvm-objdump`, `objdump`. With none, or with no DLLs
read, the build fails, because a check that cannot run must not pass.
`./scripts/publish.sh --check-imports <exe>...` runs only the check.
A target that is not installed is skipped with a message, except the host's
own release target (musl on Linux, MSVC on Windows), whose absence fails the
build. The glibc check fails too if `readelf` cannot read the binary.

Release profile: LTO, one codegen unit, `opt-level = "z"`, `panic = "abort"`,
symbols stripped. Optimising for size rather than speed costs nothing
measurable, because the run is dominated by process spawns, network fetches and
Defender scans.

> The shipped binary is ~2.7 MB, of which about 470 KB is `scraper`/html5ever.
> That is a deliberate trade against a profile tuned to save 900 KB by choosing
> `opt-level = "z"` over `3`: README parsing is where this tool is most often
> wrong, and disk is the cheapest thing a competition image has.

### Versioning

Bump `version` in `rust/Cargo.toml` with **every** behavioural change, and record it in `rust/CHANGELOG.md`. The version is stamped
into the run log's header *and* its file name, so a log always identifies the
build that produced it. The build date distinguishes two builds of the same
version. Check a binary with `--version`.

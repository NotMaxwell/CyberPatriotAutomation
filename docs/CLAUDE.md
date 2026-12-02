# AI Assistant Instructions for PinnacleCyPat

This file provides guidance for AI assistants (Claude, GitHub Copilot, ChatGPT, etc.) when working with this codebase.

## Project Overview

**PinnacleCyPat** automates security hardening for CyberPatriot competition
images, driven by the round's own README. It targets **Windows and Linux**: one
binary, one pipeline, one README parser, with a per-platform task set selected
at compile time (see **The platform seam** below).

**The tool is the Rust program under `rust/`, and it is the only
implementation.** It began as a port of a C# tool, which was frozen under
`archive/csharp/` on 2026-08-23 and later removed from the tree (commit
`39e381d`). Comments that say "the C# original" describe that history. If you
need the old source, read it from git (`git show 39e381d^:archive/csharp/...`);
never restore it.

**Licensed under Apache 2.0 — see [LICENSE](../LICENSE).** `publish = false`
in `Cargo.toml` is a choice, not a licence restriction: this is an application,
not a library, so there is nothing for another crate to depend on.

Keep `LICENSE` byte-identical to the canonical Apache 2.0 text — a reworded
licence stops being detectable by scanners, and a previous edit to it had
already drifted from upstream. New source files carry the two-line header:
`Copyright 2026 Maxwell McCormick` and `SPDX-License-Identifier: Apache-2.0`.

The full reference — every task, why it exists, what it changes and how — is
[ARCHITECTURE.md](ARCHITECTURE.md). Read it before changing a task.

## Architecture

`rust/` is a Cargo workspace of seven crates. The split is along the line that
already existed in the code, and it is what makes a second operating system
additive rather than a set of `#[cfg]` branches threaded through every task.

```
rust/
├── Cargo.toml                     workspace root; the release profile lives here
├── vendor/gpui-pre-windows        patched upstream crate ([patch.crates-io]); see VENDORED.md
└── crates/
    ├── core/          pinnacle-core     — no operating system named
    │   ├── platform.rs                  the seam: TaskSpec, Concurrency, Platform
    │   ├── task.rs                      the Task trait and impl_task_meta!
    │   ├── readme_parser.rs · html.rs   README prose -> ReadmeData
    │   ├── engine.rs                    RunPlan in, RunEvent stream out (CLI, GUI, web)
    │   ├── session.rs                   AppState, Action, real_run_gate (GUI and web)
    │   ├── files.rs                     directory listing for both file browsers
    │   ├── readme_services.rs           service-name matching, table as a parameter
    │   ├── remediation.rs               prove-and-record wrapper for every change
    │   ├── run_log.rs                   transcript, diagnostics, remediation ledger
    │   ├── app_config.rs · command.rs · ui.rs · software_matching.rs · bounded_read.rs
    │   ├── models/                      data models
    │   └── tests/                       README corpus and snapshots
    ├── windows/       pinnacle-windows  — fifteen tasks
    │   ├── platform.rs                  the task table
    │   ├── native/                      Win32 APIs (#[cfg(windows)] only)
    │   ├── {account,policy,registry,service}_ops.rs   proved writes
    │   ├── knowledge.rs · chocolatey.rs · readme_services.rs
    │   └── tasks/
    ├── linux/         pinnacle-linux    — sixteen tasks
    │   ├── platform.rs                  the task table
    │   ├── file_ops.rs                  proved writes to /etc (what registry_ops is)
    │   ├── systemd_ops.rs               proved systemctl (what service_ops is)
    │   ├── user_ops.rs                  /etc/passwd, shadow, group; useradd, chage
    │   ├── apt.rs · knowledge.rs · readme_services.rs
    │   └── tasks/
    ├── gui/           pinnacle-cypat-gui — Windows desktop GUI (eframe/egui)
    │   └── app.rs · screens/ · theme.rs · state.rs · backend.rs
    ├── frontend/      pinnacle-frontend — the session behind the graphical front ends
    │   ├── controller.rs · api.rs       owns AppState; Action and Snapshot JSON
    │   └── protocol.rs · helper.rs · client.rs   --helper over stdio, and the GUI's client
    ├── desktop/       pinnacle-cypat-desktop — GPUI desktop app (replaces gui/ at parity)
    │   └── app.rs · backend.rs · session.rs · hooks.rs · motion.rs · tabs/ · overlays/
    └── cli/           pinnacle-cypat    — the binary
        ├── main.rs                      argument parsing; bare launch opens a front end
        └── web/                         Linux web UI: HTTP server, index.html
```

**Which crate does a change belong in?** If it names Windows or Linux, it is not
core. If it would be true on both, it is not a platform crate. When a piece of
logic is shared but its *data* is not — service-name matching, for one — put the
logic in core and take the table as a parameter, the way
`core::readme_services::resolve` does.

**Do not reintroduce `#[cfg(windows)] / #[cfg(unix)]` pairs of the same
function.** Two implementations sitting next to each other look symmetrical and
nothing checks that they still mean the same thing; that is precisely how the C#
port came to disagree with the Rust one about Remote Desktop. Put each in its
platform crate.

## The platform seam

A platform crate's entire public surface is one `Platform` impl:

```rust
pub trait Platform {
    const NAME: &'static str;               // "Windows" / "Linux"
    const PRIVILEGED_ROLE: &'static str;    // "Administrator" / "root"
    fn tasks() -> &'static [TaskSpec];
    fn is_privileged() -> bool;
}
```

`TaskSpec` describes one task **once**: flag, short flag, `--help` line,
label and detail (shown in the GUI and web task lists), whether it needs a README,
whether it may run concurrently, and how to construct it. `main.rs` and the web UI
name no operating system — they read `Host::tasks()`, where `Host` is selected by
one `cfg` at the top of `main.rs`. The GUI reads the same table.

This replaced three hand-maintained lists that were free to disagree, and did: a
task could reach the CLI without reaching the old terminal menu, making it
invisible to anyone who double-clicks `RUN.bat`. **Adding a task is now one row.**

A task with no counterpart on the other platform simply has no row there —
Group Policy has none on Linux. Do not add a stub that reports success.

## Front ends

There are four, all thin: the CLI, the Windows GUI (`crates/gui`), the Linux
web UI (`crates/cli/src/web/`, `--web`) and the GPUI desktop app
(`crates/desktop`), which is in development and not yet shipped. The desktop app
is a client of `pinnacle_frontend::Client`; it holds no run rules and reads the
gate from the snapshot. None runs tasks itself. Each builds a
`RunPlan` and displays the `RunEvent`s from `pinnacle_core::engine`; the GUI and web
UI share `pinnacle_core::session` (`AppState`, `Action`, `real_run_gate`) and
`pinnacle_core::files`. The web UI's controller and JSON live in
`crates/frontend`, which also serves them over stdio as `--helper` for a native
Linux GUI that runs as the person and starts the helper through `pkexec`
(`docs/helper-protocol.md`); the server in `web/` is only HTTP and its checks. No screenshot hook in either
GUI can start a real run; each pins that with a test. Keep run logic in the
engine and rules about *when* a run is allowed in `session`; a rule implemented in only one front end is a rule the other
one lacks. The real run must stay locked until a finished, uncancelled dry run of
the same selection and README. The GUI crate also builds on Linux (glow renderer,
development only) so its tests run there and its screens can be screenshotted under
Xvfb with the hooks in `app.rs`; what Linux cannot check is the Windows renderer
(wgpu/WARP) and the elevation manifest. The web UI is covered by tests in `web/`.

## Coding Standards

### General
- Rust 2024. `cargo fmt` and `cargo clippy --all-targets -- -D warnings` both
  gate the build; `./scripts/check.sh` runs everything CI does.
- `async`/`await` for all I/O
- Comments explain *why*, and name the failure that motivated the code. A
  comment restating what the line does is noise.

### Tasks
All security tasks must:
1. Implement the `Task` trait
2. `read_system_state()` - gather current state
3. `execute()` - perform remediation
4. `verify()` - confirm changes were applied
5. Return `TaskResult` with success/failure and message

### Example task structure
```rust
pub struct MyNewTask {
    name: String,
    description: String,
    dry_run: bool,
}

impl MyNewTask {
    pub fn new() -> Self {
        Self {
            name: "My New Task".to_string(),
            description: "What this task does".to_string(),
            dry_run: false,
        }
    }
}

#[async_trait]
impl Task for MyNewTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        SystemInfo::new()
    }

    async fn execute(&mut self) -> TaskResult {
        if self.dry_run {
            // Preview only. Honour this: a task that ignores it and writes
            // anyway is the worst bug this codebase can have.
            return TaskResult { /* ... */ ..Default::default() };
        }
        TaskResult { task_name: self.name.clone(), success: true, ..Default::default() }
    }

    async fn verify(&mut self) -> bool {
        // Read the machine back. Returning true because the write returned
        // success is what the remediation ledger exists to stop.
        true
    }
}
```

### Command execution
```rust
let (success, output, error) = command::execute("net", Some("user")).await;
```

Prefer the `*_ops` wrappers over shelling out — see **Windows-Specific** below.

### Console output
```rust
ui::markup_line("[green]✓ Success[/]");
ui::markup_line("[red]✗ Failed[/]");
ui::markup_line(&format!("[yellow]⚠ {}[/]", ui::escape(untrusted)));
```

`ui::escape` anything that came from the machine or the README — a display name
containing `[` is otherwise read as markup.

## Testing Requirements

### All new behaviour must have tests
- Unit tests live beside the code in `#[cfg(test)] mod tests`
- Cross-module tests live in `rust/crates/*/tests/`
- Name the test after the behaviour, not the function:
  `group_members_exclude_the_connective_prose`, not `test_parse_groups`

### Parser changes go through the corpus

`rust/crates/core/tests/corpus/` holds README fixtures; every one is parsed and snapshotted.
A parser change that alters any fixture's output shows as a diff to review.

```bash
cargo test --test corpus_tests                       # check
INSTA_UPDATE=always cargo test --test corpus_tests   # accept new output
cargo insta review                                   # step through diffs
```

**Read the diff before accepting it.** The snapshot is the record of what the
parser does; accepting a diff without reading it discards the only check there
is. Adding a real competition README to `tests/corpus/` is the single most
valuable contribution to the parser.

### Adding a directive pattern

`crates/core/src/directives.rs` classifies the README instructions that fall
outside the standard checklist. When you add a task that honours a README
instruction, move its pattern from `Manual` to `Automated` and say which task
handles it — an entry that claims automation the code does not do is worse than
no entry.

Be conservative. A pattern that fires on prose it does not understand produces a
confident, wrong classification that will be read and believed. Anchor each one
on wording that has actually appeared in a competition README, and add a test
against the corpus fixture it came from.

### Answer keys are the specification

CyberPatriot publishes an answer key for its Exhibition Rounds: every scored
item, what it is worth, and how it was meant to be solved. That document is the
closest thing this project has to a spec, and
`crates/linux/tests/answer_key.rs` encodes one of them - sixteen scored items
and four penalties, each a test named after its item and carrying its point
value.

**The workflow is: add the key, write the tests, watch them fail, fix the
code.** The first run of that file failed on items worth 20 points between them,
all of which reading the code had not found:

| Item | Points | What was wrong |
|---|--:|---|
| Added candace to firesidegirls | 8 | `extract_group_members` trimmed commas and periods but not quotes, so `"candace"` failed username validation and the empty member list was discarded |
| Perl removed | −5 | `latest version of X` captured one name; the README said *Thunderbird and Perl* |
| Updates checked daily | 6 | `APT::Periodic` was not written at all |
| Changed insecure password for pinky | 6 | there was no weak-password check |

Write the tests against the **decisions** - which accounts the tool counts as
unauthorised, which services it refuses to mask, which packages it purges - not
against `execute()`. Whether `gpasswd` does what it is told is not in doubt;
whether the tool asks it to is. That is why the task modules are `pub`.

Add the round's README to `crates/core/tests/corpus/` at the same time, so the
parser's output for it is snapshotted too.

### Table changes are tested too

`knowledge.rs` holds the registry settings, package ids and service-name
mappings, with tests over the tables themselves — duplicate keys, contradictory
mappings, malformed paths. A table is the one kind of code where a typo compiles
perfectly.

### Running tests
```bash
./scripts/check.sh                    # everything CI runs
cargo test                            # just the suite
cargo test group_members              # by name
```

## Adding New Tasks

**One row, in one file.** Add a `TaskSpec` to the platform's `platform.rs` —
`crates/windows/src/platform.rs` or `crates/linux/src/platform.rs` — and the
flag, the `--help` line, its entry in the GUI and web task lists and the
constructor all come from it.

1. Create the task file in `crates/<platform>/src/tasks/` and register the
   module in that directory's `mod.rs`
2. Implement the `Task` trait (`pinnacle_core::Task`)
3. Add one `TaskSpec` row to the platform's `platform.rs`, in the order a run
   should execute it
4. Write tests
5. Update `README.md`, `docs/ARCHITECTURE.md` and `docs/TASK_ANALYSIS.md`

There is nothing to change in `main.rs`, the GUI or the web UI: the task lists are
built from `Host::tasks()`, so there is no way to add a task that the CLI accepts
but the GUI and web UI do not offer. Tests in `main.rs` pin that
(`every_platform_task_is_accepted_by_the_validator`,
`the_task_table_is_well_formed_for_every_front_end`).

**Keep the flag consistent across platforms.** If Windows spells it
`--password-policy` / `-p`, Linux does too. A run log from a Linux round should
read next to a Windows one, and muscle memory should not become a hazard.
`shared_flags_keep_their_windows_spelling` in `crates/linux/src/platform.rs`
enforces it.

**If the task has no counterpart on the other platform, leave the row out
there.** Group Policy has no Linux analogue and has no row. A stub that reports
success is worse than an absence, because the run then claims to have done
something.

## Important Considerations

### CyberPatriot Specific
- **NEVER disable CCS Client** - this is the scoring engine
- Prioritize README instructions over defaults
- Always check for admin privileges before system changes
- Support dry-run mode for previewing changes

### Security
- Don't hardcode sensitive passwords
- Use secure password generation
- Back up files before deletion
- Log all changes made

### Windows-Specific

Prefer the **native Win32 path** over parsing command output, and keep the
shell-out path as the fallback. The command-line tools print localised tables: a
parser written against English output returns nothing on a non-English image, and
"nothing" reads as *"already compliant"* rather than as a failure.

| Instead of | Use | Via |
|---|---|---|
| `reg add` | `RegistryOps` | `NativeRegistry` (64-bit view explicitly) |
| `sc` / `net start` / `net stop` | `ServiceOps` | `NativeServices` (stops dependents, never prompts) |
| `net user` / `net localgroup` | `LocalAccounts` | `NativeAccounts` + `*-LocalUser` cmdlets |
| `net accounts` | `PolicyOps` | password and lockout policy |
| `auditpol.exe` | - | `NativeAuditPolicy` (category GUIDs) |
| `netsh advfirewall` | - | `NativeFirewall` (`INetFwPolicy2`) |
| `wmic product` | - | `NativeInstalledSoftware` (uninstall keys) |

Never use `net user` to set a password: it interactively confirms anything over
14 characters, and with no console to answer it the command aborts.

### Linux-Specific

Route every write through the `*_ops` modules for the same reason, though the
hazards are different ones:

| Instead of | Use | Why |
|---|---|---|
| editing `/etc/*` by hand | `file_ops::set` | duplicate definitions mean opposite things in `sshd_config` (first wins) and `sysctl.conf` (last wins); `file_ops` leaves exactly one, and writes atomically so an interruption cannot truncate `/etc/shadow` |
| `systemctl disable` | `systemd_ops::disable` | disable alone is not enough — socket activation and a `Wants=` from another unit both restart it. It stops, disables **and masks** |
| parsing `net`-style output | reading `/etc/passwd`, `/etc/group` | these are POSIX-fixed colon records with no locale near them, so unlike Windows the file is the better source. **Writes** still go through `useradd`/`usermod`/`gpasswd`, which take the lock and keep `/etc/shadow` in step |
| `apt-get` directly | `apt::install` / `apt::purge` | needs `DEBIAN_FRONTEND=noninteractive` or it opens a dialog and hangs until the timeout, and `--force-confold` or an upgrade silently reverts the hardening applied earlier in the same run |
| `remove` | `purge` | a removed package keeps its configuration and unit file, so a reinstall restores the attacker's settings |

Write SSH and sysctl settings to the **drop-in** files (`sshd_config.d/`,
`sysctl.d/`), never the main file. Ubuntu 22.04+ puts the `Include` first in
`sshd_config` and sshd obeys the first definition it sees, so editing the main
file is overridden by any drop-in already present — the run looks applied and
changes nothing.

The drop-in alone is not enough either, because the two files have opposite
precedence. sshd keeps the *first* value, so the drop-in is
`sshd_config.d/00-pinnacle.conf`, sorting ahead of other drop-ins. sysctl keeps
the *last*, and `/etc/sysctl.conf` is read after every `sysctl.d` file. Security
Hardening therefore also rewrites any *contrary* active line for a key it manages
in the main file and in other drop-ins (sshd lines inside `Match` blocks are left
alone and reported). It never adds new keys there. A checker that greps the main
file has to see the hardened value too.

Two orderings are load-bearing and both end a round if reversed:

- **Open firewall ports before enabling `ufw`.** Enabling a default-deny
  firewall with no allow rule drops the SSH session the run is happening over.
- **Protect the README's critical services before masking anything.** The
  prohibited list and the critical list overlap by design.

Never pass a password on a command line — it reaches the process table and the
run log's record of the command. `user_ops::set_password` feeds `chpasswd` on
stdin.

## Every Change Must Prove Itself

A write that returns success is not evidence that the machine changed. A value
written to the wrong key, a service reconfigured but still running, a policy
Windows silently normalised — all of them return success. Reporting those as
fixed is the failure mode the run log exists to prevent.

So the utilities above do not expose a bare write. Each mutating call goes
through `remediation::apply`, which:

1. reads the current state, and returns early if it is already right —
   "already compliant" and "fixed" are different facts,
2. performs the write,
3. **reads the state again**, and records that second read as the proof.

The result is one `FixRecord` per change, carrying `task`, `target`, `intent`,
`before`, `action`, `outcome` and `evidence`. `run_log::append_ledger` renders
them grouped by task. Outcomes (`FixOutcome`) are `Fixed`, `AlreadyCompliant`,
`Failed`, `Unverified` and `Skipped`; `Unverified` means the write reported
success and the machine disagrees, or could not be read back.

**When you add a remediation, route it through `remediation` rather than calling
the API directly.** If the result genuinely cannot be read back — setting a
password, which Windows will not hand back — use `remediation::apply_unprovable`
and say why, rather than claiming a proof that was never taken. Audit-only tasks
use `remediation::record_finding` so their conclusions land in the same ledger;
`remediation::record_skipped` records a deliberate skip.

Two rules for the read-state callback:

- Return `None` **only** when the state could not be read. "Absent" is a
  readable state and must be spelled as one, or a failed read will be recorded
  as a successful removal.
- Read through the same code path the task's own verify step uses. Two parsers
  that disagree make a change look unapplied when it was not.

## Common Patterns

### Reading README data
```rust
pub struct MyTask {
    readme_data: Option<ReadmeData>,
}

pub fn set_readme_data(&mut self, data: ReadmeData) {
    self.readme_data = Some(data);
}
```

Then build the task with `with_readme!(MyTask)` in its `TaskSpec` row, not
`plain!(MyTask)`. `with_readme!` is what calls `set_readme_data`; a task built
with `plain!` silently behaves as if no README was given, which is exactly how
security hardening once came to deny Remote Desktop on an image that required
it. Set `needs_readme: true` if the task does nothing useful without one, so the
front ends disable it when no README is loaded.

Ask the README questions through `readme_services`, never by matching strings:
`is_remote_desktop_required`, `is_critical`, `resolve`. Two tasks that parse the
same README differently is a bug class this codebase has already had twice.

### Progress reporting

Tasks don't own progress display. The engine emits a `RunEvent::TaskPhase` for
each read / execute / verify phase, and each front end shows it: the CLI as a
spinner per task under one `indicatif::MultiProgress`, the GUI and web UI in
their live monitor. A terminal bar opened inside a task draws over the CLI's
spinners and is invisible in the GUI and web UI. Report progress as output
lines (`ui::markup_line`) instead, which reach every front end and the run log.
Windows Security Hardening still opens its own `ProgressBar`; don't copy it.

### Error handling
```rust
match registry_ops::set_dword(key, name, value).await {
    Ok(()) => fixes.push(format!("Set {description}")),
    Err(e) => {
        // Record it. A failure counted for the on-screen tally but never
        // pushed into `issues` never reaches the summary or the run log.
        issues.push(format!("Failed to set {description} ({key}\\{name}): {e}"));
    }
}
```


## Files to Update When Adding Features

1. `crates/<platform>/src/platform.rs` — the `TaskSpec` row
2. `crates/<platform>/src/tasks/mod.rs` — the module declaration
3. `README.md` — the flag table and the task table
4. `docs/ARCHITECTURE.md` — the detailed entry
5. `docs/TASK_ANALYSIS.md` — the implemented-tasks list
6. Tests

## Do NOT

- Put anything that names an operating system in `pinnacle-core`
- Write `#[cfg(windows)]` / `#[cfg(unix)]` arms of the same function where a
  platform crate would do — they drift silently, which is the whole reason the
  workspace exists
- Add a `TaskSpec` row for a task that is not implemented, or that would report
  success without doing anything
- Compute a task's success from the *pre*-remediation state - "found nothing to
  fix" and "fixed everything" are both successes; "failed to fix" is not
- Return a bare boolean from an operation that can fail for different reasons
- Restore or re-port the removed C# implementation; it is history, not a target
- Accept a corpus snapshot diff without reading it
- Disable Windows Update or Windows Defender (unless explicitly required)
- Make changes without dry-run support
- Skip tests for new behaviour
- Ignore README data when available

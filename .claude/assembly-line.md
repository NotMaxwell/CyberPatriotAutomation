# AssemblyLine project config — PinnacleCyPat

Every AssemblyLine agent reads this first. The workflow is described in
`CLAUDE.md` § AssemblyLine. The kit lives at
`github.com/NotMaxwell/AsseblyLine` (re-run its `install.sh` to update the
agents and hooks).

## Project
- Main checkout: `/home/pinnacle/Dev/Work/CyberPatriotAutomation`
- Default branch: `main`
- Project rules: `CLAUDE.md`, then `docs/CLAUDE.md` (coding rules, "Do NOT"
  list). Read the matching `docs/ARCHITECTURE.md` section before changing a
  task.
- Current programme: STIG alignment. See `docs/STIG_ROADMAP.md` and the
  STIG source zips in `ReferenceMaterial/stig/` (gitignored; Windows 11
  V2R11, Ubuntu 22.04 V2R10).

## Handoff
- Handoff dir: `/home/pinnacle/Dev/Work/CyberPatriotAutomation/.assemblyline`
- Queue files: `docs/stig/QUEUE.md` (STIG programme) and `docs/gui/QUEUE.md`
  (the desktop GUI, Windows build health, and other non-STIG work). The
  manager names which one a chunk is in.

## Windows host
The project is also worked on from a Windows 11 machine (MSVC toolchain, Git
Bash, no WSL, shell not elevated). When `git rev-parse --show-toplevel` is
under `C:/`, these replace the Linux values above:
- Main checkout: `C:/Users/Willi/Dev/School/CyberPatriot/CyberPatriotAutomation`
- Handoff dir: `C:/Users/Willi/Dev/School/CyberPatriot/CyberPatriotAutomation/.assemblyline`
- `pinnacle-linux` does not compile on a Windows host, so `--workspace` alone
  fails. GUI crates embed a `requireAdministrator` manifest in every binary,
  test harness included, so their tests need `__COMPAT_LAYER=RunAsInvoker`
  (which also keeps them unelevated). Until a build-health chunk fixes both:
  - Fast gate: from `rust/`, `cargo clippy --workspace --exclude pinnacle-linux --all-targets -- -D warnings && __COMPAT_LAYER=RunAsInvoker cargo test --workspace --exclude pinnacle-linux`.
  - Full gate: `cargo fmt --check` plus the fast gate. `scripts/check.sh`
    does not pass here.
  - A chunk that touches `crates/linux` cannot be gated on this host. The
    reviewer reports that as a gap for the user to gate on Linux; it is not
    an APPROVE.
- Never run a non-dry-run task here. To look at the desktop app, use
  `rust/crates/desktop/shoot.ps1` (unelevated, hook-driven), and delete the
  run log a dry-run hook leaves on the Desktop.

## Gate
Every checkout uses its **own** target dir (the default `rust/target`). Never set
`CARGO_TARGET_DIR` to a shared path: cargo reuses test binaries across
worktrees with another tree's `CARGO_MANIFEST_DIR` compiled in, which gave a
false red after a worktree was deleted, and can give a false green while it
exists (found in UG01 review r2). Run gates with `env -u CARGO_TARGET_DIR`.
- Fast (coder): from `rust/`, run `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
  If you touched `crates/windows` or any `#[cfg(windows)]` code, also run
  `cargo clippy -p pinnacle-core -p pinnacle-windows -p pinnacle-cypat --all-targets --target x86_64-pc-windows-gnu -- -D warnings`.
  If you touched `scripts/*.py`, also run that script's self-test.
- Full (reviewer, git agent): `./scripts/check.sh` from the repo root, plus
  any Python self-test the chunk touched.
- Parser snapshots: never accept new insta snapshots without reading the
  diff.

## Release bookkeeping (git agent only; coders never touch these)
- Version: `rust/Cargo.toml` `version`. Bump minor for a merged chunk that
  adds hardening behaviour, patch for a fix. Don't bump for tooling-, docs-
  or CSV-only chunks.
- Changelog: `rust/CHANGELOG.md`. Add one entry per merged chunk under the
  new version; tooling-only chunks go under "Unreleased".
- Test counts: `README.md` (two places, "N tests") and `docs/ARCHITECTURE.md`
  ("# N tests"). Set them to the count `cargo test --workspace` reports after
  the merge.

## Docs that must change with code (coder)
- A task's behaviour changed: `README.md` (flag and task tables),
  `docs/ARCHITECTURE.md`, `docs/TASK_ANALYSIS.md`.
- A STIG rule implemented: set its row in `docs/stig/<os>.csv` to `Covered`
  with `covered_by` naming the table entry or task. Until S2 adds a `stig`
  field, put a `// STIG: <STIG-ID>` comment on the table entry.
- An Exhibition Round answer key scores the same item: add a decision test to
  `crates/<os>/tests/answer_key*.rs`.

## Commits
- Message: `<chunk>: <summary>`
- Trailer lines: use the attribution lines from your own system reminder if
  you have one (so the model credited is the one that wrote the commit);
  otherwise use:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01YAQudTQcpGv6BtqqS7g1vs
  ```
- Merge strategy: `git merge --no-ff`
- Push policy: local only (the user pushes; the guard blocks `git push`).

## Limits
- Review round cap: 3
- Max coders in flight: 2 (one per lane)

## Lanes
- `tooling`: `scripts/`, `docs/stig/README.md`
- `win`: `rust/crates/windows/**`, `docs/stig/win11.csv`
- `linux`: `rust/crates/linux/**`, `docs/stig/ubuntu2204.csv`
- `core`: `rust/crates/core/**`, `rust/crates/cli/**`, `rust/crates/gui/**`,
  workspace `Cargo.toml`/`Cargo.lock`, `scripts/check.sh`, `scripts/publish.sh`
  (conflicts with every lane; run it alone)
- `desktop`: `rust/crates/desktop/**`, `rust/crates/frontend/**` (the GPUI
  app and its session layer; once they are on `main`)

## Safety rules the reviewer treats as blockers
- Every bullet in `CLAUDE.md` § "Rules that are easy to break". In
  particular: `--dry-run` never writes; never disable CCS Client; no
  account deletion on an empty authorised set; README questions go through
  `readme_services`; SSH and sysctl settings go in drop-ins; `apt purge`;
  no passwords on command lines.
- Writes go through `remediation::apply` (or `apply_unprovable`), and the
  `readState` callback returns `None` only for "could not read".
- **A STIG is not an answer key.** Never implement rules triaged `SkipDoD`
  (DoD banner text, DoD time source, PKI/CAC, DoD certificates) or
  `SkipRisky` (FIPS mode, BitLocker, AppLocker/WDAC deny-all, blocking
  removable media, Credential Guard/VBS, disabling wireless, anything that
  can lock out the scoring engine or the README's required services).
- A service-dependent control (RDP, SMB, SSH, FTP, web, NFS…) is
  `ReadmeGated`: it applies only when the README doesn't require the service,
  and that is decided through `readme_services`.
- Mint 21 is not Ubuntu: the desktop is Cinnamon with LightDM, not GNOME
  with GDM. Desktop paths need a Mint branch, or the rule is not
  implemented there.
- New source files carry the two-line Apache header.

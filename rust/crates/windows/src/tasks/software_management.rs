//! Removes prohibited software, installs required software as specified in the
//! README, and runs Windows Defender malware scans. Portable copies of
//! prohibited software on a Desktop are removed too.

use crate::chocolatey;
use crate::knowledge::{
    ALWAYS_PROHIBITED, DESKTOP_PORTABLE_SOFTWARE, DesktopPortable, PACKAGE_IDS,
};
use async_trait::async_trait;
use pinnacle_core::Task;
use pinnacle_core::command;
use pinnacle_core::impl_task_meta;
use pinnacle_core::models::{ReadmeData, SoftwareRequirement, SystemInfo, TaskResult};
use pinnacle_core::remediation;
use pinnacle_core::run_log;
use pinnacle_core::software_matching;
use pinnacle_core::ui;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Duration;

/// An uninstaller can legitimately run for several minutes.
const UNINSTALL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Exit codes that mean the program was removed. 3010 and 1641 both mean
/// "succeeded, reboot pending".
const UNINSTALL_SUCCESS_CODES: [i32; 4] = [0, 1605, 1641, 3010];

/// A full or quick Defender scan runs for many minutes.
const SCAN_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// The Chocolatey package id to install for a requirement.
pub fn package_id_for(requirement: &SoftwareRequirement) -> String {
    if let Some((_, id)) = PACKAGE_IDS
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(&requirement.name))
    {
        return (*id).to_string();
    }

    // Chocolatey ids are lower-case and unspaced; this is a best effort for
    // anything the table does not name explicitly.
    requirement
        .name
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .collect()
}

/// Top-level `Program Files` folders that are never prohibited software, whatever
/// a prohibited term happens to match. Matched case-insensitively; an entry ending
/// in `*` is a prefix.
const PROTECTED_FOLDERS: &[&str] = &[
    "windows*",
    "common files",
    "microsoft*",
    "cyberpatriot*",
    "pinnacle*",
    "internet explorer",
    "reference assemblies",
    "msbuild",
    "dotnet",
    "uninstall information",
    "modifiablewindowsapps",
];

const DESKTOP_COPY_EXTENSIONS: &[&str] = &["exe", "zip", "lnk"];

/// Substrings of the lower-cased name. Forensics questions and the CyberPatriot
/// scoring / Set Unique Identifier shortcuts live on the Desktop, and
/// `pinnacle` covers this tool and its run log.
const PROTECTED_DESKTOP_NAMES: &[&str] = &[
    "forensic",
    "cyberpatriot",
    "unique identifier",
    "scoring report",
    "ccsclient",
    "pinnacle",
];

const LEFTOVER_INTENT: &str = "prohibited software has no leftover folder or shortcut";
const DESKTOP_INTENT: &str = "prohibited software has no portable copy on a Desktop";
const MAX_GUARD_DEPTH: usize = 8;

fn is_protected_folder(name: &str) -> bool {
    let lower = name.to_lowercase();
    PROTECTED_FOLDERS.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => lower.starts_with(prefix),
        None => lower == *p,
    })
}

/// The prohibited terms that matched nothing in the uninstall registry, which
/// are the ones a folder or shortcut hunt is for. A term that did match is
/// handled by its uninstaller.
pub fn terms_without_entries(prohibited: &[String], installed_names: &[String]) -> Vec<String> {
    prohibited
        .iter()
        .filter(|term| {
            !installed_names
                .iter()
                .any(|name| software_matching::matches(name, term))
        })
        .cloned()
        .collect()
}

/// Of `names`, those that name prohibited software and not README-required
/// software. The shared decision behind folders and shortcuts.
fn name_candidates(
    prohibited: &[String],
    names: &[String],
    required: &[String],
    protect_system_folders: bool,
) -> Vec<String> {
    names
        .iter()
        .filter(|name| {
            !(protect_system_folders && is_protected_folder(name))
                && prohibited
                    .iter()
                    .any(|term| software_matching::matches(name, term))
                && !required
                    .iter()
                    .any(|req| software_matching::matches(name, req))
        })
        .cloned()
        .collect()
}

/// Top-level Program Files folder names to delete.
///
/// A program copied in by hand, or whose uninstaller was run but left its
/// folder, has no uninstall entry for the registry pass to find - yet a scorer
/// that looks for the folder still sees it. System folders and anything the
/// README requires are never candidates, however well their name matches.
pub fn folder_candidates(
    prohibited: &[String],
    dir_names: &[String],
    required: &[String],
) -> Vec<String> {
    name_candidates(prohibited, dir_names, required, true)
}

/// Shortcut names (without `.lnk`) that point at prohibited software.
pub fn shortcut_candidates(
    prohibited: &[String],
    shortcut_names: &[String],
    required: &[String],
) -> Vec<String> {
    name_candidates(prohibited, shortcut_names, required, false)
}

/// "present" / "absent", or `None` when the path could not be read at all.
/// `Path::exists` would call a permission error "absent" and the write would be
/// recorded as Fixed.
fn path_state(path: &Path) -> Option<String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Some("present".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("absent".to_string()),
        Err(_) => None,
    }
}

/// The `DESKTOP_PORTABLE_SOFTWARE` rows whose term is prohibited and not
/// required by the README.
pub fn desktop_forms_in_force(
    prohibited: &[String],
    required: &[String],
) -> Vec<&'static DesktopPortable> {
    DESKTOP_PORTABLE_SOFTWARE
        .iter()
        .filter(|form| {
            prohibited.iter().any(|p| {
                p.eq_ignore_ascii_case(form.term) || software_matching::matches(p, form.term)
            }) && !required.iter().any(|r| {
                software_matching::matches(r, form.term) || software_matching::matches(form.term, r)
            })
        })
        .collect()
}

/// Names that must never be deleted from a Desktop, however well they match.
pub fn is_protected_desktop_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    PROTECTED_DESKTOP_NAMES.iter().any(|p| lower.contains(p))
}

fn names_form(name: &str, form: &DesktopPortable) -> bool {
    let lower = name.to_lowercase();
    software_matching::matches(name, form.term) || form.aliases.iter().any(|a| lower.starts_with(a))
}

/// Whether a top-level Desktop entry is a copy of the software `form` describes.
pub fn is_desktop_copy(
    name: &str,
    is_dir: bool,
    form: &DesktopPortable,
    required: &[String],
) -> bool {
    if is_protected_desktop_name(name)
        || required.iter().any(|r| software_matching::matches(name, r))
    {
        return false;
    }
    if is_dir {
        return names_form(name, form);
    }
    let path = Path::new(name);
    let extension_ok = path.extension().is_some_and(|e| {
        DESKTOP_COPY_EXTENSIONS
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    });
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    extension_ok && names_form(&stem, form)
}

/// True when a protected name is inside `dir`, or when we cannot show there is
/// none (too deep, or unreadable).
fn subtree_has_protected_name(dir: &Path, depth: usize) -> bool {
    if depth > MAX_GUARD_DEPTH {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return true;
    };
    for entry in entries.flatten() {
        if is_protected_desktop_name(&entry.file_name().to_string_lossy()) {
            return true;
        }
        // `file_type` does not follow links, so a junction is judged by name only.
        if entry.file_type().is_ok_and(|t| t.is_dir())
            && subtree_has_protected_name(&entry.path(), depth + 1)
        {
            return true;
        }
    }
    false
}

/// Every `<profile>/Desktop` under `users_root` (Public and Default included),
/// without the duplicates that the `All Users` junctions would add. Profile
/// entries that are links or junctions are skipped as aliases.
pub fn desktops_under(users_root: &Path) -> Vec<PathBuf> {
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut out: Vec<PathBuf> = Vec::new();
    let Ok(entries) = std::fs::read_dir(users_root) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        // `All Users` and `Default User` are junctions to other profiles (or to
        // ProgramData, whose `Desktop` junction denies listing), and
        // `FileType::is_dir` is false for links and junctions.
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let desktop = entry.path().join("Desktop");
        match std::fs::metadata(&desktop) {
            Ok(m) if m.is_dir() => {}
            // A Desktop we cannot stat is kept so the scan reports it
            // unreadable, not silently dropped.
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {}
            _ => continue,
        }
        let key = std::fs::canonicalize(&desktop).unwrap_or_else(|_| desktop.clone());
        if !seen.contains(&key) {
            seen.push(key);
            out.push(desktop);
        }
    }
    out.sort();
    out
}

/// The drive or share a path prefix names, lower-cased, with the same key for
/// the verbatim (`\\?\`) and plain spellings. `canonicalize` returns
/// `\\?\C:\...` while a path that cannot be canonicalised stays `C:\...`, and
/// comparing those as text missed the running tool. `None` for other prefixes.
fn prefix_key(prefix: Prefix<'_>) -> Option<String> {
    match prefix {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
            Some(format!("{}:", char::from(d).to_ascii_lowercase()))
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => Some(
            format!(
                r"\\{}\{}",
                server.to_string_lossy(),
                share.to_string_lossy()
            )
            .to_lowercase(),
        ),
        _ => None,
    }
}

/// Whether `path` is `dir` or lies inside it, comparing components without
/// regard to case. Windows paths are case-insensitive, and `Path::starts_with`
/// is not: `current_exe()` in other casing slipped past the running-tool guard.
/// A `\\?\` prefix is ignored the same way (see `prefix_key`).
fn lies_within(path: &Path, dir: &Path) -> bool {
    let lower = |p: &Path| -> Vec<String> {
        p.components()
            .map(|c| match c {
                Component::Prefix(p) => prefix_key(p.kind())
                    .unwrap_or_else(|| c.as_os_str().to_string_lossy().to_lowercase()),
                _ => c.as_os_str().to_string_lossy().to_lowercase(),
            })
            .collect()
    };
    let (path, dir) = (lower(path), lower(dir));
    path.len() >= dir.len() && path[..dir.len()] == dir[..]
}

/// Whether the running tool is `candidate` or inside it, as given or after
/// canonicalising (8.3 names, junctions). Any pair matching holds it back.
fn holds_running_tool(candidate: &Path, exe: &Path) -> bool {
    let forms = |p: &Path| [Some(p.to_path_buf()), std::fs::canonicalize(p).ok()];
    let candidates = forms(candidate);
    forms(exe)
        .iter()
        .flatten()
        .any(|e| candidates.iter().flatten().any(|c| lies_within(e, c)))
}

#[derive(Debug, Default, PartialEq)]
pub struct DesktopScan {
    pub remove: Vec<PathBuf>,
    pub held_back: Vec<(PathBuf, String)>,
    /// Desktops (or the users root) that could not be listed, so are not known to be clean.
    pub unreadable: Vec<PathBuf>,
}

/// Read-only: which top-level entries of `desktop` a real run would delete, and
/// which it would leave and why.
pub fn scan_desktop(
    desktop: &Path,
    forms: &[&DesktopPortable],
    required: &[String],
    running_exe: Option<&Path>,
) -> DesktopScan {
    let mut scan = DesktopScan::default();
    let Ok(entries) = std::fs::read_dir(desktop) else {
        run_log::diagnostic("software", &format!("could not list {}", desktop.display()));
        scan.unreadable.push(desktop.to_path_buf());
        return scan;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry
            .file_type()
            .is_ok_and(|t| t.is_dir() || (t.is_symlink() && path.is_dir()));
        if !forms
            .iter()
            .any(|f| is_desktop_copy(&name, is_dir, f, required))
        {
            continue;
        }
        if running_exe.is_some_and(|exe| holds_running_tool(&path, exe)) {
            scan.held_back
                .push((path, "the running tool is inside it".to_string()));
        } else if is_dir && subtree_has_protected_name(&path, 0) {
            scan.held_back.push((
                path,
                "it holds a forensics question or CyberPatriot file, or could not be fully read"
                    .to_string(),
            ));
        } else {
            scan.remove.push(path);
        }
    }
    scan.remove.sort();
    scan.held_back.sort();
    scan.unreadable.sort();
    scan
}

fn scan_desktops(
    users_root: &Path,
    forms: &[&DesktopPortable],
    required: &[String],
) -> DesktopScan {
    let mut all = DesktopScan::default();
    if forms.is_empty() {
        return all;
    }
    if std::fs::read_dir(users_root).is_err() {
        run_log::diagnostic(
            "software",
            &format!("could not list {}", users_root.display()),
        );
        all.unreadable.push(users_root.to_path_buf());
        return all;
    }
    let exe = std::env::current_exe().ok();
    for desktop in desktops_under(users_root) {
        let scan = scan_desktop(&desktop, forms, required, exe.as_deref());
        all.remove.extend(scan.remove);
        all.held_back.extend(scan.held_back);
        all.unreadable.extend(scan.unreadable);
    }
    all
}

/// Held-back items do not count: they were left on purpose and recorded Skipped.
pub fn desktop_scan_is_clean(scan: &DesktopScan) -> bool {
    scan.remove.is_empty() && scan.unreadable.is_empty()
}

fn desktop_target(path: &Path) -> String {
    format!("Desktop copy {}", path.display())
}

/// Delete a folder or file and prove it is gone.
async fn remove_path_proved(
    path: std::path::PathBuf,
    what: &str,
    intent: &str,
) -> Result<(), String> {
    let target = format!("{what} {}", path.display());
    let reader = path.clone();
    remediation::apply(
        &target,
        intent,
        || {
            let reader = reader.clone();
            async move { path_state(&reader) }
        },
        |state| state == "absent",
        &format!("delete {}", path.display()),
        || async move {
            if path.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            }
            .map_err(|e| e.to_string())
        },
    )
    .await
}

/// Immediate subdirectories of `root`, as (name, path).
fn subdirectories(root: &std::path::Path) -> Vec<(String, std::path::PathBuf)> {
    std::fs::read_dir(root)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .collect()
        })
        .unwrap_or_default()
}

/// Every `.lnk` under `dir`, descending into subfolders when `recurse`.
fn collect_shortcuts(dir: &std::path::Path, recurse: bool, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if recurse {
                collect_shortcuts(&path, true, out);
            }
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        {
            out.push(path);
        }
    }
}

/// The folders where programs are installed by hand.
fn program_roots() -> Vec<std::path::PathBuf> {
    [
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]
    .iter()
    .map(|(var, default)| {
        std::path::PathBuf::from(std::env::var(var).unwrap_or_else(|_| (*default).to_string()))
    })
    .collect()
}

/// Where a shortcut to installed software would sit; the flag is "recurse".
fn shortcut_locations() -> Vec<(std::path::PathBuf, bool)> {
    let mut places = vec![(std::path::PathBuf::from(r"C:\Users\Public\Desktop"), false)];
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    places.push((
        std::path::PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs"),
        true,
    ));
    for (_, user) in subdirectories(std::path::Path::new(r"C:\Users")) {
        places.push((user.join("Desktop"), false));
        places.push((
            user.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"),
            true,
        ));
    }
    places
}

/// Delete leftover folders and shortcuts for prohibited terms that have no
/// uninstall entry. Returns the failures; successes are in the remediation ledger.
async fn remove_leftovers(
    terms: &[String],
    required: &[String],
    details: &mut Vec<String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    if terms.is_empty() {
        return failures;
    }
    let mut removed: Vec<String> = Vec::new();

    for root in program_roots() {
        let dirs = subdirectories(&root);
        let names: Vec<String> = dirs.iter().map(|(n, _)| n.clone()).collect();
        let hits = folder_candidates(terms, &names, required);
        for (name, path) in dirs.into_iter().filter(|(n, _)| hits.contains(n)) {
            match remove_path_proved(path, "folder", LEFTOVER_INTENT).await {
                Ok(()) => removed.push(name),
                Err(e) => failures.push(format!("folder {name}: {e}")),
            }
        }
    }

    for (dir, recurse) in shortcut_locations() {
        let mut links = Vec::new();
        collect_shortcuts(&dir, recurse, &mut links);
        for link in links {
            let stem = link
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if shortcut_candidates(terms, std::slice::from_ref(&stem), required).is_empty() {
                continue;
            }
            match remove_path_proved(link, "shortcut", LEFTOVER_INTENT).await {
                Ok(()) => removed.push(format!("{stem}.lnk")),
                Err(e) => failures.push(format!("shortcut {stem}: {e}")),
            }
        }
    }

    if !removed.is_empty() {
        details.push(format!(
            "Removed leftover folders and shortcuts: {}",
            removed.join(", ")
        ));
    }
    failures
}

/// Removes Desktop copies and records the ones it holds back. Returns failures.
async fn remove_desktop_copies(
    users_root: &Path,
    forms: &[&DesktopPortable],
    required: &[String],
    details: &mut Vec<String>,
) -> Vec<String> {
    apply_desktop_scan(scan_desktops(users_root, forms, required), details).await
}

async fn apply_desktop_scan(scan: DesktopScan, details: &mut Vec<String>) -> Vec<String> {
    let mut failures = Vec::new();
    let mut removed: Vec<String> = Vec::new();

    for (path, why) in &scan.held_back {
        remediation::record_skipped(&desktop_target(path), DESKTOP_INTENT, why);
        ui::markup_line(&format!(
            "[yellow]Left {} on the Desktop: {}[/]",
            ui::escape(&path.display().to_string()),
            ui::escape(why)
        ));
        details.push(format!("Left on the Desktop: {} ({why})", path.display()));
    }
    for desktop in &scan.unreadable {
        let why = "the Desktop could not be listed, so a copy there may remain";
        remediation::record_skipped(
            &format!("Desktop {}", desktop.display()),
            DESKTOP_INTENT,
            why,
        );
        details.push(format!("Could not list {} ({why})", desktop.display()));
        failures.push(format!(
            "copies from {} (the Desktop could not be listed)",
            desktop.display()
        ));
    }
    for path in scan.remove {
        match remove_path_proved(path.clone(), "Desktop copy", DESKTOP_INTENT).await {
            Ok(()) => {
                ui::markup_line(&format!(
                    "[green]✓ Removed Desktop copy: {}[/]",
                    ui::escape(&path.display().to_string())
                ));
                removed.push(path.display().to_string());
            }
            Err(e) => failures.push(format!("Desktop copy {}: {e}", path.display())),
        }
    }
    if !removed.is_empty() {
        details.push(format!("Removed Desktop copies: {}", removed.join(", ")));
    }
    failures
}

pub struct SoftwareManagementTask {
    name: String,
    description: String,
    dry_run: bool,
    pub prohibited_software: Vec<String>,
    pub required_software: Vec<SoftwareRequirement>,
    pub run_malware_scan: bool,
    pub use_quick_scan: bool,
    /// Bring already-installed software up to date through Chocolatey.
    pub update_installed_software: bool,
    /// Where profiles live. A field so tests can point at a temp dir instead of
    /// the real Desktops.
    users_root: PathBuf,
}

impl SoftwareManagementTask {
    pub fn new() -> Self {
        let mut task = Self {
            name: "Software Management".to_string(),
            description:
                "Removes prohibited software and installs required software as specified in the README."
                    .to_string(),
            dry_run: false,
            prohibited_software: Vec::new(),
            required_software: Vec::new(),
            run_malware_scan: true,
            use_quick_scan: true,
            update_installed_software: true,
            users_root: PathBuf::from(r"C:\Users"),
        };
        // With no README the default prohibitions are the whole list, so they
        // are seeded here rather than waiting for a set_readme_data that may
        // never come.
        task.apply_default_prohibitions();
        task
    }

    fn required_names(&self) -> Vec<String> {
        self.required_software
            .iter()
            .map(|r| r.name.clone())
            .collect()
    }

    pub fn set_readme_data(&mut self, readme: &ReadmeData) {
        self.required_software = readme.required_software.clone();
        self.prohibited_software = readme.prohibited_software.clone();
        self.apply_default_prohibitions();
    }

    /// Add [`ALWAYS_PROHIBITED`] unless the README requires that software.
    ///
    /// Called from `new` as well as from `set_readme_data`. It used to live only
    /// in the latter, which the caller invokes only when a README parsed - so a
    /// run without one left the prohibited list **empty** and removed nothing at
    /// all. Python, CCleaner and Jellyfin are prohibited by default precisely
    /// because no README names them, so the defaults have to survive the README
    /// being absent.
    fn apply_default_prohibitions(&mut self) {
        for candidate in ALWAYS_PROHIBITED {
            // A README that requires something wins over the default list: an
            // image that legitimately needs Python must not have it removed.
            let required = self
                .required_software
                .iter()
                .any(|r| software_matching::matches(&r.name, candidate));
            let already_listed = self
                .prohibited_software
                .iter()
                .any(|p| p.eq_ignore_ascii_case(candidate));
            if !required && !already_listed {
                self.prohibited_software.push(candidate.to_string());
            }
        }
    }

    /// The installed-software inventory, with uninstall commands where Windows
    /// records them.
    ///
    /// Returns `None` when it could not be read - which is different from an
    /// empty machine, and every caller has to keep treating it that way.
    ///
    /// There is no `wmic product` fallback any more. It was wrong on every axis
    /// that matters here: deprecated and absent on current Windows 11 images;
    /// blind to everything not installed by MSI, which is most of what a
    /// competition asks you to remove; minutes slow, because enumerating
    /// `Win32_Product` makes the installer service *reconfigure every installed
    /// product*; and it yields no uninstall string, so a program it did find
    /// could not then be removed. Worse than useless: a partial MSI-only list
    /// looks like a successful read, so verification would pass judgement on an
    /// inventory missing most of the machine.
    async fn read_installed() -> Option<Vec<software_matching::InstalledSoftware>> {
        #[cfg(windows)]
        {
            let programs = crate::native::installed_software::enumerate().or_else(|| {
                run_log::diagnostic("software", "the uninstall registry could not be read");
                None
            })?;
            Some(
                programs
                    .into_iter()
                    .map(|p| software_matching::InstalledSoftware {
                        name: p.name,
                        version: p.version,
                        uninstall_string: p.uninstall_string,
                        uninstall_is_quiet: p.uninstall_is_quiet,
                    })
                    .collect(),
            )
        }

        // The uninstall keys are a Windows concept; off Windows there is no
        // inventory to read, and saying so is better than reporting an empty
        // machine.
        #[cfg(not(windows))]
        {
            run_log::diagnostic(
                "software",
                "not running on Windows; there is no installed-software inventory to read",
            );
            None
        }
    }

    /// Uninstall one program. Returns `None` on success, or the reason.
    ///
    /// `wmic product call uninstall` is gone: it reads Win32_Product, which
    /// knows only MSI installs, and exits 0 when its where-clause matches
    /// nothing - so it reported success for every non-MSI program while removing
    /// none of them. The registered uninstall command, made unattended, is what
    /// actually removes CCleaner, Notepad++ and Jellyfin.
    async fn uninstall(
        software: &software_matching::InstalledSoftware,
        choco_packages: Option<&[String]>,
    ) -> Option<String> {
        // 1. Chocolatey, if it owns the package. It uninstalls silently and
        //    reports a real reason when it cannot.
        if let Some(packages) = choco_packages
            && let Some(id) = software_matching::resolve_package_id(&software.name, PACKAGE_IDS)
            && packages.iter().any(|p| p.eq_ignore_ascii_case(&id))
        {
            run_log::diagnostic(
                "software",
                &format!("{}: uninstalling through Chocolatey as {id}", software.name),
            );
            match chocolatey::uninstall(&id).await {
                None => return None,
                Some(reason) => run_log::diagnostic(
                    "software",
                    &format!(
                        "{}: choco uninstall {id} failed ({reason}); \
                                 falling back to the registered uninstall command",
                        software.name
                    ),
                ),
            }
        }

        // 2. The registered uninstall command, made unattended. This is what
        //    removes NSIS and Inno software - CCleaner, Notepad++, Jellyfin
        //    Media Player - none of which `wmic product` could touch.
        let Some(command) = software_matching::build_uninstall_command(
            software.uninstall_string.as_deref(),
            software.uninstall_is_quiet,
        ) else {
            run_log::diagnostic(
                "software",
                &format!("{}: no usable uninstall command registered", software.name),
            );
            return Some("no uninstall command is registered for this program".to_string());
        };

        run_log::diagnostic(
            "software",
            &format!(
                "{}: running {} {}",
                software.name, command.program, command.arguments
            ),
        );

        let (exit_code, output, error) = command::execute_for_exit_code(
            &command.program,
            Some(&command.arguments),
            UNINSTALL_TIMEOUT,
        )
        .await;

        match exit_code {
            // 3010 and 1641 mean "done, reboot pending" - the software is gone.
            Some(code) if UNINSTALL_SUCCESS_CODES.contains(&code) => None,
            Some(code) => Some(
                error
                    .filter(|e| !e.trim().is_empty())
                    .or_else(|| {
                        output
                            .lines()
                            .map(str::trim)
                            .rfind(|l| !l.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| format!("the uninstaller exited with code {code}")),
            ),
            None => Some("the uninstaller did not finish within the time limit".to_string()),
        }
    }

    /// Runs a Windows Defender malware scan and returns (success, threats_found, message).
    async fn run_windows_defender_scan(&self) -> (bool, i32, String) {
        let scan_type = if self.use_quick_scan {
            "QuickScan"
        } else {
            "FullScan"
        };
        ui::markup_line(&format!("[blue]Running Windows Defender {scan_type}...[/]"));

        let (update_success, _o, update_error) = command::powershell("Update-MpSignature").await;
        if update_success {
            ui::markup_line("[green]✓ Windows Defender signatures updated[/]");
        } else {
            ui::markup_line(&format!(
                "[yellow]⚠ Could not update signatures: {}[/]",
                ui::escape(&update_error.unwrap_or_default())
            ));
        }

        // A Defender scan runs for many minutes; under the default two-minute
        // ceiling it was killed part-way and reported as a failure.
        let (scan_success, _scan_output, scan_error) = command::powershell_with_timeout(
            &format!("Start-MpScan -ScanType {scan_type}"),
            SCAN_TIMEOUT,
        )
        .await;

        if !scan_success {
            ui::markup_line(&format!(
                "[red]✗ Windows Defender scan failed: {}[/]",
                ui::escape(&scan_error.clone().unwrap_or_default())
            ));
            return (
                false,
                0,
                format!(
                    "Windows Defender scan failed: {}",
                    scan_error.unwrap_or_default()
                ),
            );
        }

        ui::markup_line(&format!(
            "[green]✓ Windows Defender {scan_type} completed[/]"
        ));

        let (threat_success, threat_output, _e) = command::powershell_query(
            "Get-MpThreatDetection | Select-Object -Property ThreatID, ActionSuccess | ConvertTo-Json",
        )
        .await;

        let mut threats_found = 0;
        if threat_success && !threat_output.trim().is_empty() {
            threats_found = threat_output.split("ThreatID").count() as i32 - 1;
            if threats_found > 0 {
                ui::markup_line(&format!(
                    "[red]⚠ Windows Defender found {threats_found} threat(s)[/]"
                ));
                let (remove_success, _o, remove_error) =
                    command::powershell("Remove-MpThreat").await;
                if remove_success {
                    ui::markup_line("[green]✓ Attempted to remove detected threats[/]");
                } else {
                    ui::markup_line(&format!(
                        "[yellow]⚠ Could not auto-remove threats: {}[/]",
                        ui::escape(&remove_error.unwrap_or_default())
                    ));
                }
            }
        }

        if threats_found == 0 {
            ui::markup_line("[green]✓ No threats detected by Windows Defender[/]");
        }

        let msg = format!(
            "Windows Defender {scan_type}: {}",
            if threats_found > 0 {
                format!("{threats_found} threat(s) found")
            } else {
                "No threats detected".to_string()
            }
        );
        (true, threats_found, msg)
    }

    /// The Desktop pass, with its failures printed. Gated on the prohibited
    /// list, not on the inventory, so it runs whether or not the registry was read.
    async fn desktop_pass(&self, details: &mut Vec<String>) -> Vec<String> {
        let required = self.required_names();
        let forms = desktop_forms_in_force(&self.prohibited_software, &required);
        let failures = remove_desktop_copies(&self.users_root, &forms, &required, details).await;
        for failure in &failures {
            ui::markup_line(&format!(
                "[red]✗ Could not remove {}[/]",
                ui::escape(failure)
            ));
        }
        failures
    }

    /// The result when the uninstall registry cannot be read. The Desktop pass
    /// still runs: a portable CCleaner on a Desktop has no uninstall entry, so a
    /// registry failure is no reason to leave it there.
    async fn without_inventory(&self) -> TaskResult {
        ui::markup_line("[red]✗ Failed to list installed software[/]");
        let mut details = Vec::new();
        let failures = self.desktop_pass(&mut details).await;
        let mut message = "Could not read the installed software inventory".to_string();
        for detail in &details {
            message.push('\n');
            message.push_str(detail);
        }
        TaskResult {
            task_name: self.name.clone(),
            success: false,
            message,
            error_details: Some(
                ["The Windows uninstall registry could not be read.".to_string()]
                    .into_iter()
                    .chain(failures)
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            ..Default::default()
        }
    }
}

impl Default for SoftwareManagementTask {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Task for SoftwareManagementTask {
    impl_task_meta!();

    async fn read_system_state(&mut self) -> SystemInfo {
        let installed = Self::read_installed().await;
        SystemInfo {
            raw_output: Some(
                installed
                    .as_ref()
                    .map(|list| {
                        list.iter()
                            .map(|p| match &p.version {
                                Some(v) => format!("{} [{v}]", p.name),
                                None => p.name.clone(),
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default(),
            ),
            error_output: installed
                .is_none()
                .then(|| "Could not read installed software".to_string()),
            ..Default::default()
        }
    }

    async fn execute(&mut self) -> TaskResult {
        if self.dry_run {
            ui::markup_line(
                "[yellow]DRY RUN: Previewing software management changes (no changes will be made)[/]",
            );
            let required = self.required_names();
            let forms = desktop_forms_in_force(&self.prohibited_software, &required);
            let scan = scan_desktops(&self.users_root, &forms, &required);
            for path in &scan.remove {
                ui::markup_line(&format!(
                    "[cyan]Would remove Desktop copy: {}[/]",
                    ui::escape(&path.display().to_string())
                ));
                remediation::record_skipped(
                    &desktop_target(path),
                    DESKTOP_INTENT,
                    "dry run - a real run would delete it",
                );
            }
            for (path, why) in &scan.held_back {
                ui::markup_line(&format!(
                    "[yellow]Would leave {} on the Desktop: {}[/]",
                    ui::escape(&path.display().to_string()),
                    ui::escape(why)
                ));
            }
            for path in &scan.unreadable {
                ui::markup_line(&format!(
                    "[yellow]Could not list {}: a real run would report it as a failure[/]",
                    ui::escape(&path.display().to_string())
                ));
            }
            let mut message = "DRY RUN: Software management changes previewed.".to_string();
            if !scan.remove.is_empty() {
                message.push_str(&format!(
                    "\nWould remove Desktop copies: {}",
                    scan.remove
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !scan.unreadable.is_empty() {
                message.push_str(&format!(
                    "\nCould not list: {}",
                    scan.unreadable
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            return TaskResult {
                task_name: self.name.clone(),
                success: true,
                message,
                ..Default::default()
            };
        }

        let Some(installed) = Self::read_installed().await else {
            return self.without_inventory().await;
        };

        let to_remove: Vec<software_matching::InstalledSoftware> = installed
            .iter()
            .filter(|i| {
                self.prohibited_software
                    .iter()
                    .any(|p| software_matching::matches(&i.name, p))
            })
            .cloned()
            .collect();
        let to_install: Vec<SoftwareRequirement> = self
            .required_software
            .iter()
            .filter(|r| {
                !installed
                    .iter()
                    .any(|i| software_matching::matches(&i.name, &r.name))
            })
            .cloned()
            .collect();

        // What matched what, and why. Reconstructing this after a run used to be
        // impossible: the console said "Failed to remove: X" and nothing said
        // whether X was matched at all, or what the uninstaller returned.
        run_log::diagnostic(
            "software",
            &format!("inventory: {} programs", installed.len()),
        );
        run_log::diagnostic(
            "software",
            &format!("prohibited terms: {}", self.prohibited_software.join(", ")),
        );
        for item in &to_remove {
            run_log::diagnostic(
                "software",
                &format!(
                    "matched for removal: {} (uninstall string: {})",
                    item.name,
                    item.uninstall_string
                        .as_deref()
                        .unwrap_or("none registered")
                ),
            );
        }

        let mut details: Vec<String> = Vec::new();
        details.push(format!(
            "Installed software checked: {}",
            installed
                .iter()
                .map(|i| i.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        details.push(format!(
            "Prohibited software list: {}",
            self.prohibited_software.join(", ")
        ));
        details.push(format!(
            "Required software list: {}",
            self.required_software
                .iter()
                .map(|r| r.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ));

        if !to_remove.is_empty() {
            details.push(format!(
                "To remove: {}",
                to_remove
                    .iter()
                    .map(|i| i.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else {
            details.push("No prohibited software found to remove.".to_string());
        }

        if !to_install.is_empty() {
            details.push(format!(
                "Missing required software: {}",
                to_install
                    .iter()
                    .map(|s| s.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else {
            details.push("All required software is installed.".to_string());
        }

        // Read once: `choco list` is slow, and the answer does not change
        // between removals.
        let choco_packages = if to_remove.is_empty() {
            None
        } else {
            chocolatey::list_installed().await
        };

        let mut removal_failures: Vec<String> = Vec::new();
        for sw in &to_remove {
            match Self::uninstall(sw, choco_packages.as_deref()).await {
                None => ui::markup_line(&format!("[green]✓ Removed: {}[/]", ui::escape(&sw.name))),
                Some(reason) => {
                    removal_failures.push(format!("{}: {reason}", sw.name));
                    ui::markup_line(&format!(
                        "[red]✗ Failed to remove: {} ({})[/]",
                        ui::escape(&sw.name),
                        ui::escape(&reason)
                    ));
                }
            }
        }

        // Confirm removals against a fresh inventory rather than trusting exit
        // codes. An uninstaller that exits 0 having shown a dialog nobody
        // answered, or that needs a reboot to finish, both report success.
        let mut survivors: Vec<String> = Vec::new();
        if !to_remove.is_empty()
            && let Some(after) = Self::read_installed().await
        {
            survivors = after
                .iter()
                .filter(|i| {
                    self.prohibited_software
                        .iter()
                        .any(|p| software_matching::matches(&i.name, p))
                })
                .map(|i| i.name.clone())
                .collect();
            for name in &survivors {
                run_log::diagnostic("software", &format!("still present after removal: {name}"));
                if !removal_failures.iter().any(|f| f.starts_with(name)) {
                    removal_failures.push(format!("{name}: reported removed but still installed"));
                    ui::markup_line(&format!(
                        "[red]✗ {} is still installed after removal[/]",
                        ui::escape(name)
                    ));
                }
            }
            if !survivors.is_empty() {
                details.push(format!(
                    "Still installed after removal: {}",
                    survivors.join(", ")
                ));
            }
        }
        // Folder-only and shortcut-only installs have no uninstall entry, so the
        // pass above never saw them. Only terms that matched nothing are hunted.
        {
            let installed_names: Vec<String> = installed.iter().map(|i| i.name.clone()).collect();
            let terms = terms_without_entries(&self.prohibited_software, &installed_names);
            let required = self.required_names();
            let failures = remove_leftovers(&terms, &required, &mut details).await;
            for failure in &failures {
                ui::markup_line(&format!(
                    "[red]✗ Could not remove leftover {}[/]",
                    ui::escape(failure)
                ));
            }
            removal_failures.extend(failures);
        }
        // A portable or second copy of CCleaner on a Desktop has no uninstall
        // entry, so the registry pass above reports it removed while it still
        // runs from the Desktop. Hunted whether or not the registry had an entry,
        // and after the uninstaller, which may need its own folder.
        removal_failures.extend(self.desktop_pass(&mut details).await);
        // Install required software through Chocolatey, bootstrapping it if
        // absent. The port used to print "manual install may be needed" and
        // stop there, so a README's required software was never installed.
        let mut install_failures: Vec<String> = Vec::new();
        let mut installed_now: Vec<String> = Vec::new();
        if !to_install.is_empty() {
            match chocolatey::ensure_available().await {
                Some(choco_error) => {
                    for sw in &to_install {
                        install_failures.push(format!("{}: {choco_error}", sw.name));
                        ui::markup_line(&format!(
                            "[red]✗ Cannot install {}: {}[/]",
                            ui::escape(&sw.name),
                            ui::escape(&choco_error)
                        ));
                    }
                    details.push(format!("Chocolatey unavailable: {choco_error}"));
                }
                None => {
                    for sw in &to_install {
                        let package = package_id_for(sw);
                        ui::markup_line(&format!(
                            "[cyan]Installing {} (choco: {})...[/]",
                            ui::escape(&sw.name),
                            ui::escape(&package)
                        ));
                        match chocolatey::install(&package).await {
                            None => {
                                installed_now.push(sw.name.clone());
                                ui::markup_line(&format!(
                                    "[green]✓ Installed: {}[/]",
                                    ui::escape(&sw.name)
                                ));
                            }
                            Some(failure) => {
                                install_failures.push(format!("{}: {failure}", sw.name));
                                ui::markup_line(&format!(
                                    "[red]✗ Failed to install {}: {}[/]",
                                    ui::escape(&sw.name),
                                    ui::escape(&failure)
                                ));
                            }
                        }
                    }
                }
            }
        }

        if !installed_now.is_empty() {
            details.push(format!(
                "Installed via Chocolatey: {}",
                installed_now.join(", ")
            ));
        }
        if !install_failures.is_empty() {
            details.push(format!(
                "Failed to install: {}",
                install_failures.join("; ")
            ));
        }

        // Bring already-installed software up to date.
        //
        // `choco upgrade all` only touches packages Chocolatey itself
        // installed, so software that came with the image - which is exactly
        // what a competition asks you to update - is never considered.
        // Upgrading each package by name reaches it regardless of how it was
        // installed, because `choco upgrade` runs the newer vendor installer
        // over the top. The CP19 answer key scored "Notepad++ has been updated"
        // and "Google Chrome has been updated" as separate items, and both were
        // pre-installed.
        let mut update_failures: Vec<String> = Vec::new();
        let mut updated_now: Vec<String> = Vec::new();
        // Chocolatey is *ensured*, not merely detected. Detecting it while the
        // bootstrap lived inside the install branch above meant that on the
        // common image - required software present but out of date - nothing
        // was missing, so Chocolatey was never installed and the whole update
        // step was skipped in silence.
        let update_blocker = if self.update_installed_software {
            chocolatey::ensure_available().await
        } else {
            None
        };

        if let Some(blocker) = update_blocker {
            details.push(format!("Could not update installed software: {blocker}"));
            run_log::diagnostic("software", &format!("updates skipped: {blocker}"));
            ui::markup_line(&format!(
                "[red]✗ Cannot update installed software: {}[/]",
                ui::escape(&blocker)
            ));
        } else if self.update_installed_software {
            // Never offer prohibited software to the updater.
            //
            // `choco upgrade <pkg>` *installs* a package that is not present,
            // so feeding it software this run just uninstalled reinstalls it -
            // and the candidate list is built from the inventory read *before*
            // removal, so every removed program is still in it. A real run
            // removed Python 3.13.0 and then put Python 3.14.7 back four
            // minutes later, which is worse than never having removed it.
            let prohibited_ids: Vec<String> = to_remove
                .iter()
                .filter_map(|i| software_matching::resolve_package_id(&i.name, PACKAGE_IDS))
                .collect();

            for id in &prohibited_ids {
                run_log::diagnostic(
                    "software",
                    &format!("excluded from updates (prohibited): {id}"),
                );
            }

            // Anything installed whose display name resolves to a package id we
            // recognise: an image can ship outdated software the README never
            // mentions. Resolution is fuzzy because display names carry
            // version, bitness and locale suffixes - "Notepad++ (64-bit x64)",
            // "Mozilla Firefox (x64 en-US)".
            let mut to_update: Vec<String> = Vec::new();
            /// Add a package id once, unless it would upgrade prohibited software.
            fn push(id: String, prohibited: &[String], to_update: &mut Vec<String>) {
                if !id.is_empty()
                    && !prohibited.iter().any(|p| p.eq_ignore_ascii_case(&id))
                    && !to_update.iter().any(|u| u.eq_ignore_ascii_case(&id))
                {
                    to_update.push(id);
                }
            }

            for requirement in &self.required_software {
                push(package_id_for(requirement), &prohibited_ids, &mut to_update);
            }
            for item in &installed {
                if to_remove.iter().any(|r| r.name == item.name) {
                    continue;
                }
                if let Some(id) = software_matching::resolve_package_id(&item.name, PACKAGE_IDS) {
                    run_log::diagnostic(
                        "software",
                        &format!("update candidate: {} -> {id}", item.name),
                    );
                    push(id, &prohibited_ids, &mut to_update);
                }
            }

            for package in &to_update {
                ui::markup_line(&format!("[cyan]Updating {}...[/]", ui::escape(package)));
                match chocolatey::upgrade(package).await {
                    None => {
                        updated_now.push(package.clone());
                        ui::markup_line(&format!(
                            "[green]✓ Up to date: {}[/]",
                            ui::escape(package)
                        ));
                    }
                    Some(failure) => {
                        update_failures.push(format!("{package}: {failure}"));
                        ui::markup_line(&format!(
                            "[yellow]! Could not update {}: {}[/]",
                            ui::escape(package),
                            ui::escape(&failure)
                        ));
                    }
                }
            }

            // Then anything else Chocolatey manages, which the loop above
            // misses. Skipped when prohibited software is still installed:
            // `upgrade all` would happily bring the survivor to its latest
            // version, which is the opposite of what this task is for.
            //
            // The question is "did anything prohibited survive", so it is asked
            // of the post-removal inventory rather than of `prohibited_ids`.
            // Keying it on the ids meant the guard depended on the package
            // table being complete: CCleaner and Jellyfin had no entry, so on
            // an image where either survived removal the list came back empty
            // and `upgrade all` ran anyway - exactly the case the guard exists
            // to prevent.
            if survivors.is_empty() {
                if let Some(upgrade_error) = chocolatey::upgrade_all().await {
                    details.push(format!("choco upgrade all reported: {upgrade_error}"));
                }
            } else {
                run_log::diagnostic(
                    "software",
                    &format!(
                        "skipped `choco upgrade all`: {} is still installed and it would upgrade it",
                        survivors.join(", ")
                    ),
                );
            }
        }

        if !updated_now.is_empty() {
            details.push(format!("Updated: {}", updated_now.join(", ")));
        }
        if !update_failures.is_empty() {
            details.push(format!("Could not update: {}", update_failures.join("; ")));
        }

        let mut malware_scan_success = true;
        let mut threats_found = 0;
        if self.run_malware_scan {
            let (s, t, m) = self.run_windows_defender_scan().await;
            malware_scan_success = s;
            threats_found = t;
            details.push(m);
        }

        TaskResult {
            task_name: self.name.clone(),
            // Success reflects whether remediation succeeded, not whether there
            // was nothing to do. The previous condition included
            // `to_remove.is_empty()`, so successfully uninstalling prohibited
            // software reported the task as failed. Software that is still
            // missing after the install step is a genuine outstanding problem,
            // so those failures remain part of the condition.
            success: removal_failures.is_empty()
                && install_failures.is_empty()
                && malware_scan_success
                && threats_found == 0,
            message: details.join("\n"),
            error_details: (!removal_failures.is_empty() || !install_failures.is_empty()).then(
                || {
                    removal_failures
                        .iter()
                        .chain(install_failures.iter())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n")
                },
            ),
            ..Default::default()
        }
    }

    async fn verify(&mut self) -> bool {
        // The same inventory the task itself works from, rather than a second
        // `wmic product` call: wmic sees only MSI installs, so it could not see
        // the NSIS and Inno programs this task removes and reported them gone
        // whether they were or not.
        //
        // A read failure is not proof the machine is in the wanted state, so it
        // fails verification rather than passing on an empty list.
        let Some(installed) = Self::read_installed().await else {
            run_log::diagnostic("software", "verify: the inventory could not be read");
            return false;
        };

        let still_present: Vec<&str> = installed
            .iter()
            .filter(|i| {
                self.prohibited_software
                    .iter()
                    .any(|p| software_matching::matches(&i.name, p))
            })
            .map(|i| i.name.as_str())
            .collect();
        let still_missing: Vec<&str> = self
            .required_software
            .iter()
            .filter(|r| {
                !installed
                    .iter()
                    .any(|i| software_matching::matches(&i.name, &r.name))
            })
            .map(|r| r.name.as_str())
            .collect();

        // Say which, rather than just failing. A bare false sends the reader
        // back to the console scrollback to work out what verification objected
        // to.
        for name in &still_present {
            run_log::diagnostic(
                "software",
                &format!("verify: prohibited software still installed: {name}"),
            );
        }
        for name in &still_missing {
            run_log::diagnostic(
                "software",
                &format!("verify: required software still missing: {name}"),
            );
        }

        let required = self.required_names();
        let desktop = scan_desktops(
            &self.users_root,
            &desktop_forms_in_force(&self.prohibited_software, &required),
            &required,
        );
        for path in &desktop.remove {
            run_log::diagnostic(
                "software",
                &format!(
                    "verify: prohibited software still on a Desktop: {}",
                    path.display()
                ),
            );
        }
        for p in &desktop.unreadable {
            run_log::diagnostic(
                "software",
                &format!(
                    "verify: could not list {}, so it is not known to be clean",
                    p.display()
                ),
            );
        }

        still_present.is_empty() && still_missing.is_empty() && desktop_scan_is_clean(&desktop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requirement(name: &str) -> SoftwareRequirement {
        SoftwareRequirement {
            name: name.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn a_named_requirement_uses_its_table_entry() {
        assert_eq!(
            package_id_for(&requirement("Notepad++")),
            "notepadplusplus.install"
        );
        assert_eq!(
            package_id_for(&requirement("Google Chrome")),
            "googlechrome"
        );
        // The table is matched without regard to case.
        assert_eq!(package_id_for(&requirement("mozilla firefox")), "firefox");
    }

    /// Chocolatey ids are lower-case and unspaced, so an unlisted name is
    /// slugified rather than passed through with its spaces intact.
    #[test]
    fn an_unlisted_requirement_falls_back_to_a_slug() {
        assert_eq!(
            package_id_for(&requirement("Some Bespoke Tool")),
            "somebespoketool"
        );
        assert_eq!(package_id_for(&requirement("Node.js")), "node.js");
    }

    /// The display names from a real run resolve to the ids that run logged.
    #[test]
    fn real_installed_names_resolve_to_their_package() {
        for (installed, expected) in [
            ("7-Zip 24.08 (x64)", "7zip.install"),
            ("Notepad++ (32-bit x86)", "notepadplusplus.install"),
            ("Wireshark 4.4.1 x64", "wireshark"),
            ("Google Chrome", "googlechrome"),
            // Both Python entries must resolve, because that id is what the
            // prohibited-software exclusion is keyed on.
            ("Python 3.13.0 (64-bit)", "python"),
            ("Python Launcher", "python"),
        ] {
            assert_eq!(
                software_matching::resolve_package_id(installed, PACKAGE_IDS).as_deref(),
                Some(expected),
                "installed: {installed}"
            );
        }
    }

    /// The defaults have to survive the README being absent - that was the
    /// reason a run without one removed nothing at all.
    #[test]
    fn default_prohibitions_apply_without_a_readme() {
        let task = SoftwareManagementTask::new();
        for name in ALWAYS_PROHIBITED {
            assert!(
                task.prohibited_software.iter().any(|p| p == name),
                "{name} missing from {:?}",
                task.prohibited_software
            );
        }
    }

    /// A README that requires the software still wins over the default.
    #[test]
    fn required_software_is_not_prohibited_by_default() {
        let mut task = SoftwareManagementTask::new();
        task.required_software.clear();
        task.prohibited_software.clear();
        task.required_software.push(requirement("Python 3"));
        task.apply_default_prohibitions();

        assert!(!task.prohibited_software.iter().any(|p| p == "Python"));
        assert!(task.prohibited_software.iter().any(|p| p == "CCleaner"));
        assert!(task.prohibited_software.iter().any(|p| p == "Jellyfin"));
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn ccleaner_form() -> &'static DesktopPortable {
        &DESKTOP_PORTABLE_SOFTWARE[0]
    }

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("cpa_g01_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn touch(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
    }

    #[test]
    fn the_default_ccleaner_prohibition_puts_its_desktop_forms_in_force() {
        let task = SoftwareManagementTask::new();
        let forms = desktop_forms_in_force(&task.prohibited_software, &[]);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].term, "CCleaner");
    }

    #[test]
    fn a_readme_requiring_ccleaner_turns_the_desktop_hunt_off() {
        let mut task = SoftwareManagementTask::new();
        task.set_readme_data(&ReadmeData {
            required_software: vec![requirement("CCleaner")],
            ..Default::default()
        });
        assert!(
            desktop_forms_in_force(&task.prohibited_software, &task.required_names()).is_empty()
        );
        assert!(
            desktop_forms_in_force(&strings(&["CCleaner"]), &strings(&["CCleaner"])).is_empty()
        );
    }

    #[test]
    fn ccleaner_desktop_copies_are_recognised() {
        let form = ccleaner_form();
        for (name, dir) in [
            ("CCleaner", true),
            ("CCleaner Portable", true),
            ("ccsetup624", true),
            ("CCleaner.exe", false),
            ("CCleaner64.exe", false),
            ("ccsetup624.exe", false),
            ("ccsetup624.zip", false),
            ("CCleaner.lnk", false),
            ("CCleaner Portable.ZIP", false),
        ] {
            assert!(is_desktop_copy(name, dir, form, &[]), "{name}");
        }
    }

    #[test]
    fn other_desktop_items_are_not_ccleaner_copies() {
        let form = ccleaner_form();
        for (name, dir) in [
            ("CCleaner notes.txt", false),
            ("ccleaner.ini", false),
            ("Notepad++.lnk", false),
            ("Python.exe", false),
            ("cc.exe", false),
            ("Tools", true),
            ("My Documents", true),
        ] {
            assert!(!is_desktop_copy(name, dir, form, &[]), "{name}");
        }
    }

    #[test]
    fn forensics_and_scoring_items_are_never_desktop_copies() {
        for name in [
            "Forensics Question 1.txt",
            "CyberPatriot Scoring Report.url",
            "CyberPatriot Set Unique Identifier.lnk",
        ] {
            assert!(is_protected_desktop_name(name), "{name}");
        }
        let form = ccleaner_form();
        assert!(!is_desktop_copy(
            "Forensics Question 3 CCleaner.lnk",
            false,
            form,
            &[]
        ));
        assert!(!is_desktop_copy("CyberPatriot CCleaner", true, form, &[]));
    }

    #[test]
    fn scanning_a_desktop_targets_only_the_ccleaner_copies() {
        let root = temp_root("scan");
        for f in [
            "CCleaner64.exe",
            "ccsetup624.zip",
            "CCleaner.lnk",
            "CCleaner Portable/CCleaner.exe",
            "ccsetup622/CCleaner64.exe",
            "Forensics Question 1.txt",
            "CyberPatriot Scoring Report.url",
            "CCleaner notes.txt",
            "Tools/CCleaner64.exe",
        ] {
            touch(&root.join(f));
        }
        let scan = scan_desktop(&root, &[ccleaner_form()], &[], None);
        let mut expected: Vec<PathBuf> = [
            "CCleaner64.exe",
            "ccsetup624.zip",
            "CCleaner.lnk",
            "CCleaner Portable",
            "ccsetup622",
        ]
        .iter()
        .map(|n| root.join(n))
        .collect();
        expected.sort();
        assert_eq!(scan.remove, expected);
        assert!(scan.held_back.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_ccleaner_folder_holding_a_forensics_file_is_held_back() {
        let root = temp_root("held");
        touch(&root.join("CCleaner/sub/Forensics Question 2.txt"));
        let scan = scan_desktop(&root, &[ccleaner_form()], &[], None);
        assert!(scan.remove.is_empty());
        assert_eq!(scan.held_back.len(), 1);
        assert_eq!(scan.held_back[0].0, root.join("CCleaner"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_running_tool_is_never_removed_from_a_desktop() {
        let root = temp_root("running");
        let exe = root.join("ccsetup624").join("tool.exe");
        touch(&exe);
        let scan = scan_desktop(&root, &[ccleaner_form()], &[], Some(&exe));
        assert!(scan.remove.is_empty());
        assert_eq!(scan.held_back.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn every_profile_desktop_and_the_public_desktop_are_scanned() {
        let root = temp_root("profiles");
        std::fs::create_dir_all(root.join("alice/Desktop")).unwrap();
        std::fs::create_dir_all(root.join("Public/Desktop")).unwrap();
        std::fs::create_dir_all(root.join("bob")).unwrap();
        let mut expected = vec![root.join("alice/Desktop"), root.join("Public/Desktop")];
        expected.sort();
        assert_eq!(desktops_under(&root), expected);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_state_tells_absent_from_present() {
        let root = temp_root("state");
        let file = root.join("a.txt");
        touch(&file);
        assert_eq!(path_state(&file).as_deref(), Some("present"));
        assert_eq!(path_state(&root.join("missing")).as_deref(), Some("absent"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_dry_run_reports_desktop_copies_and_deletes_nothing() {
        let root = temp_root("dryrun");
        touch(&root.join("alice/Desktop/CCleaner64.exe"));
        std::fs::create_dir_all(root.join("Public/Desktop/ccsetup624")).unwrap();
        let mut task = SoftwareManagementTask::new();
        task.users_root = root.clone();
        task.set_dry_run(true);
        // Only ever with the dry run: a real run would uninstall real software.
        let result = task.execute().await;
        assert!(root.join("alice/Desktop/CCleaner64.exe").exists());
        assert!(root.join("Public/Desktop/ccsetup624").exists());
        assert!(result.message.contains("CCleaner64.exe"));
        assert!(result.message.contains("ccsetup624"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn desktop_copies_are_deleted_with_evidence_in_the_ledger() {
        use pinnacle_core::models::FixOutcome;
        assert!(
            !pinnacle_core::run_log::dry_run(),
            "the global dry-run flag is set; this test would pass vacuously"
        );
        let root = temp_root("delete");
        touch(&root.join("alice/Desktop/CCleaner64.exe"));
        touch(&root.join("alice/Desktop/notes.txt"));
        let mut details = Vec::new();
        let failures = remove_desktop_copies(&root, &[ccleaner_form()], &[], &mut details).await;
        assert!(failures.is_empty(), "{failures:?}");
        assert!(!root.join("alice/Desktop/CCleaner64.exe").exists());
        assert!(root.join("alice/Desktop/notes.txt").exists());
        let temp = root.display().to_string();
        assert!(pinnacle_core::run_log::fixes().iter().any(|f| {
            f.target.contains(&temp)
                && f.target.contains("CCleaner64.exe")
                && f.outcome == FixOutcome::Fixed
        }));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_new_default_prohibitions_are_listed() {
        for name in ["BitTorrent", "uTorrent", "Burp Suite", "Nmap", "Wireshark"] {
            assert!(ALWAYS_PROHIBITED.contains(&name), "{name}");
        }
    }

    /// The Windows 11 key penalises removing Wireshark, so a README that requires
    /// it must keep it while Nmap and the rest stay prohibited.
    #[test]
    fn a_readme_requiring_wireshark_keeps_it() {
        let mut task = SoftwareManagementTask::new();
        task.required_software.clear();
        task.prohibited_software.clear();
        task.required_software.push(requirement("Wireshark"));
        task.apply_default_prohibitions();

        assert!(!task.prohibited_software.iter().any(|p| p == "Wireshark"));
        assert!(task.prohibited_software.iter().any(|p| p == "Nmap"));
        assert!(task.prohibited_software.iter().any(|p| p == "uTorrent"));
    }

    #[test]
    fn leftover_folders_are_found_by_name() {
        let prohibited = strings(&["Jellyfin", "Nmap", "Burp Suite"]);
        let dirs = strings(&[
            "Jellyfin",
            "Nmap",
            "Burp Suite Community Edition",
            "Mozilla Firefox",
            "Common Files",
        ]);
        assert_eq!(
            folder_candidates(&prohibited, &dirs, &[]),
            strings(&["Jellyfin", "Nmap", "Burp Suite Community Edition"])
        );
    }

    #[test]
    fn a_required_wireshark_folder_is_never_a_candidate() {
        let prohibited = strings(&["Wireshark", "Nmap"]);
        let dirs = strings(&["Wireshark", "Nmap"]);
        let required = strings(&["Wireshark"]);
        assert_eq!(
            folder_candidates(&prohibited, &dirs, &required),
            strings(&["Nmap"])
        );
    }

    /// A broad term must not reach into Windows' own folders.
    #[test]
    fn system_folders_are_never_candidates() {
        let prohibited = strings(&["Windows", "Microsoft", "Python", "Defender", "Common"]);
        let dirs = strings(&[
            "Windows",
            "Windows Defender",
            "Windows NT",
            "WindowsApps",
            "Common Files",
            "Microsoft Office",
            "Microsoft.NET",
            "CyberPatriot",
            "Python311",
        ]);
        assert_eq!(
            folder_candidates(&prohibited, &dirs, &[]),
            strings(&["Python311"])
        );
    }

    #[test]
    fn shortcuts_follow_the_same_rules_without_the_folder_deny_list() {
        let prohibited = strings(&["Wireshark", "Nmap"]);
        let names = strings(&["Nmap - Zenmap GUI", "Wireshark", "Notepad"]);
        let required = strings(&["Wireshark"]);
        assert_eq!(
            shortcut_candidates(&prohibited, &names, &required),
            strings(&["Nmap - Zenmap GUI"])
        );
    }

    #[test]
    fn only_terms_with_no_uninstall_entry_are_hunted_for_leftovers() {
        let prohibited = strings(&["Nmap", "Jellyfin"]);
        let installed = strings(&["Nmap 7.94", "Notepad++ (64-bit x64)"]);
        assert_eq!(
            terms_without_entries(&prohibited, &installed),
            strings(&["Jellyfin"])
        );
    }

    #[test]
    fn running_tool_paths_compare_without_regard_to_case() {
        assert!(holds_running_tool(
            Path::new("c:/users/alice/desktop/ccleaner"),
            Path::new("C:/Users/Alice/Desktop/CCleaner/tool.exe")
        ));
        assert!(holds_running_tool(
            Path::new("C:/Users/Alice/Desktop/ccleaner64.EXE"),
            Path::new("c:/users/alice/desktop/CCleaner64.exe")
        ));
        assert!(!holds_running_tool(
            Path::new("C:/Users/Alice/Desktop/CCleaner"),
            Path::new("C:/Users/Alice/Desktop/CCleaner2/tool.exe")
        ));
    }

    #[test]
    fn a_verbatim_prefix_names_the_same_drive_or_share_as_a_plain_one() {
        use std::ffi::OsStr;
        let verbatim = prefix_key(Prefix::VerbatimDisk(b'C'));
        assert!(verbatim.is_some());
        assert_eq!(verbatim, prefix_key(Prefix::Disk(b'c')));
        assert_ne!(
            prefix_key(Prefix::VerbatimDisk(b'D')),
            prefix_key(Prefix::Disk(b'C'))
        );
        assert_eq!(
            prefix_key(Prefix::VerbatimUNC(
                OsStr::new("Server"),
                OsStr::new("Share")
            )),
            prefix_key(Prefix::UNC(OsStr::new("server"), OsStr::new("share")))
        );
        assert_eq!(prefix_key(Prefix::DeviceNS(OsStr::new("pipe"))), None);
    }

    #[cfg(windows)]
    #[test]
    fn running_tool_paths_compare_across_a_verbatim_prefix() {
        assert!(holds_running_tool(
            Path::new(r"C:\Users\Alice\Desktop\CCleaner"),
            Path::new(r"\\?\C:\Users\Alice\Desktop\CCleaner\tool.exe")
        ));
        assert!(holds_running_tool(
            Path::new(r"\\?\c:\users\alice\desktop\ccleaner"),
            Path::new(r"C:\Users\Alice\Desktop\CCleaner\tool.exe")
        ));
        assert!(!holds_running_tool(
            Path::new(r"C:\Users\Alice\Desktop\CCleaner"),
            Path::new(r"\\?\C:\Users\Alice\Desktop\CCleaner2\tool.exe")
        ));
        assert!(!holds_running_tool(
            Path::new(r"C:\Users\Alice\Desktop\CCleaner"),
            Path::new(r"\\?\D:\Users\Alice\Desktop\CCleaner\tool.exe")
        ));
    }

    #[test]
    fn the_running_tool_is_held_back_when_its_path_differs_in_case() {
        let root = temp_root("running_case");
        touch(&root.join("ccsetup624/tool.exe"));
        let exe = root.join("CCSETUP624").join("TOOL.EXE");
        let scan = scan_desktop(&root, &[ccleaner_form()], &[], Some(&exe));
        assert!(scan.remove.is_empty());
        assert_eq!(scan.held_back.len(), 1);
        assert_eq!(scan.held_back[0].0, root.join("ccsetup624"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_desktop_that_cannot_be_listed_is_reported_not_skipped() {
        let root = temp_root("unlistable");
        touch(&root.join("Desktop"));
        let scan = scan_desktop(&root.join("Desktop"), &[ccleaner_form()], &[], None);
        assert_eq!(scan.unreadable, vec![root.join("Desktop")]);
        assert!(scan.remove.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_users_root_that_cannot_be_listed_is_not_clean() {
        let root = temp_root("noroot");
        let scan = scan_desktops(&root.join("missing"), &[ccleaner_form()], &[]);
        assert_eq!(scan.unreadable, vec![root.join("missing")]);
        let scan = scan_desktops(&root.join("missing"), &[], &[]);
        assert!(scan.unreadable.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verification_counts_an_unlistable_desktop_as_not_clean() {
        assert!(desktop_scan_is_clean(&DesktopScan::default()));
        assert!(desktop_scan_is_clean(&DesktopScan {
            held_back: vec![(PathBuf::from("a"), "x".to_string())],
            ..Default::default()
        }));
        assert!(!desktop_scan_is_clean(&DesktopScan {
            remove: vec![PathBuf::from("a")],
            ..Default::default()
        }));
        assert!(!desktop_scan_is_clean(&DesktopScan {
            unreadable: vec![PathBuf::from("a")],
            ..Default::default()
        }));
    }

    #[tokio::test]
    async fn a_real_run_reports_an_unlistable_desktop_as_a_failure() {
        let mut details = Vec::new();
        let scan = DesktopScan {
            unreadable: vec![PathBuf::from("C:/Users/bob/Desktop")],
            ..Default::default()
        };
        let failures = apply_desktop_scan(scan, &mut details).await;
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("could not be listed"));
        assert!(details.iter().any(|d| d.starts_with("Could not list")));
    }

    #[cfg(unix)]
    #[test]
    fn a_profile_that_is_a_link_is_an_alias_and_is_skipped() {
        let root = temp_root("aliasprofile");
        std::fs::create_dir_all(root.join("Public/Desktop")).unwrap();
        std::os::unix::fs::symlink(root.join("Public"), root.join("All Users")).unwrap();
        assert_eq!(desktops_under(&root), vec![root.join("Public/Desktop")]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_desktop_pass_runs_when_the_inventory_cannot_be_read() {
        assert!(
            !pinnacle_core::run_log::dry_run(),
            "the global dry-run flag is set; this test would pass vacuously"
        );
        let root = temp_root("noinventory");
        touch(&root.join("alice/Desktop/CCleaner64.exe"));
        touch(&root.join("alice/Desktop/notes.txt"));
        let mut task = SoftwareManagementTask::new();
        task.users_root = root.clone();
        let result = task.without_inventory().await;
        assert!(!root.join("alice/Desktop/CCleaner64.exe").exists());
        assert!(root.join("alice/Desktop/notes.txt").exists());
        assert!(!result.success);
        assert!(result.message.contains("Removed Desktop copies"));
        assert!(
            result
                .error_details
                .unwrap()
                .contains("uninstall registry could not be read")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn without_the_inventory_a_readme_requiring_ccleaner_still_keeps_it() {
        assert!(
            !pinnacle_core::run_log::dry_run(),
            "the global dry-run flag is set; this test would pass vacuously"
        );
        let root = temp_root("noinventory_required");
        touch(&root.join("alice/Desktop/CCleaner64.exe"));
        let mut task = SoftwareManagementTask::new();
        task.set_readme_data(&ReadmeData {
            required_software: vec![requirement("CCleaner")],
            ..Default::default()
        });
        task.users_root = root.clone();
        let result = task.without_inventory().await;
        assert!(root.join("alice/Desktop/CCleaner64.exe").exists());
        assert!(!result.message.contains("Removed Desktop copies"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Pins the wording in ARCHITECTURE section 4.9: CCleaner anywhere in the
    /// name, but `ccsetup` only as a prefix.
    #[test]
    fn desktop_copy_names_match_ccleaner_anywhere_and_ccsetup_only_as_a_prefix() {
        let f = ccleaner_form();
        assert!(is_desktop_copy("Portable CCleaner.zip", false, f, &[]));
        assert!(is_desktop_copy("my ccleaner.EXE", false, f, &[]));
        assert!(is_desktop_copy("CCleaner (64-bit).lnk", false, f, &[]));
        assert!(is_desktop_copy("Old CCleaner", true, f, &[]));
        assert!(!is_desktop_copy("old ccsetup624.exe", false, f, &[]));
        assert!(!is_desktop_copy("backup ccsetup622", true, f, &[]));
    }
}

// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! Platforms whose tasks change nothing, so no test can touch the machine.

use std::time::Duration;

use pinnacle_core::models::{ReadmeData, SystemInfo, TaskResult};
use pinnacle_core::platform::{Concurrency, Platform, TaskSpec};
use pinnacle_core::session::AppState;
use pinnacle_core::task::Task;

/// How long each of [`SlowPlatform`]'s tasks takes: long enough that a test
/// can act while one is in flight, short enough not to slow the suite.
pub const SLOW_TASK: Duration = Duration::from_millis(300);

struct Nothing {
    delay: Duration,
}

#[async_trait::async_trait]
impl Task for Nothing {
    fn name(&self) -> &str {
        "nothing"
    }
    fn description(&self) -> &str {
        ""
    }
    fn dry_run(&self) -> bool {
        true
    }
    fn set_dry_run(&mut self, _: bool) {}
    async fn read_system_state(&mut self) -> SystemInfo {
        SystemInfo::default()
    }
    async fn execute(&mut self) -> TaskResult {
        tokio::time::sleep(self.delay).await;
        TaskResult {
            task_name: "nothing".to_string(),
            success: true,
            ..Default::default()
        }
    }
    async fn verify(&mut self) -> bool {
        true
    }
}

fn build(_: Option<&ReadmeData>) -> Box<dyn Task> {
    Box::new(Nothing {
        delay: Duration::ZERO,
    })
}

fn build_slow(_: Option<&ReadmeData>) -> Box<dyn Task> {
    Box::new(Nothing { delay: SLOW_TASK })
}

pub static TASKS: [TaskSpec; 3] = [
    TaskSpec {
        flag: "--password-policy",
        short: "-p",
        help: "",
        label: "Password Policy",
        detail: "",
        needs_readme: false,
        concurrency: Concurrency::Sequential,
        build,
    },
    TaskSpec {
        flag: "--user-management",
        short: "-u",
        help: "",
        label: "User Management",
        detail: "",
        needs_readme: true,
        concurrency: Concurrency::Sequential,
        build,
    },
    TaskSpec {
        flag: "--dns-settings",
        short: "",
        help: "",
        label: "DNS Settings Audit",
        detail: "",
        needs_readme: false,
        concurrency: Concurrency::Concurrent,
        build,
    },
];

const fn slow(flag: &'static str) -> TaskSpec {
    TaskSpec {
        flag,
        short: "",
        help: "",
        label: flag,
        detail: "",
        needs_readme: false,
        concurrency: Concurrency::Sequential,
        build: build_slow,
    }
}

pub static SLOW_TASKS: [TaskSpec; 4] = [
    slow("--one"),
    slow("--two"),
    slow("--three"),
    slow("--four"),
];

/// A platform whose tasks change nothing and finish at once.
pub struct TestPlatform;

impl Platform for TestPlatform {
    const NAME: &'static str = "Test";
    const PRIVILEGED_ROLE: &'static str = "root";
    const ELEVATION_HINT: &'static str = "use sudo";
    fn tasks() -> &'static [TaskSpec] {
        &TASKS
    }
    fn is_privileged() -> bool {
        false
    }
}

/// A platform whose tasks change nothing and take [`SLOW_TASK`] each, so a
/// run is still going when a test closes the pipe.
pub struct SlowPlatform;

impl Platform for SlowPlatform {
    const NAME: &'static str = "Slow";
    const PRIVILEGED_ROLE: &'static str = "root";
    const ELEVATION_HINT: &'static str = "use sudo";
    fn tasks() -> &'static [TaskSpec] {
        &SLOW_TASKS
    }
    fn is_privileged() -> bool {
        false
    }
}

pub fn state(privileged: bool) -> AppState {
    AppState::new(&TASKS, privileged, "root", "use sudo")
}

/// A directory under the workspace's target dir for run logs, never the
/// Desktop of whoever runs the tests.
pub fn log_dir(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-logs")
        .join(format!("frontend_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

static ENGINE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One engine run at a time in this test binary: the run log is
/// process-global, and two runs at once would write each other's lines.
pub async fn engine_gate() -> tokio::sync::MutexGuard<'static, ()> {
    ENGINE.lock().await
}

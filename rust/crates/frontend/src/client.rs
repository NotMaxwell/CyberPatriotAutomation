// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! What a native GUI holds: one API over the controller, whether it runs in
//! the GUI's own process or in a root helper behind `pkexec`.
//!
//! On Windows the GUI is already elevated (its manifest asks), so the
//! controller runs in process. On Linux the GUI runs as the person - root
//! cannot open a window on Ubuntu's Wayland session - and the controller runs
//! in `pinnacle-cypat --helper`, started as root by `pkexec`.
//!
//! The client owns its tokio runtime so the GUI need not have one: GPUI runs
//! its own executor. The async methods only await tokio channels, which work
//! from any executor, and snapshots arrive on a `std::sync::mpsc` receiver a
//! GUI can poll or block on from a background thread.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc as std_mpsc};

use pinnacle_core::platform::Platform;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot, watch};

use crate::api::{DirListing, KindName, Snapshot, WebAction};
use crate::controller::Controller;
use crate::protocol::{self, Message, Op, Request};

/// Where the controller is.
pub enum Backend<P> {
    /// In this process: the GUI is already privileged.
    InProcess(Arc<Controller<P>>),
    /// In a root helper process, over its stdin and stdout.
    Helper(Helper),
}

/// The GUI's end of a helper's pipes.
pub struct Helper {
    connection: Arc<Connection>,
    /// `Some(reason)` once the helper has exited and been reaped.
    exited: watch::Receiver<Option<String>>,
}

pub struct Client<P> {
    /// Always `Some` until drop, which takes it to shut it down without
    /// blocking (a GUI may drop the client from inside an async context).
    runtime: Option<Runtime>,
    backend: Backend<P>,
    snapshots: Mutex<Option<std_mpsc::Receiver<Snapshot>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn runtime() -> Result<Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("pinnacle-client")
        .enable_all()
        .build()
        .map_err(|e| format!("Could not start the client's runtime: {e}"))
}

impl<P: Platform + 'static> Client<P> {
    /// The controller in this process, for a GUI that is already elevated.
    pub fn in_process() -> Result<Self, String> {
        let runtime = runtime()?;
        let ctl = {
            let _entered = runtime.enter();
            let ctl = Controller::<P>::new();
            // Start where the helper and the web UI start: looking for the
            // README.
            let _ = ctl.act(WebAction::Discover);
            ctl
        };
        Ok(Self::around(runtime, ctl))
    }

    /// An existing controller in this process. The controller's actions are
    /// carried out on the client's runtime.
    pub fn from_controller(ctl: Arc<Controller<P>>) -> Result<Self, String> {
        Ok(Self::around(runtime()?, ctl))
    }

    fn around(runtime: Runtime, ctl: Arc<Controller<P>>) -> Self {
        let (tx, rx) = std_mpsc::channel();
        runtime.spawn(ctl.clone().tick());
        runtime.spawn(crate::watch_snapshots(ctl.clone(), move |s| {
            tx.send(s).is_ok()
        }));
        Self {
            runtime: Some(runtime),
            backend: Backend::InProcess(ctl),
            snapshots: Mutex::new(Some(rx)),
        }
    }

    /// Start `pkexec <exe> --helper` and connect to it. `exe` is this
    /// program's own binary, as installed; it is made absolute because the
    /// polkit policy names the helper by its absolute path.
    ///
    /// Returns once the helper process has started, which with `pkexec` is
    /// before the person has answered the password prompt: a refusal shows as
    /// the snapshot receiver closing and [`Client::closed`] giving the reason.
    pub fn spawn_helper(exe: &Path) -> Result<Self, String> {
        let exe = std::fs::canonicalize(exe)
            .map_err(|e| format!("Could not find the helper {}: {e}", exe.display()))?;
        let mut command = std::process::Command::new("pkexec");
        command.arg(exe).arg("--helper");
        Self::spawn(command).map_err(|e| match e {
            SpawnError::NotFound => "pkexec was not found. Install polkit (the `pkexec` package, \
                 `policykit-1` on older Ubuntu) to run PinnacleCyPat as root from the GUI."
                .to_string(),
            SpawnError::Other(e) => format!("Could not start pkexec: {e}"),
        })
    }

    /// Start a helper with `command` exactly as given - `pkexec` is the
    /// caller's to add - and connect to it. stdin and stdout become the
    /// protocol pipes; stderr is inherited, so the helper's log reaches the
    /// GUI's.
    pub fn spawn(command: std::process::Command) -> Result<Self, SpawnError> {
        let runtime = runtime().map_err(SpawnError::Other)?;
        let mut command = tokio::process::Command::from(command);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = {
            let _entered = runtime.enter();
            command.spawn().map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => SpawnError::NotFound,
                _ => SpawnError::Other(e.to_string()),
            })?
        };
        let (stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
            (Some(i), Some(o)) => (i, o),
            _ => {
                return Err(SpawnError::Other(
                    "The helper's pipes were not opened.".into(),
                ));
            }
        };
        let (tx, rx) = std_mpsc::channel();
        let (exited_tx, exited) = watch::channel(None);
        let connection = Connection::start(&runtime, stdin);
        let reader = connection.clone();
        runtime.spawn(async move {
            reader.read(stdout, tx).await;
            let reason = match child.wait().await {
                Ok(status) => exit_reason(status.code()),
                Err(e) => format!("The helper could not be waited for: {e}"),
            };
            reader.close(reason.clone());
            let _ = exited_tx.send(Some(reason));
        });
        Ok(Self {
            runtime: Some(runtime),
            backend: Backend::Helper(Helper { connection, exited }),
            snapshots: Mutex::new(Some(rx)),
        })
    }

    pub fn backend(&self) -> &Backend<P> {
        &self.backend
    }

    fn rt(&self) -> &Runtime {
        self.runtime.as_ref().expect("the runtime lives until drop")
    }

    /// The snapshot receiver: one snapshot on start and after every change.
    /// It disconnects when the helper has gone. Handed out once; `None` after.
    pub fn snapshots(&self) -> Option<std_mpsc::Receiver<Snapshot>> {
        lock(&self.snapshots).take()
    }

    /// Run a future on the client's runtime from a thread with none, for a
    /// GUI that wants an answer synchronously. Panics if called from inside
    /// a tokio runtime, as `Runtime::block_on` does.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.rt().block_on(future)
    }

    /// Why the helper went away, once it has. Always `None` in process.
    pub fn closed(&self) -> Option<String> {
        match &self.backend {
            Backend::InProcess(_) => None,
            Backend::Helper(h) => lock(&h.connection.pending).closed.clone(),
        }
    }

    /// Lines from the helper that were not protocol messages. Always zero
    /// when the helper keeps stdout clean, which a test can check.
    pub fn malformed_lines(&self) -> usize {
        match &self.backend {
            Backend::InProcess(_) => 0,
            Backend::Helper(h) => h.connection.malformed.load(Ordering::Relaxed),
        }
    }

    pub async fn act(&self, action: WebAction) -> Result<(), String> {
        match &self.backend {
            Backend::InProcess(ctl) => {
                // Synchronous, so two actions sent back to back are carried
                // out in order; the runtime is entered only for the tasks the
                // action spawns.
                let _entered = self.rt().enter();
                ctl.act(action)
            }
            Backend::Helper(h) => h.connection.request(Op::Action { action }).await.map(drop),
        }
    }

    pub async fn ls(&self, path: Option<String>, readme_only: bool) -> Result<DirListing, String> {
        match &self.backend {
            Backend::InProcess(ctl) => {
                let ctl = ctl.clone();
                self.rt()
                    .spawn(async move { ctl.ls(path, readme_only).await })
                    .await
                    .map_err(|e| e.to_string())?
            }
            Backend::Helper(h) => {
                let value = h.connection.request(Op::Ls { path, readme_only }).await?;
                serde_json::from_value(value).map_err(|e| format!("Unexpected listing: {e}"))
            }
        }
    }

    pub async fn log(&self, kind: KindName) -> Result<String, String> {
        match &self.backend {
            Backend::InProcess(ctl) => {
                let ctl = ctl.clone();
                self.rt()
                    .spawn(async move { ctl.log(kind).await })
                    .await
                    .map_err(|e| e.to_string())?
            }
            Backend::Helper(h) => match h.connection.request(Op::Log { kind }).await? {
                Value::String(text) => Ok(text),
                other => Err(format!("Unexpected log reply: {other}")),
            },
        }
    }

    /// Stop the backend: cancel any run, let its current task finish, and
    /// (for a helper) wait for the process to exit. Call before closing the
    /// window; dropping the client instead closes the helper's stdin, which
    /// it treats the same way, but nobody waits to see the run end.
    pub async fn quit(&self) -> Result<(), String> {
        match &self.backend {
            Backend::InProcess(ctl) => {
                let ctl = ctl.clone();
                self.rt()
                    .spawn(async move { ctl.stop_run().await })
                    .await
                    .map_err(|e| e.to_string())
            }
            Backend::Helper(h) => {
                // Refused only when the helper has already gone, which is
                // what quitting is for.
                let _ = h.connection.request(Op::Quit).await;
                let mut exited = h.exited.clone();
                let _ = exited.wait_for(Option::is_some).await;
                Ok(())
            }
        }
    }
}

impl<P> Drop for Client<P> {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Why [`Client::spawn`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    /// The program was not found, which for `pkexec` means polkit is missing.
    NotFound,
    Other(String),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::NotFound => f.write_str("The program was not found."),
            SpawnError::Other(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for SpawnError {}

/// What the person is told when the helper has gone. pkexec's own codes
/// cover the two outcomes of its prompt.
fn exit_reason(code: Option<i32>) -> String {
    match code {
        Some(0) => "The helper has exited.".to_string(),
        Some(126) => "The password prompt was dismissed, so nothing can run as root.".to_string(),
        Some(127) => "Not authorised to run PinnacleCyPat as root.".to_string(),
        Some(code) => format!("The helper exited with status {code}."),
        None => "The helper was killed.".to_string(),
    }
}

type Answer = Result<Value, String>;

#[derive(Default)]
struct Pending {
    waiting: HashMap<u64, oneshot::Sender<Answer>>,
    /// Set once the helper's output has ended. Checked under the same lock a
    /// request registers under, so no request can wait for a reply that will
    /// never come.
    closed: Option<String>,
}

/// The request/reply half of the protocol, independent of how the pipes were
/// made so tests can drive it over in-memory streams.
struct Connection {
    out: mpsc::UnboundedSender<String>,
    pending: Mutex<Pending>,
    next_id: AtomicU64,
    malformed: AtomicUsize,
}

impl Connection {
    fn start<W: AsyncWrite + Unpin + Send + 'static>(runtime: &Runtime, input: W) -> Arc<Self> {
        let (out, queued) = mpsc::unbounded_channel();
        runtime.spawn(async move {
            if let Err(e) = protocol::write_lines(input, queued).await {
                eprintln!("PinnacleCyPat: could not write to the helper: {e}");
            }
        });
        Arc::new(Self {
            out,
            pending: Mutex::new(Pending::default()),
            next_id: AtomicU64::new(1),
            malformed: AtomicUsize::new(0),
        })
    }

    /// Send one request and wait for the reply carrying its id.
    async fn request(&self, op: Op) -> Answer {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = lock(&self.pending);
            if let Some(reason) = &pending.closed {
                return Err(reason.clone());
            }
            pending.waiting.insert(id, tx);
        }
        if self
            .out
            .send(protocol::to_line(&Request { id, op }))
            .is_err()
        {
            lock(&self.pending).waiting.remove(&id);
            return Err("The helper is not accepting requests.".to_string());
        }
        match rx.await {
            Ok(answer) => answer,
            // Dropped by `close`, which leaves the reason behind.
            Err(_) => Err(lock(&self.pending)
                .closed
                .clone()
                .unwrap_or_else(|| "The helper has gone.".to_string())),
        }
    }

    /// Read the helper's messages until its output ends: snapshots to the
    /// GUI, replies to whoever is waiting on that id.
    async fn read<R: AsyncRead + Unpin>(&self, output: R, snapshots: std_mpsc::Sender<Snapshot>) {
        let mut lines = BufReader::new(output).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            match serde_json::from_str::<Message>(&line) {
                Ok(Message::Snapshot { snapshot }) => {
                    // A GUI that dropped its receiver still gets its replies.
                    let _ = snapshots.send(*snapshot);
                }
                Ok(Message::Reply(reply)) => {
                    let waiter = reply
                        .id
                        .and_then(|id| lock(&self.pending).waiting.remove(&id));
                    match waiter {
                        Some(waiter) => {
                            let _ = waiter.send(reply.into_result());
                        }
                        // An answer to a line the helper could not read, or
                        // to nobody: a bug on one side, worth seeing.
                        None => eprintln!("PinnacleCyPat: unmatched helper reply: {line}"),
                    }
                }
                Err(e) => {
                    self.malformed.fetch_add(1, Ordering::Relaxed);
                    eprintln!("PinnacleCyPat: not a helper message ({e}): {line}");
                }
            }
        }
    }

    /// Fail every waiting request with `reason`, and every later one.
    fn close(&self, reason: String) {
        let mut pending = lock(&self.pending);
        pending.closed.get_or_insert(reason);
        // Dropping the senders wakes each waiter, which reads the reason.
        pending.waiting.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Reply;
    use crate::test_support::{SlowPlatform, TestPlatform, log_dir, state};
    use pinnacle_core::session::AppState;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn next(rx: &std_mpsc::Receiver<Snapshot>) -> Snapshot {
        rx.recv_timeout(Duration::from_secs(10))
            .expect("no snapshot")
    }

    /// The helper's side of a connection, played by the test: requests as
    /// they arrive, and a way to answer them in any order.
    #[test]
    fn replies_reach_the_request_with_their_id_whatever_order_they_arrive_in() {
        let rt = runtime().unwrap();
        let (client_w, helper_r) = tokio::io::duplex(1 << 16);
        let (mut helper_w, client_r) = tokio::io::duplex(1 << 16);
        let conn = Connection::start(&rt, client_w);
        let (snap_tx, snap_rx) = std_mpsc::channel();
        let reader = conn.clone();
        rt.spawn(async move {
            reader.read(client_r, snap_tx).await;
            reader.close("The helper closed its output.".to_string());
        });

        let (first, second, requests) = rt.block_on(async {
            let mut requests = BufReader::new(helper_r).lines();
            let a = tokio::spawn({
                let c = conn.clone();
                async move {
                    c.request(Op::Log {
                        kind: KindName::Preview,
                    })
                    .await
                }
            });
            let first: Request =
                serde_json::from_str(&requests.next_line().await.unwrap().unwrap()).unwrap();
            let b = tokio::spawn({
                let c = conn.clone();
                async move { c.request(Op::Quit).await }
            });
            let second: Request =
                serde_json::from_str(&requests.next_line().await.unwrap().unwrap()).unwrap();
            assert_ne!(first.id, second.id);
            // Answer the second first, with a snapshot and a stray line in
            // between.
            let snap = crate::api::snapshot(&state(true), "Linux", std::time::Instant::now());
            for line in [
                protocol::to_line(&Message::Reply(Reply::ok(second.id, Value::from("two")))),
                protocol::to_line(&Message::Snapshot {
                    snapshot: Box::new(snap),
                }),
                "not json".to_string(),
                protocol::to_line(&Message::Reply(Reply::err(Some(first.id), "one"))),
            ] {
                helper_w
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .unwrap();
            }
            (a.await.unwrap(), b.await.unwrap(), (first, second))
        });
        assert_eq!(first, Err("one".to_string()), "{requests:?}");
        assert_eq!(second, Ok(Value::from("two")));
        assert_eq!(next(&snap_rx).platform, "Linux");
        assert_eq!(conn.malformed.load(Ordering::Relaxed), 1);

        // The helper goes away: a waiting request and every later one fail
        // with the reason rather than hanging.
        let waiting = rt.spawn({
            let c = conn.clone();
            async move { c.request(Op::Quit).await }
        });
        drop(helper_w);
        let err = rt.block_on(waiting).unwrap().unwrap_err();
        assert!(err.contains("closed its output"), "{err}");
        let later = rt.block_on(conn.request(Op::Quit)).unwrap_err();
        assert!(later.contains("closed its output"), "{later}");
        rt.shutdown_background();
    }

    #[test]
    fn pkexecs_exit_codes_are_explained() {
        assert!(exit_reason(Some(126)).contains("dismissed"));
        assert!(exit_reason(Some(127)).contains("Not authorised"));
        assert!(exit_reason(Some(3)).contains('3'));
        assert!(exit_reason(None).contains("killed"));
    }

    #[test]
    fn a_missing_program_is_reported_as_not_found() {
        let command = std::process::Command::new("/nonexistent/pinnacle-no-such-program");
        let Err(e) = Client::<TestPlatform>::spawn(command) else {
            panic!("spawned a program that does not exist");
        };
        assert_eq!(e, SpawnError::NotFound);
    }

    #[test]
    fn a_helper_that_exits_at_once_closes_the_snapshots_and_says_why() {
        // `false` stands in for pkexec refusing: it reads nothing, writes
        // nothing and exits non-zero.
        let client = Client::<TestPlatform>::spawn(std::process::Command::new("false")).unwrap();
        let rx = client.snapshots().unwrap();
        assert!(
            rx.recv_timeout(Duration::from_secs(10)).is_err(),
            "no snapshot"
        );
        let err = client
            .block_on(client.act(WebAction::Discover))
            .unwrap_err();
        assert!(err.contains("status 1"), "{err}");
        assert!(client.closed().is_some());
        client.block_on(client.quit()).unwrap();
    }

    #[test]
    fn the_in_process_client_carries_out_actions_and_streams_snapshots() {
        let ctl = Arc::new(Controller::<TestPlatform>::with_state(state(true)));
        let client = Client::from_controller(ctl).unwrap();
        let rx = client.snapshots().unwrap();
        assert!(client.snapshots().is_none(), "handed out once");
        assert_eq!(next(&rx).platform, "Test");
        client
            .block_on(client.act(WebAction::SetSelected {
                index: 0,
                on: false,
            }))
            .unwrap();
        let snap = loop {
            let s = next(&rx);
            if !s.tasks[0].selected {
                break s;
            }
        };
        assert!(!snap.gate.ok);
        let err = client
            .block_on(client.act(WebAction::StartReal))
            .unwrap_err();
        assert!(err.contains("dry run"), "{err}");
        let dir = env!("CARGO_MANIFEST_DIR").to_string();
        let listing = client.block_on(client.ls(Some(dir), false)).unwrap();
        assert!(
            listing
                .listing
                .entries
                .iter()
                .any(|e| e.name == "Cargo.toml")
        );
        assert!(client.block_on(client.log(KindName::Real)).is_err());
        client.block_on(client.quit()).unwrap();
        assert_eq!(client.malformed_lines(), 0);
        assert!(client.closed().is_none());
    }

    #[test]
    fn the_in_process_client_runs_a_dry_run_to_its_log() {
        let rt = runtime().unwrap();
        let _gate = rt.block_on(crate::test_support::engine_gate());
        let ctl = Arc::new(
            Controller::<SlowPlatform>::with_state(AppState::new(
                SlowPlatform::tasks(),
                false,
                "root",
                "",
            ))
            .with_log_dir(log_dir("client_dry_run")),
        );
        let client = Client::from_controller(ctl).unwrap();
        let rx = client.snapshots().unwrap();
        client.block_on(async {
            client.act(WebAction::SelectAll { on: true }).await.unwrap();
            client.act(WebAction::StartPreview).await.unwrap();
        });
        let summary = loop {
            if let Some(run) = next(&rx).preview
                && let Some(summary) = run.summary
            {
                break summary;
            }
        };
        assert!(!summary.cancelled);
        assert_eq!(summary.results.len(), 4);
        let log = client.block_on(client.log(KindName::Preview)).unwrap();
        assert!(!log.is_empty());
        client.block_on(client.quit()).unwrap();
        drop(client);
        rt.shutdown_background();
    }
}

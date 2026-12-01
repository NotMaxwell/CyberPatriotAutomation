// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! `--helper`: the controller behind a pipe, for a GUI that runs as the person
//! and starts this as root through `pkexec`.
//!
//! The split is the web UI's - an unprivileged front end, a root process that
//! owns the session - with stdio in place of loopback HTTP: no port, no token,
//! nothing another local user can connect to, because the only way in is the
//! pipe the GUI holds. The wire format is in [`crate::protocol`].
//!
//! The helper stops when the GUI says `quit` or closes the pipe (the window
//! closed or the GUI crashed), but never under a running task: the run is
//! cancelled, its current task finishes, its summary and log are written, and
//! only then does the helper exit - the rule the web server follows.

use std::sync::Arc;

use pinnacle_core::platform::Platform;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::sync::mpsc;

use crate::api::WebAction;
use crate::controller::Controller;
use crate::protocol::{self, Message, Op, Reply, Request};

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The GUI sent `quit`.
    Quit,
    /// The GUI closed stdin.
    Closed,
}

type Lines = mpsc::UnboundedSender<String>;

fn send(out: &Lines, message: &Message) {
    // A send only fails once the writer has stopped, which it does when the
    // GUI's end of the pipe is gone; there is nobody left to tell.
    let _ = out.send(protocol::to_line(message));
}

fn reply(out: &Lines, reply: Reply) {
    send(out, &Message::Reply(reply));
}

fn snapshot<P: Platform + 'static>(ctl: &Controller<P>) -> Message {
    Message::Snapshot {
        snapshot: Box::new(ctl.snapshot()),
    }
}

/// Serve the protocol over stdin and stdout until the GUI quits or goes away.
///
/// Starts where the GUI starts, looking for the README. Must run inside a
/// tokio runtime; returns once any run has stopped and every line is written.
pub async fn serve_stdio<P: Platform + 'static>() -> std::io::Result<Exit> {
    let output = protocol_stdout()?;
    let ctl = Controller::<P>::new();
    let _ = ctl.act(WebAction::Discover);
    Ok(serve(ctl, tokio::io::stdin(), output).await)
}

/// Serve the protocol on `input` and `output` until `quit` or end of input.
pub async fn serve<P, R, W>(ctl: Arc<Controller<P>>, input: R, output: W) -> Exit
where
    P: Platform + 'static,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out, queued) = mpsc::unbounded_channel();
    let writer = tokio::spawn(async move {
        if let Err(e) = protocol::write_lines(output, queued).await {
            eprintln!("pinnacle-cypat --helper: could not write to the GUI: {e}");
        }
    });
    // The web UI's event stream, minus HTTP.
    let pusher = tokio::spawn(crate::watch_snapshots(ctl.clone(), {
        let out = out.clone();
        move |snapshot| {
            out.send(protocol::to_line(&Message::Snapshot {
                snapshot: Box::new(snapshot),
            }))
            .is_ok()
        }
    }));
    let ticker = tokio::spawn(ctl.clone().tick());

    let mut lines = BufReader::new(input).lines();
    let exit = loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break Exit::Closed,
            Err(e) => {
                // Unreadable stdin (invalid UTF-8 is one way) leaves no way to
                // hear the GUI again, which is the same as it having gone.
                eprintln!("pinnacle-cypat --helper: could not read from the GUI: {e}");
                break Exit::Closed;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let Request { id, op } = match protocol::parse_request(&line) {
            Ok(request) => request,
            Err((id, error)) => {
                reply(&out, Reply::err(id, error));
                continue;
            }
        };
        match op {
            Op::Quit => {
                reply(&out, Reply::ok(id, serde_json::Value::Null));
                break Exit::Quit;
            }
            // Answered in order, on this loop: an action changes the state the
            // next one is checked against.
            Op::Action { action } => reply(
                &out,
                match ctl.act(action) {
                    Ok(()) => Reply::ok(id, serde_json::Value::Null),
                    Err(e) => Reply::err(Some(id), e),
                },
            ),
            // Off the loop: a listing of a slow network mount must not hold up
            // the cancel the person clicks while it loads.
            Op::Ls { path, readme_only } => {
                let (ctl, out) = (ctl.clone(), out.clone());
                tokio::spawn(async move {
                    let answer = ctl
                        .ls(path, readme_only)
                        .await
                        .and_then(|l| serde_json::to_value(l).map_err(|e| e.to_string()));
                    reply(&out, answer_for(id, answer));
                });
            }
            Op::Log { kind } => {
                let (ctl, out) = (ctl.clone(), out.clone());
                tokio::spawn(async move {
                    let answer = ctl.log(kind).await.map(serde_json::Value::String);
                    reply(&out, answer_for(id, answer));
                });
            }
        }
    };

    if ctl.run_in_progress() {
        eprintln!(
            "pinnacle-cypat --helper: {}; cancelling the run after the current task.",
            match exit {
                Exit::Quit => "quit",
                Exit::Closed => "the GUI closed the pipe",
            }
        );
    }
    ctl.stop_run().await;
    ticker.abort();
    pusher.abort();
    let _ = pusher.await;
    // The final state, in full: the coalescing pusher may have been waiting
    // out its gap when the run ended, and the GUI (if still there) should see
    // how it ended.
    send(&out, &snapshot(&ctl));
    drop(out);
    // `ls` and `log` tasks still running hold their own senders; the writer
    // finishes once they have replied.
    let _ = writer.await;
    exit
}

fn answer_for(id: u64, answer: Result<serde_json::Value, String>) -> Reply {
    match answer {
        Ok(value) => Reply::ok(id, value),
        Err(e) => Reply::err(Some(id), e),
    }
}

/// Where protocol lines go, with stdout made safe first.
///
/// A stray `println!` - or a child process that inherits stdout, such as a
/// package manager a task runs - would put a line on the pipe the GUI parses
/// as JSON. So the real stdout is moved to a private descriptor that only the
/// writer holds, and descriptor 1 is pointed at stderr, where anything else
/// written lands in the GUI's log rather than its protocol stream.
#[cfg(unix)]
fn protocol_stdout() -> std::io::Result<Box<dyn AsyncWrite + Unpin + Send>> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain descriptor calls on 1 and 2, checked for failure. The new
    // descriptor is close-on-exec, so child processes cannot write to it, and
    // it is owned by exactly one `File` from here on.
    let fd = unsafe {
        let fd = libc::fcntl(1, libc::F_DUPFD_CLOEXEC, 3);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::dup2(2, 1) < 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        fd
    };
    // SAFETY: `fd` was just created above and nothing else owns it.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    Ok(Box::new(tokio::fs::File::from_std(file)))
}

/// Windows runs the GUI elevated and in process, never this helper; stdout is
/// used as it is so `--helper` still behaves there for testing.
#[cfg(not(unix))]
fn protocol_stdout() -> std::io::Result<Box<dyn AsyncWrite + Unpin + Send>> {
    Ok(Box::new(tokio::io::stdout()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Snapshot;
    use crate::test_support::{SLOW_TASK, SlowPlatform, TestPlatform, log_dir, state};
    use pinnacle_core::session::AppState;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncWriteExt, DuplexStream};

    /// A test end of the pipe: what the GUI writes, and what it reads.
    struct Gui {
        to_helper: Option<DuplexStream>,
        from_helper: tokio::io::Lines<BufReader<DuplexStream>>,
    }

    impl Gui {
        async fn send(&mut self, line: &str) {
            let w = self.to_helper.as_mut().unwrap();
            w.write_all(line.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }

        /// The next message. Panics on a line that is not one, which is the
        /// point: the helper's stdout must carry nothing else.
        async fn next(&mut self) -> Option<Message> {
            let line = tokio::time::timeout(Duration::from_secs(10), self.from_helper.next_line())
                .await
                .expect("the helper went quiet")
                .unwrap()?;
            Some(
                serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("not a message: {line}: {e}")),
            )
        }

        /// Read until a snapshot satisfies `done`, collecting replies seen on
        /// the way.
        async fn until(
            &mut self,
            replies: &mut Vec<Reply>,
            done: impl Fn(&Snapshot) -> bool,
        ) -> Snapshot {
            loop {
                match self.next().await.expect("the helper stopped") {
                    Message::Snapshot { snapshot } if done(&snapshot) => return *snapshot,
                    Message::Snapshot { .. } => {}
                    Message::Reply(r) => replies.push(r),
                }
            }
        }
    }

    fn start<P: Platform + 'static>(
        ctl: Arc<Controller<P>>,
    ) -> (Gui, tokio::task::JoinHandle<Exit>) {
        let (gui_w, helper_r) = tokio::io::duplex(1 << 16);
        let (helper_w, gui_r) = tokio::io::duplex(1 << 20);
        let served = tokio::spawn(serve(ctl, helper_r, helper_w));
        let gui = Gui {
            to_helper: Some(gui_w),
            from_helper: BufReader::new(gui_r).lines(),
        };
        (gui, served)
    }

    async fn finish(served: tokio::task::JoinHandle<Exit>) -> Exit {
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .expect("the helper did not exit")
            .unwrap()
    }

    #[tokio::test]
    async fn the_helper_snapshots_first_then_answers_each_request_by_its_id() {
        let ctl = Arc::new(Controller::<TestPlatform>::with_state(state(true)));
        let (mut gui, served) = start(ctl);
        let Some(Message::Snapshot { snapshot }) = gui.next().await else {
            panic!("the first line must be a snapshot");
        };
        assert_eq!(snapshot.platform, "Test");

        gui.send(r#"{"id":7,"op":"action","action":{"type":"set_tab","tab":"run"}}"#)
            .await;
        gui.send(r#"{"id":8,"op":"action","action":{"type":"start_real"}}"#)
            .await;
        // Through serde: pasted raw, a Windows path's backslashes are invalid
        // JSON escapes and request 9 never arrives.
        let ls = serde_json::json!({"id": 9, "op": "ls", "path": env!("CARGO_MANIFEST_DIR")});
        gui.send(&ls.to_string()).await;
        gui.send(r#"{"id":10,"op":"ls","path":"relative"}"#).await;
        gui.send(r#"{"id":11,"op":"log","kind":"preview"}"#).await;
        gui.send(r#"{"id":12,"op":"fly"}"#).await;
        gui.send("garbage").await;
        gui.send("").await;
        gui.send(r#"{"id":13,"op":"quit"}"#).await;
        gui.to_helper = None;

        let mut replies = HashMap::new();
        let mut anonymous = Vec::new();
        let mut last = None;
        while let Some(message) = gui.next().await {
            match message {
                Message::Reply(Reply { id: None, .. }) => anonymous.push(message),
                Message::Reply(r) => assert!(
                    replies.insert(r.id.unwrap(), r).is_none(),
                    "one reply per id"
                ),
                Message::Snapshot { snapshot } => last = Some(snapshot),
            }
        }
        assert_eq!(finish(served).await, Exit::Quit);

        assert!(replies[&7].ok);
        assert!(replies[&7].clone().into_result().unwrap().is_null());
        let refused = replies[&8].clone().into_result().unwrap_err();
        assert!(refused.contains("dry run"), "{refused}");
        let listing = replies[&9].clone().into_result().unwrap();
        assert!(
            listing["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == "Cargo.toml")
        );
        assert_eq!(listing["roots"][0], pinnacle_core::files::roots()[0]);
        assert!(
            replies[&10]
                .clone()
                .into_result()
                .unwrap_err()
                .contains("absolute")
        );
        assert!(
            replies[&11]
                .clone()
                .into_result()
                .unwrap_err()
                .contains("no dry run log")
        );
        assert!(!replies[&12].ok);
        assert!(replies[&13].ok);
        assert_eq!(
            anonymous.len(),
            1,
            "the garbage line, and not the blank one"
        );
        assert_eq!(
            format!("{:?}", last.unwrap().tab),
            "Run",
            "the action took effect"
        );
    }

    #[tokio::test]
    async fn closing_stdin_with_no_run_exits_at_once() {
        let ctl = Arc::new(Controller::<TestPlatform>::with_state(state(true)));
        let (mut gui, served) = start(ctl);
        gui.next().await;
        gui.to_helper = None;
        assert_eq!(finish(served).await, Exit::Closed);
        while let Some(message) = gui.next().await {
            assert!(matches!(message, Message::Snapshot { .. }));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closing_stdin_during_a_run_cancels_it_and_waits_for_the_current_task() {
        let _gate = crate::test_support::engine_gate().await;
        let ctl = Arc::new(
            Controller::<SlowPlatform>::with_state(AppState::new(
                SlowPlatform::tasks(),
                false,
                "root",
                "",
            ))
            .with_log_dir(log_dir("eof_during_run")),
        );
        let (mut gui, served) = start(ctl.clone());
        let mut replies = Vec::new();
        gui.send(r#"{"id":1,"op":"action","action":{"type":"select_all","on":true}}"#)
            .await;
        gui.send(r#"{"id":2,"op":"action","action":{"type":"start_preview"}}"#)
            .await;
        gui.until(&mut replies, |s| s.active.is_some()).await;
        assert!(replies.iter().all(|r| r.ok), "{replies:?}");

        let closed = Instant::now();
        gui.to_helper = None;
        let mut last = None;
        while let Some(message) = gui.next().await {
            if let Message::Snapshot { snapshot } = message {
                last = Some(snapshot);
            }
        }
        assert_eq!(finish(served).await, Exit::Closed);
        assert!(!ctl.run_in_progress(), "exited under a running task");
        assert!(closed.elapsed() < SLOW_TASK * 3, "waited for the whole run");

        let last = last.expect("a final snapshot");
        assert!(last.active.is_none());
        let run = last.preview.unwrap();
        assert!(run.finished && run.cancel_requested);
        let summary = run.summary.expect("the summary was written");
        assert!(summary.cancelled);
        assert!(
            summary.results.len() < 4,
            "{} tasks ran",
            summary.results.len()
        );
        assert!(
            std::path::Path::new(&summary.log_path).is_file(),
            "the log was written"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quit_during_a_run_also_lets_the_current_task_finish() {
        let _gate = crate::test_support::engine_gate().await;
        let ctl = Arc::new(
            Controller::<SlowPlatform>::with_state(AppState::new(
                SlowPlatform::tasks(),
                false,
                "root",
                "",
            ))
            .with_log_dir(log_dir("quit_during_run")),
        );
        let (mut gui, served) = start(ctl.clone());
        let mut replies = Vec::new();
        gui.send(r#"{"id":1,"op":"action","action":{"type":"select_all","on":true}}"#)
            .await;
        gui.send(r#"{"id":2,"op":"action","action":{"type":"start_preview"}}"#)
            .await;
        gui.until(&mut replies, |s| s.active.is_some()).await;
        gui.send(r#"{"id":3,"op":"quit"}"#).await;
        assert_eq!(finish(served).await, Exit::Quit);
        let snap = ctl.snapshot();
        assert!(snap.preview.unwrap().summary.unwrap().cancelled);
    }
}

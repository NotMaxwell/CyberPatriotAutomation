// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The root helper's wire format: newline-delimited JSON over its stdin and
//! stdout. `docs/helper-protocol.md` is the reference; this is the code.
//!
//! GUI -> helper, one request per line, each with an id the GUI chooses:
//!
//! ```text
//! {"id":1,"op":"action","action":{"type":"select_all","on":true}}
//! {"id":2,"op":"ls","path":"/home/user/Desktop","readme_only":true}
//! {"id":3,"op":"log","kind":"preview"}
//! {"id":4,"op":"quit"}
//! ```
//!
//! Helper -> GUI, one message per line:
//!
//! ```text
//! {"type":"snapshot","snapshot":{...}}
//! {"type":"reply","id":1,"ok":true,"result":null}
//! {"type":"reply","id":3,"ok":false,"error":"There is no dry run log yet."}
//! ```
//!
//! A snapshot is sent on start and after every change, at most five a second,
//! and is exactly the web UI's snapshot. Every request gets one reply carrying
//! its id; replies to `ls` and `log` can overtake an earlier `action` reply
//! because they are answered off the request loop, which is why the ids exist.
//! A line that is not a request gets a reply too, with the id if one could be
//! read and `null` if not, so a GUI bug shows as an error rather than a hang.
//!
//! JSON escapes newlines inside strings, so one `serde_json::to_string` is
//! always exactly one line.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::api::{KindName, Snapshot, WebAction};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// Carry out an action; the result is `null`.
    Action { action: WebAction },
    /// List a directory; the result is the web UI's `/api/ls` listing. With
    /// no path, the browsers' usual starting directory.
    Ls {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        readme_only: bool,
    },
    /// The text of a run's log; the result is a string.
    Log { kind: KindName },
    /// Stop: cancel any run, wait for its current task, then exit.
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Snapshot { snapshot: Box<Snapshot> },
    Reply(Reply),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    /// `None` only for a line whose id could not be read.
    pub id: Option<u64>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Reply {
    /// A success. The result is always written, as `null` when there is
    /// nothing to return, so `ok` and `result` arrive together.
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            id: Some(id),
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<u64>, error: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(error.into()),
        }
    }

    /// The reply as the caller sees it. A `"result":null` reads back as
    /// `None`, so a missing result is `null` too.
    pub fn into_result(self) -> Result<Value, String> {
        if self.ok {
            Ok(self.result.unwrap_or(Value::Null))
        } else {
            Err(self
                .error
                .unwrap_or_else(|| "The helper refused without saying why.".to_string()))
        }
    }
}

/// Read one request line. On failure, the id if the line had a readable one,
/// so the error can still be answered against the right request.
pub fn parse_request(line: &str) -> Result<Request, (Option<u64>, String)> {
    let value: Value =
        serde_json::from_str(line).map_err(|e| (None, format!("Malformed request: {e}")))?;
    let id = value.get("id").and_then(Value::as_u64);
    serde_json::from_value(value).map_err(|e| (id, format!("Malformed request: {e}")))
}

/// One message as one line, without the newline.
pub fn to_line<T: Serialize>(message: &T) -> String {
    // Every type sent here serialises infallibly (no maps with non-string
    // keys, no failing Serialize impls); the fallback only keeps a future
    // mistake from killing the transport.
    serde_json::to_string(message).unwrap_or_else(|e| {
        to_line(&Message::Reply(Reply::err(
            None,
            format!("Could not serialise a message: {e}"),
        )))
    })
}

/// Write each queued line, newline-terminated and flushed, until every sender
/// is gone. Flushed per line because the other end reads line by line and a
/// buffered snapshot is a frozen window.
pub(crate) async fn write_lines<W: AsyncWrite + Unpin>(
    mut out: W,
    mut lines: mpsc::UnboundedReceiver<String>,
) -> std::io::Result<()> {
    while let Some(mut line) = lines.recv().await {
        line.push('\n');
        out.write_all(line.as_bytes()).await?;
        out.flush().await?;
    }
    out.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::CONTRACT_ACTIONS;
    use crate::test_support::state;

    fn request(json: &str) -> Request {
        parse_request(json).unwrap_or_else(|e| panic!("{json}: {e:?}"))
    }

    #[test]
    fn every_op_parses_with_its_id() {
        let r = request(
            r#"{"id":1,"op":"action","action":{"type":"use_readme","path":"/opt/CyberPatriot/README.html"}}"#,
        );
        assert_eq!(r.id, 1);
        assert!(
            matches!(r.op, Op::Action { action: WebAction::UseReadme { path } } if path.ends_with("README.html"))
        );
        let r = request(r#"{"id":2,"op":"ls","path":"/home","readme_only":true}"#);
        assert!(matches!(
            r.op,
            Op::Ls { path: Some(p), readme_only: true } if p == "/home"
        ));
        let r = request(r#"{"id":3,"op":"ls"}"#);
        assert!(matches!(
            r.op,
            Op::Ls {
                path: None,
                readme_only: false
            }
        ));
        let r = request(r#"{"id":4,"op":"log","kind":"real"}"#);
        assert!(matches!(
            r.op,
            Op::Log {
                kind: KindName::Real
            }
        ));
        let r = request(r#"{"id":18446744073709551615,"op":"quit"}"#);
        assert_eq!(r.id, u64::MAX);
        assert!(matches!(r.op, Op::Quit));
    }

    #[test]
    fn every_contract_action_parses_inside_an_action_op() {
        for (i, action) in CONTRACT_ACTIONS.iter().enumerate() {
            let line = format!(r#"{{"id":{i},"op":"action","action":{action}}}"#);
            let r = request(&line);
            assert_eq!(r.id, i as u64);
            assert!(matches!(r.op, Op::Action { .. }), "{line}");
        }
    }

    #[test]
    fn requests_survive_a_round_trip_through_a_line() {
        for json in [
            r#"{"id":1,"op":"action","action":{"type":"select_all","on":true}}"#,
            r#"{"id":2,"op":"ls","path":"/x","readme_only":true}"#,
            r#"{"id":3,"op":"log","kind":"preview"}"#,
            r#"{"id":4,"op":"quit"}"#,
        ] {
            let line = to_line(&request(json));
            assert!(!line.contains('\n'));
            let a: Value = serde_json::from_str(json).unwrap();
            let b: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(a, b, "{json} -> {line}");
        }
    }

    #[test]
    fn a_bad_request_keeps_its_id_when_one_can_be_read() {
        let (id, e) = parse_request(r#"{"id":7,"op":"launch"}"#).unwrap_err();
        assert_eq!(id, Some(7));
        assert!(e.contains("Malformed"), "{e}");
        let (id, _) =
            parse_request(r#"{"id":8,"op":"action","action":{"type":"nope"}}"#).unwrap_err();
        assert_eq!(id, Some(8));
        assert_eq!(parse_request(r#"{"op":"quit"}"#).unwrap_err().0, None);
        assert_eq!(
            parse_request(r#"{"id":"9","op":"quit"}"#).unwrap_err().0,
            None
        );
        assert_eq!(parse_request("not json").unwrap_err().0, None);
    }

    #[test]
    fn replies_serialise_with_type_id_and_ok() {
        let ok: Value =
            serde_json::from_str(&to_line(&Message::Reply(Reply::ok(5, Value::Null)))).unwrap();
        assert_eq!(
            ok,
            serde_json::json!({"type":"reply","id":5,"ok":true,"result":null})
        );
        let err: Value =
            serde_json::from_str(&to_line(&Message::Reply(Reply::err(Some(6), "no")))).unwrap();
        assert_eq!(
            err,
            serde_json::json!({"type":"reply","id":6,"ok":false,"error":"no"})
        );
        let anon: Value =
            serde_json::from_str(&to_line(&Message::Reply(Reply::err(None, "?")))).unwrap();
        assert!(anon["id"].is_null());
    }

    #[test]
    fn replies_read_back_into_the_callers_result() {
        for reply in [
            Reply::ok(1, Value::Null),
            Reply::ok(2, serde_json::json!({"path":"/"})),
            Reply::err(Some(3), "refused"),
        ] {
            let line = to_line(&Message::Reply(reply.clone()));
            let Message::Reply(back) = serde_json::from_str(&line).unwrap() else {
                panic!("{line}");
            };
            assert_eq!(back.id, reply.id);
            assert_eq!(back.into_result(), reply.into_result());
        }
    }

    #[test]
    fn a_snapshot_message_carries_the_web_snapshot_unchanged() {
        let snap = crate::api::snapshot(&state(true), "Linux", std::time::Instant::now());
        let web = serde_json::to_value(&snap).unwrap();
        let line = to_line(&Message::Snapshot {
            snapshot: Box::new(snap),
        });
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "snapshot");
        assert_eq!(v["snapshot"], web);
        let Message::Snapshot { snapshot } = serde_json::from_str(&line).unwrap() else {
            panic!("{line}");
        };
        assert_eq!(snapshot.tasks.len(), 3);
    }

    #[tokio::test]
    async fn queued_lines_are_written_one_per_line_in_order() {
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send("{\"a\":1}".to_string()).unwrap();
        tx.send("{\"b\":2}".to_string()).unwrap();
        drop(tx);
        let mut out = Vec::new();
        write_lines(&mut out, rx).await.unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "{\"a\":1}\n{\"b\":2}\n");
    }
}

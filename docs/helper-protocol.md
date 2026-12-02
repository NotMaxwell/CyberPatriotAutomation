# The root helper protocol (`pinnacle-cypat --helper`)

A native Linux GUI runs as the logged-in person: root cannot open a window on
Ubuntu's Wayland session. The changes it asks for need root, so the GUI starts a
small helper as root and talks to it over a pipe:

```
pkexec /usr/local/bin/pinnacle-cypat --helper
```

The helper is the web UI's controller (`pinnacle_frontend::Controller`) with
stdio in place of loopback HTTP. There is no port and no token: the only way in
is the pipe the GUI holds. The code is `rust/crates/frontend/src/protocol.rs`
(wire format), `helper.rs` (the helper) and `client.rs` (the GUI's side).

## Framing

Newline-delimited JSON, UTF-8, one object per line, both directions. JSON
escapes newlines inside strings, so a message never spans lines.

**The helper's stdout carries nothing but protocol lines.** On start it moves
its real stdout to a private close-on-exec descriptor and points descriptor 1
at stderr, so a stray print, or a child process that inherits stdout, lands in
the log rather than the protocol stream. Diagnostics go to stderr, which the
client leaves inherited.

## GUI -> helper: requests

Every request has an `id` (an unsigned 64-bit integer the GUI chooses, unique
among its outstanding requests) and an `op`.

| Request | Result on success |
|---|---|
| `{"id":1,"op":"action","action":{...}}` | `null` |
| `{"id":2,"op":"ls","path":"/home/user/Desktop","readme_only":true}` | a listing |
| `{"id":3,"op":"log","kind":"preview"}` | the run log's text, a string |
| `{"id":4,"op":"quit"}` | `null` |

- `action` takes exactly the web UI's Action JSON (`WebAction` in `rust/crates/frontend/src/api.rs`; every accepted shape is
  listed in its tests' `CONTRACT_ACTIONS`):
  `{"type":"use_readme","path":"..."}`, `{"type":"select_all","on":true}`,
  `{"type":"start_preview"}` and the rest. A real run is refused unless the
  session's gate allows it and the confirmation is ticked, as in every front end.
- `ls`: `path` must be absolute; omitted or empty, the file browsers' usual
  starting directory. `readme_only` defaults to false. The result is the web
  UI's `/api/ls` body: `{"path":..,"parent":..,"entries":[{"name","path","is_dir","readme_like"}],"roots":[..]}`.
- `log`: `kind` is `"preview"` or `"real"`; an error until that run's log exists.
- `quit`: see **Exit** below.

## Helper -> GUI: messages

```
{"type":"snapshot","snapshot":{...}}
{"type":"reply","id":1,"ok":true,"result":null}
{"type":"reply","id":3,"ok":false,"error":"There is no dry run log yet."}
```

- **snapshot**: sent once on start and after every change, coalesced to at most
  five a second. The object is exactly the web UI's Snapshot JSON. The last
  message before the helper exits is always a snapshot of the final state.
- **reply**: one per request, carrying its `id`. `ok:true` always has `result`;
  `ok:false` always has `error`, a sentence to show the person. Actions are
  answered in the order sent; `ls` and `log` are answered off the request loop
  and can overtake them, so match replies by `id`, not by order.
- A line that is not a valid request is answered with `ok:false`, with its `id`
  if one could be read and `"id":null` otherwise.

## Start and privilege

The helper starts where the GUI starts: looking for the README (a `discover`
action), and sends its first snapshot. It does not check that it is root; like
the web UI it reports `"privileged": false` in the snapshot when it is not, and
the session refuses a real run. A dry run works either way.

If `pkexec` refuses (exit 126, prompt dismissed; 127, not authorised) the helper
never starts: the GUI sees its stdout close without a snapshot, and the client
reports the reason (`Client::closed`).

## Exit

The helper exits on `quit` or when stdin reaches end of file - the GUI closed
the pipe, which is what happens when the window closes or the GUI crashes. It
never exits under a running task: the run is cancelled, the current task
finishes, the summary and run log are written, a final snapshot is sent, and
then it exits with status 0. Stray `ls`/`log` replies still in flight are
written first.

## The client

`pinnacle_frontend::Client<P>` is the GUI's side, one API for both backends:

```rust
Client::<Host>::spawn_helper(exe: &Path) -> Result<Client<Host>, String>   // pkexec <exe> --helper
Client::<Host>::spawn(command: std::process::Command) -> Result<_, SpawnError>  // as given, no pkexec
Client::<Host>::in_process() -> Result<Client<Host>, String>               // Windows: already elevated
client.snapshots() -> Option<std::sync::mpsc::Receiver<Snapshot>>          // once; closes when the helper goes
async client.act(WebAction) -> Result<(), String>
async client.ls(Option<String>, bool) -> Result<DirListing, String>
async client.log(KindName) -> Result<String, String>
async client.quit() -> Result<(), String>   // cancel any run, wait for it, wait for exit
client.block_on(future)                     // from a thread with no runtime
client.closed() -> Option<String>           // why the helper went away
```

The client owns a small tokio runtime, so the GUI does not need one; the async
methods only await tokio channels and can be awaited from any executor (GPUI's
included). If `pkexec` is not installed, `spawn_helper` says so by name rather
than falling back to `sudo`.

Installing the polkit policy that gives the prompt a proper message is in
[`packaging/linux/README.md`](../packaging/linux/README.md).

## Known gap: the invoking user

Under `sudo` the tool learns who ran it from `SUDO_USER`. That exempts that
account from account-permission changes, puts that user's Desktop first in the
README search, and sets where the file browser opens. `pkexec` sets `PKEXEC_UID`
instead, and nothing reads it yet. Until that is fixed (queue chunk G04), a real
run through the helper does not protect the operator's own account, and the fix
must land before any Linux desktop build ships. The helper ships in the CLI but
no released front end starts it.

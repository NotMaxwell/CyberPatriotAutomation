#!/usr/bin/env bash
# Copyright 2026 Maxwell McCormick
# SPDX-License-Identifier: Apache-2.0
#
# Screenshot the desktop app in a hooked state, under Xvfb.
#
#   rust/crates/desktop/shoot.sh <name> [VAR=value ...]
#   rust/crates/desktop/shoot.sh shell PINNACLE_GUI_README=$PWD/rust/crates/core/tests/corpus/06-ubuntu-22-exhibition-round.html
#
# Writes .scratch/desktop-shots/<name>.png (and <name>.log, the app's stderr)
# at the repository root. GPUI has no screenshot API, so this waits for the
# app to print PINNACLE_GUI_SETTLED (the hooks in src/hooks.rs reached their
# state and nothing is in flight), grabs the X root window with ImageMagick's
# `import`, and kills the app.
#
# Run it as root to get the in-process backend; as anyone else the app asks
# pkexec for the helper, which nobody can answer under Xvfb. No hook starts a
# real run, but a dry run writes its log to the Desktop: delete it afterwards.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
out="$root/.scratch/desktop-shots"
bin="$root/rust/target/debug/pinnacle-desktop"
timeout_secs="${SHOOT_TIMEOUT:-180}"

if [[ "${1:-}" == "--inner" ]]; then
    shift
    name="$1"
    shift
    log="$out/$name.log"
    env "$@" "$bin" 2>"$log" >/dev/null &
    pid=$!
    for ((i = 0; i < timeout_secs * 4; i++)); do
        if grep -q PINNACLE_GUI_SETTLED "$log"; then
            break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "shoot.sh: the app exited before settling; see $log" >&2
            exit 1
        fi
        sleep 0.25
    done
    if ! grep -q PINNACLE_GUI_SETTLED "$log"; then
        echo "shoot.sh: not settled after ${timeout_secs}s; capturing anyway" >&2
    fi
    import -window root "$out/$name.png"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    echo "$out/$name.png"
    exit 0
fi

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <name> [VAR=value ...]" >&2
    exit 2
fi
mkdir -p "$out"
(cd "$root/rust" && cargo build -q -p pinnacle-cypat-desktop)
# The screen is the window's size, so the capture is the window and nothing else.
exec xvfb-run -a -s "-screen 0 1240x820x24" "$0" --inner "$@"

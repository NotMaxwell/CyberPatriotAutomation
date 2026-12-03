#!/usr/bin/env bash
# =============================================================================
#  PinnacleCyPat - build, lint and test
#
#  Everything CI runs, in the order that fails fastest. Runs on Linux and on a
#  Windows host (Git Bash, MSVC). Each host compiles only its own platform's
#  code (Linux sees pinnacle-windows only through its non-Windows fallbacks;
#  Windows builds pinnacle-linux as an empty crate), so a clean `cargo test` on
#  one host proves nothing about the other platform's code. The last two steps
#  therefore type-check the other platform with clippy for its target. That
#  needs no linker, only `rustup target add`. A step prints "skipped" when its
#  target is missing or the host already covered it.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")/../rust"

host="$(rustc -vV | tr -d '\r' | sed -n 's/^host: //p')"
# Read once: `rustup ... | grep -q` under pipefail can fail by SIGPIPE.
installed="$(rustup target list --installed 2>/dev/null | tr -d '\r' || true)"
target_installed() { printf '%s\n' "$installed" | grep -qx "$1"; }

echo "==> fmt"
cargo fmt --check

echo "==> clippy (host: $host)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> test"
cargo test --workspace

echo "==> clippy (windows target, type-checks the #[cfg(windows)] paths)"
case "$host" in
    *-windows-*)
        echo "    skipped: the host passes above compiled them"
        ;;
    *)
        if target_installed x86_64-pc-windows-gnu; then
            cargo clippy -p pinnacle-core -p pinnacle-windows -p pinnacle-frontend -p pinnacle-cypat \
                --all-targets --target x86_64-pc-windows-gnu -- -D warnings
        else
            echo "    skipped: rustup target add x86_64-pc-windows-gnu"
        fi
        ;;
esac

echo "==> clippy (linux target, type-checks pinnacle-linux and the #[cfg(unix)] paths)"
# The desktop crate is left out: its build scripts compile C and need a Linux C compiler.
case "$host" in
    *-linux-*)
        echo "    skipped: the host passes above compiled them"
        ;;
    *)
        if target_installed x86_64-unknown-linux-gnu; then
            cargo clippy -p pinnacle-core -p pinnacle-windows -p pinnacle-linux -p pinnacle-frontend -p pinnacle-cypat \
                --all-targets --target x86_64-unknown-linux-gnu -- -D warnings
        else
            echo "    skipped: rustup target add x86_64-unknown-linux-gnu"
        fi
        ;;
esac

echo
echo "All checks passed."

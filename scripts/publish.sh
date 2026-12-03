#!/usr/bin/env bash
# =============================================================================
#  PinnacleCyPat - produce the shipping binaries
#
#  Windows: three exes (pinnacle-cypat, pinnacle-cypat-gui, pinnacle-desktop).
#  On a Windows host (Git Bash) they are built for MSVC, with the static C
#  runtime from rust/.cargo/config.toml. On Linux they are cross-compiled for
#  the GNU target with the mingw linker (the msvc target needs Microsoft's
#  linker, which is not available there). Every exe is then checked for DLLs
#  that a clean Windows Server 2019 does not have: icuuc.dll is Windows 10
#  1903+, and vcruntime140.dll is a redistributable, so an exe that imports
#  either does not start on the image and says nothing useful about why.
#
#  Linux: musl, not glibc, and deliberately. A glibc build links against
#  whatever the *build* machine has, and a binary built on a current distribution
#  requires GLIBC_2.39 while Ubuntu 22.04 - the image a round actually runs on -
#  ships 2.35. It refuses to start, with an error naming a symbol version rather
#  than the problem. glibc cannot be upgraded past what an Ubuntu release ships
#  without breaking the system, so the fix has to be on this side.
#
#  musl links statically: no libc dependency at all, and the same binary runs on
#  any Linux from any era. It costs about 200 KB. A Windows host has no musl
#  linker, so the Linux build is skipped there.
#
#  Build order: the Linux musl binary first, then the Windows exes, the desktop
#  exe last, so a failing Windows cross-build never costs the Linux binary.
#
#  publish.sh --check-imports <exe>...   runs only the import check.
#  publish.sh --help | -h                prints usage and builds nothing.
# =============================================================================
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

# Locate dumpbin: on PATH, else through vswhere (Visual Studio is rarely on PATH).
find_dumpbin() {
    if command -v dumpbin >/dev/null 2>&1; then
        command -v dumpbin
        return
    fi
    local vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
    if [ -x "$vswhere" ]; then
        local found
        found="$("$vswhere" -latest -products '*' \
            -find 'VC/Tools/MSVC/**/bin/Hostx64/x64/dumpbin.exe' 2>/dev/null \
            | head -n1 | tr -d '\r')"
        if [ -n "$found" ]; then
            if command -v cygpath >/dev/null 2>&1; then cygpath -u "$found"; else echo "$found"; fi
        fi
    fi
}

# Print the DLLs an exe imports, lower-cased, one per line.
dll_imports() {
    local exe="$1" dumpbin tool
    dumpbin="$(find_dumpbin)"
    if [ -n "$dumpbin" ]; then
        # '-' options, not '/': Git Bash rewrites /dependents as a path.
        "$dumpbin" -nologo -dependents "$exe" | tr -d '\r' \
            | awk '/^    [^ ].*\.[dD][lL][lL]$/ {print tolower($1)}'
        return
    fi
    for tool in x86_64-w64-mingw32-objdump llvm-objdump objdump; do
        if command -v "$tool" >/dev/null 2>&1 && "$tool" -p "$exe" >/dev/null 2>&1; then
            "$tool" -p "$exe" | tr -d '\r' | awk '/DLL Name:/ {print tolower($3)}'
            return
        fi
    done
    echo "ERROR: no tool to list DLL imports (dumpbin, x86_64-w64-mingw32-objdump, llvm-objdump, objdump)" >&2
    return 1
}

# Fail if the exe imports a DLL a clean Windows Server 2019 lacks. A check that
# cannot run must not pass, so "no tool" and "no DLLs found" are errors too.
check_pe_imports() {
    local exe="$1" dlls bad
    if [ ! -f "$exe" ]; then echo "ERROR: $exe: no such file" >&2; exit 1; fi
    dlls="$(dll_imports "$exe")" || { echo "ERROR: could not read the imports of $exe" >&2; exit 1; }
    if [ -z "$dlls" ]; then
        echo "ERROR: could not read the imports of $exe" >&2
        exit 1
    fi
    bad="$(printf '%s\n' "$dlls" | grep -Ei '^(icu[a-z0-9_]*|vcruntime[0-9_]*|msvcp[0-9_]*|api-ms-win-crt-[a-z0-9-]*|libgcc_s[a-z0-9_-]*|libwinpthread[a-z0-9_-]*|libstdc\+\+[a-z0-9_-]*)\.dll$' || true)"
    if [ -n "$bad" ]; then
        echo "ERROR: $exe imports $(printf '%s' "$bad" | tr '\n' ' '), which a clean Windows Server 2019 does not have." >&2
        exit 1
    fi
    echo "   imports: $(printf '%s' "$dlls" | tr '\n' ' ')"
}

case "${1:-}" in
    --help|-h)
        cat <<'USAGE'
usage: publish.sh                           build the shipping binaries
       publish.sh --check-imports <exe>...  only check the DLL imports of exes
       publish.sh --help | -h               this text
USAGE
        exit 0
        ;;
esac

if [ "${1:-}" = "--check-imports" ]; then
    shift
    [ $# -gt 0 ] || { echo "usage: publish.sh --check-imports <exe>..." >&2; exit 2; }
    for exe in "$@"; do check_pe_imports "$exe"; done
    exit 0
fi

cd "$root/rust"

case "$(uname -s)" in
    Linux) host=linux; win_target=x86_64-pc-windows-gnu; own_target=x86_64-unknown-linux-musl ;;
    MINGW*|MSYS*|CYGWIN*) host=windows; win_target=x86_64-pc-windows-msvc; own_target=x86_64-pc-windows-msvc ;;
    *) host=other; win_target=x86_64-pc-windows-gnu; own_target= ;;
esac

# Read once: `rustup ... | grep -q` under pipefail can fail by SIGPIPE and
# report an installed target as missing; -x stops a prefix match.
installed="$(rustup target list --installed 2>/dev/null | tr -d '\r' || true)"
target_installed() { printf '%s\n' "$installed" | grep -qx "$1"; }

build() {
    local target="$1" out_dir="$2" artifact="$3" package="${4:-pinnacle-cypat}"
    if ! target_installed "$target"; then
        # This host's own release target is the artefact being published, so
        # its absence is a failure. A skipped cross target is not.
        if [ "$target" = "$own_target" ]; then
            echo "ERROR: $target is this host's release target and is not installed: rustup target add $target" >&2
            exit 1
        fi
        echo "   skipped: rustup target add $target" >&2
        return
    fi
    cargo build --release -p "$package" --target "$target"
    # Check before copying, so a bad exe never reaches the output directory.
    case "$artifact" in
        *.exe) check_pe_imports "target/$target/release/$artifact" ;;
    esac
    mkdir -p "$root/$out_dir"
    cp "target/$target/release/$artifact" "$root/$out_dir/"
    printf -- '-> %s/%s   %s\n' "$out_dir" "$artifact" \
        "$(ls -lh "$root/$out_dir/$artifact" | awk '{print $5}')"
}

# The Linux block runs first so that a failed Windows cross-build (on Linux the
# GPUI desktop exe is cross-built with mingw, which can fail independently) can
# never cost the Linux release binary; the desktop exe is built last for the
# same reason. The build calls are deliberately not wrapped in `if`: `set -e` is
# off inside a function called from a condition, so a failed `cargo build` would
# fall through and copy a stale exe.
echo "==> Linux"
if [ "$host" = linux ]; then
    build x86_64-unknown-linux-musl publish-linux-x64 pinnacle-cypat

    # A glibc build would run only where its own glibc is new enough, and that
    # failure appears on the competition image rather than here. Check it.
    if [ -f "$root/publish-linux-x64/pinnacle-cypat" ]; then
        # Captured, not piped into `grep -q`: under pipefail an early grep exit
        # kills readelf with SIGPIPE and the check would pass a glibc binary.
        if ! versions="$(readelf -V "$root/publish-linux-x64/pinnacle-cypat")"; then
            echo "   ERROR: could not read the Linux binary's symbol versions (readelf)." >&2
            exit 1
        fi
        if grep -q GLIBC <<<"$versions"; then
            echo "   ERROR: the Linux binary links against glibc and will not run on an older image." >&2
            exit 1
        fi
        echo "   statically linked; no libc requirement"
    fi
else
    echo "   skipped: the musl build needs a Linux host"
fi

echo
echo "==> Windows"
build "$win_target" publish-win-x64 pinnacle-cypat.exe
# Windows only: the Linux front end is a web UI, so the GUI crates are not built
# for musl (and their Linux build is a development aid, not a shipping binary).
# pinnacle-desktop is the GPUI replacement for the egui exe above.
build "$win_target" publish-win-x64 pinnacle-cypat-gui.exe pinnacle-cypat-gui
build "$win_target" publish-win-x64 pinnacle-desktop.exe pinnacle-cypat-desktop

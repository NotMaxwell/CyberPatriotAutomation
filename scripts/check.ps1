# =============================================================================
#  PinnacleCyPat - build, lint and test
#
#  The same steps as check.sh; keep the two in step. Everything CI runs, in the
#  order that fails fastest.
# =============================================================================
$ErrorActionPreference = "Stop"

Set-Location (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..\rust")

# Not named $host: that is a read-only PowerShell automatic variable.
$hostTriple = ((rustc -vV) | Select-String '^host: (.+)$').Matches[0].Groups[1].Value
$installed = @()
if (Get-Command rustup -ErrorAction SilentlyContinue) {
    $installed = @(rustup target list --installed)
}

Write-Host "==> fmt" -ForegroundColor Cyan
cargo fmt --check
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "==> clippy (host: $hostTriple)" -ForegroundColor Cyan
cargo clippy --workspace --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "==> test" -ForegroundColor Cyan
cargo test --workspace
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "==> clippy (windows target, type-checks the #[cfg(windows)] paths)" -ForegroundColor Cyan
if ($hostTriple -like '*-windows-*') {
    Write-Host "    skipped: the host passes above compiled them"
} elseif ($installed -contains 'x86_64-pc-windows-gnu') {
    cargo clippy -p pinnacle-core -p pinnacle-windows -p pinnacle-frontend -p pinnacle-cypat --all-targets --target x86_64-pc-windows-gnu -- -D warnings
    if ($LASTEXITCODE -ne 0) { exit 1 }
} else {
    Write-Host "    skipped: rustup target add x86_64-pc-windows-gnu"
}

Write-Host "==> clippy (linux target, type-checks pinnacle-linux and the #[cfg(unix)] paths)" -ForegroundColor Cyan
# The desktop crate is left out: its build scripts compile C and need a Linux C compiler.
if ($hostTriple -like '*-linux-*') {
    Write-Host "    skipped: the host passes above compiled them"
} elseif ($installed -contains 'x86_64-unknown-linux-gnu') {
    cargo clippy -p pinnacle-core -p pinnacle-windows -p pinnacle-linux -p pinnacle-frontend -p pinnacle-cypat --all-targets --target x86_64-unknown-linux-gnu -- -D warnings
    if ($LASTEXITCODE -ne 0) { exit 1 }
} else {
    Write-Host "    skipped: rustup target add x86_64-unknown-linux-gnu"
}

Write-Host ""
Write-Host "All checks passed." -ForegroundColor Green

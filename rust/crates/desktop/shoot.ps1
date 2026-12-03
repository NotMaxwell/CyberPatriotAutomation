# Copyright 2026 Maxwell McCormick
# SPDX-License-Identifier: Apache-2.0
#
# Screenshot the desktop app in a hooked state on Windows: shoot.sh's
# counterpart (that one needs Xvfb).
#
#   rust\crates\desktop\shoot.ps1 readme -Env PINNACLE_GUI_README=C:\path\to\README.html
#   powershell -File rust/crates/desktop/shoot.ps1 readme -Env PINNACLE_GUI_README=C:/path/to/README.html
#   rust\crates\desktop\shoot.ps1 run -Env PINNACLE_GUI_README=...,PINNACLE_GUI_SELECT=all,PINNACLE_GUI_TAB=run
#
# Writes .scratch\desktop-shots\<name>.png and <name>.log (the app's stderr) at
# the repository root. Build first: cargo build -p pinnacle-cypat-desktop.
#
# The app is started with __COMPAT_LAYER=RunAsInvoker, so Windows ignores its
# requireAdministrator manifest: no UAC prompt, and a capture that cannot
# change this machine. The app then shows "Not Administrator - preview only".
# It waits for PINNACLE_GUI_SETTLED on stderr, then captures the window with
# PrintWindow(PW_RENDERFULLCONTENT), which also works for DirectX content.
# Defaults are filled in below: $PSScriptRoot is empty while the param block
# binds under `powershell -File` (Git Bash), and Join-Path failed on it.
param(
    [Parameter(Mandatory)] [string] $Name,
    [string[]] $Env = @(),
    [string] $Exe = '',
    [string] $OutDir = '',
    [int] $TimeoutSec = 90
)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Exe) { $Exe = Join-Path $here '..\..\target\debug\pinnacle-desktop.exe' }
if (-not $OutDir) { $OutDir = Join-Path $here '..\..\..\.scratch\desktop-shots' }
# Absolute: Process.Start resolves against .NET's working directory, not $PWD.
$Exe = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Exe)
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
# Under -File an array parameter arrives as one string ("A=1,B=2").
$Env = @($Env | ForEach-Object { $_ -split ',(?=[A-Za-z_][A-Za-z0-9_]*=)' } | Where-Object { $_ })
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
    throw "no exe at $Exe; build it first: cargo build -p pinnacle-cypat-desktop"
}
New-Item -ItemType Directory -Force $OutDir | Out-Null
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class ShootWin32 {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
'@
# Physical pixels, so the capture is the window at its real size.
[ShootWin32]::SetProcessDPIAware() | Out-Null

$psi = New-Object System.Diagnostics.ProcessStartInfo $Exe
$psi.UseShellExecute = $false
$psi.RedirectStandardError = $true
$psi.RedirectStandardOutput = $true
$psi.EnvironmentVariables['__COMPAT_LAYER'] = 'RunAsInvoker'
$psi.EnvironmentVariables['PINNACLE_GUI_SCREENSHOT'] = '1'
foreach ($kv in $Env) { $k, $v = $kv -split '=', 2; $psi.EnvironmentVariables[$k] = $v }
$p = [System.Diagnostics.Process]::Start($psi)
$log = Join-Path $OutDir "$Name.log"
$sb = New-Object System.Text.StringBuilder
$errTask = $p.StandardError.ReadLineAsync()
$deadline = (Get-Date).AddSeconds($TimeoutSec)
$settled = $false
while ((Get-Date) -lt $deadline -and -not $p.HasExited) {
    if ($errTask.Wait(250)) {
        $line = $errTask.Result
        if ($null -eq $line) { break }
        [void]$sb.AppendLine($line)
        if ($line -match 'PINNACLE_GUI_SETTLED') { $settled = $true; break }
        $errTask = $p.StandardError.ReadLineAsync()
    }
}
if ($p.HasExited) {
    $sb.ToString() | Set-Content -Encoding utf8 $log
    throw "the app exited ($($p.ExitCode)) before settling; see $log"
}
if (-not $settled) { Write-Warning "not settled after ${TimeoutSec}s; capturing anyway" }
# Settled means the state is reached; give the compositor a frame or two.
Start-Sleep -Milliseconds 600
$p.Refresh()
$h = $p.MainWindowHandle
$r = New-Object ShootWin32+RECT
[ShootWin32]::GetWindowRect($h, [ref]$r) | Out-Null
$bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$hdc = $g.GetHdc()
[ShootWin32]::PrintWindow($h, $hdc, 2) | Out-Null   # 2 = PW_RENDERFULLCONTENT
$g.ReleaseHdc($hdc)
$png = Join-Path $OutDir "$Name.png"
$bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
$p.Kill(); $p.WaitForExit()
$sb.ToString() | Set-Content -Encoding utf8 $log
$png

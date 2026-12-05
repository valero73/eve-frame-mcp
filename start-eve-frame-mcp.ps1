# Start eve-frame-mcp as the current standard user, in the background, no window.
# Binds only to the literal IP in config.json (127.0.0.1 now). The server itself
# refuses to start if that IP is not 127.0.0.1 / 100.x or not on a local interface.
# If the disable flag exists, the process runs but answers every request with 503.
$ErrorActionPreference = 'Stop'
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateDir = Join-Path $env:LOCALAPPDATA 'eve-frame-mcp'
$PidFile = Join-Path $StateDir 'server.pid'
$VenvPy = Join-Path $AppDir 'venv\Scripts\python.exe'
$Server = Join-Path $AppDir 'server.py'

if (Test-Path $PidFile) {
    $old = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($old -and (Get-Process -Id $old -ErrorAction SilentlyContinue)) {
        Write-Output "already running (pid $old)"
        exit 0
    }
}
$p = Start-Process -FilePath $VenvPy -ArgumentList @("`"$Server`"") -WorkingDirectory $AppDir -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $StateDir 'server.out.log') -RedirectStandardError (Join-Path $StateDir 'server.err.log')
Start-Sleep -Seconds 4
if ($p.HasExited) {
    Write-Output "server exited (code $($p.ExitCode)). Log:"
    Get-Content (Join-Path $StateDir 'server.err.log') -Tail 20
    exit 1
}
Write-Output "started (pid $($p.Id))"
Write-Output "disable flag present: $(Test-Path (Join-Path $StateDir 'disabled'))"
Write-Output "--- listeners on 48080 ---"
Get-NetTCPConnection -State Listen -LocalPort 48080 -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, OwningProcess -AutoSize | Out-String

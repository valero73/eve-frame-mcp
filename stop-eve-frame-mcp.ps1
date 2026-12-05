# Kill switch: set the disable flag (refuses every request immediately) and stop the server process.
$ErrorActionPreference = 'Continue'
$StateDir = Join-Path $env:LOCALAPPDATA 'eve-frame-mcp'
$PidFile = Join-Path $StateDir 'server.pid'
$DisableFlag = Join-Path $StateDir 'disabled'

if (-not (Test-Path $DisableFlag)) { New-Item -ItemType File -Path $DisableFlag | Out-Null }
Write-Output "disable flag: set"

if (Test-Path $PidFile) {
    $srvPid = (Get-Content $PidFile | Select-Object -First 1)
    $proc = Get-Process -Id $srvPid -ErrorAction SilentlyContinue
    if ($proc -and $proc.ProcessName -like 'python*') {
        Stop-Process -Id $srvPid -Force
        Write-Output "stopped pid $srvPid"
    } else {
        Write-Output "pid $srvPid not running (or not python)"
    }
    Remove-Item $PidFile -ErrorAction SilentlyContinue
} else {
    Write-Output "no pid file; nothing to stop"
}
Start-Sleep -Seconds 1
$l = Get-NetTCPConnection -State Listen -LocalPort 48080 -ErrorAction SilentlyContinue
if ($l) { Write-Output "WARNING: something still listens on 48080" } else { Write-Output "port 48080: not listening" }

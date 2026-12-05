# One-time setup for eve-frame-mcp. Runs as the standard user (no elevation).
# - creates the dedicated venv and installs hash-pinned dependencies
# - creates %LOCALAPPDATA%\eve-frame-mcp with a user-only ACL
# - generates the bearer token (never printed) if missing
# - creates the disable flag (server is OFF by default)
# Does NOT create autostart, firewall rules, or VPN changes.
$ErrorActionPreference = 'Stop'
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateDir = Join-Path $env:LOCALAPPDATA 'eve-frame-mcp'
$TokenFile = Join-Path $StateDir 'token'
$DisableFlag = Join-Path $StateDir 'disabled'
$Venv = Join-Path $AppDir 'venv'
$BasePython = 'C:\Python315\python.exe'

function Set-UserOnlyAcl([string]$Path, [bool]$Directory) {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $Path /inheritance:r | Out-Null
    if ($Directory) {
        & icacls.exe $Path /grant:r "${me}:(OI)(CI)F" | Out-Null
    } else {
        & icacls.exe $Path /grant:r "${me}:F" | Out-Null
    }
    foreach ($acct in @('BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', 'BUILTIN\Users', 'Everyone', 'NT AUTHORITY\Authenticated Users')) {
        & icacls.exe $Path /remove:g $acct 2>$null | Out-Null
    }
}

if (-not (Test-Path $BasePython)) { throw "Python not found at $BasePython" }

if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir | Out-Null }
Set-UserOnlyAcl $StateDir $true

if (-not (Test-Path $Venv)) {
    & $BasePython -m venv $Venv
}
$VenvPy = Join-Path $Venv 'Scripts\python.exe'
& $VenvPy -m pip install -q --disable-pip-version-check --require-hashes -r (Join-Path $AppDir 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw "pip install failed (exit $LASTEXITCODE)" }

if (-not (Test-Path $TokenFile)) {
    & $VenvPy -c "import secrets,sys; open(sys.argv[1],'w',encoding='utf-8').write(secrets.token_urlsafe(32))" $TokenFile
    Write-Output "token: generated (value not shown)"
} else {
    Write-Output "token: already present (unchanged)"
}
Set-UserOnlyAcl $TokenFile $false

if (-not (Test-Path $DisableFlag)) { New-Item -ItemType File -Path $DisableFlag | Out-Null }
Write-Output "disable flag: present (server refuses requests until it is removed)"

Write-Output "--- ACL: state dir ---"
& icacls.exe $StateDir
Write-Output "--- ACL: token ---"
& icacls.exe $TokenFile
Write-Output "--- venv python ---"
& $VenvPy --version
& $VenvPy -m pip show mcp pillow 2>$null | Select-String -Pattern '^(Name|Version):'

# Rotate the bearer token. Run on every enable, on suspected exposure, and at least every 30 days.
# Writes a new token (never printed), re-applies the user-only ACL. The server reads the token
# at startup, so restart it afterwards; the old token fails immediately after restart.
$ErrorActionPreference = 'Stop'
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateDir = Join-Path $env:LOCALAPPDATA 'eve-frame-mcp'
$TokenFile = Join-Path $StateDir 'token'
$VenvPy = Join-Path $AppDir 'venv\Scripts\python.exe'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

& $VenvPy -c "import secrets,sys,os; p=sys.argv[1]; t=p+'.new'; open(t,'w',encoding='utf-8').write(secrets.token_urlsafe(32)); os.replace(t,p)" $TokenFile
& icacls.exe $TokenFile /inheritance:r | Out-Null
& icacls.exe $TokenFile /grant:r "${me}:F" | Out-Null
foreach ($acct in @('BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', 'BUILTIN\Users', 'Everyone')) { & icacls.exe $TokenFile /remove:g $acct 2>$null | Out-Null }
Write-Output "token rotated (value not shown). Restart the server so the old token stops working."

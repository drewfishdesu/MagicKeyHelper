# Run as Administrator
# Installs the prebuilt MagicKeyHelper.exe & MagicBatterySync.exe from this release into C:\Program Files\MagicKeyHelper\
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Please run this script in an Administrator PowerShell."
    exit 1
}

$srcDir = $PSScriptRoot
$dstDir = "C:\Program Files\MagicKeyHelper"
$files = @("MagicKeyHelper.exe", "MagicBatterySync.exe", "MagicKeyHelper.cs", "MagicBatterySync.cs", "Uninstall-MagicKeyHelper.ps1")

$missing = @($files | Where-Object { -not (Test-Path -LiteralPath (Join-Path $srcDir $_)) })
if ($missing.Count -gt 0) {
    Write-Error "Missing required release file(s) in ${srcDir}: $($missing -join ', ')"
    exit 1
}

if ((Test-Path -LiteralPath $dstDir) -and ((Get-Item -LiteralPath $dstDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Write-Error "Refusing to install: $dstDir is a reparse point."
    exit 1
}

Write-Host "1. Stopping any existing MagicKeyHelper / MagicBatterySync instance..." -ForegroundColor Cyan
$running = @(Get-Process -Name "MagicKeyHelper", "MagicBatterySync" -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    $running | Wait-Process -Timeout 3 -ErrorAction SilentlyContinue
}

Write-Host "2. Installing to Admin-protected $dstDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
if ((Get-Item -LiteralPath $dstDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    Write-Error "Refusing to install: $dstDir is a reparse point."
    exit 1
}
foreach ($f in $files) {
    Copy-Item -LiteralPath (Join-Path $srcDir $f) -Destination (Join-Path $dstDir $f) -Force
}

Write-Host "3. Registering Start Menu shortcut (AppUserModelID for Windows 11 notifications)..." -ForegroundColor Cyan
$regProc = Start-Process -FilePath (Join-Path $dstDir "MagicKeyHelper.exe") -ArgumentList "--register-shortcut" -Wait -PassThru
if ($regProc.ExitCode -ne 0) {
    Write-Warning "Start Menu shortcut registration returned exit code $($regProc.ExitCode)."
}

$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\KeyMagic2"
if (Test-Path -LiteralPath $regPath) {
    $curFn = (Get-ItemProperty -LiteralPath $regPath -Name "OSXFnBehavior" -ErrorAction SilentlyContinue).OSXFnBehavior
    if ($null -eq $curFn -or $curFn.Length -eq 0 -or $curFn[0] -ne 0x00) {
        Write-Host "4. Setting KeyMagic2 OSXFnBehavior=0 (standard F1-F12 by default, media on Fn)..." -ForegroundColor Cyan
        Set-ItemProperty -LiteralPath $regPath -Name "OSXFnBehavior" -Value ([byte[]](0x00)) -Type Binary
        $kbs = @(Get-PnpDevice -Status OK -InstanceId '*VID&0001004C_PID&0267*', '*VID_05AC&PID_0267*' -ErrorAction SilentlyContinue |
            Where-Object { $_.InstanceId -match '^(BTHENUM\\.*VID&0001004C_PID&0267|USB\\VID_05AC&PID_0267)' })
        foreach ($kb in $kbs) { pnputil /restart-device "$($kb.InstanceId)" | Out-Host }
    }
} else {
    Write-Warning "Apple KeyMagic2 driver not detected yet. Install Keymagic2.inf first for Fn + F7-F12 media keys."
}

Write-Host "5. Creating least-privilege Task Scheduler entries..." -ForegroundColor Cyan
$taskUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name

$hAction = New-ScheduledTaskAction -Execute (Join-Path $dstDir "MagicKeyHelper.exe")
$hTrigger = New-ScheduledTaskTrigger -AtLogOn -User $taskUser
$hPrincipal = New-ScheduledTaskPrincipal -UserId $taskUser -LogonType Interactive -RunLevel Limited
$hSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "MagicKeyHelper" -Action $hAction -Trigger $hTrigger -Principal $hPrincipal -Settings $hSettings -Force | Out-Null

$bAction = New-ScheduledTaskAction -Execute (Join-Path $dstDir "MagicBatterySync.exe")
$bTriggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $taskUser
$bTriggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$bPrincipal = New-ScheduledTaskPrincipal -UserId $taskUser -LogonType Interactive -RunLevel Highest
$bSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -StartWhenAvailable
Register-ScheduledTask -TaskName "MagicBatterySync" -Action $bAction -Trigger @($bTriggerLogon, $bTriggerRepeat) -Principal $bPrincipal -Settings $bSettings -Force | Out-Null

Write-Host "6. Starting MagicBatterySync and MagicKeyHelper..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName "MagicBatterySync"
Start-ScheduledTask -TaskName "MagicKeyHelper"

$proc = $null
for ($i = 0; $i -lt 14; $i++) {
    $proc = Get-Process -Name "MagicKeyHelper" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) { break }
    Start-Sleep -Milliseconds 150
}
if ($proc) {
    Write-Host "SUCCESS! MagicKeyHelper is running as a standard user from $dstDir (PID $($proc.Id))." -ForegroundColor Green
} else {
    Write-Warning "MagicKeyHelper task started; check your system tray."
}

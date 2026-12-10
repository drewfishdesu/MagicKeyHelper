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

Write-Host "1. Stopping any existing MagicKeyHelper instance..." -ForegroundColor Cyan
Get-Process -Name "MagicKeyHelper" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 400

Write-Host "2. Installing to Admin-protected $dstDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
foreach ($f in @("MagicKeyHelper.exe", "MagicBatterySync.exe", "MagicKeyHelper.cs", "MagicBatterySync.cs", "Uninstall-MagicKeyHelper.ps1")) {
    Copy-Item (Join-Path $srcDir $f) (Join-Path $dstDir $f) -Force
}

Write-Host "3. Registering Start Menu shortcut (AppUserModelID for Windows 11 notifications)..." -ForegroundColor Cyan
& (Join-Path $dstDir "MagicKeyHelper.exe") --register-shortcut

$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\KeyMagic2"
if (Test-Path $regPath) {
    $curFn = (Get-ItemProperty -Path $regPath -Name "OSXFnBehavior" -ErrorAction SilentlyContinue).OSXFnBehavior
    if (-not $curFn -or $curFn[0] -ne 0x00) {
        Write-Host "4. Setting KeyMagic2 OSXFnBehavior=0 (standard F1-F12 by default, media on Fn)..." -ForegroundColor Cyan
        Set-ItemProperty -Path $regPath -Name "OSXFnBehavior" -Value ([byte[]](0x00)) -Type Binary
        $kb = Get-PnpDevice -Status OK | Where-Object { $_.InstanceId -match 'BTHENUM\\.*VID&0001004C_PID&0267' } | Select-Object -First 1
        if ($kb) { pnputil /restart-device "$($kb.InstanceId)" | Out-Host }
    }
} else {
    Write-Warning "Apple KeyMagic2 driver not detected yet. Install Keymagic2.inf first for Fn + F7-F12 media keys."
}

Write-Host "5. Creating least-privilege Task Scheduler entries..." -ForegroundColor Cyan
$hAction = New-ScheduledTaskAction -Execute (Join-Path $dstDir "MagicKeyHelper.exe")
$hTrigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$hPrincipal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$hSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "MagicKeyHelper" -Action $hAction -Trigger $hTrigger -Principal $hPrincipal -Settings $hSettings -Force | Out-Null

$bAction = New-ScheduledTaskAction -Execute (Join-Path $dstDir "MagicBatterySync.exe")
$bTriggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$bTriggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$bPrincipal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$bSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -StartWhenAvailable
Register-ScheduledTask -TaskName "MagicBatterySync" -Action $bAction -Trigger @($bTriggerLogon, $bTriggerRepeat) -Principal $bPrincipal -Settings $bSettings -Force | Out-Null

Write-Host "6. Starting MagicBatterySync and MagicKeyHelper..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName "MagicBatterySync"
Start-ScheduledTask -TaskName "MagicKeyHelper"
Start-Sleep -Seconds 2

$proc = Get-Process -Name "MagicKeyHelper" -ErrorAction SilentlyContinue
if ($proc) {
    Write-Host "SUCCESS! MagicKeyHelper is running as a standard user from $dstDir (PID $($proc.Id))." -ForegroundColor Green
} else {
    Write-Warning "MagicKeyHelper task started; check your system tray."
}

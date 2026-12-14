# Run as Administrator to cleanly remove MagicKeyHelper + MagicBatterySync and restore KeyMagic2 defaults
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Please run this script in an Administrator PowerShell."
    exit 1
}

$running = @(Get-Process -Name "MagicKeyHelper", "MagicBatterySync" -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    $running | Wait-Process -Timeout 3 -ErrorAction SilentlyContinue
}

# Remove both Scheduled Tasks BEFORE restoring OSXFnBehavior so MagicBatterySync cannot race and reset it to 0x00
foreach ($task in @("MagicKeyHelper", "MagicBatterySync")) {
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
}

$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\KeyMagic2"
if (Test-Path -LiteralPath $regPath) {
    Set-ItemProperty -LiteralPath $regPath -Name "OSXFnBehavior" -Value ([byte[]](0x01)) -Type Binary
}

$lnkPath = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "MagicKeyHelper.lnk"
if (Test-Path -LiteralPath $lnkPath) {
    Remove-Item -LiteralPath $lnkPath -Force
}

$dstDir = "C:\Program Files\MagicKeyHelper"
$curLoc = (Get-Location).Path.TrimEnd('\')
if ($curLoc -ieq $dstDir -or $curLoc.StartsWith("$dstDir\", [StringComparison]::OrdinalIgnoreCase)) {
    Set-Location -LiteralPath $env:SystemRoot
}
if (Test-Path -LiteralPath $dstDir) {
    Remove-Item -LiteralPath $dstDir -Recurse -Force
}

Write-Host "MagicKeyHelper & MagicBatterySync removed and KeyMagic2 defaults restored." -ForegroundColor Green

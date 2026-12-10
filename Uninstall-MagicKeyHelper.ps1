# Run as Administrator to cleanly remove MagicKeyHelper + MagicBatterySync and restore KeyMagic2 defaults
$ErrorActionPreference = "SilentlyContinue"
Get-Process -Name "MagicKeyHelper" | Stop-Process -Force
Unregister-ScheduledTask -TaskName "MagicKeyHelper" -Confirm:$false
Unregister-ScheduledTask -TaskName "MagicBatterySync" -Confirm:$false

$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\KeyMagic2"
if (Test-Path $regPath) {
    Set-ItemProperty -Path $regPath -Name "OSXFnBehavior" -Value ([byte[]](0x01)) -Type Binary
}
Remove-Item -Path "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\MagicKeyHelper.lnk" -Force
Remove-Item -Path "C:\Program Files\MagicKeyHelper" -Recurse -Force
Write-Host "MagicKeyHelper & MagicBatterySync removed and KeyMagic2 defaults restored." -ForegroundColor Green

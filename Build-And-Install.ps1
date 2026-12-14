# Run as Administrator
# Builds MagicKeyHelper.exe & MagicBatterySync.exe from source and deploys them securely to C:\Program Files\MagicKeyHelper\
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Please run this script in an Administrator PowerShell."
    exit 1
}

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    Write-Error "Built-in .NET Framework 4 compiler not found at $csc"
    exit 1
}

$srcDir = $PSScriptRoot
$dstDir = "C:\Program Files\MagicKeyHelper"
$sourceFiles = @("MagicKeyHelper.cs", "MagicBatterySync.cs", "Uninstall-MagicKeyHelper.ps1")
$missing = @($sourceFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $srcDir $_)) })
if ($missing.Count -gt 0) {
    Write-Error "Missing required source file(s) in ${srcDir}: $($missing -join ', ')"
    exit 1
}

if ((Test-Path -LiteralPath $dstDir) -and ((Get-Item -LiteralPath $dstDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Write-Error "Refusing to install: $dstDir is a reparse point."
    exit 1
}
New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
if ((Get-Item -LiteralPath $dstDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    Write-Error "Refusing to install: $dstDir is a reparse point."
    exit 1
}

# Build inside Admin-protected $dstDir (never user-writable %TEMP%) to prevent elevated temp-dir LPE races
$buildDir = Join-Path $dstDir ".build_$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
$origTemp = $env:TEMP
$origTmp = $env:TMP

try {
    $env:TEMP = $buildDir
    $env:TMP = $buildDir

    Write-Host "1. Generating multi-resolution fn application icon..." -ForegroundColor Cyan
    $icoPath = Join-Path $buildDir "MagicKeyHelper.ico"
    $iconCode = @'
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.IO;
public static class MagicIconBuilder {
    public static void Build(string path) {
        int[] sizes = { 16, 32, 48, 256 };
        byte[][] pngs = new byte[sizes.Length][];
        for (int i = 0; i < sizes.Length; i++) {
            int sz = sizes[i];
            using (var bmp = new Bitmap(sz, sz, PixelFormat.Format32bppArgb))
            using (var g = Graphics.FromImage(bmp))
            using (var br = new SolidBrush(Color.FromArgb(255, 45, 45, 50)))
            using (var font = new Font("Segoe UI", sz * 0.46f, FontStyle.Bold, GraphicsUnit.Pixel))
            using (var fmt = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center }) {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.TextRenderingHint = TextRenderingHint.AntiAlias;
                g.Clear(Color.Transparent);
                float m = Math.Max(1f, sz * 0.03f);
                g.FillEllipse(br, m, m, sz - 2 * m, sz - 2 * m);
                g.DrawString("fn", font, Brushes.White, new RectangleF(0, -sz * 0.03f, sz, sz), fmt);
                using (var ms = new MemoryStream()) { bmp.Save(ms, ImageFormat.Png); pngs[i] = ms.ToArray(); }
            }
        }
        using (var fs = File.Create(path))
        using (var bw = new BinaryWriter(fs)) {
            bw.Write((ushort)0); bw.Write((ushort)1); bw.Write((ushort)sizes.Length);
            int offset = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++) {
                byte b = (sizes[i] == 256) ? (byte)0 : (byte)sizes[i];
                bw.Write(b); bw.Write(b); bw.Write((byte)0); bw.Write((byte)0);
                bw.Write((ushort)1); bw.Write((ushort)32);
                bw.Write((uint)pngs[i].Length); bw.Write((uint)offset);
                offset += pngs[i].Length;
            }
            for (int i = 0; i < pngs.Length; i++) bw.Write(pngs[i]);
        }
    }
}
'@
    if (-not ([System.Management.Automation.PSTypeName]'MagicIconBuilder').Type) {
        Add-Type -TypeDefinition $iconCode -ReferencedAssemblies System.Drawing
    }
    [MagicIconBuilder]::Build($icoPath)

    Write-Host "2. Compiling MagicBatterySync.exe & MagicKeyHelper.exe from source..." -ForegroundColor Cyan
    $builtBattery = Join-Path $buildDir "MagicBatterySync.exe"
    $builtHelper = Join-Path $buildDir "MagicKeyHelper.exe"

    & $csc /nologo /target:winexe /optimize+ "/out:$builtBattery" (Join-Path $srcDir "MagicBatterySync.cs")
    if ($LASTEXITCODE -ne 0) { throw "MagicBatterySync.cs compilation failed." }

    & $csc /nologo /target:winexe /optimize+ "/win32icon:$icoPath" /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Management.dll "/out:$builtHelper" (Join-Path $srcDir "MagicKeyHelper.cs")
    if ($LASTEXITCODE -ne 0) { throw "MagicKeyHelper.cs compilation failed." }

    Write-Host "3. Stopping any existing MagicKeyHelper / MagicBatterySync instance..." -ForegroundColor Cyan
    $running = @(Get-Process -Name "MagicKeyHelper", "MagicBatterySync" -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
        $running | Wait-Process -Timeout 3 -ErrorAction SilentlyContinue
    }

    Write-Host "4. Installing to Admin-protected $dstDir..." -ForegroundColor Cyan
    Copy-Item -LiteralPath $builtHelper -Destination (Join-Path $dstDir "MagicKeyHelper.exe") -Force
    Copy-Item -LiteralPath $builtBattery -Destination (Join-Path $dstDir "MagicBatterySync.exe") -Force
    foreach ($f in $sourceFiles) {
        Copy-Item -LiteralPath (Join-Path $srcDir $f) -Destination (Join-Path $dstDir $f) -Force
    }

    Write-Host "5. Registering Start Menu shortcut (AppUserModelID for Windows 11 notifications)..." -ForegroundColor Cyan
    $regProc = Start-Process -FilePath (Join-Path $dstDir "MagicKeyHelper.exe") -ArgumentList "--register-shortcut" -Wait -PassThru
    if ($regProc.ExitCode -ne 0) {
        Write-Warning "Start Menu shortcut registration returned exit code $($regProc.ExitCode)."
    }

    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\KeyMagic2"
    if (Test-Path -LiteralPath $regPath) {
        $curFn = (Get-ItemProperty -LiteralPath $regPath -Name "OSXFnBehavior" -ErrorAction SilentlyContinue).OSXFnBehavior
        if ($null -eq $curFn -or $curFn.Length -eq 0 -or $curFn[0] -ne 0x00) {
            Write-Host "6. Setting KeyMagic2 OSXFnBehavior=0 (standard F1-F12 by default, media on Fn)..." -ForegroundColor Cyan
            Set-ItemProperty -LiteralPath $regPath -Name "OSXFnBehavior" -Value ([byte[]](0x00)) -Type Binary
            $kbs = @(Get-PnpDevice -Status OK -InstanceId '*VID&0001004C_PID&0267*', '*VID_05AC&PID_0267*' -ErrorAction SilentlyContinue |
                Where-Object { $_.InstanceId -match '^(BTHENUM\\.*VID&0001004C_PID&0267|USB\\VID_05AC&PID_0267)' })
            foreach ($kb in $kbs) { pnputil /restart-device "$($kb.InstanceId)" | Out-Host }
        }
    } else {
        Write-Warning "Apple KeyMagic2 driver not detected yet. Install Keymagic2.inf first for Fn + F7-F12 media keys."
    }

    Write-Host "7. Creating least-privilege Task Scheduler entries..." -ForegroundColor Cyan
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

    Write-Host "8. Starting MagicBatterySync and MagicKeyHelper..." -ForegroundColor Cyan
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
} finally {
    $env:TEMP = $origTemp
    $env:TMP = $origTmp
    if (Test-Path -LiteralPath $buildDir) { Remove-Item -LiteralPath $buildDir -Recurse -Force -ErrorAction SilentlyContinue }
}

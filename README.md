# MagicKeyHelper — Apple Magic Keyboard 2 (A1644) Companion for Windows 11

> **AI Disclosure & Code Audit:** This program was created using **Antigravity** and **Gemini** models. The complete source code (`MagicKeyHelper.cs` and `MagicBatterySync.cs`) was independently audited via **Claude** for security, memory safety, efficiency, and anti-cheat hygiene, and all identified bugs were patched prior to release.

A lightweight, open-source, **0% idle CPU** Windows 11 companion utility for the **Apple Magic Keyboard 2 (Model A1644)** over **Bluetooth and USB**. Pairs with Apple's official Microsoft WHQL-signed Boot Camp driver (`KeyMagic2.sys`) to bring native macOS-like top-row media keys, **Function Lock** with Caps Lock LED feedback, **native Windows 11 brightness OSD**, **DDC/CI external monitor brightness control**, **live charging, full-battery & 20% low-battery notifications**, and **native Windows 11 Quick Settings Bluetooth battery percentage** — without Windows Test-Signing Mode, subscriptions, bloatware, or telemetry.

---

## Why MagicKeyHelper?

Using an Apple Magic Keyboard 2 on Windows 11 normally means choosing between dead function/media keys, missing Bluetooth battery percentages, paid subscription drivers, or unsigned kernel drivers that force `TESTSIGNING ON` (breaking Secure Boot / kernel anti-cheats).

**MagicKeyHelper** solves this cleanly with two tiny, source-visible C# executables compiled locally using Windows' built-in `.NET Framework` compiler (`csc.exe`) — **zero third-party libraries, zero network access, and zero background bloat**:

| Feature | MagicKeyHelper + `KeyMagic2.sys` | Paid Suites | Unsigned Kernel Drivers |
| :--- | :--- | :--- | :--- |
| **Free & Open Source** | Yes (MIT) | Subscription | Yes |
| **No `TESTSIGNING` Mode Required** | Yes (uses Microsoft WHQL-signed Apple `KeyMagic2.sys`) | Yes | No |
| **Preserves `Ctrl` / `Option` / `Cmd` Layout** | Yes (100% untouched) | Configurable | Swaps by default |
| **Function Lock + Caps Lock LED Blink** | Yes (`Option + Esc`, 2 blinks ON / 1 blink OFF) | Varies | No |
| **Native Windows 11 Brightness OSD + External DDC/CI Sync** | Yes (`IFlyoutDisplay` + `dxva2.dll` + Quick Settings mirror) | Partial | No |
| **Native Windows 11 Quick Settings Bluetooth Battery %** | Yes (`DEVPKEY_Bluetooth_Battery`) | Tray icon only | No |
| **Live Charging / Unplugged / 100% Full / 20% Low-Battery Notifications** | Yes (native Windows 11 toast with `fn` icon) | Tray only | No |
| **Dual-Keyboard / Laptop Safe (e.g., ThinkPad)** | Yes (Raw Input device isolation + 0% CPU deep idle on disconnect) | Varies | Partial |
| **Anti-Cheat Auto-Unhook (HoYoverse, Riot)** | Yes (`UnhookWindowsHookEx` automatically) | No | Blocked by Vanguard/HoYo |
| **Resource Usage** | **~7 MB Private RAM, 0% Idle CPU** | 30–100+ MB | ~0 MB |

---

## Features & Keyboard Shortcuts

Your **`Control`**, **`Option (Alt)`**, and **`Command (Win)`** keys remain 100% untouched.

| Shortcut | Behavior |
| :--- | :--- |
| **`Option + Esc`** *(or double-click `fn` tray icon)* | **Toggle Function Lock** — flashes the Caps Lock LED **twice** when locked, **once** when unlocked (always restores original Caps Lock state), and sends a native Windows 11 notification |
| **When Function Lock is OFF (default):** | |
| `F1` – `F12` | Standard Windows `F1` – `F12` keys |
| `Fn + F7 / F8 / F9` | Previous Track / Play-Pause / Next Track *(native via `KeyMagic2.sys`)* |
| `Fn + F10 / F11 / F12` | Mute / Volume Down / Volume Up *(native via `KeyMagic2.sys`)* |
| `Option + F1 / F2` | Brightness Down / Up *(laptop panel + external DDC/CI monitor + native Windows 11 brightness OSD)* |
| `Option + F3` | Task View (`Win + Tab`) *(note: `Option + F4` remains standard `Alt + F4`)* |
| **When Function Lock is ON (blue `fn` tray icon):** | |
| `F1 / F2` | Brightness Down / Up *(auto-detects laptop panel + external DDC/CI monitor + native Windows 11 brightness OSD)* |
| `F3 / F4` | Task View (`Win + Tab`) / Search (`Win + S`) *(`Alt + F4` / `Ctrl + F4` still pass through normally)* |
| `F7 / F8 / F9` | Previous Track / Play-Pause / Next Track |
| `F10 / F11 / F12` | Mute / Volume Down / Volume Up |
| `Fn + F7` – `F12` | Inverted cleanly back to standard `F7` – `F12` |
| **Always Active:** | |
| **`Right Option + P`** *(or `Fn + Shift + F11`)* | **Print Screen** (`VK_SNAPSHOT`) *(Left Option + P stays untouched)* |
| `Fn + Backspace` / `Fn + Arrows` | `Delete` / `Home`, `End`, `Page Up`, `Page Down` *(native via `KeyMagic2.sys`)* |
| **Windows 11 Quick Settings → Bluetooth** | Displays live **Magic Keyboard battery %** natively |
| **Windows 11 Quick Settings Brightness Slider** | Automatically mirrors slider changes to external **DDC/CI** monitors when the laptop lid is open |
| **Live Battery & Charging Notifications** | Instant native Windows 11 notifications on **Charging**, **Unplugged**, **100% Fully Charged**, and **Low Battery (≤ 20%)** (event-driven kernel `ReadFile` on `Col02`, 0% idle CPU) |

---

## Architecture & Security Design

This project follows strict least-privilege separation and contains **zero networking**, **zero disk/keystroke logging**, and **zero process-memory access** (`OpenProcess`, `ReadProcessMemory`, `WriteProcessMemory`, and `CreateRemoteThread` are completely absent):

1. **`MagicKeyHelper.exe` (~45 KB, Standard Non-Admin User)**
   * Installed into Admin-protected `C:\Program Files\MagicKeyHelper\` and runs via Task Scheduler with **`RunLevel: Limited`** (no Administrator privileges).
   * Uses strict Apple Vendor ID + Product ID matching (`VID&0001004C` + `PID&0267` for Bluetooth, `VID_05AC` + `PID_0267` for USB).
   * **True 0% CPU Deep Idle on Disconnect:** When the Magic Keyboard is turned off or unplugged, `MagicKeyHelper` detaches `WH_KEYBOARD_LL`, detaches `SetWinEventHook`, stops all timers, switches Raw Input to `RIDEV_DEVNOTIFY`-only (so built-in laptop typing wakes the process zero times), and puts the HID battery reader to sleep.
   * **Anti-Cheat Game Guard:** Uses `CreateToolhelp32Snapshot` (no process handles opened) combined with `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` to automatically call `UnhookWindowsHookEx()` whenever **HoYoPlay (visible window)**, **Genshin Impact**, **Honkai: Star Rail**, **Zenless Zone Zero**, **Honkai Impact 3rd**, **VALORANT**, or **League of Legends** is running, then automatically re-attaches when closed. *(Apple's WHQL-signed `KeyMagic2.sys` keeps `F1–F12` and `Fn + F7–F12` media/volume keys working natively while hooks are paused.)*
2. **`MagicBatterySync.exe` (~7 KB, Elevated One-Shot Task)**
   * Installed into Admin-protected `C:\Program Files\MagicKeyHelper\`.
   * Contains **zero keyboard hooks** (`SetWindowsHookEx` absent) and **zero input synthesis** (`SendInput` absent).
   * Runs at logon and every 5 minutes (~50 ms runtime, **0 MB idle RAM**) to read HID Report `0x90` from `Col02` and update Windows 11's native `DEVPKEY_Bluetooth_Battery` (`{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2`).

---

## Requirements

* **OS:** Windows 11 (64-bit) — brightness flyout COM call is safely gated on Windows 11 (`Build >= 22000`)
* **Keyboard:** Apple Magic Keyboard 2 — **Model A1644** (`PID 0267`, Bluetooth or USB)
* **Compiler:** None to download — uses Windows' built-in `.NET Framework 4` compiler (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`)
* **Apple Driver (Prerequisite):** Apple's official Microsoft WHQL-signed **`KeyMagic2`** driver (`AppleKeyboardMagic2`, v6.1.7600.0+)

---

## Installation

### Step 1: Install Apple's Official `KeyMagic2` Driver (Microsoft WHQL-Signed)
Apple's proprietary Boot Camp driver is **not** bundled in this repository. Obtain the official `AppleKeyboardMagic2` folder (`Keymagic2.inf`, `KeyMagic2.sys`, `KeyMagic2.cat`, and layout DLLs) from Apple's Boot Camp Support Software (e.g., via [`timsutton/brigadier`](https://github.com/timsutton/brigadier) or verified WHQL-signed extractions such as [`drpoutine/AppleKeyboard4Win`](https://github.com/drpoutine/AppleKeyboard4Win)), verify the Microsoft WHQL signatures with `Get-AuthenticodeSignature`, then install it in an **Administrator PowerShell**:

```powershell
pnputil /add-driver "path\to\AppleKeyboardMagic2\Keymagic2.inf" /install
```

Toggle your Magic Keyboard's power switch off and back on so Windows binds `KeyMagic2` as the device's lower filter.

### Step 2: Install MagicKeyHelper

#### Option A — Pre-Built Release (Recommended)
1. Download the latest `MagicKeyHelper-v*-win-x64.zip` from [**GitHub Releases**](https://github.com/drewfishdesu/MagicKeyHelper/releases/latest) *(optional: verify its SHA-256 hash against `SHA256SUMS.txt` using `Get-FileHash`)*.
2. Extract the ZIP and run `Install-Prebuilt.ps1` in an **Administrator PowerShell**:

```powershell
powershell -ExecutionPolicy Bypass -File ".\Install-Prebuilt.ps1"
```

#### Option B — Build & Install from Source
Clone or download this repository, then run `Build-And-Install.ps1` in an **Administrator PowerShell** (uses Windows' built-in `.NET Framework 4` compiler — no SDK required):

```powershell
powershell -ExecutionPolicy Bypass -File ".\Build-And-Install.ps1"
```

Both installers automatically:
1. Deploy `MagicKeyHelper.exe` (with embedded circular **`fn`** icon), `MagicBatterySync.exe`, full source files, and the uninstaller into Admin-protected **`C:\Program Files\MagicKeyHelper\`**.
2. Set `KeyMagic2`'s `OSXFnBehavior = 0` so `F1–F12` act as standard function keys by default and `Fn + F7–F12` act as native media/volume keys.
3. Register the Start Menu shortcut (`AppUserModelID = MagicKeyHelper.App`) for native Windows 11 notifications.
4. Create the two least-privilege Task Scheduler tasks (`MagicKeyHelper` as `Limited`, `MagicBatterySync` as `Highest`) and launch them immediately.

### Step 3 (Optional): Allow Notifications to Bypass Do Not Disturb
1. Right-click the `fn` tray icon → **Send Test Notification** (registers the app in Windows Settings).
2. Open **Settings → System → Notifications → Set priority notifications → Apps → Add apps** and select **MagicKeyHelper**.

---

## Uninstallation

Run the uninstaller from an **Administrator PowerShell**:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\MagicKeyHelper\Uninstall-MagicKeyHelper.ps1"
```

This stops `MagicKeyHelper.exe`, removes both Scheduled Tasks, deletes the Start Menu shortcut and `C:\Program Files\MagicKeyHelper\`, and restores `KeyMagic2`'s default `OSXFnBehavior = 1`. *(To remove `KeyMagic2.sys` itself, open Device Manager → Human Interface Devices → Apple Keyboard → Roll Back / Uninstall Driver.)*

---

## Known Limitations & Future Model Support

* **Physical `Eject` key (`0xB8`):** Apple's signed `KeyMagic2.sys` driver drops the physical `Eject` bit inside the kernel; use **`Right Option + P`** or Apple's built-in **`Fn + Shift + F11`** for `Print Screen`.
* **Elevated windows (UIPI):** Because `MagicKeyHelper.exe` intentionally runs as a standard non-admin user, `Option + Esc` and Fn-Locked shortcuts won't trigger while an Administrator window has focus (`Fn + F7–F12` still work via `KeyMagic2.sys`).
* **Clamshell mode Quick Settings slider:** Windows 11 disables its Quick Settings brightness slider when a laptop lid is closed; `F1`/`F2` still adjust external DDC/CI monitors directly, and opening the lid automatically enables live Quick Settings slider mirroring.
* **Other Magic Keyboard models:** Currently strictly scoped to Model A1644 (`PID 0267`). Adding **A1843** (`PID 026C`, Magic Keyboard 2 with Numeric Keypad) is a 2-line addition in `IsAppleMagicKeyboard2()` in both `.cs` files.

---

## License

[MIT License](LICENSE) — Note that Apple's `KeyMagic2` Boot Camp driver is proprietary software belonging to Apple Inc. and is not included in this repository.

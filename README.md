# MagicKeyHelper — Apple Magic Keyboard 2 (A1644) Companion for Windows 11

> **AI Disclosure & Code Review:** This program was created using **Antigravity** and **Gemini** models. The C# source files (`MagicKeyHelper.cs` and `MagicBatterySync.cs`) were reviewed via **Claude** (static source-only review, not executed); major findings were patched, and remaining inherent trade-offs are documented under [Known Limitations](#known-limitations--future-model-support).

A lightweight, open-source, **near-zero idle CPU** Windows 11 companion utility for the **Apple Magic Keyboard 2 (Model A1644)** over **Bluetooth and USB**. Pairs with Apple's official Microsoft WHQL-signed Boot Camp driver (`KeyMagic2.sys`) to bring native macOS-like top-row media keys, **Function Lock** with Caps Lock LED feedback, **native Windows 11 brightness OSD**, **DDC/CI external monitor brightness control**, **live charging, full-battery & 20% low-battery notifications**, and **native Windows 11 Quick Settings Bluetooth battery percentage** — without Windows Test-Signing Mode, subscriptions, bloatware, or telemetry.

---

## Why MagicKeyHelper?

Using an Apple Magic Keyboard 2 on Windows 11 normally means choosing between dead function/media keys, missing Bluetooth battery percentages, paid subscription drivers, or unsigned kernel drivers that force `TESTSIGNING ON` (breaking Secure Boot / kernel anti-cheats).

**MagicKeyHelper** solves this cleanly with two tiny, source-visible C# executables compiled locally using Windows' built-in `.NET Framework` compiler (`csc.exe`) — **zero third-party libraries, zero network access, and zero background bloat**:

| Feature | MagicKeyHelper + `KeyMagic2.sys` | Commercial Suites | Unsigned Kernel Drivers |
| :--- | :--- | :--- | :--- |
| **Free & Open Source** | Yes (MIT) | Usually paid / subscription | Yes |
| **No `TESTSIGNING` Mode Required** | Yes (uses Microsoft WHQL-signed Apple `KeyMagic2.sys`) | Yes | No |
| **Preserves `Ctrl` / `Option` / `Cmd` Layout** | Yes (100% untouched) | Configurable | Often swapped by default |
| **Function Lock + Caps Lock LED Blink** | Yes (`Option + Esc`, 2 blinks ON / 1 blink OFF) | Varies | No |
| **Native Windows 11 Brightness OSD + External DDC/CI Sync** | Yes (`IFlyoutDisplay` + debounced `dxva2.dll` + Quick Settings mirror) | Varies | No |
| **Native Windows 11 Quick Settings Bluetooth Battery %** | Yes (`DEVPKEY_Bluetooth_Battery`) | Varies | No |
| **Live Charging / Unplugged / 100% Full / 20% Low-Battery Notifications** | Yes (native Windows 11 toast with `fn` icon) | Varies | No |
| **Dual-Keyboard / Laptop Isolation (e.g., ThinkPad)** | Best-effort (Raw Input tracking + low-activity idle on disconnect) | Varies | Partial |
| **Anti-Cheat Auto-Unhook (HoYoverse, Riot)** | Best-effort (`UnhookWindowsHookEx`; use at own risk) | Rarely | Often incompatible with Secure Boot / kernel anti-cheat |
| **Footprint** | **~5–8 MB Private Working Set, ~0% idle CPU in Task Manager** | Varies | Minimal |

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
| `Option + F5 / F6` | **User-programmable custom actions** *(standard `Alt + F5`/`F6` when set to Default)* |
| **When Function Lock is ON (blue `fn` tray icon):** | |
| `F1 / F2` | Brightness Down / Up *(auto-detects laptop panel + external DDC/CI monitor + native Windows 11 brightness OSD)* |
| `F3 / F4` | Task View (`Win + Tab`) / Search (`Win + S`) *(`Alt + F4` / `Ctrl + F4` still pass through normally)* |
| `F5 / F6` | **User-programmable custom actions** — pick a preset from the tray menu (**F5 Action** / **F6 Action**) or define custom shortcuts/apps in `%APPDATA%\MagicKeyHelper\config.ini` *(standard `F5`/`F6` by default)* |
| `F7 / F8 / F9` | Previous Track / Play-Pause / Next Track |
| `F10 / F11 / F12` | Mute / Volume Down / Volume Up |
| `Fn + F7` – `F12` | Inverted cleanly back to standard `F7` – `F12` |
| **Always Active:** | |
| **`Right Option + P`** *(or `Fn + Shift + F11`)* | **Print Screen** (`VK_SNAPSHOT`) *(Left Option + P stays untouched)* |
| `Fn + Backspace` / `Fn + Arrows` | `Delete` / `Home`, `End`, `Page Up`, `Page Down` *(native via `KeyMagic2.sys`)* |
| **Windows 11 Quick Settings → Bluetooth** | Displays live **Magic Keyboard battery %** natively |
| **Windows 11 Quick Settings Brightness Slider** | Automatically mirrors slider changes to external **DDC/CI** monitors when the laptop lid is open |
| **Live Battery & Charging Notifications** | Instant native Windows 11 notifications on **Charging**, **Unplugged**, **100% Fully Charged**, and **Low Battery (≤ 20%)** (event-driven `ReadFile` on `Col02` + 5-min slow-drain safeguard) |

---

## Architecture & Security Design

This project follows strict least-privilege separation and contains **zero networking**, **zero disk/keystroke logging**, and **zero process-memory access** (`OpenProcess`, `ReadProcessMemory`, `WriteProcessMemory`, and `CreateRemoteThread` are completely absent):

1. **`MagicKeyHelper.exe` (~72 KB, Standard Non-Admin User)**
   * Installed into Admin-protected `C:\Program Files\MagicKeyHelper\`, hardened with `DefaultDllImportSearchPaths(System32)`, and runs via Task Scheduler with **`RunLevel: Limited`** (no Administrator privileges).
   * Uses strict Apple Vendor ID + Product ID matching (`VID&0001004C` + `PID&0267` for Bluetooth, `VID_05AC` + `PID_0267` for USB).
   * **Low-Activity Idle on Disconnect:** When the Magic Keyboard is turned off or unplugged, `MagicKeyHelper` detaches `WH_KEYBOARD_LL`, detaches `SetWinEventHook`, stops all timers (including the 5-min battery poll), switches Raw Input to `RIDEV_DEVNOTIFY`-only (so built-in laptop typing does not wake the app), and puts the HID battery reader to sleep. *(The passive `WmiMonitorBrightnessEvent` listener remains active so the laptop's Quick Settings brightness slider can still mirror to external DDC/CI monitors.)*
   * **Anti-Cheat Game Guard (Best-Effort):** Uses `CreateToolhelp32Snapshot` (no process handles opened) combined with `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` to automatically call `UnhookWindowsHookEx()` whenever **HoYoPlay (visible window)**, **Genshin Impact**, **Honkai: Star Rail**, **Zenless Zone Zero**, **Honkai Impact 3rd**, **VALORANT**, or **League of Legends** is running, then automatically re-attaches when closed. *(This reduces exposure but does **not** guarantee immunity from kernel anti-cheats — use with Vanguard or HoYoverse titles at your own risk. Apple's WHQL-signed `KeyMagic2.sys` keeps `F1–F12` and `Fn + F7–F12` media/volume keys working natively while hooks are paused.)*
2. **`MagicBatterySync.exe` (~8 KB, Elevated One-Shot Task)**
   * Installed into Admin-protected `C:\Program Files\MagicKeyHelper\`.
   * Contains **zero keyboard hooks** (`SetWindowsHookEx` absent) and **zero input synthesis** (`SendInput` absent).
   * Runs at logon and every 5 minutes (~50 ms runtime, **0 MB idle RAM**) to read HID Report `0x90` from `Col02`, update Windows 11's native `DEVPKEY_Bluetooth_Battery` (`{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2`), and automatically restore `KeyMagic2`'s `OSXFnBehavior = 0` if Windows Plug & Play ever resets it (e.g. after plugging the keyboard into a new USB port).

---

## Requirements

* **OS:** Windows 11 (64-bit) — brightness flyout COM call is safely gated on Windows 11 (`Build >= 22000`)
* **Keyboard:** Apple Magic Keyboard 2 — **Model A1644** (`PID 0267`, Bluetooth or USB)
* **Compiler:** None to download — uses Windows' built-in `.NET Framework 4` compiler (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`)
* **Apple Driver (Prerequisite):** Apple's official Microsoft WHQL-signed **`KeyMagic2`** driver (`AppleKeyboardMagic2`, v6.1.7600.0+)

---

## Installation

### Step 1: Install Apple's Official `KeyMagic2` Driver (Microsoft WHQL-Signed)
Apple's proprietary Boot Camp driver is **not** bundled in this repository. For supply-chain safety, extract the `AppleKeyboardMagic2` folder (`Keymagic2.inf`, `KeyMagic2.sys`, `KeyMagic2.cat`, and layout DLLs) directly from Apple's official Boot Camp Support Software (for example using [`timsutton/brigadier`](https://github.com/timsutton/brigadier) directly against Apple's CDN).

Before installing, verify the Microsoft WHQL signature and file hash of `KeyMagic2.sys` in PowerShell:

```powershell
Get-AuthenticodeSignature "path\to\AppleKeyboardMagic2\KeyMagic2.sys" | Format-List Status, SignerCertificate
Get-FileHash "path\to\AppleKeyboardMagic2\KeyMagic2.sys" -Algorithm SHA256
```

Confirm that:
* **`Status`** is **`Valid`**
* **`SignerCertificate.Subject`** is `CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`
* *(Reference SHA-256 for `KeyMagic2.sys` v6.1.7600.0: `3EDD0C81C5D0AD960CC452665B0603E6A9403AF8C74B2AB5DC716A32ECA27366`)*

Then install it in an **Administrator PowerShell**:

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

### Customizing the Blank `F5` and `F6` Keys
Right-click the **`fn`** system tray icon → **F5 Action** or **F6 Action** to:
* Pick a built-in preset (*Snipping Tool*, *Emoji Picker*, *Clipboard History*, *Show Desktop*, *Voice Typing*, *Calculator*, *Task Manager*, *Lock Screen*, or *Default*),
* Click **Choose App...** to browse for any `.exe` or Start Menu `.lnk` shortcut *(pressing the key again while the app is focused minimizes it, and pressing it while minimized restores it)*,
* Click **Open Website...** to enter any website URL *(opens in your default browser; pressing again while the browser is focused minimizes it, and pressing while minimized restores it without opening duplicate tabs)*, or
* Click **Edit config.ini...** to set any custom shortcut or target in `%APPDATA%\MagicKeyHelper\config.ini`:

```ini
F5=key:Win+Shift+S
F6=app:https://github.com/
```

Supported values: `none`, `key:<Combo>` (e.g. `key:Ctrl+Shift+Esc`, `key:Win+.`), `app:<Executable, Shortcut, or URL>` (e.g. `app:calc.exe`, `app:https://example.com/`), and `lock`. Changes saved to `config.ini` reload automatically on your next window switch or tray right-click.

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
* **Best-effort dual-keyboard attribution:** Windows delivers `WH_KEYBOARD_LL` synchronously before `WM_INPUT`, so the very first keystroke when switching directly between a built-in laptop keyboard and the Magic Keyboard can occasionally lag by one key.
* **Undocumented Windows 11 brightness flyout COM call:** The native OSD invokes `IFlyoutDisplay` (vtable slot 3) gated on Windows 11 (`Build >= 22000`). While stable across current Windows 11 builds, a future Windows update could theoretically change that internal interface.
* **Anti-cheat caveat:** Auto-unhook lowers exposure once a protected game is detected, but a brief detection window exists at launch, `SetWinEventHook` remains active while connected, and `SendInput` is used for Fn-Locked shortcuts. Use alongside kernel anti-cheats (Vanguard, HoYoverse) at your own risk, or pause/exit `MagicKeyHelper` beforehand.
* **Elevated windows (UIPI):** Because `MagicKeyHelper.exe` intentionally runs as a standard non-admin user, `Option + Esc` and Fn-Locked shortcuts won't trigger while an Administrator window has focus (`Fn + F7–F12` still work via `KeyMagic2.sys`).
* **Clamshell mode Quick Settings slider:** Windows 11 disables its Quick Settings brightness slider when a laptop lid is closed; `F1`/`F2` still adjust external DDC/CI monitors directly, and opening the lid automatically enables live Quick Settings slider mirroring.
* **Unsigned release binaries:** `SHA256SUMS.txt` detects download corruption, not repository compromise; security-conscious users can compile locally from the readable `.cs` files with `Build-And-Install.ps1`.
* **Other Magic Keyboard models:** Currently strictly scoped to Model A1644 (`PID 0267`). Adding **A1843** (`PID 026C`, Magic Keyboard 2 with Numeric Keypad) is a 2-line addition in `IsAppleMagicKeyboard2()` in both `.cs` files.

---

## License

[MIT License](LICENSE) — Note that Apple's `KeyMagic2` Boot Camp driver is proprietary software belonging to Apple Inc. and is not included in this repository.

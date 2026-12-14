// MagicKeyHelper (Hardened Native): Ultra-lightweight, standard-user (non-admin) Windows utility for Apple Magic Keyboard 2 (A1644)
// 100% Native Windows 11 UI:
//  - Native Windows 11 brightness OSD via IFlyoutDisplay COM (index 3) + Power Scheme / DDC/CI brightness
//  - Native Windows 11 Toast Notifications via AppUserModelID + NotifyIcon.ShowBalloonTip (addable to DND Priority Notifications)
// Security & Anti-Cheat Hardening:
//  - Runs as standard (non-admin) user from Admin-protected C:\Program Files\MagicKeyHelper\
//  - Zero networking, zero disk logging, zero OpenProcess / memory access
//  - Auto-Unhook Game Guard via CreateToolhelp32Snapshot (Genshin, HSR, ZZZ, BH3, Valorant, LoL + visible HoYoPlay window)
//  - ThinkPad / built-in keyboard safe via Raw Input device tracking
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

static class Native {
    public const string APP_ID = "MagicKeyHelper.App";
    public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    private static readonly Guid CLSID_SHELL_LINK = new Guid("00021401-0000-0000-C000-000000000046");
    private static readonly int INPUT_SIZE = Marshal.SizeOf(typeof(INPUT));
    private static readonly uint RAWINPUTDEVICELIST_SIZE = (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICELIST));
    public static readonly uint PROCESSENTRY32_SIZE = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32));

    public const int WH_KEYBOARD_LL = 13;
    public const int WM_KEYDOWN = 0x0100;
    public const int WM_KEYUP = 0x0101;
    public const int WM_SYSKEYDOWN = 0x0104;
    public const int WM_SYSKEYUP = 0x0105;
    public const int WM_INPUT = 0x00FF;
    public const int WM_INPUT_DEVICE_CHANGE = 0x00FE;
    public const uint RIDEV_INPUTSINK = 0x00000100;
    public const uint RIDEV_DEVNOTIFY = 0x00002000;

    public const uint INPUT_KEYBOARD = 1;
    public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint TH32CS_SNAPPROCESS = 0x00000002;
    public const uint EVENT_SYSTEM_FOREGROUND = 0x0003;
    public const uint WINEVENT_OUTOFCONTEXT = 0x0000;

    public static readonly IntPtr MAGIC_EXTRA = new IntPtr(0x4D4B4831); // "MKH1"

    public delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);
    public delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdcMonitor, ref RECT lprcMonitor, IntPtr dwData);
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    public delegate void WinEventDelegate(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime);

    [ComImport, Guid("6D5140C1-7436-11CE-8034-00AA006009FA"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IServiceProvider {
        [PreserveSig]
        int QueryService(ref Guid guidService, ref Guid riid, out IntPtr ppvObject);
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int ShowFlyoutDelegate(IntPtr self, int flyoutType, uint flags);

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IShellLinkW {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport, Guid("0000010B-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IPersistFile {
        void GetClassID(out Guid pClassID);
        [PreserveSig] int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct PROPERTYKEY {
        public Guid fmtid;
        public uint pid;
    }

    // Full 24-byte native PROPVARIANT size on x64 (prevents stack overwrite in PropVariantClear)
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    public struct PROPVARIANT {
        [FieldOffset(0)] public ushort vt;
        [FieldOffset(8)] public IntPtr ptrVal;
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IPropertyStore {
        void GetCount(out uint cProps);
        void GetAt(uint iProp, out PROPERTYKEY pkey);
        void GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
        void SetValue(ref PROPERTYKEY key, ref PROPVARIANT pv);
        void Commit();
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KBDLLHOOKSTRUCT {
        public uint vkCode, scanCode, flags, time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT {
        public uint type;
        public INPUTUNION u;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct INPUTUNION {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
        [FieldOffset(0)] public HARDWAREINPUT hi;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT {
        public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT {
        public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HARDWAREINPUT {
        public uint uMsg; public ushort wParamL, wParamH;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int left, top, right, bottom; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct PHYSICAL_MONITOR {
        public IntPtr hPhysicalMonitor;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szPhysicalMonitorDescription;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUTDEVICELIST { public IntPtr hDevice; public uint dwType; }

    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUTDEVICE {
        public ushort usUsagePage, usUsage;
        public uint dwFlags;
        public IntPtr hwndTarget;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUTHEADER {
        public uint dwType, dwSize;
        public IntPtr hDevice, wParam;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_POWER_STATUS {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public uint BatteryLifeTime, BatteryFullLifeTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct PROCESSENTRY32 {
        public uint dwSize, cntUsage, th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID, cntThreads, th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern int SetCurrentProcessExplicitAppUserModelID(string AppID);
    [DllImport("ole32.dll")] public static extern int PropVariantClear(ref PROPVARIANT pvar);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);
    [DllImport("user32.dll")] public static extern bool UnhookWindowsHookEx(IntPtr hhk);
    [DllImport("user32.dll")] public static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr hmodWinEventProc, WinEventDelegate lpfnWinEventProc, uint idProcess, uint idThread, uint dwFlags);
    [DllImport("user32.dll")] public static extern bool UnhookWinEvent(IntPtr hWinEventHook);
    [DllImport("user32.dll")] public static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int vKey);
    [DllImport("user32.dll")] public static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr lprcClip, MonitorEnumProc lpfnEnum, IntPtr dwData);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr hIcon);
    [DllImport("user32.dll")] public static extern bool LockWorkStation();
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);
    public const int SW_MINIMIZE = 6;
    public const int SW_RESTORE = 9;
    [DllImport("user32.dll")] public static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] pRawInputDevices, uint uiNumDevices, uint cbSize);
    [DllImport("user32.dll")] public static extern uint GetRawInputData(IntPtr hRawInput, uint uiCommand, out RAWINPUTHEADER pData, ref uint pcbSize, uint cbSizeHeader);
    [DllImport("user32.dll")] public static extern uint GetRawInputDeviceList([Out] RAWINPUTDEVICELIST[] pList, ref uint pNum, uint cbSize);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern uint GetRawInputDeviceInfo(IntPtr hDevice, uint uiCommand, [Out] char[] pData, ref uint pcbSize);

    [DllImport("powrprof.dll")] public static extern uint PowerGetActiveScheme(IntPtr userKey, out IntPtr activePolicyGuid);
    [DllImport("powrprof.dll")] public static extern uint PowerWriteACValueIndex(IntPtr root, IntPtr scheme, ref Guid subGroup, ref Guid setting, uint val);
    [DllImport("powrprof.dll")] public static extern uint PowerWriteDCValueIndex(IntPtr root, IntPtr scheme, ref Guid subGroup, ref Guid setting, uint val);
    [DllImport("powrprof.dll")] public static extern uint PowerApplySettingChanges(ref Guid subGroup, ref Guid setting);

    [DllImport("dxva2.dll", SetLastError = true)]
    public static extern bool GetNumberOfPhysicalMonitorsFromHMONITOR(IntPtr hMonitor, out uint count);
    [DllImport("dxva2.dll", SetLastError = true)]
    public static extern bool GetPhysicalMonitorsFromHMONITOR(IntPtr hMonitor, uint size, [Out] PHYSICAL_MONITOR[] monitors);
    [DllImport("dxva2.dll", SetLastError = true)]
    public static extern bool DestroyPhysicalMonitors(uint size, [In] PHYSICAL_MONITOR[] monitors);
    [DllImport("dxva2.dll", SetLastError = true)]
    public static extern bool GetMonitorBrightness(IntPtr hMon, out uint min, out uint cur, out uint max);
    [DllImport("dxva2.dll", SetLastError = true)]
    public static extern bool SetMonitorBrightness(IntPtr hMon, uint newVal);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr GetModuleHandle(string lpModuleName);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadFile(IntPtr h, IntPtr buf, uint len, out uint read, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetOverlappedResult(IntPtr hFile, IntPtr lpOverlapped, out uint lpNumberOfBytesTransferred, [MarshalAs(UnmanagedType.Bool)] bool bWait);
    [DllImport("kernel32.dll")] public static extern bool CancelIoEx(IntPtr h, IntPtr ov);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr hMem);
    [DllImport("kernel32.dll")] public static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS status);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("hid.dll", SetLastError = true)]
    public static extern bool HidD_GetInputReport(IntPtr h, byte[] buf, uint len);

    // Creates a Start Menu shortcut with System.AppUserModel.ID so Windows 11 Settings -> Notifications & Priority list shows MagicKeyHelper
    public static void RegisterStartMenuShortcut(string exePath, string lnkPath) {
        Type shellLinkType = Type.GetTypeFromCLSID(CLSID_SHELL_LINK);
        object obj = Activator.CreateInstance(shellLinkType);
        try {
            var link = (IShellLinkW)obj;
            link.SetPath(exePath);
            link.SetWorkingDirectory(System.IO.Path.GetDirectoryName(exePath));
            link.SetDescription("MagicKeyHelper for Apple Magic Keyboard");
            link.SetIconLocation(exePath, 0);

            var store = (IPropertyStore)obj;
            var key = new PROPERTYKEY { fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid = 5 }; // System.AppUserModel.ID
            var pv = new PROPVARIANT { vt = 31 /* VT_LPWSTR */, ptrVal = Marshal.StringToCoTaskMemUni(APP_ID) };
            try {
                store.SetValue(ref key, ref pv);
                store.Commit();
            } finally {
                PropVariantClear(ref pv);
            }

            ((IPersistFile)obj).Save(lnkPath, true);
        } finally {
            Marshal.ReleaseComObject(obj);
        }
    }

    public static string GetWindowTitle(IntPtr hWnd, System.Text.StringBuilder reusable = null) {
        var sb = reusable ?? new System.Text.StringBuilder(256);
        sb.Length = 0;
        int len = GetWindowText(hWnd, sb, sb.Capacity);
        return len > 0 ? sb.ToString() : "";
    }

    public static string GetProcessExeByPid(uint targetPid) {
        if (targetPid == 0) return null;
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return null;
        try {
            var pe = new PROCESSENTRY32 { dwSize = PROCESSENTRY32_SIZE };
            if (Process32FirstW(snap, ref pe)) {
                do {
                    if (pe.th32ProcessID == targetPid) return pe.szExeFile;
                } while (Process32NextW(snap, ref pe));
            }
        } finally { CloseHandle(snap); }
        return null;
    }

    // Single process snapshot pass: resolves foreground PID exe name and collects matching app + optional UWP host PIDs
    public static void InspectProcessesForApp(
        uint fgPid, string exeName, string uwpTitleHint,
        out string fgExe, out HashSet<uint> targetPids, out HashSet<uint> uwpPids) {
        fgExe = null;
        targetPids = null;
        uwpPids = null;
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        bool checkUwp = !string.IsNullOrEmpty(uwpTitleHint);
        try {
            var pe = new PROCESSENTRY32 { dwSize = PROCESSENTRY32_SIZE };
            if (Process32FirstW(snap, ref pe)) {
                do {
                    string exe = pe.szExeFile;
                    if (fgPid != 0 && pe.th32ProcessID == fgPid) {
                        fgExe = exe;
                    }
                    if (!string.IsNullOrEmpty(exeName) && string.Equals(exe, exeName, StringComparison.OrdinalIgnoreCase)) {
                        if (targetPids == null) targetPids = new HashSet<uint>();
                        targetPids.Add(pe.th32ProcessID);
                    } else if (checkUwp && string.Equals(exe, "ApplicationFrameHost.exe", StringComparison.OrdinalIgnoreCase)) {
                        if (uwpPids == null) uwpPids = new HashSet<uint>();
                        uwpPids.Add(pe.th32ProcessID);
                    }
                } while (Process32NextW(snap, ref pe));
            }
        } finally { CloseHandle(snap); }
    }

    public static void ResolveShortcutTarget(string lnkPath, out string targetPath, out string targetArgs) {
        targetPath = null;
        targetArgs = null;
        try {
            Type shellLinkType = Type.GetTypeFromCLSID(CLSID_SHELL_LINK);
            if (shellLinkType == null) return;
            object obj = Activator.CreateInstance(shellLinkType);
            try {
                ((IPersistFile)obj).Load(lnkPath, 0);
                var link = (IShellLinkW)obj;
                var p = new System.Text.StringBuilder(1024);
                var a = new System.Text.StringBuilder(1024);
                link.GetPath(p, p.Capacity, IntPtr.Zero, 0);
                link.GetArguments(a, a.Capacity);
                targetPath = p.ToString();
                targetArgs = a.ToString();
            } finally {
                Marshal.ReleaseComObject(obj);
            }
        } catch { }
    }

    private static void AppendReleaseAlt(INPUT[] buf, ref int n) {
        if ((GetAsyncKeyState(0xA4) & 0x8000) != 0) buf[n++] = MakeKey(0xA4, KEYEVENTF_KEYUP);
        if ((GetAsyncKeyState(0xA5) & 0x8000) != 0) buf[n++] = MakeKey(0xA5, KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY);
    }

    public static void SendKey(ushort vk, bool extended = false) {
        uint ext = extended ? KEYEVENTF_EXTENDEDKEY : 0;
        var inputs = new INPUT[2];
        inputs[0] = MakeKey(vk, ext);
        inputs[1] = MakeKey(vk, ext | KEYEVENTF_KEYUP);
        SendInput(2, inputs, INPUT_SIZE);
    }

    public static void MaskAltMenu() { SendKey(0xE8); }

    public static void SendCombo(ushort modVk, ushort keyVk) {
        uint mExt = IsExtendedKey(modVk) ? KEYEVENTF_EXTENDEDKEY : 0;
        uint kExt = IsExtendedKey(keyVk) ? KEYEVENTF_EXTENDEDKEY : 0;
        var inputs = new INPUT[4];
        inputs[0] = MakeKey(modVk, mExt);
        inputs[1] = MakeKey(keyVk, kExt);
        inputs[2] = MakeKey(keyVk, kExt | KEYEVENTF_KEYUP);
        inputs[3] = MakeKey(modVk, mExt | KEYEVENTF_KEYUP);
        SendInput(4, inputs, INPUT_SIZE);
    }

    public static void SendUnmodifiedCombo(ushort modVk, ushort keyVk) {
        var buf = new INPUT[6];
        int n = 0;
        AppendReleaseAlt(buf, ref n);
        uint mExt = IsExtendedKey(modVk) ? KEYEVENTF_EXTENDEDKEY : 0;
        uint kExt = IsExtendedKey(keyVk) ? KEYEVENTF_EXTENDEDKEY : 0;
        buf[n++] = MakeKey(modVk, mExt);
        buf[n++] = MakeKey(keyVk, kExt);
        buf[n++] = MakeKey(keyVk, kExt | KEYEVENTF_KEYUP);
        buf[n++] = MakeKey(modVk, mExt | KEYEVENTF_KEYUP);
        SendInput((uint)n, buf, INPUT_SIZE);
    }

    public static void SendUnmodifiedKey(ushort vk, bool extended = false) {
        var buf = new INPUT[4];
        int n = 0;
        AppendReleaseAlt(buf, ref n);
        uint ext = extended ? KEYEVENTF_EXTENDEDKEY : 0;
        buf[n++] = MakeKey(vk, ext);
        buf[n++] = MakeKey(vk, ext | KEYEVENTF_KEYUP);
        SendInput((uint)n, buf, INPUT_SIZE);
    }

    public static bool IsExtendedKey(ushort vk) {
        return vk == 0x5B || vk == 0x5C || vk == 0xA3 || vk == 0xA5 ||
               (vk >= 0x21 && vk <= 0x28) || vk == 0x2C || vk == 0x2D || vk == 0x2E ||
               (vk >= 0xAD && vk <= 0xB3);
    }

    public static void SendCustomCombo(ushort[] mods, ushort key) {
        int modCount = mods != null ? mods.Length : 0;
        var buf = new INPUT[4 + modCount * 2];
        int n = 0;
        AppendReleaseAlt(buf, ref n);
        for (int i = 0; i < modCount; i++) {
            uint mExt = IsExtendedKey(mods[i]) ? KEYEVENTF_EXTENDEDKEY : 0;
            buf[n++] = MakeKey(mods[i], mExt);
        }
        uint kExt = IsExtendedKey(key) ? KEYEVENTF_EXTENDEDKEY : 0;
        buf[n++] = MakeKey(key, kExt);
        buf[n++] = MakeKey(key, kExt | KEYEVENTF_KEYUP);
        for (int i = modCount - 1; i >= 0; i--) {
            uint mExt = IsExtendedKey(mods[i]) ? KEYEVENTF_EXTENDEDKEY : 0;
            buf[n++] = MakeKey(mods[i], mExt | KEYEVENTF_KEYUP);
        }
        SendInput((uint)n, buf, INPUT_SIZE);
    }

    private static INPUT MakeKey(ushort vk, uint flags) {
        return new INPUT {
            type = INPUT_KEYBOARD,
            u = new INPUTUNION { ki = new KEYBDINPUT { wVk = vk, dwFlags = flags, dwExtraInfo = MAGIC_EXTRA } }
        };
    }

    public static bool Has(string s, string token) {
        return s != null && s.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0;
    }

    // Strict Apple Vendor ID + Magic Keyboard 2 Product ID check (Bluetooth 004C:0267 or USB 05AC:0267)
    public static bool IsAppleMagicKeyboard2(string path) {
        return (Has(path, "VID&0001004C") && Has(path, "PID&0267")) ||
               (Has(path, "VID_05AC") && Has(path, "PID_0267"));
    }

    private static RAWINPUTDEVICELIST[] GetRawDeviceListWithRetry(out uint count) {
        count = 0;
        for (int attempt = 0; attempt < 3; attempt++) {
            uint num = 0;
            if (GetRawInputDeviceList(null, ref num, RAWINPUTDEVICELIST_SIZE) == unchecked((uint)-1) || num == 0) {
                return null;
            }
            var list = new RAWINPUTDEVICELIST[num];
            uint got = GetRawInputDeviceList(list, ref num, RAWINPUTDEVICELIST_SIZE);
            if (got != unchecked((uint)-1)) {
                count = got;
                return list;
            }
        }
        return null;
    }

    private static string GetRawDeviceName(IntPtr hDevice, ref char[] buf) {
        uint len = 0;
        if (GetRawInputDeviceInfo(hDevice, 0x20000007, null, ref len) == unchecked((uint)-1) || len == 0) {
            return null;
        }
        if (buf == null || buf.Length < (int)len) {
            buf = new char[Math.Max((int)len, 256)];
        }
        uint cap = (uint)buf.Length;
        uint rc = GetRawInputDeviceInfo(hDevice, 0x20000007, buf, ref cap);
        if (rc == unchecked((uint)-1) || rc == 0) return null;
        int chars = (int)Math.Min(rc, (uint)buf.Length);
        while (chars > 0 && buf[chars - 1] == '\0') chars--;
        return chars > 0 ? new string(buf, 0, chars) : null;
    }

    public static IntPtr[] FindMagicKeyboardHandles() {
        uint count;
        var list = GetRawDeviceListWithRetry(out count);
        if (list == null || count == 0) return new IntPtr[0];
        List<IntPtr> result = null;
        char[] nameBuf = null;
        for (uint i = 0; i < count; i++) {
            if (list[i].dwType != 1) continue;
            string name = GetRawDeviceName(list[i].hDevice, ref nameBuf);
            if (IsAppleMagicKeyboard2(name)) {
                if (result == null) result = new List<IntPtr>(2);
                result.Add(list[i].hDevice);
            }
        }
        return result != null ? result.ToArray() : new IntPtr[0];
    }

    public static string FindMagicHidPath(string colToken) {
        uint count;
        var list = GetRawDeviceListWithRetry(out count);
        if (list == null || count == 0) return null;
        char[] nameBuf = null;
        for (uint i = 0; i < count; i++) {
            if (list[i].dwType != 2) continue;
            string name = GetRawDeviceName(list[i].hDevice, ref nameBuf);
            if (IsAppleMagicKeyboard2(name) && Has(name, colToken)) {
                return name;
            }
        }
        return null;
    }
}

static class BrightnessController {
    private static Guid GUID_VIDEO_SUBGROUP = new Guid("7516B95F-F776-4464-8C53-06167F40CC99");
    private static Guid GUID_VIDEO_BRIGHTNESS = new Guid("ADED5E82-B909-4619-9949-F5D71DAC0BCB");
    private static readonly Guid CLSID_IMMERSIVE_SHELL = new Guid("C2F03A33-21F5-47FA-B4BB-156362A2F239");
    private static readonly Guid SID_FLYOUT_DISPLAY = new Guid("41F9D2FB-7834-4AB6-8B1B-73E74064B465");
    private static readonly Type ImmersiveShellType = Type.GetTypeFromCLSID(CLSID_IMMERSIVE_SHELL);
    private static readonly double TicksToMs = 1000.0 / Stopwatch.Frequency;
    private static readonly bool IsWin11 = CheckWin11Build();

    private static readonly object wmiLock = new object();
    private static int pendingDelta = 0;
    private static int pendingMirrorLevel = -1;
    private static volatile int lastDdcSetLevel = -1;
    private static long lastOwnAdjustMs = NowMs() - 10000L;
    private static readonly AutoResetEvent signal = new AutoResetEvent(false);
    private static volatile bool running = true;
    private static ManagementEventWatcher wmiWatcher;

    // Worker-thread-only cached WMI & STA COM objects
    private static ManagementScope wmiScope;
    private static ManagementObjectSearcher brightnessReadSearcher;
    private static ManagementObjectSearcher brightnessMethodSearcher;
    private static object cachedShell;
    private static IntPtr cachedFlyoutPtr = IntPtr.Zero;
    private static Native.ShowFlyoutDelegate cachedShowFlyout;

    private static long NowMs() { return (long)(Stopwatch.GetTimestamp() * TicksToMs); }

    public static void Start() {
        var t = new Thread(Worker) { IsBackground = true, Name = "BrightnessWorker" };
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
    }

    public static void Stop() {
        running = false;
        lock (wmiLock) { DisposeWmiWatcherLocked(); }
        signal.Set();
    }

    public static void Adjust(int delta) { Interlocked.Add(ref pendingDelta, delta); signal.Set(); }

    private static void DisposeWmiWatcherLocked() {
        try {
            if (wmiWatcher != null) {
                wmiWatcher.Stop();
                wmiWatcher.Dispose();
                wmiWatcher = null;
            }
        } catch { wmiWatcher = null; }
    }

    // Mirrors Windows 11 Quick Settings brightness slider (and ThinkPad brightness keys) to external DDC/CI monitors
    private static void StartWmiBrightnessWatcher() {
        try {
            var scope = new ManagementScope(@"\\.\root\wmi");
            var query = new WqlEventQuery("SELECT * FROM WmiMonitorBrightnessEvent");
            var watcher = new ManagementEventWatcher(scope, query);
            watcher.EventArrived += (s, e) => {
                try {
                    using (var evObj = e.NewEvent) {
                        int level = Convert.ToInt32(evObj["Brightness"]);
                        if (level >= 0 && level <= 100 && level != lastDdcSetLevel) {
                            Interlocked.Exchange(ref pendingMirrorLevel, level);
                            signal.Set();
                        }
                    }
                } catch { }
            };
            lock (wmiLock) {
                if (!running) { watcher.Dispose(); return; }
                wmiWatcher = watcher;
                wmiWatcher.Start();
            }
        } catch {
            lock (wmiLock) { DisposeWmiWatcherLocked(); }
        }
    }

    private static void Worker() {
        StartWmiBrightnessWatcher();
        bool ddcDirty = false;
        int ddcAccumDelta = 0;
        int? ddcTarget = null;
        long ddcDueMs = 0;

        try {
            while (running) {
                int waitMs = Timeout.Infinite;
                if (ddcDirty) {
                    long rem = ddcDueMs - NowMs();
                    waitMs = rem > 0 ? (int)Math.Min(rem, int.MaxValue) : 0;
                }
                if (waitMs != 0) signal.WaitOne(waitMs);
                if (!running) break;

                int delta = Interlocked.Exchange(ref pendingDelta, 0);
                int mirror = Interlocked.Exchange(ref pendingMirrorLevel, -1);

                if (delta != 0) {
                    lastOwnAdjustMs = NowMs();
                    int? target = AdjustLaptopPowerAndWmi(delta);
                    lastOwnAdjustMs = NowMs();
                    if (target.HasValue) {
                        lastDdcSetLevel = target.Value;
                        ShowNativeWindows11BrightnessOsd();
                    }
                    ddcDirty = true;
                    ddcAccumDelta += delta;
                    ddcTarget = target;
                    ddcDueMs = NowMs() + 50L;
                } else if (mirror >= 0) {
                    // Suppress stale WMI brightness echo events right after our own F1/F2 adjustments
                    if ((NowMs() - lastOwnAdjustMs) >= 600L && mirror != lastDdcSetLevel) {
                        lastDdcSetLevel = mirror;
                        ddcDirty = true;
                        ddcAccumDelta = 0;
                        ddcTarget = mirror;
                        ddcDueMs = NowMs() + 50L;
                    }
                }

                if (ddcDirty && NowMs() >= ddcDueMs) {
                    int flushDelta = ddcAccumDelta;
                    int? flushTarget = ddcTarget;
                    ddcDirty = false;
                    ddcAccumDelta = 0;
                    ddcTarget = null;
                    AdjustDdcCi(flushDelta, flushTarget);
                }
            }
        } finally {
            lock (wmiLock) { DisposeWmiWatcherLocked(); }
            ReleaseCachedOsd();
            DisposeWmiSearchers();
        }
    }

    private static bool CheckWin11Build() {
        try {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")) {
                if (k != null) {
                    int build;
                    if (int.TryParse(Convert.ToString(k.GetValue("CurrentBuildNumber", "0")), out build)) {
                        return build >= 22000;
                    }
                }
            }
        } catch { }
        return false;
    }

    private static void ReleaseCachedOsd() {
        cachedShowFlyout = null;
        if (cachedFlyoutPtr != IntPtr.Zero) {
            try { Marshal.Release(cachedFlyoutPtr); } catch { }
            cachedFlyoutPtr = IntPtr.Zero;
        }
        if (cachedShell != null) {
            try { Marshal.ReleaseComObject(cachedShell); } catch { }
            cachedShell = null;
        }
    }

    private static void ShowNativeWindows11BrightnessOsd() {
        if (!IsWin11 || ImmersiveShellType == null) return;
        try {
            if (cachedShowFlyout != null && cachedFlyoutPtr != IntPtr.Zero) {
                if (cachedShowFlyout(cachedFlyoutPtr, 3, 0) == 0) return;
                ReleaseCachedOsd();
            }

            object shell = Activator.CreateInstance(ImmersiveShellType);
            cachedShell = shell;
            var sp = (Native.IServiceProvider)shell;
            Guid sid = SID_FLYOUT_DISPLAY;
            IntPtr flyoutPtr;
            if (sp.QueryService(ref sid, ref sid, out flyoutPtr) == 0 && flyoutPtr != IntPtr.Zero) {
                cachedFlyoutPtr = flyoutPtr;
                IntPtr vtbl = Marshal.ReadIntPtr(flyoutPtr);
                IntPtr fnPtr = vtbl != IntPtr.Zero ? Marshal.ReadIntPtr(vtbl, 3 * IntPtr.Size) : IntPtr.Zero;
                if (fnPtr != IntPtr.Zero) {
                    cachedShowFlyout = (Native.ShowFlyoutDelegate)Marshal.GetDelegateForFunctionPointer(fnPtr, typeof(Native.ShowFlyoutDelegate));
                    if (cachedShowFlyout(cachedFlyoutPtr, 3, 0) != 0) ReleaseCachedOsd();
                    return;
                }
            }
            ReleaseCachedOsd();
        } catch {
            ReleaseCachedOsd();
        }
    }

    private static void DisposeWmiSearchers() {
        if (brightnessReadSearcher != null) {
            try { brightnessReadSearcher.Dispose(); } catch { }
            brightnessReadSearcher = null;
        }
        if (brightnessMethodSearcher != null) {
            try { brightnessMethodSearcher.Dispose(); } catch { }
            brightnessMethodSearcher = null;
        }
        wmiScope = null;
    }

    private static ManagementScope EnsureWmiScope() {
        if (wmiScope == null) {
            var sc = new ManagementScope(@"\\.\root\wmi");
            sc.Connect();
            wmiScope = sc;
        }
        return wmiScope;
    }

    private static int? ReadWmiCurrentBrightness() {
        for (int attempt = 0; attempt < 2; attempt++) {
            bool wasCached = (brightnessReadSearcher != null);
            try {
                if (brightnessReadSearcher == null) {
                    brightnessReadSearcher = new ManagementObjectSearcher(
                        EnsureWmiScope(), new ObjectQuery("SELECT CurrentBrightness FROM WmiMonitorBrightness"));
                }
                using (var results = brightnessReadSearcher.Get()) {
                    foreach (ManagementObject obj in results) {
                        using (obj) {
                            return Convert.ToInt32(obj["CurrentBrightness"]);
                        }
                    }
                }
                return null;
            } catch {
                DisposeWmiSearchers();
                if (!wasCached) break;
            }
        }
        return null;
    }

    private static bool SetWmiBrightness(int level) {
        for (int attempt = 0; attempt < 2; attempt++) {
            bool wasCached = (brightnessMethodSearcher != null);
            try {
                if (brightnessMethodSearcher == null) {
                    brightnessMethodSearcher = new ManagementObjectSearcher(
                        EnsureWmiScope(), new ObjectQuery("SELECT * FROM WmiMonitorBrightnessMethods"));
                }
                bool any = false;
                using (var results = brightnessMethodSearcher.Get()) {
                    foreach (ManagementObject obj in results) {
                        using (obj) {
                            obj.InvokeMethod("WmiSetBrightness", new object[] { (uint)1, (byte)level });
                            any = true;
                        }
                    }
                }
                return any;
            } catch {
                DisposeWmiSearchers();
                if (!wasCached) break;
            }
        }
        return false;
    }

    private static int? AdjustLaptopPowerAndWmi(int delta) {
        // Read actual panel brightness via WMI first: prevents desktop false-positives & keeps synced with real panel level
        int? wmiCur = ReadWmiCurrentBrightness();
        if (!wmiCur.HasValue) return null; // No internal laptop panel -> let DDC/CI handle external monitors independently

        int next = Math.Max(0, Math.Min(100, wmiCur.Value + delta));
        if (next == wmiCur.Value) return next; // Already clamped at 0 or 100 -> skip redundant power write (still shows OSD)

        // Write ONLY the currently active power source (AC or DC) so battery & plugged-in preferences stay separate
        IntPtr schemePtr = IntPtr.Zero;
        try {
            if (Native.PowerGetActiveScheme(IntPtr.Zero, out schemePtr) == 0 && schemePtr != IntPtr.Zero) {
                Native.SYSTEM_POWER_STATUS pwr;
                bool onAc = !Native.GetSystemPowerStatus(out pwr) || pwr.ACLineStatus == 1;
                uint writeRc = onAc
                    ? Native.PowerWriteACValueIndex(IntPtr.Zero, schemePtr, ref GUID_VIDEO_SUBGROUP, ref GUID_VIDEO_BRIGHTNESS, (uint)next)
                    : Native.PowerWriteDCValueIndex(IntPtr.Zero, schemePtr, ref GUID_VIDEO_SUBGROUP, ref GUID_VIDEO_BRIGHTNESS, (uint)next);
                if (writeRc == 0 && Native.PowerApplySettingChanges(ref GUID_VIDEO_SUBGROUP, ref GUID_VIDEO_BRIGHTNESS) == 0) {
                    return next;
                }
            }
        } catch { } finally {
            if (schemePtr != IntPtr.Zero) Native.LocalFree(schemePtr);
        }

        // Verified fallback to WMI if PowerWrite/Apply returned an error
        return SetWmiBrightness(next) ? (int?)next : null;
    }

    private static void AdjustDdcCi(int delta, int? syncTarget) {
        try {
            Native.EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, (IntPtr hMon, IntPtr hdc, ref Native.RECT rc, IntPtr data) => {
                uint count;
                if (!Native.GetNumberOfPhysicalMonitorsFromHMONITOR(hMon, out count) || count == 0) return true;
                var arr = new Native.PHYSICAL_MONITOR[count];
                if (!Native.GetPhysicalMonitorsFromHMONITOR(hMon, count, arr)) return true;
                try {
                    for (int i = 0; i < count; i++) {
                        uint min, cur, max;
                        if (Native.GetMonitorBrightness(arr[i].hPhysicalMonitor, out min, out cur, out max) && max > min) {
                            uint target;
                            if (syncTarget.HasValue) {
                                target = min + (uint)Math.Round((max - min) * (syncTarget.Value / 100.0));
                            } else {
                                int step = (int)Math.Round((max - min) * (delta / 100.0));
                                int val = (int)cur + step;
                                target = (uint)Math.Max((int)min, Math.Min((int)max, val));
                            }
                            if (target != cur) {
                                Native.SetMonitorBrightness(arr[i].hPhysicalMonitor, target);
                            }
                        }
                    }
                } finally { Native.DestroyPhysicalMonitors(count, arr); }
                return true;
            }, IntPtr.Zero);
        } catch { }
    }
}

// Event-driven HID battery & charging reader on Col02 (Report 0x90: [0x90, flags, percent])
// flags bit 0 (0x01) = AC Present (plugged in), bit 1 (0x02) = Actively Charging
// Blocks on overlapped kernel ReadFile at 0.0% CPU and wakes deterministically on charger events, disconnect, or exit!
static class BatteryReader {
    public static volatile int LastBattery = -1;
    public static volatile bool LastPluggedIn = false;
    public static volatile bool LastCharging = false;
    public static event Action BatteryUpdated;
    public static event Action<string, string> BatteryNotice;

    private static volatile bool running = true;
    private static volatile bool active = false;
    private static readonly AutoResetEvent wakeEvent = new AutoResetEvent(false);
    private static readonly ManualResetEvent cancelReadEvent = new ManualResetEvent(true);
    private static readonly object handleLock = new object();
    private static readonly object stateLock = new object();
    private static IntPtr activeHandle = Native.INVALID_HANDLE_VALUE;
    private static string cachedCol02Path = null;
    private static System.Threading.Timer pollTimer;

    private const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    private const int ERROR_IO_PENDING = 997;
    private const int LOW_BATTERY_THRESHOLD = 20;
    private const int LOW_BATTERY_RESET = 25;
    private const int DRAIN_POLL_INTERVAL_MS = 300000; // 5-minute fallback poll for slow battery drain

    private static bool? prevPluggedIn = null;
    private static bool? prevCharging = null;
    private static bool notifiedFull = false;
    private static bool notifiedLow = false;

    public static void Start() {
        pollTimer = new System.Threading.Timer(PollBatteryCallback, null, Timeout.Infinite, Timeout.Infinite);
        new Thread(ReadLoop) { IsBackground = true, Name = "BatteryReader" }.Start();
    }

    public static void Stop() {
        lock (handleLock) {
            running = false;
            active = false;
            cachedCol02Path = null;
            cancelReadEvent.Set();
            if (activeHandle != Native.INVALID_HANDLE_VALUE) {
                Native.CancelIoEx(activeHandle, IntPtr.Zero);
            }
        }
        try {
            if (pollTimer != null) {
                pollTimer.Change(Timeout.Infinite, Timeout.Infinite);
                pollTimer.Dispose();
                pollTimer = null;
            }
        } catch { }
        wakeEvent.Set();
    }

    public static void SetActive(bool isActive) {
        lock (handleLock) {
            active = isActive;
            if (!isActive) {
                cachedCol02Path = null;
                cancelReadEvent.Set();
                if (activeHandle != Native.INVALID_HANDLE_VALUE) {
                    Native.CancelIoEx(activeHandle, IntPtr.Zero);
                }
            } else {
                cancelReadEvent.Reset();
            }
        }
        if (!isActive) {
            try { if (pollTimer != null) pollTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            lock (stateLock) {
                LastBattery = -1;
                LastPluggedIn = false;
                LastCharging = false;
                prevPluggedIn = null;
                prevCharging = null;
                notifiedFull = false;
                notifiedLow = false;
            }
        } else {
            try { if (pollTimer != null) pollTimer.Change(DRAIN_POLL_INTERVAL_MS, DRAIN_POLL_INTERVAL_MS); } catch { }
        }
        wakeEvent.Set();
    }

    private static bool TryReadInputReport(string col02) {
        if (string.IsNullOrEmpty(col02)) return false;
        IntPtr h = Native.CreateFile(col02, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == Native.INVALID_HANDLE_VALUE) return false;
        try {
            byte[] rep = new byte[3];
            rep[0] = 0x90;
            if (Native.HidD_GetInputReport(h, rep, 3)) {
                ProcessReport(rep[1], rep[2]);
                return true;
            }
        } finally {
            Native.CloseHandle(h);
        }
        return false;
    }

    private static void PollBatteryCallback(object state) {
        if (!running || !active) return;
        try {
            string col02;
            lock (handleLock) { col02 = cachedCol02Path; }
            if (col02 != null && TryReadInputReport(col02)) return;

            col02 = Native.FindMagicHidPath("Col02");
            if (col02 != null) {
                lock (handleLock) { if (active) cachedCol02Path = col02; }
                TryReadInputReport(col02);
            }
        } catch { }
    }

    private static void ProcessReport(byte flags, byte pct) {
        if (pct > 100) return;
        bool pluggedIn = (flags & 0x01) != 0 || (flags & 0x02) != 0;
        bool charging = (flags & 0x02) != 0;
        bool isFull = pluggedIn && (pct >= 100 || !charging);

        string noticeTitle = null;
        string noticeBody = null;
        bool changed = false;

        lock (stateLock) {
            if (!active) return;

            if (LastBattery != pct || LastPluggedIn != pluggedIn || LastCharging != charging) {
                changed = true;
            }
            LastBattery = pct;
            LastPluggedIn = pluggedIn;
            LastCharging = charging;

            if (!prevPluggedIn.HasValue) {
                // Initial read on connect/startup: establish baseline silently unless already <= 20% unplugged
                prevPluggedIn = pluggedIn;
                prevCharging = charging;
                notifiedFull = isFull;
                if (!pluggedIn && pct <= LOW_BATTERY_THRESHOLD) {
                    notifiedLow = true;
                    noticeTitle = "Magic Keyboard Low Battery";
                    noticeBody = string.Format("Battery is low ({0}%). Connect a charger soon.", pct);
                } else {
                    notifiedLow = false;
                }
            } else {
                bool wasPlugged = prevPluggedIn.Value;
                bool wasCharging = prevCharging ?? false;

                if (pct >= LOW_BATTERY_RESET) {
                    notifiedLow = false;
                }

                if (!wasPlugged && pluggedIn) {
                    notifiedLow = false;
                    if (isFull) {
                        notifiedFull = true;
                        noticeTitle = "Magic Keyboard Fully Charged";
                        noticeBody = string.Format("Plugged in — battery is already full ({0}%).", pct);
                    } else {
                        notifiedFull = false;
                        noticeTitle = "Magic Keyboard Charging";
                        noticeBody = string.Format("Plugged in and charging ({0}%).", pct);
                    }
                } else if (wasPlugged && !pluggedIn) {
                    notifiedFull = false;
                    if (pct <= LOW_BATTERY_THRESHOLD) {
                        notifiedLow = true;
                        noticeTitle = "Magic Keyboard Unplugged";
                        noticeBody = string.Format("Running on battery ({0}%) — battery is low. Connect a charger soon.", pct);
                    } else {
                        notifiedLow = false;
                        noticeTitle = "Magic Keyboard Unplugged";
                        noticeBody = string.Format("Running on battery ({0}%).", pct);
                    }
                } else if (pluggedIn && !notifiedFull && (pct >= 100 || (wasCharging && !charging))) {
                    notifiedFull = true;
                    noticeTitle = "Magic Keyboard Fully Charged";
                    noticeBody = string.Format("Battery is full ({0}%). You can unplug the charger.", pct);
                } else if (pluggedIn && !wasCharging && charging && pct < 100) {
                    notifiedFull = false;
                    noticeTitle = "Magic Keyboard Charging";
                    noticeBody = string.Format("Charging resumed ({0}%).", pct);
                } else if (!pluggedIn && !notifiedLow && pct <= LOW_BATTERY_THRESHOLD) {
                    notifiedLow = true;
                    noticeTitle = "Magic Keyboard Low Battery";
                    noticeBody = string.Format("Battery is at {0}%. Connect a charger soon.", pct);
                }

                prevPluggedIn = pluggedIn;
                prevCharging = charging;
            }
        }

        if (noticeTitle != null) EmitNotice(noticeTitle, noticeBody);
        if (changed) {
            var ev = BatteryUpdated;
            if (ev != null) ev();
        }
    }

    private static void EmitNotice(string title, string body) {
        var ev = BatteryNotice;
        if (ev != null) ev(title, body);
    }

    private static void ReadLoop() {
        byte[] buf = new byte[3];
        GCHandle pinnedBuf = GCHandle.Alloc(buf, GCHandleType.Pinned);
        IntPtr ovPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeOverlapped)));
        try {
            IntPtr bufPtr = pinnedBuf.AddrOfPinnedObject();
            using (var ioEvent = new ManualResetEvent(false)) {
                bool addedRef = false;
                ioEvent.SafeWaitHandle.DangerousAddRef(ref addedRef);
                try {
                    IntPtr ioEventHandle = ioEvent.SafeWaitHandle.DangerousGetHandle();
                    WaitHandle[] waitHandles = new WaitHandle[] { ioEvent, cancelReadEvent };

                    while (running) {
                        if (!active) {
                            wakeEvent.WaitOne(); // 0% CPU deep sleep while Magic Keyboard is disconnected
                            continue;
                        }

                        string col02 = Native.FindMagicHidPath("Col02");
                        if (col02 == null) {
                            wakeEvent.WaitOne(5000);
                            continue;
                        }

                        lock (handleLock) { if (active) cachedCol02Path = col02; }
                        // Immediate synchronous initial read so tray & baseline state are populated right away
                        TryReadInputReport(col02);
                        if (!running || !active) continue;

                        IntPtr h = Native.CreateFile(col02, 0x80000000, 3, IntPtr.Zero, 3, FILE_FLAG_OVERLAPPED, IntPtr.Zero);
                        if (h == Native.INVALID_HANDLE_VALUE) {
                            wakeEvent.WaitOne(5000);
                            continue;
                        }

                        lock (handleLock) { activeHandle = h; }
                        try {
                            // Overlapped kernel ReadFile (0.0% CPU) with deterministic cancel via cancelReadEvent
                            while (running && active) {
                                ioEvent.Reset();
                                var ov = new NativeOverlapped { EventHandle = ioEventHandle };
                                Marshal.StructureToPtr(ov, ovPtr, false);

                                uint read = 0;
                                bool ok = Native.ReadFile(h, bufPtr, 3, out read, ovPtr);
                                if (!ok) {
                                    if (Marshal.GetLastWin32Error() != ERROR_IO_PENDING) break;
                                    int idx = WaitHandle.WaitAny(waitHandles);
                                    if (idx == 0) {
                                        if (!Native.GetOverlappedResult(h, ovPtr, out read, false)) break;
                                    } else {
                                        Native.CancelIoEx(h, ovPtr);
                                        Native.GetOverlappedResult(h, ovPtr, out read, true);
                                        break;
                                    }
                                }
                                if (read >= 3 && buf[0] == 0x90) {
                                    ProcessReport(buf[1], buf[2]);
                                }
                            }
                        } catch { } finally {
                            lock (handleLock) {
                                activeHandle = Native.INVALID_HANDLE_VALUE;
                                cachedCol02Path = null;
                            }
                            Native.CloseHandle(h);
                        }

                        if (running && active) wakeEvent.WaitOne(2000);
                    }
                } finally {
                    if (addedRef) ioEvent.SafeWaitHandle.DangerousRelease();
                }
            }
        } finally {
            Marshal.FreeHGlobal(ovPtr);
            pinnedBuf.Free();
        }
    }
}

class RawInputTracker : NativeWindow {
    private static readonly uint RAWINPUTHEADER_SIZE = (uint)Marshal.SizeOf(typeof(Native.RAWINPUTHEADER));
    private static readonly uint RAWINPUTDEVICE_SIZE = (uint)Marshal.SizeOf(typeof(Native.RAWINPUTDEVICE));

    private volatile IntPtr[] magicHandles = new IntPtr[0];
    public volatile bool MagicConnected = false;
    public volatile bool LastKeyWasMagic = true;
    public event Action ConnectionChanged;
    public event Action DevicesChanged;

    public RawInputTracker() {
        var cp = new CreateParams { Caption = "MagicKeyHelperRawInput", Parent = new IntPtr(-3) };
        CreateHandle(cp);
        RefreshDevices();
        RegisterRaw(MagicConnected);
    }

    // When disconnected, register ONLY RIDEV_DEVNOTIFY (no RIDEV_INPUTSINK) so ThinkPad keystrokes wake this app 0 times!
    private void RegisterRaw(bool listenKeys) {
        uint flags = listenKeys ? (Native.RIDEV_INPUTSINK | Native.RIDEV_DEVNOTIFY) : Native.RIDEV_DEVNOTIFY;
        var rid = new Native.RAWINPUTDEVICE[] {
            new Native.RAWINPUTDEVICE {
                usUsagePage = 0x01,
                usUsage = 0x06,
                dwFlags = flags,
                hwndTarget = Handle
            }
        };
        Native.RegisterRawInputDevices(rid, 1, RAWINPUTDEVICE_SIZE);
    }

    private static bool HandlesEqual(IntPtr[] a, IntPtr[] b) {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) {
            bool match = false;
            for (int j = 0; j < b.Length; j++) {
                if (a[i] == b[j]) { match = true; break; }
            }
            if (!match) return false;
        }
        return true;
    }

    public void RefreshDevices() {
        IntPtr[] found = Native.FindMagicKeyboardHandles();
        IntPtr[] prev = magicHandles;
        bool wasConn = MagicConnected;
        bool nowConn = found.Length > 0;
        magicHandles = found;
        MagicConnected = nowConn;
        if (nowConn && !wasConn) LastKeyWasMagic = true;

        if (wasConn != nowConn) {
            RegisterRaw(nowConn);
            var ev = ConnectionChanged;
            if (ev != null) ev();
        } else if (nowConn && !HandlesEqual(prev, found)) {
            var ev = DevicesChanged;
            if (ev != null) ev();
        }
    }

    protected override void WndProc(ref Message m) {
        if (m.Msg == Native.WM_INPUT_DEVICE_CHANGE) {
            RefreshDevices();
        } else if (m.Msg == Native.WM_INPUT) {
            uint sz = RAWINPUTHEADER_SIZE;
            Native.RAWINPUTHEADER hdr;
            if (Native.GetRawInputData(m.LParam, 0x10000005, out hdr, ref sz, RAWINPUTHEADER_SIZE) == RAWINPUTHEADER_SIZE) {
                if (hdr.dwType == 1 && hdr.hDevice != IntPtr.Zero) {
                    IntPtr[] handles = magicHandles;
                    bool isMagic = false;
                    for (int i = 0; i < handles.Length; i++) {
                        if (handles[i] == hdr.hDevice) { isMagic = true; break; }
                    }
                    LastKeyWasMagic = isMagic;
                }
            }
        }
        base.WndProc(ref m);
    }
}

class CustomActions {
    public struct Preset {
        public string Label;
        public string Spec;
        public Preset(string label, string spec) { Label = label; Spec = spec; }
    }

    public static readonly Preset[] Presets = new Preset[] {
        new Preset("Default (Standard F5 / F6)", "none"),
        new Preset("Snipping Tool (Win + Shift + S)", "key:Win+Shift+S"),
        new Preset("Emoji Picker (Win + .)", "key:Win+."),
        new Preset("Clipboard History (Win + V)", "key:Win+V"),
        new Preset("Show Desktop (Win + D)", "key:Win+D"),
        new Preset("Voice Typing (Win + H)", "key:Win+H"),
        new Preset("Calculator", "app:calc.exe"),
        new Preset("Task Manager (Ctrl + Shift + Esc)", "key:Ctrl+Shift+Esc"),
        new Preset("Lock Screen", "lock")
    };

    private static readonly Dictionary<string, ushort> KeyMap = BuildKeyMap();
    private static readonly object cfgLock = new object();
    private static readonly object browserStateLock = new object();
    private static readonly string ConfigDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MagicKeyHelper");
    public static readonly string ConfigPath = Path.Combine(ConfigDir, "config.ini");
    private static readonly long MISSING_FILE_TICKS = DateTime.FromFileTimeUtc(0).Ticks;

    private static long lastWriteTicks = MISSING_FILE_TICKS;
    private static string f5Spec = "none";
    private static string f6Spec = "none";
    public static volatile bool F5Active = false;
    public static volatile bool F6Active = false;
    private static int dialogOpen = 0;

    private static readonly HashSet<string> BrowserExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
        "vivaldi.exe", "arc.exe", "zen.exe", "thorium.exe", "waterfox.exe",
        "floorp.exe", "librewolf.exe", "comet.exe", "iexplore.exe"
    };
    private static IntPtr lastMinimizedBrowserHwnd = IntPtr.Zero;
    private static int lastMinimizedBrowserKey = 0; // 5 = F5, 6 = F6
    private static int lastLaunchedWebKey = 0;

    private static Dictionary<string, ushort> BuildKeyMap() {
        var d = new Dictionary<string, ushort>(StringComparer.OrdinalIgnoreCase);
        for (char c = 'A'; c <= 'Z'; c++) d[c.ToString()] = (ushort)c;
        for (char c = '0'; c <= '9'; c++) d[c.ToString()] = (ushort)c;
        for (int i = 1; i <= 24; i++) d["F" + i] = (ushort)(0x6F + i);
        d["Space"] = 0x20; d["Tab"] = 0x09; d["Enter"] = 0x0D; d["Return"] = 0x0D;
        d["Esc"] = 0x1B; d["Escape"] = 0x1B; d["Backspace"] = 0x08;
        d["Delete"] = 0x2E; d["Del"] = 0x2E; d["Insert"] = 0x2D; d["Ins"] = 0x2D;
        d["Home"] = 0x24; d["End"] = 0x23;
        d["PageUp"] = 0x21; d["PgUp"] = 0x21; d["PageDown"] = 0x22; d["PgDn"] = 0x22;
        d["Left"] = 0x25; d["Up"] = 0x26; d["Right"] = 0x27; d["Down"] = 0x28;
        d["PrintScreen"] = 0x2C; d["PrtSc"] = 0x2C; d["Pause"] = 0x13;
        d["."] = 0xBE; d["Period"] = 0xBE; d[","] = 0xBC; d["Comma"] = 0xBC;
        d["/"] = 0xBF; d["Slash"] = 0xBF; d[";"] = 0xBA; d["Semicolon"] = 0xBA;
        d["'"] = 0xDE; d["Quote"] = 0xDE; d["["] = 0xDB; d["LBracket"] = 0xDB;
        d["]"] = 0xDD; d["RBracket"] = 0xDD; d["-"] = 0xBD; d["Minus"] = 0xBD;
        d["="] = 0xBB; d["Plus"] = 0xBB; d["`"] = 0xC0; d["Backtick"] = 0xC0;
        d["\\"] = 0xDC; d["Backslash"] = 0xDC;
        d["VolumeMute"] = 0xAD; d["Mute"] = 0xAD;
        d["VolumeDown"] = 0xAE; d["VolumeUp"] = 0xAF;
        d["MediaNext"] = 0xB0; d["MediaPrev"] = 0xB1; d["MediaStop"] = 0xB2;
        d["MediaPlay"] = 0xB3; d["PlayPause"] = 0xB3;
        return d;
    }

    public static string GetSpec(bool isF5) {
        lock (cfgLock) { return isF5 ? f5Spec : f6Spec; }
    }

    private static bool IsEnabledSpec(string spec) {
        return !string.IsNullOrWhiteSpace(spec) && !string.Equals(spec.Trim(), "none", StringComparison.OrdinalIgnoreCase);
    }

    public static void Load() {
        lock (cfgLock) {
            try {
                long ticks = File.GetLastWriteTimeUtc(ConfigPath).Ticks;
                if (ticks == MISSING_FILE_TICKS) {
                    f5Spec = "none";
                    f6Spec = "none";
                    Interlocked.Exchange(ref lastWriteTicks, MISSING_FILE_TICKS);
                } else {
                    string[] lines = File.ReadAllLines(ConfigPath);
                    string newF5 = "none";
                    string newF6 = "none";
                    foreach (string rawLine in lines) {
                        string line = rawLine.Trim();
                        if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#")) continue;
                        int eq = line.IndexOf('=');
                        if (eq <= 0) continue;
                        string k = line.Substring(0, eq).Trim();
                        string v = line.Substring(eq + 1).Trim();
                        if (string.Equals(k, "F5", StringComparison.OrdinalIgnoreCase)) newF5 = string.IsNullOrEmpty(v) ? "none" : v;
                        else if (string.Equals(k, "F6", StringComparison.OrdinalIgnoreCase)) newF6 = string.IsNullOrEmpty(v) ? "none" : v;
                    }
                    f5Spec = newF5;
                    f6Spec = newF6;
                    Interlocked.Exchange(ref lastWriteTicks, ticks);
                }
            } catch {
                // Transient sharing violation while editor saves: keep current state so next ReloadIfChanged retries
            }
            F5Active = IsEnabledSpec(f5Spec);
            F6Active = IsEnabledSpec(f6Spec);
        }
    }

    public static void ReloadIfChanged() {
        try {
            long ticks = File.GetLastWriteTimeUtc(ConfigPath).Ticks;
            if (ticks != Interlocked.Read(ref lastWriteTicks)) Load();
        } catch { }
    }

    public static void SetSpec(bool isF5, string spec) {
        string clean = string.IsNullOrWhiteSpace(spec)
            ? "none"
            : spec.Replace("\r", "").Replace("\n", "").Trim();
        if (clean.Length == 0) clean = "none";

        lock (cfgLock) {
            if (isF5) f5Spec = clean; else f6Spec = clean;
            F5Active = IsEnabledSpec(f5Spec);
            F6Active = IsEnabledSpec(f6Spec);
            WriteConfigFileLocked();
        }

        int keyId = isF5 ? 5 : 6;
        lock (browserStateLock) {
            if (lastMinimizedBrowserKey == keyId) {
                lastMinimizedBrowserHwnd = IntPtr.Zero;
                lastMinimizedBrowserKey = 0;
            }
            if (lastLaunchedWebKey == keyId) lastLaunchedWebKey = 0;
        }
    }

    public static void PickApp(bool isF5) {
        if (Interlocked.CompareExchange(ref dialogOpen, 1, 0) != 0) return;
        try {
            using (var dlg = new OpenFileDialog()) {
                dlg.Title = "Choose App for " + (isF5 ? "F5" : "F6");
                dlg.Filter = "Applications & Shortcuts (*.exe;*.lnk;*.bat;*.cmd)|*.exe;*.lnk;*.bat;*.cmd|All Files (*.*)|*.*";
                dlg.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                dlg.DereferenceLinks = false;
                dlg.CheckFileExists = true;
                if (dlg.ShowDialog() == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName)) {
                    string fn = dlg.FileName.Trim();
                    string spec = fn.IndexOf(' ') >= 0 ? ("app:\"" + fn + "\"") : ("app:" + fn);
                    SetSpec(isF5, spec);
                }
            }
        } catch { } finally { Interlocked.Exchange(ref dialogOpen, 0); }
    }

    public static void PickWebsite(bool isF5) {
        if (Interlocked.CompareExchange(ref dialogOpen, 1, 0) != 0) return;
        try {
            string cur = GetSpec(isF5);
            string initial = IsWebsiteSpec(cur) ? cur.Substring(4) : "https://";

            using (var form = new Form())
            using (var uiFont = new Font("Segoe UI", 9.5f))
            using (var lbl = new Label())
            using (var tb = new TextBox())
            using (var ok = new Button())
            using (var cancel = new Button()) {
                form.Text = "Set Website for " + (isF5 ? "F5" : "F6");
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.StartPosition = FormStartPosition.CenterScreen;
                form.MaximizeBox = false;
                form.MinimizeBox = false;
                form.TopMost = true;
                form.Font = uiFont;
                form.ClientSize = new Size(400, 118);

                lbl.Text = "Enter website URL (opens in your default browser):";
                lbl.Location = new Point(14, 14);
                lbl.AutoSize = true;

                tb.Text = initial;
                tb.Location = new Point(14, 38);
                tb.Size = new Size(372, 24);
                tb.SelectionStart = tb.Text.Length;

                ok.Text = "Save";
                ok.DialogResult = DialogResult.OK;
                ok.Location = new Point(226, 76);
                ok.Size = new Size(76, 28);

                cancel.Text = "Cancel";
                cancel.DialogResult = DialogResult.Cancel;
                cancel.Location = new Point(310, 76);
                cancel.Size = new Size(76, 28);

                form.AcceptButton = ok;
                form.CancelButton = cancel;
                form.Controls.AddRange(new Control[] { lbl, tb, ok, cancel });

                if (form.ShowDialog() == DialogResult.OK) {
                    string url = (tb.Text ?? "").Trim();
                    if (url.Length > 0 && !string.Equals(url, "https://", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(url, "http://", StringComparison.OrdinalIgnoreCase)) {
                        if (url.IndexOf("://", StringComparison.Ordinal) < 0) url = "https://" + url;
                        Uri parsed;
                        if (Uri.TryCreate(url, UriKind.Absolute, out parsed) &&
                            (parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme == Uri.UriSchemeHttps)) {
                            SetSpec(isF5, "app:" + parsed.AbsoluteUri);
                        }
                    }
                }
            }
        } catch { } finally { Interlocked.Exchange(ref dialogOpen, 0); }
    }

    public static string FormatCustomLabel(string spec) {
        if (IsWebsiteSpec(spec)) {
            string u = spec.Substring(4);
            if (u.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) u = u.Substring(8);
            else if (u.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) u = u.Substring(7);
            u = u.TrimEnd('/');
            if (u.Length > 30) u = u.Substring(0, 30) + "...";
            return "Website: " + u;
        }
        if (spec.StartsWith("app:", StringComparison.OrdinalIgnoreCase)) {
            string p = spec.Substring(4).Trim().Trim('"');
            string name = p;
            try { name = Path.GetFileName(p); } catch { }
            if (string.IsNullOrEmpty(name)) name = p;
            if (name.Length > 30) name = name.Substring(0, 30) + "...";
            return "App: " + name;
        }
        return "Custom: " + (spec.Length > 30 ? spec.Substring(0, 30) + "..." : spec);
    }

    public static void OpenInNotepad() {
        try {
            lock (cfgLock) {
                if (!File.Exists(ConfigPath)) WriteConfigFileLocked();
            }
            string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
            using (var p = Process.Start(new ProcessStartInfo {
                FileName = notepadPath,
                Arguments = "\"" + ConfigPath + "\"",
                UseShellExecute = false
            })) { }
        } catch { }
    }

    private static void WriteConfigFileLocked() {
        try {
            if (!Directory.Exists(ConfigDir)) Directory.CreateDirectory(ConfigDir);
            string content =
                "; MagicKeyHelper Custom F5 / F6 Key Configuration\r\n" +
                "; Triggers when Fn Lock is ON (F5 / F6) or via Option+F5 / Option+F6 when Fn Lock is OFF.\r\n" +
                ";\r\n" +
                "; Supported values:\r\n" +
                ";   none             -> Standard F5 / F6 (default)\r\n" +
                ";   key:<Combo>      -> Keyboard shortcut (e.g. key:Win+Shift+S, key:Win+., key:Ctrl+Shift+Esc)\r\n" +
                ";   app:<Target>     -> Launch app or URI (e.g. app:calc.exe, app:notepad.exe, app:ms-settings:)\r\n" +
                ";   lock             -> Lock Windows screen\r\n" +
                ";\r\n" +
                "F5=" + f5Spec + "\r\n" +
                "F6=" + f6Spec + "\r\n";
            File.WriteAllText(ConfigPath, content);
            Interlocked.Exchange(ref lastWriteTicks, File.GetLastWriteTimeUtc(ConfigPath).Ticks);
        } catch { }
    }

    public static void Execute(bool isF5) {
        ReloadIfChanged();
        string spec;
        lock (cfgLock) { spec = isF5 ? f5Spec : f6Spec; }
        if (!IsEnabledSpec(spec)) return;

        try {
            if (string.Equals(spec, "lock", StringComparison.OrdinalIgnoreCase)) {
                Native.LockWorkStation();
                return;
            }
            if (spec.StartsWith("key:", StringComparison.OrdinalIgnoreCase)) {
                ExecuteKeyCombo(spec.Substring(4).Trim());
                return;
            }
            if (spec.StartsWith("app:", StringComparison.OrdinalIgnoreCase)) {
                LaunchOrToggleTarget(spec.Substring(4).Trim(), isF5);
                return;
            }
        } catch { }
    }

    private static void ExecuteKeyCombo(string combo) {
        if (string.IsNullOrWhiteSpace(combo)) return;
        string normalized = combo.Trim();
        if (normalized == "+") normalized = "Plus";
        else if (normalized.EndsWith("++", StringComparison.Ordinal)) normalized = normalized.Substring(0, normalized.Length - 1) + "Plus";

        string[] parts = normalized.Split(new[] { '+' }, StringSplitOptions.RemoveEmptyEntries);
        var mods = new List<ushort>();
        ushort mainKey = 0;

        for (int i = 0; i < parts.Length; i++) {
            string tok = parts[i].Trim();
            if (tok.Length == 0) continue;
            ushort modVk = 0;
            if (string.Equals(tok, "Ctrl", StringComparison.OrdinalIgnoreCase) || string.Equals(tok, "Control", StringComparison.OrdinalIgnoreCase)) {
                modVk = 0x11;
            } else if (string.Equals(tok, "Shift", StringComparison.OrdinalIgnoreCase)) {
                modVk = 0x10;
            } else if (string.Equals(tok, "Alt", StringComparison.OrdinalIgnoreCase) || string.Equals(tok, "Option", StringComparison.OrdinalIgnoreCase)) {
                modVk = 0x12;
            } else if (string.Equals(tok, "Win", StringComparison.OrdinalIgnoreCase) || string.Equals(tok, "Cmd", StringComparison.OrdinalIgnoreCase) || string.Equals(tok, "Super", StringComparison.OrdinalIgnoreCase)) {
                modVk = 0x5B;
            }

            if (modVk != 0) {
                if (!mods.Contains(modVk)) mods.Add(modVk);
                continue;
            }

            ushort parsedKey;
            if (KeyMap.TryGetValue(tok, out parsedKey)) {
                if (mainKey != 0) return;
                mainKey = parsedKey;
            } else if (tok.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) {
                ushort hex;
                if (mainKey == 0 && ushort.TryParse(tok.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out hex) && hex >= 0x01 && hex <= 0xFE) {
                    mainKey = hex;
                } else {
                    return;
                }
            } else {
                return; // Reject unknown token cleanly instead of mis-firing partial combo
            }
        }

        if (mainKey != 0) {
            Native.SendCustomCombo(mods.ToArray(), mainKey);
        }
    }

    private static bool IsWebsiteSpec(string spec) {
        return spec != null && (
            spec.StartsWith("app:http://", StringComparison.OrdinalIgnoreCase) ||
            spec.StartsWith("app:https://", StringComparison.OrdinalIgnoreCase));
    }

    private static string ExtractSiteKeyword(string url) {
        try {
            Uri u;
            if (!Uri.TryCreate(url, UriKind.Absolute, out u)) return null;
            string host = (u.Host ?? "").ToLowerInvariant();
            if (host.StartsWith("www.")) host = host.Substring(4);
            string[] segs = host.Split('.');
            if (segs.Length >= 2) {
                string main = segs[segs.Length - 2];
                if (main.Length <= 2 && segs.Length >= 3) main = segs[segs.Length - 3];
                return main.Length >= 3 ? main : null;
            }
            return host.Length >= 3 ? host : null;
        } catch { return null; }
    }

    private static bool TryToggleWebsite(string url, bool isF5) {
        int thisKey = isF5 ? 5 : 6;
        IntPtr hFg = Native.GetForegroundWindow();
        if (hFg != IntPtr.Zero) {
            uint fgPid;
            Native.GetWindowThreadProcessId(hFg, out fgPid);
            string fgExe = Native.GetProcessExeByPid(fgPid);
            if (!string.IsNullOrEmpty(fgExe) && BrowserExes.Contains(fgExe)) {
                string otherSpec = GetSpec(!isF5);
                bool bothAreWebsites = IsWebsiteSpec(otherSpec);
                string keyword = ExtractSiteKeyword(url);
                string title = Native.GetWindowTitle(hFg);
                bool titleMatches = !string.IsNullOrEmpty(keyword) &&
                                    title.IndexOf(keyword, StringComparison.OrdinalIgnoreCase) >= 0;

                int prevLaunched;
                lock (browserStateLock) { prevLaunched = lastLaunchedWebKey; }

                if (!bothAreWebsites || titleMatches || prevLaunched == thisKey) {
                    lock (browserStateLock) {
                        lastMinimizedBrowserHwnd = hFg;
                        lastMinimizedBrowserKey = thisKey;
                    }
                    Native.ShowWindow(hFg, Native.SW_MINIMIZE);
                    return true;
                }
            }
        }

        // If this exact key previously minimized a still-minimized browser window, restore it without opening a duplicate tab
        IntPtr candidateHwnd = IntPtr.Zero;
        lock (browserStateLock) {
            if (lastMinimizedBrowserKey == thisKey) candidateHwnd = lastMinimizedBrowserHwnd;
        }

        if (candidateHwnd != IntPtr.Zero && Native.IsWindow(candidateHwnd) && Native.IsIconic(candidateHwnd)) {
            uint candPid;
            Native.GetWindowThreadProcessId(candidateHwnd, out candPid);
            string candExe = Native.GetProcessExeByPid(candPid);
            if (!string.IsNullOrEmpty(candExe) && BrowserExes.Contains(candExe)) {
                lock (browserStateLock) {
                    lastMinimizedBrowserHwnd = IntPtr.Zero;
                    lastMinimizedBrowserKey = 0;
                    lastLaunchedWebKey = thisKey;
                }
                Native.ShowWindow(candidateHwnd, Native.SW_RESTORE);
                Native.SetForegroundWindow(candidateHwnd);
                return true;
            }
        }

        lock (browserStateLock) {
            lastMinimizedBrowserHwnd = IntPtr.Zero;
            lastMinimizedBrowserKey = 0;
            lastLaunchedWebKey = thisKey;
        }
        return false;
    }

    private static string ResolveAppExeName(string fileName, out string uwpTitleHint) {
        uwpTitleHint = null;
        if (string.IsNullOrWhiteSpace(fileName)) return null;
        string path = fileName.Trim().Trim('"');

        if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && File.Exists(path)) {
            string lnkTarget, lnkArgs;
            Native.ResolveShortcutTarget(path, out lnkTarget, out lnkArgs);
            if (!string.IsNullOrWhiteSpace(lnkTarget)) {
                string baseExe = null;
                try { baseExe = Path.GetFileName(lnkTarget); } catch { }
                if (string.Equals(baseExe, "Update.exe", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(lnkArgs)) {
                    int searchFrom = 0;
                    while (searchFrom < lnkArgs.Length) {
                        int idx = lnkArgs.IndexOf("--processStart", searchFrom, StringComparison.OrdinalIgnoreCase);
                        if (idx < 0) break;
                        int after = idx + 14;
                        bool boundaryBefore = (idx == 0 || char.IsWhiteSpace(lnkArgs[idx - 1]));
                        bool boundaryAfter = (after < lnkArgs.Length && (char.IsWhiteSpace(lnkArgs[after]) || lnkArgs[after] == '='));
                        if (boundaryBefore && boundaryAfter) {
                            string rest = lnkArgs.Substring(after).Trim().TrimStart('=').Trim();
                            if (rest.StartsWith("\"")) {
                                int eq = rest.IndexOf('"', 1);
                                if (eq > 1) rest = rest.Substring(1, eq - 1);
                            } else {
                                int sp = rest.IndexOf(' ');
                                if (sp > 0) rest = rest.Substring(0, sp);
                            }
                            if (!string.IsNullOrWhiteSpace(rest)) path = rest;
                            break;
                        }
                        searchFrom = after;
                    }
                } else {
                    path = lnkTarget;
                }
            }
        }

        string exe = path;
        try { exe = Path.GetFileName(path); } catch { }
        if (string.IsNullOrWhiteSpace(exe)) return null;
        if (exe.IndexOf('.') < 0) exe += ".exe";

        if (string.Equals(exe, "calc.exe", StringComparison.OrdinalIgnoreCase)) {
            uwpTitleHint = "Calculator";
            return "CalculatorApp.exe";
        }
        return exe;
    }

    private static IntPtr FindExistingAppWindow(HashSet<uint> targetPids, HashSet<uint> uwpPids, string uwpTitleHint) {
        if ((targetPids == null || targetPids.Count == 0) && (uwpPids == null || uwpPids.Count == 0)) return IntPtr.Zero;

        IntPtr found = IntPtr.Zero;
        var titleBuf = new System.Text.StringBuilder(256);
        Native.EnumWindows((hWnd, lp) => {
            if (!Native.IsWindowVisible(hWnd)) return true;
            uint pid;
            Native.GetWindowThreadProcessId(hWnd, out pid);
            if (targetPids != null && targetPids.Contains(pid)) {
                if (Native.GetWindowTitle(hWnd, titleBuf).Length > 0) {
                    found = hWnd;
                    return false;
                }
            } else if (uwpPids != null && uwpPids.Contains(pid)) {
                string title = Native.GetWindowTitle(hWnd, titleBuf);
                if (title.IndexOf(uwpTitleHint, StringComparison.OrdinalIgnoreCase) >= 0) {
                    found = hWnd;
                    return false;
                }
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private static void LaunchOrToggleTarget(string target, bool isF5) {
        if (string.IsNullOrWhiteSpace(target)) return;

        // Websites: validate HTTP/HTTPS URI, minimize focused browser, restore if just minimized by this key, else open URL
        if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) {
            Uri uri;
            if (!Uri.TryCreate(target, UriKind.Absolute, out uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)) {
                return;
            }
            string safeUrl = uri.AbsoluteUri;
            if (TryToggleWebsite(safeUrl, isF5)) return;
            using (var p = Process.Start(new ProcessStartInfo { FileName = safeUrl, UseShellExecute = true })) { }
            return;
        }

        string fileName = target;
        string arguments = "";
        bool isUri = target.IndexOf("://", StringComparison.Ordinal) >= 0 || target.EndsWith(":");

        if (target.StartsWith("\"")) {
            int endQ = target.IndexOf('"', 1);
            if (endQ > 1) {
                fileName = target.Substring(1, endQ - 1);
                arguments = target.Substring(endQ + 1).Trim();
            }
        } else if (!isUri && !File.Exists(target) && !Directory.Exists(target)) {
            if (target.IndexOf('\\') >= 0 || target.IndexOf('/') >= 0) {
                // Scan space boundaries right-to-left for an existing file prefix so unquoted paths with spaces never hijack C:\Program.exe
                int sp = target.LastIndexOf(' ');
                while (sp > 0) {
                    string cand = target.Substring(0, sp);
                    if (File.Exists(cand)) {
                        fileName = cand;
                        arguments = target.Substring(sp + 1).Trim();
                        break;
                    }
                    sp = target.LastIndexOf(' ', sp - 1);
                }
            } else {
                int sp = target.IndexOf(' ');
                if (sp > 0) {
                    fileName = target.Substring(0, sp);
                    arguments = target.Substring(sp + 1).Trim();
                }
            }
        }

        // Apps: single process snapshot to minimize if focused, restore/focus if running, else launch
        if (!isUri) {
            string uwpHint;
            string exeName = ResolveAppExeName(fileName, out uwpHint);
            if (!string.IsNullOrEmpty(exeName)) {
                IntPtr hFg = Native.GetForegroundWindow();
                uint fgPid = 0;
                if (hFg != IntPtr.Zero) Native.GetWindowThreadProcessId(hFg, out fgPid);

                string fgExe;
                HashSet<uint> targetPids, uwpPids;
                Native.InspectProcessesForApp(fgPid, exeName, uwpHint, out fgExe, out targetPids, out uwpPids);

                if (hFg != IntPtr.Zero && !string.IsNullOrEmpty(fgExe)) {
                    bool fgMatches = string.Equals(fgExe, exeName, StringComparison.OrdinalIgnoreCase) ||
                        (!string.IsNullOrEmpty(uwpHint) &&
                         string.Equals(fgExe, "ApplicationFrameHost.exe", StringComparison.OrdinalIgnoreCase) &&
                         Native.GetWindowTitle(hFg).IndexOf(uwpHint, StringComparison.OrdinalIgnoreCase) >= 0);
                    if (fgMatches) {
                        Native.ShowWindow(hFg, Native.SW_MINIMIZE);
                        return;
                    }
                }

                IntPtr existing = FindExistingAppWindow(targetPids, uwpPids, uwpHint);
                if (existing != IntPtr.Zero) {
                    if (Native.IsIconic(existing)) Native.ShowWindow(existing, Native.SW_RESTORE);
                    Native.SetForegroundWindow(existing);
                    return;
                }
            }
        }

        var psi = new ProcessStartInfo { FileName = fileName, Arguments = arguments, UseShellExecute = true };
        try {
            if (!isUri && File.Exists(fileName)) {
                string wd = Path.GetDirectoryName(fileName);
                if (!string.IsNullOrEmpty(wd)) psi.WorkingDirectory = wd;
            }
        } catch { }
        using (var p = Process.Start(psi)) { }
    }
}

class MagicKeyApp : ApplicationContext {
    const uint VK_ESCAPE = 0x1B;
    const uint VK_P = 0x50;
    const uint VK_F1 = 0x70, VK_F2 = 0x71, VK_F3 = 0x72, VK_F4 = 0x73, VK_F5 = 0x74, VK_F6 = 0x75;
    const uint VK_F7 = 0x76, VK_F8 = 0x77, VK_F9 = 0x78, VK_F10 = 0x79, VK_F11 = 0x7A, VK_F12 = 0x7B;
    const uint VK_MEDIA_NEXT = 0xB0, VK_MEDIA_PREV = 0xB1, VK_MEDIA_PLAY = 0xB3;
    const uint VK_VOL_MUTE = 0xAD, VK_VOL_DOWN = 0xAE, VK_VOL_UP = 0xAF;
    const ushort VK_CAPITAL = 0x14, VK_SNAPSHOT = 0x2C, VK_LWIN = 0x5B, VK_TAB = 0x09, VK_S = 0x53;

    private static readonly Dictionary<string, string> ProtectedGames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
        { "GenshinImpact.exe", "Genshin Impact" },
        { "YuanShen.exe", "Genshin Impact" },
        { "StarRail.exe", "Honkai: Star Rail" },
        { "ZenlessZoneZero.exe", "Zenless Zone Zero" },
        { "BH3.exe", "Honkai Impact 3rd" },
        { "VALORANT-Win64-Shipping.exe", "VALORANT" },
        { "VALORANT.exe", "VALORANT" },
        { "League of Legends.exe", "League of Legends" }
    };

    private readonly NotifyIcon tray;
    private readonly ToolStripMenuItem statusItem;
    private readonly ToolStripMenuItem lockItem;
    private readonly ToolStripMenuItem pauseItem;
    private readonly ToolStripMenuItem f5Menu;
    private readonly ToolStripMenuItem f6Menu;
    private readonly System.Windows.Forms.Timer gameCheckTimer;
    private readonly SynchronizationContext uiCtx;
    private readonly RawInputTracker rawTracker;
    private readonly Icon iconUnlocked;
    private readonly Icon iconLocked;
    private readonly Icon iconPaused;
    private readonly Icon iconIdle;
    private readonly IntPtr hIconUnlocked;
    private readonly IntPtr hIconLocked;
    private readonly IntPtr hIconPaused;
    private readonly IntPtr hIconIdle;
    private readonly Native.LowLevelKeyboardProc hookDelegate;
    private readonly Native.WinEventDelegate winEventDelegate;
    private readonly WaitCallback flashCapsCallback;
    private static readonly WaitCallback ExecuteF5Callback = _ => CustomActions.Execute(true);
    private static readonly WaitCallback ExecuteF6Callback = _ => CustomActions.Execute(false);
    private static readonly object Blinks1 = 1;
    private static readonly object Blinks2 = 2;

    private IntPtr hookId = IntPtr.Zero;
    private IntPtr winEventHookId = IntPtr.Zero;
    private int lastCheckTick = 0;
    private uint lastFgPid = 0;
    private volatile bool fnLocked = false;
    private volatile bool manualPaused = false;
    private volatile bool exiting = false;
    private string activeProtectedGame = null;
    private bool initialCheckDone = false;
    private bool warnedOsxFnReset = false;
    private string lastMenuF5Spec = null;
    private string lastMenuF6Spec = null;
    private bool optEscDown = false;
    private bool optPDown = false;
    private bool optF3Down = false;
    private bool f5Down = false;
    private bool f6Down = false;
    private int flashing = 0;

    public MagicKeyApp() {
        CustomActions.Load();
        uiCtx = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        rawTracker = new RawInputTracker();
        rawTracker.ConnectionChanged += () => {
            try { uiCtx.Post(_ => { if (!exiting) ApplyConnectionState(); }, null); } catch { }
        };
        rawTracker.DevicesChanged += () => {
            try { uiCtx.Post(_ => { if (!exiting && rawTracker.MagicConnected) CheckKeyMagicFnMode(); }, null); } catch { }
        };
        iconUnlocked = CreateIcon(Color.FromArgb(45, 45, 50), out hIconUnlocked);
        iconLocked = CreateIcon(Color.FromArgb(0, 120, 212), out hIconLocked);
        iconPaused = CreateIcon(Color.FromArgb(190, 120, 20), out hIconPaused);
        iconIdle = CreateIcon(Color.FromArgb(105, 105, 110), out hIconIdle);

        tray = new NotifyIcon { Visible = true, Icon = iconIdle };
        var menu = new ContextMenuStrip();
        statusItem = new ToolStripMenuItem("Checking keyboard...") { Enabled = false };
        lockItem = new ToolStripMenuItem("Function Lock (Option + Esc)", null, (s, e) => ToggleFnLock());
        pauseItem = new ToolStripMenuItem("Pause Hooks (Game Mode)", null, (s, e) => {
            manualPaused = !manualPaused;
            if (rawTracker.MagicConnected) SyncHookState(false);
            else UpdateTrayUi();
        });
        f5Menu = new ToolStripMenuItem("F5 Action");
        f6Menu = new ToolStripMenuItem("F6 Action");
        menu.Opening += (s, e) => {
            CustomActions.ReloadIfChanged();
            RebuildCustomKeySubmenu(f5Menu, true, ref lastMenuF5Spec);
            RebuildCustomKeySubmenu(f6Menu, false, ref lastMenuF6Spec);
        };
        menu.Items.Add(statusItem);
        menu.Items.Add(lockItem);
        menu.Items.Add(pauseItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(f5Menu);
        menu.Items.Add(f6Menu);
        menu.Items.Add("Edit config.ini...", null, (s, e) => CustomActions.OpenInNotepad());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Send Test Notification", null, (s, e) => {
            try {
                tray.ShowBalloonTip(3000, "MagicKeyHelper", "Native notifications active. Add MagicKeyHelper to Priority notifications in Settings.", ToolTipIcon.None);
            } catch { }
        });
        menu.Items.Add("Exit", null, (s, e) => ExitApp());
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (s, e) => { if (rawTracker.MagicConnected && !IsPaused) ToggleFnLock(); };

        hookDelegate = HookCallback;
        winEventDelegate = OnForegroundChanged;
        flashCapsCallback = state => FlashCapsLed((int)state);
        BrightnessController.Start();
        BatteryReader.BatteryUpdated += () => {
            try { uiCtx.Post(_ => { if (!exiting) UpdateTrayUi(); }, null); } catch { }
        };
        BatteryReader.BatteryNotice += (title, body) => {
            try {
                uiCtx.Post(_ => {
                    if (exiting) return;
                    try { tray.ShowBalloonTip(4000, title, body, ToolTipIcon.None); } catch { }
                }, null);
            } catch { }
        };
        BatteryReader.Start();

        gameCheckTimer = new System.Windows.Forms.Timer { Interval = 5000 };
        gameCheckTimer.Tick += (s, e) => {
            if (exiting) return;
            CustomActions.ReloadIfChanged();
            CheckProtectedGames(false);
        };

        ApplyConnectionState();
        initialCheckDone = true;
    }

    private void RebuildCustomKeySubmenu(ToolStripMenuItem parent, bool isF5, ref string cachedSpec) {
        string cur = CustomActions.GetSpec(isF5);
        if (cachedSpec != null && string.Equals(cachedSpec, cur, StringComparison.Ordinal)) return;
        cachedSpec = cur;

        while (parent.DropDownItems.Count > 0) {
            var old = parent.DropDownItems[0];
            parent.DropDownItems.RemoveAt(0);
            old.Dispose();
        }
        bool matchedPreset = false;

        foreach (var p in CustomActions.Presets) {
            string spec = p.Spec;
            bool isChecked = string.Equals(cur, spec, StringComparison.OrdinalIgnoreCase);
            if (isChecked) matchedPreset = true;
            var item = new ToolStripMenuItem(p.Label, null, (s, e) => CustomActions.SetSpec(isF5, spec)) {
                Checked = isChecked
            };
            parent.DropDownItems.Add(item);
        }

        if (!matchedPreset) {
            parent.DropDownItems.Add(new ToolStripSeparator());
            parent.DropDownItems.Add(new ToolStripMenuItem(CustomActions.FormatCustomLabel(cur)) { Checked = true, Enabled = false });
        }

        parent.DropDownItems.Add(new ToolStripSeparator());
        parent.DropDownItems.Add(new ToolStripMenuItem("Choose App...", null, (s, e) => CustomActions.PickApp(isF5)));
        parent.DropDownItems.Add(new ToolStripMenuItem("Open Website...", null, (s, e) => CustomActions.PickWebsite(isF5)));
        parent.DropDownItems.Add(new ToolStripMenuItem("Edit config.ini...", null, (s, e) => CustomActions.OpenInNotepad()));
    }

    private void ResetKeyStates() {
        optEscDown = false;
        optPDown = false;
        optF3Down = false;
        f5Down = false;
        f6Down = false;
    }

    private void CheckKeyMagicFnMode() {
        if (exiting) return;
        try {
            using (var rk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\KeyMagic2", false)) {
                if (rk == null) return;
                var val = rk.GetValue("OSXFnBehavior") as byte[];
                bool isReset = (val != null && val.Length > 0 && val[0] != 0x00);
                if (isReset && !warnedOsxFnReset) {
                    warnedOsxFnReset = true;
                    tray.ShowBalloonTip(5000, "KeyMagic2 Mode Reset Detected",
                        "OSXFnBehavior was reset to 1 (e.g. after USB plug-in). Flip the keyboard power switch off & on once repaired so F1-F6 work again.",
                        ToolTipIcon.None);
                } else if (!isReset) {
                    warnedOsxFnReset = false;
                }
            }
        } catch { }
    }

    private void ApplyConnectionState() {
        if (exiting) return;
        if (rawTracker.MagicConnected) {
            BatteryReader.SetActive(true);
            if (winEventHookId == IntPtr.Zero) {
                winEventHookId = Native.SetWinEventHook(
                    Native.EVENT_SYSTEM_FOREGROUND, Native.EVENT_SYSTEM_FOREGROUND,
                    IntPtr.Zero, winEventDelegate, 0, 0, Native.WINEVENT_OUTOFCONTEXT);
            }
            gameCheckTimer.Start();
            CheckKeyMagicFnMode();
            if (!CheckProtectedGames(true)) UpdateTrayUi();
        } else {
            // Magic Keyboard completely disconnected (neither USB nor Bluetooth) -> 0 hooks, 0 timers, low-activity idle
            gameCheckTimer.Stop();
            if (winEventHookId != IntPtr.Zero) {
                Native.UnhookWinEvent(winEventHookId);
                winEventHookId = IntPtr.Zero;
            }
            if (hookId != IntPtr.Zero) {
                Native.UnhookWindowsHookEx(hookId);
                hookId = IntPtr.Zero;
            }
            BatteryReader.SetActive(false);
            activeProtectedGame = null;
            warnedOsxFnReset = false;
            lastFgPid = 0;
            ResetKeyStates();
            UpdateTrayUi();
        }
    }

    private void OnForegroundChanged(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime) {
        if (!rawTracker.MagicConnected || exiting) return;
        uint fgPid = 0;
        if (hwnd != IntPtr.Zero) Native.GetWindowThreadProcessId(hwnd, out fgPid);
        if (fgPid != 0 && fgPid == lastFgPid && !IsPaused) return;
        bool pidChanged = (fgPid != 0 && fgPid != lastFgPid);
        lastFgPid = fgPid;
        // Bypass 250ms throttle when switching to a new process while hooks are active for instant anti-cheat unhook
        CheckProtectedGames(pidChanged && !IsPaused);
    }

    private bool IsPaused { get { return manualPaused || activeProtectedGame != null; } }

    private static string DetectProtectedGameOrVisibleLauncher() {
        IntPtr snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
        if (snap == Native.INVALID_HANDLE_VALUE) return null;
        HashSet<uint> hypPids = null;
        string foundGame = null;
        try {
            var pe = new Native.PROCESSENTRY32 { dwSize = Native.PROCESSENTRY32_SIZE };
            if (Native.Process32FirstW(snap, ref pe)) {
                do {
                    string exe = pe.szExeFile ?? "";
                    string label;
                    if (ProtectedGames.TryGetValue(exe, out label)) {
                        foundGame = label;
                        break;
                    }
                    if (string.Equals(exe, "HYP.exe", StringComparison.OrdinalIgnoreCase)) {
                        if (hypPids == null) hypPids = new HashSet<uint>();
                        hypPids.Add(pe.th32ProcessID);
                    }
                } while (Native.Process32NextW(snap, ref pe));
            }
        } finally { Native.CloseHandle(snap); }

        if (foundGame != null) return foundGame;

        if (hypPids != null && hypPids.Count > 0) {
            bool hypVisible = false;
            Native.EnumWindows((hWnd, lp) => {
                if (!Native.IsWindowVisible(hWnd) || Native.IsIconic(hWnd)) return true;
                uint pid;
                Native.GetWindowThreadProcessId(hWnd, out pid);
                if (hypPids.Contains(pid)) {
                    Native.RECT rc;
                    if (Native.GetWindowRect(hWnd, out rc) && (rc.right - rc.left) > 200 && (rc.bottom - rc.top) > 150) {
                        hypVisible = true;
                        return false;
                    }
                }
                return true;
            }, IntPtr.Zero);
            if (hypVisible) return "HoYoPlay";
        }
        return null;
    }

    private bool CheckProtectedGames(bool force) {
        if (exiting) return false;
        int now = Environment.TickCount;
        if (!force && unchecked(now - lastCheckTick) < 250) return false;
        lastCheckTick = now;

        string found = DetectProtectedGameOrVisibleLauncher();
        if (!string.Equals(found, activeProtectedGame, StringComparison.OrdinalIgnoreCase)) {
            string prev = activeProtectedGame;
            activeProtectedGame = found;
            bool notify = initialCheckDone && !manualPaused;
            SyncHookState(notify, prev);
            return true;
        } else if (hookId == IntPtr.Zero && !IsPaused) {
            SyncHookState(false, null);
            return true;
        }
        return false;
    }

    private void SyncHookState(bool notify, string previousGame = null) {
        if (exiting) return;
        if (!rawTracker.MagicConnected || IsPaused) {
            if (hookId != IntPtr.Zero) {
                Native.UnhookWindowsHookEx(hookId);
                hookId = IntPtr.Zero;
            }
            ResetKeyStates();
            if (notify && activeProtectedGame != null) {
                try { tray.ShowBalloonTip(3000, "MagicKeyHelper Paused", "Hooks disabled for " + activeProtectedGame + ".", ToolTipIcon.None); } catch { }
            }
        } else {
            if (hookId == IntPtr.Zero) {
                hookId = Native.SetWindowsHookEx(Native.WH_KEYBOARD_LL, hookDelegate, Native.GetModuleHandle(null), 0);
            }
            if (notify && previousGame != null) {
                try { tray.ShowBalloonTip(3000, "MagicKeyHelper Active", "Hooks resumed (" + previousGame + " closed).", ToolTipIcon.None); } catch { }
            }
        }
        UpdateTrayUi();
    }

    private void ExitApp() {
        exiting = true;
        gameCheckTimer.Stop();
        gameCheckTimer.Dispose();
        if (winEventHookId != IntPtr.Zero) { Native.UnhookWinEvent(winEventHookId); winEventHookId = IntPtr.Zero; }
        if (hookId != IntPtr.Zero) { Native.UnhookWindowsHookEx(hookId); hookId = IntPtr.Zero; }
        rawTracker.DestroyHandle();
        BrightnessController.Stop();
        BatteryReader.Stop();
        tray.Visible = false;
        var ctxMenu = tray.ContextMenuStrip;
        tray.ContextMenuStrip = null;
        if (ctxMenu != null) ctxMenu.Dispose();
        tray.Dispose();
        iconUnlocked.Dispose();
        iconLocked.Dispose();
        iconPaused.Dispose();
        iconIdle.Dispose();
        if (hIconUnlocked != IntPtr.Zero) Native.DestroyIcon(hIconUnlocked);
        if (hIconLocked != IntPtr.Zero) Native.DestroyIcon(hIconLocked);
        if (hIconPaused != IntPtr.Zero) Native.DestroyIcon(hIconPaused);
        if (hIconIdle != IntPtr.Zero) Native.DestroyIcon(hIconIdle);
        ExitThread();
    }

    private void ToggleFnLock() {
        fnLocked = !fnLocked;
        bool lockedNow = fnLocked;
        try {
            uiCtx.Post(_ => {
                if (exiting) return;
                UpdateTrayUi();
                try {
                    tray.ShowBalloonTip(
                        2500,
                        lockedNow ? "Function Lock Enabled" : "Function Lock Disabled",
                        lockedNow ? "F1-F12 now trigger media, brightness, and system actions." : "F1-F12 restored to standard function keys.",
                        ToolTipIcon.None);
                } catch { }
            }, null);
        } catch { }
        ThreadPool.QueueUserWorkItem(flashCapsCallback, lockedNow ? Blinks2 : Blinks1);
    }

    private void FlashCapsLed(int blinks) {
        if (exiting || IsPaused || Interlocked.CompareExchange(ref flashing, 1, 0) != 0) return;
        try {
            for (int i = 0; i < blinks; i++) {
                if (exiting || IsPaused) break;
                Native.SendKey(VK_CAPITAL);
                Thread.Sleep(115);
                Native.SendKey(VK_CAPITAL);
                if (i + 1 < blinks) Thread.Sleep(115);
            }
        } finally { Interlocked.Exchange(ref flashing, 0); }
    }

    private static readonly int KBD_EXTRA_OFFSET = (int)Marshal.OffsetOf(typeof(Native.KBDLLHOOKSTRUCT), "dwExtraInfo");
    private string lastTip, lastStatusText, lastPauseText;
    private Icon lastIcon;

    private void ApplyTrayState(string tip, Icon icon, string statusText, string pauseText, bool lockChecked, bool lockEnabled, bool pauseChecked) {
        if (exiting) return;
        try {
            if (tip != lastTip) { tray.Text = tip; lastTip = tip; }
            if (icon != lastIcon) { tray.Icon = icon; lastIcon = icon; }
            if (statusText != lastStatusText) { statusItem.Text = statusText; lastStatusText = statusText; }
            if (pauseText != lastPauseText) { pauseItem.Text = pauseText; lastPauseText = pauseText; }
            if (lockItem.Checked != lockChecked) lockItem.Checked = lockChecked;
            if (lockItem.Enabled != lockEnabled) lockItem.Enabled = lockEnabled;
            if (pauseItem.Checked != pauseChecked) pauseItem.Checked = pauseChecked;
        } catch { }
    }

    private void UpdateTrayUi() {
        if (exiting) return;
        if (!rawTracker.MagicConnected) {
            ApplyTrayState(
                "MagicKeyHelper | Disconnected (Idle)",
                iconIdle,
                "Magic Keyboard disconnected (Idle)",
                "Pause Hooks (Game Mode)",
                fnLocked, false, manualPaused);
            return;
        }

        string batText = BatteryReader.LastBattery >= 0
            ? string.Format("{0}%{1}", BatteryReader.LastBattery,
                BatteryReader.LastCharging ? " (Charging)" : (BatteryReader.LastPluggedIn ? " (Full)" : ""))
            : "N/A";
        string stateText = activeProtectedGame != null
            ? "Paused (" + activeProtectedGame + ")"
            : (manualPaused ? "Paused" : (fnLocked ? "Fn Lock: ON" : "Fn Lock: OFF"));
        string tip = string.Format("MagicKeyHelper | {0} | {1}", stateText, batText);
        if (tip.Length > 63) tip = tip.Substring(0, 63);

        string pauseText = activeProtectedGame != null
            ? "Pause Hooks (Auto: " + activeProtectedGame + ")"
            : "Pause Hooks (Game Mode)";
        string statusText = activeProtectedGame != null
            ? string.Format("Unhooked for {0} | Bat: {1}", activeProtectedGame, batText)
            : string.Format("Magic Keyboard Battery: {0}", batText);
        Icon icon = IsPaused ? iconPaused : (fnLocked ? iconLocked : iconUnlocked);

        ApplyTrayState(tip, icon, statusText, pauseText, fnLocked, !IsPaused, IsPaused);
    }

    private static Icon CreateIcon(Color bg, out IntPtr rawHandle) {
        using (var bmp = new Bitmap(32, 32))
        using (var g = Graphics.FromImage(bmp))
        using (var font = new Font("Segoe UI", 14, FontStyle.Bold, GraphicsUnit.Pixel))
        using (var fmt = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center }) {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAlias;
            g.Clear(Color.Transparent);
            using (var b = new SolidBrush(bg)) g.FillEllipse(b, 1, 1, 30, 30);
            g.DrawString("fn", font, Brushes.White, new RectangleF(0, -1, 32, 32), fmt);
            rawHandle = bmp.GetHicon();
            return Icon.FromHandle(rawHandle);
        }
    }

    private static bool IsDown(int vk) { return (Native.GetAsyncKeyState(vk) & 0x8000) != 0; }
    private static bool AnyAltHeld() { return IsDown(0xA4) || IsDown(0xA5); }
    private static bool RightAltOnlyHeld() { return IsDown(0xA5) && !IsDown(0xA4) && !IsDown(0x11) && !IsDown(0x5B) && !IsDown(0x5C) && !IsDown(0x10); }
    private static bool AnyModifierHeld() { return IsDown(0x11) || IsDown(0x12) || IsDown(0x5B) || IsDown(0x5C); }
    private static bool AltOnlyHeld() { return AnyAltHeld() && !IsDown(0x11) && !IsDown(0x5B) && !IsDown(0x5C) && !IsDown(0x10); }

    private bool HandleCustomKey(bool isF5, bool isDown, bool isUp, bool active, ref bool keyDown) {
        if (!keyDown && !(active && (AltOnlyHeld() || (fnLocked && !AnyModifierHeld())))) return false;
        if (isDown && !keyDown) {
            keyDown = true;
            if (AnyAltHeld()) Native.MaskAltMenu();
            ThreadPool.QueueUserWorkItem(isF5 ? ExecuteF5Callback : ExecuteF6Callback);
        } else if (isUp) {
            keyDown = false;
        }
        return true;
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam) {
        if (nCode < 0) return Native.CallNextHookEx(hookId, nCode, wParam, lParam);

        // Zero-allocation reads directly from KBDLLHOOKSTRUCT (no PtrToStructure heap boxing per keystroke)
        IntPtr extraInfo = Marshal.ReadIntPtr(lParam, KBD_EXTRA_OFFSET);
        if (extraInfo == Native.MAGIC_EXTRA || !rawTracker.MagicConnected || !rawTracker.LastKeyWasMagic)
            return Native.CallNextHookEx(hookId, nCode, wParam, lParam);

        uint vk = (uint)Marshal.ReadInt32(lParam, 0);

        // Fast-path bailout for all normal typing keys before any GetAsyncKeyState syscalls
        if ((vk < VK_F1 || vk > VK_F12) && vk != VK_ESCAPE && vk != VK_P &&
            (!fnLocked || vk < VK_VOL_MUTE || vk > VK_MEDIA_PLAY)) {
            return Native.CallNextHookEx(hookId, nCode, wParam, lParam);
        }

        int msg = wParam.ToInt32();
        bool isDown = (msg == Native.WM_KEYDOWN || msg == Native.WM_SYSKEYDOWN);
        bool isUp = (msg == Native.WM_KEYUP || msg == Native.WM_SYSKEYUP);

        if (vk == VK_ESCAPE && (optEscDown || AltOnlyHeld())) {
            if (isDown && !optEscDown) {
                optEscDown = true;
                Native.MaskAltMenu();
                ToggleFnLock();
            } else if (isUp) {
                optEscDown = false;
            }
            return new IntPtr(1);
        }

        if (vk == VK_P && (optPDown || RightAltOnlyHeld())) {
            if (isDown && !optPDown) {
                optPDown = true;
                Native.MaskAltMenu();
                Native.SendUnmodifiedKey(VK_SNAPSHOT, true);
            } else if (isUp) {
                optPDown = false;
            }
            return new IntPtr(1);
        }

        if ((vk == VK_F1 || vk == VK_F2) && AltOnlyHeld()) {
            if (isDown) {
                Native.MaskAltMenu();
                BrightnessController.Adjust(vk == VK_F1 ? -10 : +10);
            }
            return new IntPtr(1);
        }

        if (vk == VK_F3 && (optF3Down || AltOnlyHeld())) {
            if (isDown && !optF3Down) {
                optF3Down = true;
                Native.MaskAltMenu();
                Native.SendUnmodifiedCombo(VK_LWIN, VK_TAB);
            } else if (isUp) {
                optF3Down = false;
            }
            return new IntPtr(1);
        }

        if (vk == VK_F5 && HandleCustomKey(true, isDown, isUp, CustomActions.F5Active, ref f5Down)) {
            return new IntPtr(1);
        }

        if (vk == VK_F6 && HandleCustomKey(false, isDown, isUp, CustomActions.F6Active, ref f6Down)) {
            return new IntPtr(1);
        }

        if (fnLocked) {
            if (vk >= VK_F1 && vk <= VK_F12 && vk != VK_F5 && vk != VK_F6 && !AnyModifierHeld()) {
                switch (vk) {
                    case VK_F1:  if (isDown) BrightnessController.Adjust(-10); return new IntPtr(1);
                    case VK_F2:  if (isDown) BrightnessController.Adjust(+10); return new IntPtr(1);
                    case VK_F3:  if (isDown) Native.SendCombo(VK_LWIN, VK_TAB); return new IntPtr(1);
                    case VK_F4:  if (isDown) Native.SendCombo(VK_LWIN, VK_S); return new IntPtr(1);
                    case VK_F7:  if (isDown) Native.SendKey((ushort)VK_MEDIA_PREV, true); return new IntPtr(1);
                    case VK_F8:  if (isDown) Native.SendKey((ushort)VK_MEDIA_PLAY, true); return new IntPtr(1);
                    case VK_F9:  if (isDown) Native.SendKey((ushort)VK_MEDIA_NEXT, true); return new IntPtr(1);
                    case VK_F10: if (isDown) Native.SendKey((ushort)VK_VOL_MUTE, true); return new IntPtr(1);
                    case VK_F11: if (isDown) Native.SendKey((ushort)VK_VOL_DOWN, true); return new IntPtr(1);
                    case VK_F12: if (isDown) Native.SendKey((ushort)VK_VOL_UP, true); return new IntPtr(1);
                }
            }

            switch (vk) {
                case VK_MEDIA_PREV: if (isDown) Native.SendKey((ushort)VK_F7); return new IntPtr(1);
                case VK_MEDIA_PLAY: if (isDown) Native.SendKey((ushort)VK_F8); return new IntPtr(1);
                case VK_MEDIA_NEXT: if (isDown) Native.SendKey((ushort)VK_F9); return new IntPtr(1);
                case VK_VOL_MUTE:   if (isDown) Native.SendKey((ushort)VK_F10); return new IntPtr(1);
                case VK_VOL_DOWN:   if (isDown) Native.SendKey((ushort)VK_F11); return new IntPtr(1);
                case VK_VOL_UP:     if (isDown) Native.SendKey((ushort)VK_F12); return new IntPtr(1);
            }
        }

        return Native.CallNextHookEx(hookId, nCode, wParam, lParam);
    }

    [STAThread]
    static int Main(string[] args) {
        if (args.Length > 0 && string.Equals(args[0], "--register-shortcut", StringComparison.OrdinalIgnoreCase)) {
            try {
                string exe = Application.ExecutablePath;
                string lnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "MagicKeyHelper.lnk");
                Native.RegisterStartMenuShortcut(exe, lnk);
                return 0;
            } catch {
                return 1;
            }
        }

        Native.SetCurrentProcessExplicitAppUserModelID(Native.APP_ID);

        bool createdNew;
        using (new Mutex(true, "Local\\MagicKeyHelper_SingleInstance", out createdNew)) {
            if (!createdNew) return 0;
            Application.EnableVisualStyles();
            Application.Run(new MagicKeyApp());
        }
        return 0;
    }
}

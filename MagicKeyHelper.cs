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
using System.Drawing;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

static class Native {
    public const string APP_ID = "MagicKeyHelper.App";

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
    [DllImport("user32.dll")] public static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] pRawInputDevices, uint uiNumDevices, uint cbSize);
    [DllImport("user32.dll")] public static extern uint GetRawInputData(IntPtr hRawInput, uint uiCommand, IntPtr pData, ref uint pcbSize, uint cbSizeHeader);
    [DllImport("user32.dll")] public static extern uint GetRawInputDeviceList(IntPtr pList, ref uint pNum, uint cbSize);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern uint GetRawInputDeviceInfo(IntPtr hDevice, uint uiCommand, IntPtr pData, ref uint pcbSize);

    [DllImport("powrprof.dll")] public static extern uint PowerGetActiveScheme(IntPtr userKey, out IntPtr activePolicyGuid);
    [DllImport("powrprof.dll")] public static extern uint PowerReadACValueIndex(IntPtr root, IntPtr scheme, ref Guid subGroup, ref Guid setting, out uint val);
    [DllImport("powrprof.dll")] public static extern uint PowerReadDCValueIndex(IntPtr root, IntPtr scheme, ref Guid subGroup, ref Guid setting, out uint val);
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
    public static extern bool ReadFile(IntPtr h, byte[] buf, uint len, out uint read, IntPtr ov);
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
        Type shellLinkType = Type.GetTypeFromCLSID(new Guid("00021401-0000-0000-C000-000000000046"));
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

    public static void SendKey(ushort vk, bool extended = false) {
        uint ext = extended ? KEYEVENTF_EXTENDEDKEY : 0;
        var inputs = new INPUT[2];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].u.ki = new KEYBDINPUT { wVk = vk, dwFlags = ext, dwExtraInfo = MAGIC_EXTRA };
        inputs[1].type = INPUT_KEYBOARD;
        inputs[1].u.ki = new KEYBDINPUT { wVk = vk, dwFlags = ext | KEYEVENTF_KEYUP, dwExtraInfo = MAGIC_EXTRA };
        SendInput(2, inputs, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void MaskAltMenu() { SendKey(0xE8); }

    public static void SendCombo(ushort modVk, ushort keyVk) {
        var inputs = new INPUT[4];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].u.ki = new KEYBDINPUT { wVk = modVk, dwFlags = 0, dwExtraInfo = MAGIC_EXTRA };
        inputs[1].type = INPUT_KEYBOARD;
        inputs[1].u.ki = new KEYBDINPUT { wVk = keyVk, dwFlags = 0, dwExtraInfo = MAGIC_EXTRA };
        inputs[2].type = INPUT_KEYBOARD;
        inputs[2].u.ki = new KEYBDINPUT { wVk = keyVk, dwFlags = KEYEVENTF_KEYUP, dwExtraInfo = MAGIC_EXTRA };
        inputs[3].type = INPUT_KEYBOARD;
        inputs[3].u.ki = new KEYBDINPUT { wVk = modVk, dwFlags = KEYEVENTF_KEYUP, dwExtraInfo = MAGIC_EXTRA };
        SendInput(4, inputs, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void SendUnmodifiedCombo(ushort modVk, ushort keyVk) {
        var list = new List<INPUT>();
        bool lAlt = (GetAsyncKeyState(0xA4) & 0x8000) != 0;
        bool rAlt = (GetAsyncKeyState(0xA5) & 0x8000) != 0;
        if (lAlt) list.Add(MakeKey(0xA4, KEYEVENTF_KEYUP));
        if (rAlt) list.Add(MakeKey(0xA5, KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY));
        list.Add(MakeKey(modVk, 0));
        list.Add(MakeKey(keyVk, 0));
        list.Add(MakeKey(keyVk, KEYEVENTF_KEYUP));
        list.Add(MakeKey(modVk, KEYEVENTF_KEYUP));
        SendInput((uint)list.Count, list.ToArray(), Marshal.SizeOf(typeof(INPUT)));
    }

    public static void SendUnmodifiedKey(ushort vk, bool extended = false) {
        var list = new List<INPUT>();
        bool lAlt = (GetAsyncKeyState(0xA4) & 0x8000) != 0;
        bool rAlt = (GetAsyncKeyState(0xA5) & 0x8000) != 0;
        if (lAlt) list.Add(MakeKey(0xA4, KEYEVENTF_KEYUP));
        if (rAlt) list.Add(MakeKey(0xA5, KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY));
        uint ext = extended ? KEYEVENTF_EXTENDEDKEY : 0;
        list.Add(MakeKey(vk, ext));
        list.Add(MakeKey(vk, ext | KEYEVENTF_KEYUP));
        SendInput((uint)list.Count, list.ToArray(), Marshal.SizeOf(typeof(INPUT)));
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

    public static HashSet<IntPtr> FindMagicKeyboardHandles() {
        var result = new HashSet<IntPtr>();
        uint num = 0;
        uint sz = (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICELIST));
        GetRawInputDeviceList(IntPtr.Zero, ref num, sz);
        if (num == 0) return result;
        IntPtr buf = Marshal.AllocHGlobal((int)(num * sz));
        try {
            if (GetRawInputDeviceList(buf, ref num, sz) == unchecked((uint)-1)) return result;
            for (int i = 0; i < num; i++) {
                var item = Marshal.PtrToStructure<RAWINPUTDEVICELIST>(IntPtr.Add(buf, i * (int)sz));
                if (item.dwType != 1) continue;
                uint len = 0;
                GetRawInputDeviceInfo(item.hDevice, 0x20000007, IntPtr.Zero, ref len);
                if (len == 0) continue;
                IntPtr nb = Marshal.AllocHGlobal((int)(len * 2));
                try {
                    GetRawInputDeviceInfo(item.hDevice, 0x20000007, nb, ref len);
                    string name = Marshal.PtrToStringUni(nb);
                    if (IsAppleMagicKeyboard2(name)) {
                        result.Add(item.hDevice);
                    }
                } finally { Marshal.FreeHGlobal(nb); }
            }
        } finally { Marshal.FreeHGlobal(buf); }
        return result;
    }

    public static string FindMagicHidPath(string colToken) {
        uint num = 0;
        uint sz = (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICELIST));
        GetRawInputDeviceList(IntPtr.Zero, ref num, sz);
        if (num == 0) return null;
        IntPtr buf = Marshal.AllocHGlobal((int)(num * sz));
        try {
            if (GetRawInputDeviceList(buf, ref num, sz) == unchecked((uint)-1)) return null;
            for (int i = 0; i < num; i++) {
                var item = Marshal.PtrToStructure<RAWINPUTDEVICELIST>(IntPtr.Add(buf, i * (int)sz));
                if (item.dwType != 2) continue;
                uint len = 0;
                GetRawInputDeviceInfo(item.hDevice, 0x20000007, IntPtr.Zero, ref len);
                if (len == 0) continue;
                IntPtr nb = Marshal.AllocHGlobal((int)(len * 2));
                try {
                    GetRawInputDeviceInfo(item.hDevice, 0x20000007, nb, ref len);
                    string name = Marshal.PtrToStringUni(nb);
                    if (IsAppleMagicKeyboard2(name) && Has(name, colToken)) {
                        return name;
                    }
                } finally { Marshal.FreeHGlobal(nb); }
            }
        } finally { Marshal.FreeHGlobal(buf); }
        return null;
    }
}

static class BrightnessController {
    private static Guid GUID_VIDEO_SUBGROUP = new Guid("7516B95F-F776-4464-8C53-06167F40CC99");
    private static Guid GUID_VIDEO_BRIGHTNESS = new Guid("ADED5E82-B909-4619-9949-F5D71DAC0BCB");
    private static readonly Guid CLSID_IMMERSIVE_SHELL = new Guid("C2F03A33-21F5-47FA-B4BB-156362A2F239");
    private static readonly Guid SID_FLYOUT_DISPLAY = new Guid("41F9D2FB-7834-4AB6-8B1B-73E74064B465");

    private static readonly object sync = new object();
    private static int pendingDelta = 0;
    private static int pendingMirrorLevel = -1;
    private static volatile int lastDdcSetLevel = -1;
    private static volatile int lastOwnAdjustTick = unchecked(Environment.TickCount - 10000);
    private static readonly AutoResetEvent signal = new AutoResetEvent(false);
    private static volatile bool running = true;
    private static ManagementEventWatcher wmiWatcher;

    public static void Start() {
        var t = new Thread(Worker) { IsBackground = true, Name = "BrightnessWorker" };
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        StartWmiBrightnessWatcher();
    }

    public static void Stop() {
        running = false;
        try {
            if (wmiWatcher != null) {
                wmiWatcher.Stop();
                wmiWatcher.Dispose();
                wmiWatcher = null;
            }
        } catch { }
        signal.Set();
    }

    public static void Adjust(int delta) { Interlocked.Add(ref pendingDelta, delta); signal.Set(); }

    // Mirrors Windows 11 Quick Settings brightness slider (and ThinkPad brightness keys) to external DDC/CI monitors
    private static void StartWmiBrightnessWatcher() {
        try {
            var scope = new ManagementScope(@"\\.\root\wmi");
            var query = new WqlEventQuery("SELECT * FROM WmiMonitorBrightnessEvent");
            wmiWatcher = new ManagementEventWatcher(scope, query);
            wmiWatcher.EventArrived += (s, e) => {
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
            wmiWatcher.Start();
        } catch { }
    }

    private static void Worker() {
        bool ddcDirty = false;
        int ddcAccumDelta = 0;
        int? ddcTarget = null;
        int ddcDueTick = 0;

        while (running) {
            int waitMs = Timeout.Infinite;
            if (ddcDirty) {
                int rem = unchecked(ddcDueTick - Environment.TickCount);
                waitMs = rem > 0 ? rem : 0;
            }
            if (waitMs != 0) signal.WaitOne(waitMs);
            if (!running) break;

            int delta = Interlocked.Exchange(ref pendingDelta, 0);
            int mirror = Interlocked.Exchange(ref pendingMirrorLevel, -1);

            if (delta != 0) {
                lock (sync) {
                    lastOwnAdjustTick = Environment.TickCount;
                    int? target = AdjustLaptopPowerAndWmi(delta);
                    lastOwnAdjustTick = Environment.TickCount;
                    if (target.HasValue) {
                        lastDdcSetLevel = target.Value;
                        ShowNativeWindows11BrightnessOsd();
                    }
                    ddcDirty = true;
                    ddcAccumDelta += delta;
                    ddcTarget = target;
                    ddcDueTick = unchecked(Environment.TickCount + 50);
                }
            } else if (mirror >= 0) {
                lock (sync) {
                    // Suppress stale WMI brightness echo events right after our own F1/F2 adjustments
                    if (unchecked(Environment.TickCount - lastOwnAdjustTick) >= 600 && mirror != lastDdcSetLevel) {
                        lastDdcSetLevel = mirror;
                        ddcDirty = true;
                        ddcAccumDelta = 0;
                        ddcTarget = mirror;
                        ddcDueTick = unchecked(Environment.TickCount + 50);
                    }
                }
            }

            if (ddcDirty && unchecked(Environment.TickCount - ddcDueTick) >= 0) {
                int flushDelta = ddcAccumDelta;
                int? flushTarget = ddcTarget;
                ddcDirty = false;
                ddcAccumDelta = 0;
                ddcTarget = null;
                lock (sync) {
                    AdjustDdcCi(flushDelta, flushTarget);
                }
            }
        }
    }

    private static readonly bool IsWin11 = CheckWin11Build();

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

    private static void ShowNativeWindows11BrightnessOsd() {
        if (!IsWin11) return;
        try {
            Type shellType = Type.GetTypeFromCLSID(CLSID_IMMERSIVE_SHELL);
            if (shellType == null) return;
            object shell = Activator.CreateInstance(shellType);
            try {
                var sp = (Native.IServiceProvider)shell;
                Guid sid = SID_FLYOUT_DISPLAY;
                IntPtr flyoutPtr;
                if (sp.QueryService(ref sid, ref sid, out flyoutPtr) == 0 && flyoutPtr != IntPtr.Zero) {
                    try {
                        IntPtr vtbl = Marshal.ReadIntPtr(flyoutPtr);
                        if (vtbl == IntPtr.Zero) return;
                        IntPtr fnPtr = Marshal.ReadIntPtr(vtbl, 3 * IntPtr.Size);
                        if (fnPtr == IntPtr.Zero) return;
                        var showFlyout = (Native.ShowFlyoutDelegate)Marshal.GetDelegateForFunctionPointer(fnPtr, typeof(Native.ShowFlyoutDelegate));
                        showFlyout(flyoutPtr, 3, 0);
                    } finally { Marshal.Release(flyoutPtr); }
                }
            } finally { Marshal.ReleaseComObject(shell); }
        } catch { }
    }

    private static int? ReadWmiCurrentBrightness() {
        try {
            using (var searcher = new ManagementObjectSearcher(@"root\wmi", "SELECT CurrentBrightness FROM WmiMonitorBrightness"))
            using (var results = searcher.Get()) {
                foreach (ManagementObject obj in results) {
                    using (obj) {
                        return Convert.ToInt32(obj["CurrentBrightness"]);
                    }
                }
            }
        } catch { }
        return null;
    }

    private static bool SetWmiBrightness(int level) {
        try {
            bool any = false;
            using (var searcher = new ManagementObjectSearcher(@"root\wmi", "SELECT * FROM WmiMonitorBrightnessMethods"))
            using (var results = searcher.Get()) {
                foreach (ManagementObject obj in results) {
                    using (obj) {
                        obj.InvokeMethod("WmiSetBrightness", new object[] { (uint)1, (byte)level });
                        any = true;
                    }
                }
            }
            return any;
        } catch { return false; }
    }

    private static int? AdjustLaptopPowerAndWmi(int delta) {
        // Read actual panel brightness via WMI first: prevents desktop false-positives & keeps synced with real panel level
        int? wmiCur = ReadWmiCurrentBrightness();
        if (!wmiCur.HasValue) return null; // No internal laptop panel -> let DDC/CI handle external monitors independently

        int next = Math.Max(0, Math.Min(100, wmiCur.Value + delta));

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
            var hMonitors = new List<IntPtr>();
            Native.EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, (IntPtr hMon, IntPtr hdc, ref Native.RECT rc, IntPtr data) => {
                hMonitors.Add(hMon);
                return true;
            }, IntPtr.Zero);

            foreach (var hMon in hMonitors) {
                uint count;
                if (!Native.GetNumberOfPhysicalMonitorsFromHMONITOR(hMon, out count) || count == 0) continue;
                var arr = new Native.PHYSICAL_MONITOR[count];
                if (!Native.GetPhysicalMonitorsFromHMONITOR(hMon, count, arr)) continue;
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
                            Native.SetMonitorBrightness(arr[i].hPhysicalMonitor, target);
                        }
                    }
                } finally { Native.DestroyPhysicalMonitors(count, arr); }
            }
        } catch { }
    }
}

// Event-driven HID battery & charging reader on Col02 (Report 0x90: [0x90, flags, percent])
// flags bit 0 (0x01) = AC Present (plugged in), bit 1 (0x02) = Actively Charging
// Blocks inside kernel ReadFile at 0.0% CPU and wakes instantly on charger plug/unplug or full charge!
static class BatteryReader {
    public static volatile int LastBattery = -1;
    public static volatile bool LastPluggedIn = false;
    public static volatile bool LastCharging = false;
    public static event Action BatteryUpdated;
    public static event Action<string, string> BatteryNotice;

    private static volatile bool running = true;
    private static volatile bool active = false;
    private static readonly AutoResetEvent wakeEvent = new AutoResetEvent(false);
    private static readonly object handleLock = new object();
    private static readonly object stateLock = new object();
    private static IntPtr activeHandle = new IntPtr(-1);
    private static System.Threading.Timer pollTimer;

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
        running = false;
        active = false;
        try {
            if (pollTimer != null) {
                pollTimer.Change(Timeout.Infinite, Timeout.Infinite);
                pollTimer.Dispose();
                pollTimer = null;
            }
        } catch { }
        CancelActiveRead();
        wakeEvent.Set();
    }

    public static void SetActive(bool isActive) {
        active = isActive;
        if (!isActive) {
            try { if (pollTimer != null) pollTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            CancelActiveRead();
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

    private static void PollBatteryCallback(object state) {
        if (!running || !active) return;
        try {
            string col02 = Native.FindMagicHidPath("Col02");
            if (col02 == null) return;
            IntPtr h = Native.CreateFile(col02, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1)) return;
            try {
                byte[] rep = new byte[3];
                rep[0] = 0x90;
                if (Native.HidD_GetInputReport(h, rep, 3)) {
                    ProcessReport(rep[1], rep[2]);
                }
            } finally {
                Native.CloseHandle(h);
            }
        } catch { }
    }

    private static void CancelActiveRead() {
        lock (handleLock) {
            if (activeHandle != new IntPtr(-1)) {
                Native.CancelIoEx(activeHandle, IntPtr.Zero);
            }
        }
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

            IntPtr h = Native.CreateFile(col02, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1)) {
                wakeEvent.WaitOne(5000);
                continue;
            }

            lock (handleLock) { activeHandle = h; }
            try {
                // Immediate initial read so tray & baseline state are populated right away
                byte[] initRep = new byte[3];
                initRep[0] = 0x90;
                if (Native.HidD_GetInputReport(h, initRep, 3)) {
                    ProcessReport(initRep[1], initRep[2]);
                }

                // Block in kernel ReadFile (0.0% CPU) for instant charging/unplug/full events
                byte[] buf = new byte[3];
                while (running && active) {
                    uint read = 0;
                    if (!Native.ReadFile(h, buf, 3, out read, IntPtr.Zero)) break;
                    if (read >= 3 && buf[0] == 0x90) {
                        ProcessReport(buf[1], buf[2]);
                    }
                }
            } catch { } finally {
                lock (handleLock) { activeHandle = new IntPtr(-1); }
                Native.CloseHandle(h);
            }

            if (running && active) wakeEvent.WaitOne(2000);
        }
    }
}

class RawInputTracker : NativeWindow {
    private readonly object sync = new object();
    private HashSet<IntPtr> magicHandles = new HashSet<IntPtr>();
    public volatile bool MagicConnected = false;
    public volatile bool LastKeyWasMagic = true;
    public event Action ConnectionChanged;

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
        Native.RegisterRawInputDevices(rid, 1, (uint)Marshal.SizeOf(typeof(Native.RAWINPUTDEVICE)));
    }

    public void RefreshDevices() {
        var found = Native.FindMagicKeyboardHandles();
        bool wasConn = MagicConnected;
        lock (sync) {
            magicHandles = found;
            MagicConnected = found.Count > 0;
            if (MagicConnected && !wasConn) LastKeyWasMagic = true;
        }
        if (wasConn != MagicConnected) {
            RegisterRaw(MagicConnected);
            var ev = ConnectionChanged;
            if (ev != null) ev();
        }
    }

    protected override void WndProc(ref Message m) {
        if (m.Msg == Native.WM_INPUT_DEVICE_CHANGE) {
            RefreshDevices();
        } else if (m.Msg == Native.WM_INPUT) {
            uint hdrSize = (uint)Marshal.SizeOf(typeof(Native.RAWINPUTHEADER));
            uint sz = hdrSize;
            IntPtr buf = Marshal.AllocHGlobal((int)hdrSize);
            try {
                if (Native.GetRawInputData(m.LParam, 0x10000005, buf, ref sz, hdrSize) == hdrSize) {
                    var hdr = Marshal.PtrToStructure<Native.RAWINPUTHEADER>(buf);
                    if (hdr.dwType == 1 && hdr.hDevice != IntPtr.Zero) {
                        lock (sync) {
                            LastKeyWasMagic = magicHandles.Contains(hdr.hDevice);
                        }
                    }
                }
            } finally { Marshal.FreeHGlobal(buf); }
        }
        base.WndProc(ref m);
    }
}

class MagicKeyApp : ApplicationContext {
    const uint VK_ESCAPE = 0x1B;
    const uint VK_P = 0x50;
    const uint VK_F1 = 0x70, VK_F2 = 0x71, VK_F3 = 0x72, VK_F4 = 0x73;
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
    private IntPtr hookId = IntPtr.Zero;
    private IntPtr winEventHookId = IntPtr.Zero;
    private int lastCheckTick = 0;
    private volatile bool fnLocked = false;
    private volatile bool manualPaused = false;
    private string activeProtectedGame = null;
    private bool initialCheckDone = false;
    private volatile bool optEscDown = false;
    private int flashing = 0;

    public MagicKeyApp() {
        uiCtx = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        rawTracker = new RawInputTracker();
        rawTracker.ConnectionChanged += () => {
            try { uiCtx.Post(_ => ApplyConnectionState(), null); } catch { }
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
        menu.Items.Add(statusItem);
        menu.Items.Add(lockItem);
        menu.Items.Add(pauseItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Send Test Notification", null, (s, e) => {
            tray.ShowBalloonTip(3000, "MagicKeyHelper", "Native notifications active. Add MagicKeyHelper to Priority notifications in Settings.", ToolTipIcon.None);
        });
        menu.Items.Add("Exit", null, (s, e) => ExitApp());
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (s, e) => { if (rawTracker.MagicConnected && !IsPaused) ToggleFnLock(); };

        hookDelegate = HookCallback;
        winEventDelegate = OnForegroundChanged;
        BrightnessController.Start();
        BatteryReader.BatteryUpdated += () => {
            try { uiCtx.Post(_ => UpdateTrayUi(), null); } catch { }
        };
        BatteryReader.BatteryNotice += (title, body) => {
            try { uiCtx.Post(_ => tray.ShowBalloonTip(4000, title, body, ToolTipIcon.None), null); } catch { }
        };
        BatteryReader.Start();

        gameCheckTimer = new System.Windows.Forms.Timer { Interval = 5000 };
        gameCheckTimer.Tick += (s, e) => CheckProtectedGames(false);

        ApplyConnectionState();
        initialCheckDone = true;
    }

    private void ApplyConnectionState() {
        if (rawTracker.MagicConnected) {
            BatteryReader.SetActive(true);
            if (winEventHookId == IntPtr.Zero) {
                winEventHookId = Native.SetWinEventHook(
                    Native.EVENT_SYSTEM_FOREGROUND, Native.EVENT_SYSTEM_FOREGROUND,
                    IntPtr.Zero, winEventDelegate, 0, 0, Native.WINEVENT_OUTOFCONTEXT);
            }
            gameCheckTimer.Start();
            CheckProtectedGames(true);
            SyncHookState(false);
        } else {
            // Magic Keyboard completely disconnected (neither USB nor Bluetooth) -> 0 hooks, 0 timers, 0% CPU deep idle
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
            optEscDown = false;
            UpdateTrayUi();
        }
    }

    private void OnForegroundChanged(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime) {
        if (rawTracker.MagicConnected) CheckProtectedGames(false);
    }

    private bool IsPaused { get { return manualPaused || activeProtectedGame != null; } }

    private static string DetectProtectedGameOrVisibleLauncher() {
        IntPtr snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
        if (snap == new IntPtr(-1)) return null;
        var hypPids = new HashSet<uint>();
        string foundGame = null;
        try {
            var pe = new Native.PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf(typeof(Native.PROCESSENTRY32)) };
            if (Native.Process32FirstW(snap, ref pe)) {
                do {
                    string exe = pe.szExeFile ?? "";
                    string label;
                    if (ProtectedGames.TryGetValue(exe, out label)) {
                        foundGame = label;
                        break;
                    }
                    if (string.Equals(exe, "HYP.exe", StringComparison.OrdinalIgnoreCase)) {
                        hypPids.Add(pe.th32ProcessID);
                    }
                } while (Native.Process32NextW(snap, ref pe));
            }
        } finally { Native.CloseHandle(snap); }

        if (foundGame != null) return foundGame;

        if (hypPids.Count > 0) {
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

    private void CheckProtectedGames(bool force) {
        int now = Environment.TickCount;
        if (!force && unchecked(now - lastCheckTick) < 250) return;
        lastCheckTick = now;

        string found = DetectProtectedGameOrVisibleLauncher();
        if (!string.Equals(found, activeProtectedGame, StringComparison.OrdinalIgnoreCase)) {
            string prev = activeProtectedGame;
            activeProtectedGame = found;
            bool notify = initialCheckDone && !manualPaused;
            SyncHookState(notify, prev);
        } else if (hookId == IntPtr.Zero && !IsPaused) {
            SyncHookState(false, null);
        }
    }

    private void SyncHookState(bool notify, string previousGame = null) {
        if (!rawTracker.MagicConnected || IsPaused) {
            if (hookId != IntPtr.Zero) {
                Native.UnhookWindowsHookEx(hookId);
                hookId = IntPtr.Zero;
            }
            optEscDown = false;
            if (notify && activeProtectedGame != null) {
                tray.ShowBalloonTip(3000, "MagicKeyHelper Paused", "Hooks disabled for " + activeProtectedGame + ".", ToolTipIcon.None);
            }
        } else {
            if (hookId == IntPtr.Zero) {
                hookId = Native.SetWindowsHookEx(Native.WH_KEYBOARD_LL, hookDelegate, Native.GetModuleHandle(null), 0);
            }
            if (notify && previousGame != null) {
                tray.ShowBalloonTip(3000, "MagicKeyHelper Active", "Hooks resumed (" + previousGame + " closed).", ToolTipIcon.None);
            }
        }
        UpdateTrayUi();
    }

    private void ExitApp() {
        gameCheckTimer.Stop();
        gameCheckTimer.Dispose();
        if (winEventHookId != IntPtr.Zero) { Native.UnhookWinEvent(winEventHookId); winEventHookId = IntPtr.Zero; }
        if (hookId != IntPtr.Zero) { Native.UnhookWindowsHookEx(hookId); hookId = IntPtr.Zero; }
        rawTracker.DestroyHandle();
        BrightnessController.Stop();
        BatteryReader.Stop();
        tray.Visible = false;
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
        int blinks = lockedNow ? 2 : 1;
        ThreadPool.QueueUserWorkItem(_ => FlashCapsLed(blinks));
    }

    private void FlashCapsLed(int blinks) {
        if (IsPaused || Interlocked.CompareExchange(ref flashing, 1, 0) != 0) return;
        try {
            for (int i = 0; i < blinks; i++) {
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
    private static bool RightAltOnlyHeld() { return IsDown(0xA5) && !IsDown(0xA4) && !IsDown(0x11) && !IsDown(0x5B) && !IsDown(0x5C); }
    private static bool AnyModifierHeld() { return IsDown(0x11) || IsDown(0x12) || IsDown(0x5B) || IsDown(0x5C); }
    private static bool AltOnlyHeld() { return AnyAltHeld() && !IsDown(0x11) && !IsDown(0x5B) && !IsDown(0x5C) && !IsDown(0x10); }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam) {
        if (nCode < 0) return Native.CallNextHookEx(hookId, nCode, wParam, lParam);

        // Zero-allocation reads directly from KBDLLHOOKSTRUCT (no PtrToStructure heap boxing per keystroke)
        IntPtr extraInfo = Marshal.ReadIntPtr(lParam, KBD_EXTRA_OFFSET);
        if (extraInfo == Native.MAGIC_EXTRA || !rawTracker.MagicConnected || !rawTracker.LastKeyWasMagic)
            return Native.CallNextHookEx(hookId, nCode, wParam, lParam);

        uint vk = (uint)Marshal.ReadInt32(lParam, 0);
        int msg = wParam.ToInt32();
        bool isDown = (msg == Native.WM_KEYDOWN || msg == Native.WM_SYSKEYDOWN);
        bool isUp = (msg == Native.WM_KEYUP || msg == Native.WM_SYSKEYUP);

        if (vk == VK_ESCAPE && (AltOnlyHeld() || optEscDown)) {
            if (isDown && !optEscDown) {
                optEscDown = true;
                Native.MaskAltMenu();
                ToggleFnLock();
            } else if (isUp) {
                optEscDown = false;
            }
            return new IntPtr(1);
        }

        if (vk == VK_P && RightAltOnlyHeld()) {
            if (isDown) {
                Native.MaskAltMenu();
                Native.SendUnmodifiedKey(VK_SNAPSHOT, true);
            }
            return new IntPtr(1);
        }

        if (AltOnlyHeld() && (vk == VK_F1 || vk == VK_F2 || vk == VK_F3)) {
            if (isDown) {
                Native.MaskAltMenu();
                if (vk == VK_F1) BrightnessController.Adjust(-10);
                else if (vk == VK_F2) BrightnessController.Adjust(+10);
                else if (vk == VK_F3) Native.SendUnmodifiedCombo(VK_LWIN, VK_TAB);
            }
            return new IntPtr(1);
        }

        if (fnLocked) {
            if (!AnyModifierHeld()) {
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
                string lnk = @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\MagicKeyHelper.lnk";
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

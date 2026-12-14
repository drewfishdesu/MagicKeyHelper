// MagicBatterySync: Zero-hook, zero-input one-shot utility (~7 KB)
// Reads Apple Magic Keyboard 2 (Apple VID 004C/05AC + PID 0267) HID battery report (Col02, Report 0x90)
// and updates Windows 11 native DEVPKEY_Bluetooth_Battery, then exits immediately.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

static class MagicBatterySync {
    const uint RIDI_DEVICENAME = 0x20000007;
    const uint CM_GETIDLIST_FILTER_BT_PRESENT = 0x00000101; // CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT
    const uint CR_BUFFER_SMALL = 0x0000001A;
    static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    struct RAWINPUTDEVICELIST { public IntPtr hDevice; public uint dwType; }
    [StructLayout(LayoutKind.Sequential)]
    struct DEVPROPKEY { public Guid fmtid; public uint pid; }

    [DllImport("user32.dll")]
    static extern uint GetRawInputDeviceList([Out] RAWINPUTDEVICELIST[] pList, ref uint pNum, uint cbSize);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern uint GetRawInputDeviceInfo(IntPtr hDevice, uint uiCommand, [Out] char[] pData, ref uint pcbSize);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("hid.dll", SetLastError = true)] static extern bool HidD_GetInputReport(IntPtr h, byte[] buf, uint len);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern uint CM_Get_Device_ID_List_SizeW(out uint pulLen, string pszFilter, uint ulFlags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern uint CM_Get_Device_ID_ListW(string pszFilter, char[] Buffer, uint BufferLen, uint ulFlags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern uint CM_Locate_DevNodeW(out uint pdnDevInst, string pDeviceID, uint ulFlags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern uint CM_Get_DevNode_PropertyW(uint dnDevInst, ref DEVPROPKEY PropertyKey, out uint PropertyType, byte[] PropertyBuffer, ref uint PropertyBufferSize, uint ulFlags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern uint CM_Set_DevNode_PropertyW(uint dnDevInst, ref DEVPROPKEY PropertyKey, uint PropertyType, byte[] PropertyBuffer, uint PropertyBufferSize, uint ulFlags);

    static DEVPROPKEY KEY_BT_BATTERY = new DEVPROPKEY { fmtid = new Guid("104EA319-6EE2-4701-BD47-8DDBF425BBE5"), pid = 2 };
    static DEVPROPKEY KEY_CONTAINER_ID = new DEVPROPKEY { fmtid = new Guid("8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C"), pid = 2 };

    static bool Has(string s, string token) {
        return s != null && s.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0;
    }

    // Strict Apple Vendor ID + Magic Keyboard 2 Product ID check (Bluetooth 004C:0267 or USB 05AC:0267)
    static bool IsAppleMagicKeyboard2(string path) {
        return (Has(path, "VID&0001004C") && Has(path, "PID&0267")) ||
               (Has(path, "VID_05AC") && Has(path, "PID_0267"));
    }

    static string FindCol02Path() {
        uint sz = (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICELIST));
        RAWINPUTDEVICELIST[] list = null;
        uint count = 0;
        for (int attempt = 0; attempt < 3; attempt++) {
            uint num = 0;
            if (GetRawInputDeviceList(null, ref num, sz) == unchecked((uint)-1) || num == 0) return null;
            list = new RAWINPUTDEVICELIST[num];
            uint rc = GetRawInputDeviceList(list, ref num, sz);
            if (rc != unchecked((uint)-1)) {
                count = Math.Min(rc, (uint)list.Length);
                break;
            }
            list = null;
        }
        if (list == null || count == 0) return null;

        char[] nameBuf = new char[256];
        for (uint i = 0; i < count; i++) {
            if (list[i].dwType != 2) continue;
            uint cap = (uint)nameBuf.Length;
            uint rc = GetRawInputDeviceInfo(list[i].hDevice, RIDI_DEVICENAME, nameBuf, ref cap);
            if (rc == unchecked((uint)-1) && cap > (uint)nameBuf.Length) {
                nameBuf = new char[cap];
                rc = GetRawInputDeviceInfo(list[i].hDevice, RIDI_DEVICENAME, nameBuf, ref cap);
            }
            if (rc == unchecked((uint)-1) || rc == 0) continue;

            int maxLen = (int)Math.Min(rc, (uint)nameBuf.Length);
            int slen = 0;
            while (slen < maxLen && nameBuf[slen] != '\0') slen++;
            if (slen == 0) continue;

            string name = new string(nameBuf, 0, slen);
            if (IsAppleMagicKeyboard2(name) && Has(name, "Col02")) {
                return name;
            }
        }
        return null;
    }

    static bool PushBattery(byte level) {
        char[] buf = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            uint listLen;
            uint cr = CM_Get_Device_ID_List_SizeW(out listLen, "BTHENUM", CM_GETIDLIST_FILTER_BT_PRESENT);
            if (cr != 0) return false;
            if (listLen <= 1) return true; // No present BT device (e.g. USB-only)
            buf = new char[listLen];
            cr = CM_Get_Device_ID_ListW("BTHENUM", buf, listLen, CM_GETIDLIST_FILTER_BT_PRESENT);
            if (cr == 0) break;
            buf = null;
            if (cr != CR_BUFFER_SMALL) return false;
        }
        if (buf == null) return false;

        string[] ids = new string(buf).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
        var containerGuids = new HashSet<Guid>();
        var targets = new HashSet<uint>();
        byte[] gbuf = new byte[16];

        foreach (string id in ids) {
            if (id.StartsWith("BTHENUM\\", StringComparison.OrdinalIgnoreCase) &&
                IsAppleMagicKeyboard2(id)) {
                uint devInst;
                if (CM_Locate_DevNodeW(out devInst, id, 0) == 0) {
                    targets.Add(devInst);
                    uint ptype, psz = 16;
                    if (CM_Get_DevNode_PropertyW(devInst, ref KEY_CONTAINER_ID, out ptype, gbuf, ref psz, 0) == 0 && psz == 16) {
                        containerGuids.Add(new Guid(gbuf));
                    }
                }
            }
        }

        if (containerGuids.Count > 0) {
            foreach (string id in ids) {
                if (id.StartsWith("BTHENUM\\DEV_", StringComparison.OrdinalIgnoreCase)) {
                    uint devInst;
                    if (CM_Locate_DevNodeW(out devInst, id, 0) == 0) {
                        uint ptype, psz = 16;
                        if (CM_Get_DevNode_PropertyW(devInst, ref KEY_CONTAINER_ID, out ptype, gbuf, ref psz, 0) == 0 && psz == 16) {
                            if (containerGuids.Contains(new Guid(gbuf))) {
                                targets.Add(devInst);
                            }
                        }
                    }
                }
            }
        }

        if (targets.Count == 0) return true; // No BT device present

        bool anyOk = false;
        byte[] val = new byte[] { level };
        foreach (uint devInst in targets) {
            uint cr = CM_Set_DevNode_PropertyW(devInst, ref KEY_BT_BATTERY, 3 /* DEVPROP_TYPE_BYTE */, val, 1, 0);
            if (cr == 0) anyOk = true;
        }
        return anyOk;
    }

    // Ensures Apple KeyMagic2 stays in Windows-style F1-F12 mode (OSXFnBehavior = 0x00)
    // in case Plug & Play re-runs keymagic2.inf (e.g. first USB plug-in on a new port) and resets it to 0x01.
    static void EnsureOsxFnBehavior() {
        try {
            const string keyPath = @"SYSTEM\CurrentControlSet\Services\KeyMagic2";
            using (var rk = Registry.LocalMachine.OpenSubKey(keyPath, false)) {
                if (rk == null) return;
                var val = rk.GetValue("OSXFnBehavior") as byte[];
                if (val != null && val.Length > 0 && val[0] == 0x00) return;
            }
            using (var wk = Registry.LocalMachine.OpenSubKey(keyPath, true)) {
                if (wk != null) {
                    wk.SetValue("OSXFnBehavior", new byte[] { 0x00 }, RegistryValueKind.Binary);
                }
            }
        } catch { }
    }

    static int Main() {
        try {
            EnsureOsxFnBehavior();
            string col02 = FindCol02Path();
            if (col02 == null) return 0; // Keyboard disconnected
            IntPtr h = CreateFile(col02, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == INVALID_HANDLE_VALUE) return 1;
            try {
                byte[] rep = new byte[3];
                rep[0] = 0x90;
                if (HidD_GetInputReport(h, rep, 3) && rep[2] <= 100) {
                    return PushBattery(rep[2]) ? 0 : 1; // Non-zero if CM_Set_DevNode_PropertyW failed (e.g. non-admin)
                }
                return 1; // HID battery report read failed
            } finally {
                CloseHandle(h);
            }
        } catch {
            return 1;
        }
    }
}

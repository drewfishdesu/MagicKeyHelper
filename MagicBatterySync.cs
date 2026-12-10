// MagicBatterySync: Zero-hook, zero-input one-shot utility (~7 KB)
// Reads Apple Magic Keyboard 2 (Apple VID 004C/05AC + PID 0267) HID battery report (Col02, Report 0x90)
// and updates Windows 11 native DEVPKEY_Bluetooth_Battery, then exits immediately.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

static class MagicBatterySync {
    [StructLayout(LayoutKind.Sequential)]
    struct RAWINPUTDEVICELIST { public IntPtr hDevice; public uint dwType; }
    [StructLayout(LayoutKind.Sequential)]
    struct DEVPROPKEY { public Guid fmtid; public uint pid; }

    [DllImport("user32.dll")] static extern uint GetRawInputDeviceList(IntPtr pList, ref uint pNum, uint cbSize);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern uint GetRawInputDeviceInfo(IntPtr hDevice, uint uiCommand, IntPtr pData, ref uint pcbSize);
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
                    if (IsAppleMagicKeyboard2(name) && Has(name, "Col02")) {
                        return name;
                    }
                } finally { Marshal.FreeHGlobal(nb); }
            }
        } finally { Marshal.FreeHGlobal(buf); }
        return null;
    }

    static bool PushBattery(byte level) {
        uint listLen;
        if (CM_Get_Device_ID_List_SizeW(out listLen, null, 0x00000100) != 0 || listLen == 0) return false;
        char[] buf = new char[listLen];
        if (CM_Get_Device_ID_ListW(null, buf, listLen, 0x00000100) != 0) return false;

        string[] ids = new string(buf).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
        Guid? containerGuid = null;
        var targets = new List<uint>();

        foreach (string id in ids) {
            if (id.IndexOf("BTHENUM\\", StringComparison.OrdinalIgnoreCase) == 0 &&
                IsAppleMagicKeyboard2(id)) {
                uint devInst;
                if (CM_Locate_DevNodeW(out devInst, id, 0) == 0) {
                    targets.Add(devInst);
                    byte[] gbuf = new byte[16];
                    uint ptype, psz = 16;
                    if (CM_Get_DevNode_PropertyW(devInst, ref KEY_CONTAINER_ID, out ptype, gbuf, ref psz, 0) == 0 && psz == 16) {
                        containerGuid = new Guid(gbuf);
                    }
                }
            }
        }

        if (containerGuid.HasValue) {
            foreach (string id in ids) {
                if (id.IndexOf("BTHENUM\\DEV_", StringComparison.OrdinalIgnoreCase) == 0) {
                    uint devInst;
                    if (CM_Locate_DevNodeW(out devInst, id, 0) == 0) {
                        byte[] gbuf = new byte[16];
                        uint ptype, psz = 16;
                        if (CM_Get_DevNode_PropertyW(devInst, ref KEY_CONTAINER_ID, out ptype, gbuf, ref psz, 0) == 0 && psz == 16) {
                            if (new Guid(gbuf) == containerGuid.Value && !targets.Contains(devInst)) {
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

    static int Main() {
        try {
            string col02 = FindCol02Path();
            if (col02 == null) return 0; // Keyboard disconnected
            IntPtr h = CreateFile(col02, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1)) return 1;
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

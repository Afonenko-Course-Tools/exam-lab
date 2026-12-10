using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class ExamLabGuestFileAccess {
    private const uint ShareReadWriteDelete = 0x7, OpenExisting = 3;
    private const uint BackupSemantics = 0x02000000;

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint sharing,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    public static int Check(string path, uint access, bool directory) {
        using (SafeFileHandle handle = CreateFile(path, access, ShareReadWriteDelete, IntPtr.Zero,
            OpenExisting, directory ? BackupSemantics : 0, IntPtr.Zero)) {
            return handle.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }
    }
}

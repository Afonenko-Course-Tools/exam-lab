using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ExamLabInventoryAccess {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        System.IntPtr security, uint disposition, uint flags, System.IntPtr template);
    public static int Check(string path, uint access) {
        using (var file = CreateFile(path, access, 7, System.IntPtr.Zero, 3, 0x02200000, System.IntPtr.Zero)) {
            return file.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }
    }
}

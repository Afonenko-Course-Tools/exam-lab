using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ExamLabNtfsRights {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        System.IntPtr security, uint disposition, uint flags, System.IntPtr template);
    public static int OpenResult(string path, uint access) {
        using (var file = CreateFile(path, access, 7, System.IntPtr.Zero, 3, 0x02000000, System.IntPtr.Zero)) {
            return file.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }
    }
}

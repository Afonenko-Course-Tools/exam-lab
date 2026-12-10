using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class ExamLabGuestAuditQuery {
[StructLayout(LayoutKind.Sequential)]
private struct AuditPolicyInformation {
    public Guid Subcategory;
    public uint Setting;
    public Guid Category;
}

[DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
[return: MarshalAs(UnmanagedType.U1)]
private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out IntPtr policy);

[DllImport("advapi32.dll", ExactSpelling = true)]
private static extern void AuditFree(IntPtr buffer);

public static uint Read(Guid subcategory) {
    if (!AuditQuerySystemPolicy(ref subcategory, 1, out IntPtr buffer))
        throw new Win32Exception(Marshal.GetLastWin32Error());
    if (buffer == IntPtr.Zero)
        throw new InvalidOperationException("Missing system audit policy.");
    try {
        AuditPolicyInformation policy = Marshal.PtrToStructure<AuditPolicyInformation>(buffer);
        if (policy.Subcategory != subcategory || policy.Setting > 4)
            throw new InvalidOperationException("Unexpected audit subcategory or setting.");
        return policy.Setting;
    } finally {
        AuditFree(buffer);
    }
}
}

using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

public static class ExamLabLtiKeyPilot {
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int NCryptSetProperty(SafeNCryptKeyHandle key, string property,
        byte[] value, int valueSize, uint flags);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding,
        IntPtr cryptProvider, uint flags, string store);

    [DllImport("crypt32.dll", ExactSpelling = true)]
    private static extern bool CertCloseStore(IntPtr store, uint flags);

    public static X509Store OpenGuestPersonalStore(string sid) {
        // CERT_STORE_PROV_SYSTEM_W and CERT_SYSTEM_STORE_USERS.
        IntPtr store = CertOpenStore((IntPtr)10, 0, IntPtr.Zero, 0x00060000, sid + "\\MY");
        if (store == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return new X509Store(store); }
        finally { CertCloseStore(store, 0); }
    }
}

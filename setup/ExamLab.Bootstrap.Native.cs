using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

public sealed class ExamLabBootstrapSession {
    private const int UserName = 5;
    private const int DomainName = 7;
    private const int Listen = 6;
    private const int SessionNotFound = 7022;

    [StructLayout(LayoutKind.Sequential)]
    private struct SessionEntry {
        public uint Id;
        public IntPtr StationName;
        public int State;
    }

    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(IntPtr server, uint reserved, uint version,
        out IntPtr entries, out uint count);
    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, uint id, int field,
        out IntPtr data, out uint length);
    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr server, uint id, bool wait);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern void WTSFreeMemory(IntPtr data);

    public uint Id { get; private set; }
    public string Account { get; private set; }

    private static string Query(uint id, int field) {
        IntPtr data;
        uint length;
        if (!WTSQuerySessionInformationW(IntPtr.Zero, id, field, out data, out length)) {
            int error = Marshal.GetLastWin32Error();
            if (error == SessionNotFound) return null;
            throw new Win32Exception(error, "Unable to query Windows session " + id + ".");
        }
        try {
            if (length == 0) return String.Empty;
            if (data == IntPtr.Zero || length % 2 != 0 || length > 1024)
                throw new InvalidOperationException("Windows returned an invalid session account.");
            return Marshal.PtrToStringUni(data, (int)length / 2).TrimEnd('\0');
        } finally {
            if (data != IntPtr.Zero) WTSFreeMemory(data);
        }
    }

    private static string ReadAccount(uint id) {
        string user = Query(id, UserName);
        if (String.IsNullOrEmpty(user)) return null;
        string domain = Query(id, DomainName);
        if (domain == null) return null;
        if (domain.Length == 0) domain = Environment.MachineName;
        return domain + "\\" + user;
    }

    public static ExamLabBootstrapSession[] Read() {
        IntPtr entries;
        uint count;
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out entries, out count))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to enumerate Windows sessions.");
        try {
            if (count > 4096 || (count != 0 && entries == IntPtr.Zero))
                throw new InvalidOperationException("Windows returned an invalid session list.");
            var sessions = new List<ExamLabBootstrapSession>();
            int size = Marshal.SizeOf(typeof(SessionEntry));
            for (int i = 0; i < count; i++) {
                var entry = (SessionEntry)Marshal.PtrToStructure(IntPtr.Add(entries, i * size), typeof(SessionEntry));
                if (entry.Id == 0 || entry.State >= Listen) continue;
                string account = ReadAccount(entry.Id);
                if (account != null) sessions.Add(new ExamLabBootstrapSession { Id = entry.Id, Account = account });
            }
            return sessions.ToArray();
        } finally {
            if (entries != IntPtr.Zero) WTSFreeMemory(entries);
        }
    }

    public static bool LogOffIfUnchanged(uint id, string account, uint currentId, string currentAccount) {
        if (id == 0 || id == currentId || String.Equals(account, currentAccount, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Refusing to sign out the current session or account.");
        string observed = ReadAccount(id);
        if (!String.Equals(account, observed, StringComparison.OrdinalIgnoreCase)) return false;
        if (WTSLogoffSession(IntPtr.Zero, id, false)) return true;
        int error = Marshal.GetLastWin32Error();
        if (error == SessionNotFound) return false;
        throw new Win32Exception(error, "Unable to sign out Windows session " + id + ".");
    }
}

public sealed class ExamLabBootstrapVolume {
    public string Id { get; private set; }
    public string MountPath { get; private set; }
    public long FreeBytes { get; private set; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumePathName(string path, StringBuilder mountPath, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string mountPath, StringBuilder name, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetDiskFreeSpaceEx(string path, out ulong callerFree, out ulong total, out ulong totalFree);

    public static ExamLabBootstrapVolume Read(string directory) {
        var mountPath = new StringBuilder(32768);
        var identity = new StringBuilder(64);
        ulong available, total, free;
        if (!GetVolumePathName(directory, mountPath, (uint)mountPath.Capacity) ||
            !GetVolumeNameForVolumeMountPoint(mountPath.ToString(), identity, (uint)identity.Capacity) ||
            !GetDiskFreeSpaceEx(directory, out available, out total, out free))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return new ExamLabBootstrapVolume {
            Id = identity.ToString(), MountPath = mountPath.ToString(), FreeBytes = checked((long)available)
        };
    }
}

public sealed class ExamLabBootstrapTransport : IDisposable {
    private readonly X509Certificate2 root;

    public ExamLabBootstrapTransport(byte[] certificate) {
        root = new X509Certificate2(certificate);
    }

    private bool ValidateServer(object sender, X509Certificate certificate, X509Chain supplied, SslPolicyErrors errors) {
        if (certificate == null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0) return false;
        using (var leaf = new X509Certificate2(certificate))
        using (var chain = new X509Chain()) {
            chain.ChainPolicy.ExtraStore.Add(root);
            if (supplied != null)
                foreach (X509ChainElement element in supplied.ChainElements)
                    chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"));
            if (!chain.Build(leaf) || chain.ChainElements.Count < 2) return false;
            foreach (var status in chain.ChainStatus)
                if ((status.Status & ~X509ChainStatusFlags.UntrustedRoot) != 0) return false;
            var anchor = chain.ChainElements[chain.ChainElements.Count - 1].Certificate;
            return Convert.ToBase64String(anchor.RawData) == Convert.ToBase64String(root.RawData);
        }
    }

    public HttpWebRequest Request(string url) {
        var uri = new Uri(url);
        if (uri.Scheme != Uri.UriSchemeHttps) throw new ArgumentException("HTTPS is required.");
        var request = (HttpWebRequest)WebRequest.Create(uri);
        request.AllowAutoRedirect = false;
        request.Proxy = null;
        request.ServerCertificateValidationCallback = ValidateServer;
        request.Timeout = 30000;
        request.ReadWriteTimeout = 120000;
        return request;
    }

    public void Dispose() { root.Dispose(); }
}

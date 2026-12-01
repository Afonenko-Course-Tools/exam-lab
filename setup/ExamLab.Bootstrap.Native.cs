using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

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

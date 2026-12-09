using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

public sealed class ExamLabConsoleLogon {
    private const int WTSSessionInfoEx = 25;
    private const int WTSActive = 0;
    private const int WTS_SESSIONSTATE_UNLOCK = 1;
    private const int WTSUserName = 5;
    private const int WTSListen = 6;
    private const int TokenStatistics = 10;

    [StructLayout(LayoutKind.Sequential)]
    private struct SessionEntry {
        public uint SessionId;
        public IntPtr StationName;
        public int State;
    }

    // Prefix of x64 WTSINFOEXW. Data is aligned to 8 bytes (LARGE_INTEGER members).
    [StructLayout(LayoutKind.Explicit, Size = 20)]
    private struct SessionInfo {
        [FieldOffset(0)] public uint Level;
        [FieldOffset(8)] public uint SessionId;
        [FieldOffset(12)] public int State;
        [FieldOffset(16)] public int Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenStats {
        public long TokenId;
        public long AuthenticationId;
        public long ExpirationTime;
        public int TokenType, ImpersonationLevel;
        public uint DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount;
        public long ModifiedId;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int info,
        out IntPtr buffer, out uint bytes);
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr buffer);
    [DllImport("wtsapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(uint session, out SafeAccessTokenHandle token);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateSessionsW(IntPtr server, uint reserved, uint version,
        out IntPtr entries, out uint count);
    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int info,
        out TokenStats stats, int size, out int returnedSize);

    public string Sid { get; private set; }
    public uint SessionId { get; private set; }
    public long AuthenticationId { get; private set; }

    private static bool IsActive(uint session) {
        IntPtr buffer;
        uint bytes;
        bool ok = WTSQuerySessionInformationW(IntPtr.Zero, session, WTSSessionInfoEx, out buffer, out bytes);
        try {
            if (!ok || buffer == IntPtr.Zero || bytes < Marshal.SizeOf(typeof(SessionInfo))) return false;
            SessionInfo info = (SessionInfo)Marshal.PtrToStructure(buffer, typeof(SessionInfo));
            return info.Level == 1 && info.SessionId == session && info.State == WTSActive &&
                info.Flags == WTS_SESSIONSTATE_UNLOCK && WTSGetActiveConsoleSessionId() == session;
        } finally {
            if (buffer != IntPtr.Zero) WTSFreeMemory(buffer);
        }
    }

    public static ExamLabConsoleLogon Read() {
        uint session = WTSGetActiveConsoleSessionId();
        if (session == 0 || session == UInt32.MaxValue || !IsActive(session)) return null;

        SafeAccessTokenHandle token;
        bool ok = WTSQueryUserToken(session, out token);
        using (token) {
            if (!ok || token == null || token.IsInvalid) return null;
            TokenStats stats;
            int size = Marshal.SizeOf(typeof(TokenStats));
            int returned;
            if (!GetTokenInformation(token, TokenStatistics, out stats, size, out returned) ||
                returned != size || stats.AuthenticationId == 0) return null;

            using (WindowsIdentity identity = new WindowsIdentity(token.DangerousGetHandle())) {
                if (identity.User == null || !identity.User.IsAccountSid() || identity.Groups == null) return null;
                SecurityIdentifier administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                if (identity.Groups.Contains(administrators) || !IsActive(session)) return null;
                return new ExamLabConsoleLogon { Sid = identity.User.Value, SessionId = session,
                    AuthenticationId = stats.AuthenticationId };
            }
        }
    }

    // Учитываем заблокированные и отключенные интерактивные сеансы наряду с активным.
    public static bool HasNoGuestSession() {
        return InspectGuestSessions(null, null) == GuestSessionState.Absent;
    }

    public static bool HasNoGuestSession(ExamLabConsoleLogon allowedGuest, string allowedName) {
        if (allowedGuest == null) return HasNoGuestSession();
        return InspectGuestSessions(allowedGuest, allowedName) == GuestSessionState.Allowed;
    }

    public static string GetGuestSessionPresence() {
        switch (InspectGuestSessions(null, null)) {
            case GuestSessionState.Present: return "guest-present";
            case GuestSessionState.Absent: return "guest-absent";
            default: return "unknown";
        }
    }

    public static bool HasNoInteractiveSessions() {
        return InspectGuestSessions(null, null, true) == GuestSessionState.Absent;
    }

    private enum GuestSessionState { Unknown, Present, Absent, Allowed }

    private static GuestSessionState InspectGuestSessions(ExamLabConsoleLogon allowedGuest, string allowedName, bool allUsers = false) {
        IntPtr entries;
        uint count;
        bool ok = WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out entries, out count);
        try {
            if (!ok || entries == IntPtr.Zero || count == 0 || count > 4096) return GuestSessionState.Unknown;
            bool seenAllowedGuest = false;
            int entrySize = Marshal.SizeOf(typeof(SessionEntry));
            for (int i = 0; i < count; i++) {
                SessionEntry entry = (SessionEntry)Marshal.PtrToStructure(IntPtr.Add(entries, i * entrySize), typeof(SessionEntry));
                if (entry.SessionId == 0 || entry.State == WTSListen || (allUsers && entry.State > WTSListen)) continue;
                IntPtr buffer;
                uint bytes;
                ok = WTSQuerySessionInformationW(IntPtr.Zero, entry.SessionId, WTSUserName, out buffer, out bytes);
                try {
                    if (!ok || buffer == IntPtr.Zero || bytes < 2 || bytes > 1024 || bytes % 2 != 0) return GuestSessionState.Unknown;
                    string user = Marshal.PtrToStringUni(buffer, (int)bytes / 2 - 1);
                    if (allUsers && !String.IsNullOrEmpty(user)) return GuestSessionState.Present;
                    if (user.StartsWith("shpctac", StringComparison.OrdinalIgnoreCase)) {
                        if (allowedGuest == null || seenAllowedGuest || entry.SessionId != allowedGuest.SessionId ||
                            entry.State != WTSActive || !String.Equals(user, allowedName, StringComparison.Ordinal)) return GuestSessionState.Present;
                        ExamLabConsoleLogon current = Read();
                        if (current == null || current.SessionId != allowedGuest.SessionId ||
                            !String.Equals(current.Sid, allowedGuest.Sid, StringComparison.Ordinal) ||
                            current.AuthenticationId != allowedGuest.AuthenticationId) return GuestSessionState.Unknown;
                        seenAllowedGuest = true;
                    }
                } finally {
                    if (buffer != IntPtr.Zero) WTSFreeMemory(buffer);
                }
            }
            if (allowedGuest == null) return GuestSessionState.Absent;
            return seenAllowedGuest ? GuestSessionState.Allowed : GuestSessionState.Unknown;
        } finally {
            if (entries != IntPtr.Zero) WTSFreeMemory(entries);
        }
    }
}

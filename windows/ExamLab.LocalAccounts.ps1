function Get-ExamLabAdministratorSids([switch]$IncludeBuiltIn, [string]$CompilerTempPath) {
    $ErrorActionPreference = 'Stop'
    if (-not ('ExamLabLocalGroup' -as [type])) {
        $typeDefinition = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class ExamLabLocalGroup
{
    private const uint MoreData = 234;

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint NetLocalGroupGetMembers(string serverName, string groupName, uint level,
        out IntPtr buffer, uint preferredMaximumLength, out uint entriesRead, out uint totalEntries, ref UIntPtr resume);

    [DllImport("netapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint NetApiBufferFree(IntPtr buffer);

    public static string[] GetAdministratorSids()
    {
        var administratorSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        string account = administratorSid.Translate(typeof(NTAccount)).Value;
        string groupName = account.Substring(account.LastIndexOf('\\') + 1);
        var members = new List<string>();
        UIntPtr resume = UIntPtr.Zero;
        uint status;

        do
        {
            IntPtr buffer;
            uint entriesRead, totalEntries;
            // Level 0 yields the stored SIDs even when Windows cannot resolve member names.
            status = NetLocalGroupGetMembers(null, groupName, 0, out buffer, uint.MaxValue,
                out entriesRead, out totalEntries, ref resume);
            try
            {
                if (status != 0 && status != MoreData)
                    throw new Win32Exception((int)status, "NetLocalGroupGetMembers failed with code " + status + ".");
                if (status == MoreData && entriesRead == 0)
                    throw new InvalidOperationException("NetLocalGroupGetMembers could not finish enumerating the group.");
                if (entriesRead != 0 && buffer == IntPtr.Zero)
                    throw new InvalidOperationException("NetLocalGroupGetMembers returned no member buffer.");

                for (uint index = 0; index < entriesRead; index++)
                {
                    IntPtr sid = Marshal.ReadIntPtr(buffer, checked((int)index * IntPtr.Size));
                    if (sid == IntPtr.Zero)
                        throw new InvalidOperationException("The local Administrators group returned an empty SID.");
                    members.Add(new SecurityIdentifier(sid).Value);
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    NetApiBufferFree(buffer);
            }
        } while (status == MoreData);

        return members.ToArray();
    }
}
'@
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            # Windows PowerShell's compiler writes temporary files.
            if (-not $CompilerTempPath) { throw 'A protected compiler directory is required in Windows PowerShell.' }
            $previousTemp = $env:TEMP
            $previousTmp = $env:TMP
            try {
                $env:TEMP = $CompilerTempPath
                $env:TMP = $CompilerTempPath
                Add-Type -TypeDefinition $typeDefinition
            } finally {
                $env:TEMP = $previousTemp
                $env:TMP = $previousTmp
            }
        } else {
            Add-Type -TypeDefinition $typeDefinition
        }
    }
    $members = [ExamLabLocalGroup]::GetAdministratorSids()
    if ($IncludeBuiltIn) { 'S-1-5-18'; 'S-1-5-32-544' }
    $members
}

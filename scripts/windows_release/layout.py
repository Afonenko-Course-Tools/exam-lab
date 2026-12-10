"""ИМЯ В ZIP → ИСХОДНЫЙ ПУТЬ; ключи не являются путями для чтения с диска."""

SOURCE_LOCATIONS = {
    "setup/Check-ExamLab.cmd": "setup/launchers/Check-ExamLab.cmd",
    "setup/Collect-ExamLabDiagnostics.ps1": "setup/remote/diagnostics/Collect-ExamLabDiagnostics.ps1",
    "setup/ExamLab.Bootstrap.Native.cs": "setup/bootstrap/native/Bootstrap.cs",
    "setup/ExamLabEnrollment.ps1": "setup/enrollment/ExamLabEnrollment.ps1",
    "setup/ExamLabInventory.ps1": "setup/inventory/ExamLabInventory.ps1",
    "setup/ExamLabMaintenance.Core.ps1": "setup/maintenance/ExamLabMaintenance.Core.ps1",
    "setup/ExamLabMaintenance.ps1": "setup/maintenance/ExamLabMaintenance.ps1",
    "setup/ExamLabRecoveryAccount.ps1": "setup/accounts/ExamLabRecoveryAccount.ps1",
    "setup/ExamLabRootTrust.ps1": "setup/shared/ExamLabRootTrust.ps1",
    "setup/ExamLabSignInPolicy.ps1": "setup/shared/ExamLabSignInPolicy.ps1",
    "setup/Install-ExamLabIdea.ps1": "setup/software/idea/Install-ExamLabIdea.ps1",
    "setup/Install-ExamLabWazuh.ps1": "setup/agents/wazuh/Install-ExamLabWazuh.ps1",
    "setup/Install-FromHttps.ps1.in": "setup/installer/Install-FromHttps.ps1.in",
    "setup/Install-LocalPilot.ps1": "setup/installer/Install-LocalPilot.ps1",
    "setup/Open-ExamLabDiagnostics.cmd.in": "setup/remote/diagnostics/Open-ExamLabDiagnostics.cmd.in",
    "setup/Prepare-ExamLab.ps1": "setup/software/Prepare-ExamLab.ps1",
    "setup/Prepare-ExamLabOpenSSH.ps1": "setup/remote/ssh/Prepare-ExamLabOpenSSH.ps1",
    "setup/Prepare-ExamLabWinRM.ps1": "setup/remote/winrm/Prepare-ExamLabWinRM.ps1",
    "setup/Set-ExamLabDiagnosticAccess.ps1": "setup/remote/diagnostics/Set-ExamLabDiagnosticAccess.ps1",
    "setup/Start-ExamLab.Native.ps1.in": "setup/bootstrap/Start-ExamLab.Native.ps1.in",
    "setup/Start-ExamLab.cmd": "setup/launchers/Start-ExamLab.cmd",
    "setup/Start-ExamLab.ps1.in": "setup/bootstrap/Start-ExamLab.ps1.in",
    "windows/ExamLab.AutoLogon.ps1": "windows/accounts/ExamLab.AutoLogon.ps1",
    "windows/ExamLab.Controller.psm1": "windows/controller/ExamLab.Controller.psm1",
    "windows/ExamLab.LocalAccounts.ps1": "windows/accounts/ExamLab.LocalAccounts.ps1",
    "windows/ExamLab.Usb.psm1": "windows/policies/usb/ExamLab.Usb.psm1",
    "windows/ExamLab.psm1": "windows/runtime/ExamLab.psm1",
    "windows/ExamNetwork.psm1": "windows/policies/network/ExamNetwork.psm1",
    "windows/exam-lab.ps1": "windows/cli/exam-lab.ps1",
}

# Эти входы установщик сохраняет в корне CodeRoot, как и до рефакторинга.
SOURCE_LOCATIONS.update(
    {
        "windows/ExamLab.FileTrace.ps1": "windows/trace/ExamLab.FileTrace.ps1",
        "windows/windows-fileio-light.ps1": "windows/trace/windows-fileio-light.ps1",
        "windows/Export-ExamLabFileTrace.ps1": "windows/trace/Export-ExamLabFileTrace.ps1",
        "windows/ExamLab.LtiCertificate.ps1": "windows/lti/ExamLab.LtiCertificate.ps1",
        "windows/ExamLab.LtiClient.ps1": "windows/lti/ExamLab.LtiClient.ps1",
        "windows/Wait-ExamLabLtiCertificate.ps1": "windows/lti/Wait-ExamLabLtiCertificate.ps1",
    }
)

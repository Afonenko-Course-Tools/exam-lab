"""Готовит только собственный модульный код, без MSI, CA и установки Windows."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from windows_release.builder import prepare_bundle
from windows_release.layout import SOURCE_LOCATIONS

paths = [name for name in SOURCE_LOCATIONS if name.endswith((".ps1", ".psm1"))]
paths += [
    "setup/Install-FromHttps.ps1.in",
    "windows/alert/ExamLabAlert.ps1",
    "windows/alert/Show-ExamLabAlert.ps1",
    "windows/trace/Export-ExamLabFileTrace.ps1",
    "windows/trace/windows-fileio-light.ps1",
]
files = prepare_bundle(
    paths,
    lambda name: (ROOT / name).read_bytes(),
    {
        "REVISION": "0" * 40,
        "CONTROLLER_URL": "https://fixture.invalid/exam/v1/poll",
        "ENROLLMENT_URL": "https://fixture.invalid/install/enroll",
        "TOOLS_SHA256": "@{}",
        "MOODLE_ACTIVITY_URL": "",
    },
)
for name, data in files.items():
    target = Path(sys.argv[1]) / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)

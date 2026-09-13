"""Volume identity must be checked before and after every D: rename."""

from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "scripts" / "drive_policy.ps1"


def _ps(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        text=True, capture_output=True, check=False,
    )


def test_rejects_subst_fixture_even_if_reported_fixed() -> None:
    assert POLICY.is_file()
    script = f"""
. '{POLICY}'
$provider = {{ param($Path) [pscustomobject]@{{ DriveType=3; MountPoint='D:\\';
    VolumeName='\\\\?\\Volume{{00000000-0000-0000-0000-000000000001}}\\';
    DosTarget='\\??\\C:\\mapped' }} }}
try {{ Assert-InstallPath 'D:\\WeChatTextExporter' -MetadataProvider $provider | Out-Null; exit 9 }}
catch {{ exit 0 }}
"""
    assert _ps(script).returncode == 0


def test_rejects_changed_volume_for_stage_and_backup() -> None:
    assert POLICY.is_file()
    script = f"""
. '{POLICY}'
$provider = {{ param($Path) [pscustomobject]@{{ DriveType=3; MountPoint='D:\\';
    VolumeName='\\\\?\\Volume{{00000000-0000-0000-0000-000000000002}}\\';
    DosTarget='\\Device\\HarddiskVolume2' }} }}
foreach ($leaf in @('WeChatTextExporter.stage-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'WeChatTextExporter.backup-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')) {{
    try {{ Assert-InstallPath "D:\\$leaf" -ExpectedVolumeName '\\\\?\\Volume{{00000000-0000-0000-0000-000000000001}}\\' -MetadataProvider $provider | Out-Null; exit 9 }}
    catch {{ }}
}}
exit 0
"""
    assert _ps(script).returncode == 0


def test_accepts_consistent_fixed_volume_fixture() -> None:
    assert POLICY.is_file()
    script = f"""
. '{POLICY}'
$provider = {{ param($Path) [pscustomobject]@{{ DriveType=3; MountPoint='D:\\';
    VolumeName='\\\\?\\Volume{{00000000-0000-0000-0000-000000000001}}\\';
    DosTarget='\\Device\\HarddiskVolume5' }} }}
$result = Assert-InstallPath 'D:\\WeChatTextExporter' -ExpectedVolumeName '\\\\?\\Volume{{00000000-0000-0000-0000-000000000001}}\\' -MetadataProvider $provider
if ($result -ceq '\\\\?\\Volume{{00000000-0000-0000-0000-000000000001}}\\') {{ exit 0 }} else {{ exit 9 }}
"""
    result = _ps(script)
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(sys.platform != "win32" or not Path("D:/").exists(), reason="requires Windows D drive")
def test_reads_real_d_drive_metadata() -> None:
    assert POLICY.is_file()
    script = f". '{POLICY}'; $m=Get-DriveMetadata 'D:\\WeChatTextExporter'; if ($m.DriveType -gt 0 -and $m.MountPoint -and $m.VolumeName -and $m.DosTarget) {{ exit 0 }} else {{ exit 9 }}"
    result = _ps(script)
    assert result.returncode == 0, result.stderr


def test_build_checks_each_install_path_and_runtime_licenses() -> None:
    script = (ROOT / "scripts" / "build.ps1").read_text(encoding="utf-8")
    for target in ("$stage", "$backup", "$target"):
        assert f"Assert-InstallPath {target}" in script
    assert "python-3.9.0-LICENSE.txt" in script
    assert "libcrypto-1_1.dll" in script
    assert "libssl-1_1.dll" in script

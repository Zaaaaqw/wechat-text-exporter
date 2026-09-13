"""Offline runtime and release-contract regressions."""

from pathlib import Path
import subprocess
import sys

from wtx.gui import DEFAULT_ROOT


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check_no_network.py"


def _check(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), str(path)],
        text=True, capture_output=True, check=False,
    )


def test_production_tree_is_offline_and_default_is_d_drive() -> None:
    assert CHECKER.is_file()
    assert _check(ROOT / "src" / "wtx").returncode == 0
    assert str(DEFAULT_ROOT).casefold() == r"d:\wechattextexporter"


def test_checker_rejects_forbidden_import_forms(tmp_path: Path) -> None:
    for source in (
        "import socket\n",
        "import os, requests.sessions\n",
        "from urllib.parse import quote\n",
        "__import__('webbrowser')\n",
        "importlib.import_module('aiohttp')\n",
        "from importlib import import_module as load\nload('socket')\n",
        "import importlib as il\nil.import_module('requests')\n",
        "import importlib\ngetattr(importlib, 'import_module')('http.client')\n",
        "import importlib as il\nname = 'smtplib'\ngetattr(il, 'import_module')(name)\n",
        "import importlib as il\nload = il.import_module\nload('ftplib')\n",
        "from builtins import __import__ as load\nload('socket')\n",
    ):
        (tmp_path / "module.py").write_text(source, encoding="utf-8")
        assert _check(tmp_path).returncode != 0, source


def test_checker_rejects_runtime_url_but_ignores_docstring(tmp_path: Path) -> None:
    source = tmp_path / "module.py"
    source.write_text('"""See https://example.invalid/docs."""\n', encoding="utf-8")
    assert _check(tmp_path).returncode == 0
    source.write_text('ENDPOINT = "https://example.invalid/api"\n', encoding="utf-8")
    assert _check(tmp_path).returncode != 0


def test_build_contract_has_atomic_install_and_hash_verification() -> None:
    script = (ROOT / "scripts" / "build.ps1").read_text(encoding="utf-8")
    spec = (ROOT / "WeChatTextExporter.spec").read_text(encoding="utf-8")
    assert "requirements-build.txt" in script
    assert "--cov-fail-under=85" in script
    assert "check_no_network.py" in script
    assert "--clean" in script and "--noconfirm" in script
    assert "SHA256SUMS.txt" in script
    assert "WeChatTextExporter.backup-" in script
    assert "D:\\WeChatTextExporter" in script
    assert "Get-FileHash" in script
    assert "THIRD_PARTY_NOTICES.txt" in script
    assert "README.md" in script
    assert "pycryptodome-3.23.0.dist-info" in script
    assert "zstandard-0.25.0.dist-info" in script
    assert "pyinstaller-6.16.0.dist-info" in script
    assert "console=False" in spec
    assert "app.manifest" in spec
    assert 'scripts" / "entrypoint.py' in spec


def test_notice_dependency_list_is_packaged_before_checksums() -> None:
    notice = (ROOT / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf-8")
    script = (ROOT / "scripts" / "build.ps1").read_text(encoding="utf-8")
    assert "requirements-build.txt" in notice
    assert (ROOT / "requirements-build.txt").is_file()
    copy = 'Copy-Item -LiteralPath (Join-Path $project "requirements-build.txt") -Destination $release'
    assert copy in script
    assert script.index(copy) < script.index("release_evidence.py")
    assert script.index("release_evidence.py") < script.index("Assert-ReleaseHashes $release")

# -*- mode: python ; coding: utf-8 -*-
"""Windowed, one-folder, source-only release; PyInstaller's Tcl/Tk hook collects Tk."""

from pathlib import Path


ROOT = Path(SPECPATH).resolve()
MANIFEST = ROOT / "src" / "wtx" / "resources" / "app.manifest"
ACCEPTANCE = ROOT / "docs" / "validation" / "4.1.13.65-acceptance.md"

a = Analysis(
    [str(ROOT / "scripts" / "entrypoint.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=[
        (str(MANIFEST), "wtx/resources"),
        (str(ACCEPTANCE), "wtx/resources"),
    ],
    hiddenimports=["tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["requests", "aiohttp", "urllib3", "http.client", "ftplib", "smtplib", "webbrowser"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True,
    name="WeChatTextExporter", debug=False, bootloader_ignore_signals=False,
    strip=False, upx=False, console=False,
    manifest=str(MANIFEST),
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="WeChatTextExporter")

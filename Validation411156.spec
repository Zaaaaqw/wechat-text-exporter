# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

ROOT = Path(SPECPATH).resolve()
MANIFEST = ROOT / "src" / "wtx" / "resources" / "app.manifest"
a = Analysis(
    [str(ROOT / "scripts" / "validation_gui_411156.py")],
    pathex=[str(ROOT / "src"), str(ROOT / "scripts")],
    binaries=[], datas=[(str(MANIFEST), "wtx/resources")],
    hiddenimports=["tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox"],
    excludes=["requests", "aiohttp", "urllib3", "http.client", "ftplib", "smtplib", "webbrowser"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True,
    name="WeChatTextExporter-41156-Validation", console=False,
    debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
    manifest=str(MANIFEST))
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False,
    name="WeChatTextExporter-41156-Validation")

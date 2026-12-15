# PyInstaller build recipe for the Windows program (owner: Ali).
# Build with:   powershell -ExecutionPolicy Bypass -File tools\build_exe.ps1
# Result:       dist\UnifiedEvidenceAnalyzer\UnifiedEvidenceAnalyzer.exe
# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

ROOT = Path(SPECPATH)  # noqa: F821  (SPECPATH is set by PyInstaller)

datas = [
    (str(ROOT / "uea" / "reporting" / "templates"), "uea/reporting/templates"),
    (str(ROOT / "uea" / "rules"), "uea/rules"),
]
datas += collect_data_files("docx")  # Word's default template inside python-docx

optional = ["yaml", "docx", "segno", "yara", "tzdata"]
hidden = []
for name in optional:
    try:
        __import__(name)
        hidden.append(name)
    except ImportError:
        print(f"[uea.spec] optional package '{name}' not installed: feature left out")

a = Analysis(
    [str(ROOT / "uea" / "__main__.py")],
    pathex=[str(ROOT)],
    datas=datas,
    hiddenimports=hidden + ["PySide6.QtSvg", "PySide6.QtSvgWidgets"],
    excludes=["tkinter", "pytest", "matplotlib"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="UnifiedEvidenceAnalyzer",
    console=False,          # GUI program: no black console window
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="UnifiedEvidenceAnalyzer", upx=False)
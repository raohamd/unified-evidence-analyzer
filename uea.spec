# PyInstaller build recipe for the Windows program (owner: Ali).
# Build with:   powershell -ExecutionPolicy Bypass -File tools\build_exe.ps1
# Result:       dist\UnifiedEvidenceAnalyzer\UnifiedEvidenceAnalyzer.exe   (GUI, no console window)
#               dist\UnifiedEvidenceAnalyzer\uea.exe                       (command line, same commands
#                                                                           as python -m uea)
# Both programs share one folder of libraries, so the extra uea.exe costs only a few MB.
# GitHub Actions builds the same thing on every push to main (.github/workflows/build-exe.yml).
# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH)  # noqa: F821  (SPECPATH is set by PyInstaller)

datas = [
    (str(ROOT / "uea" / "reporting" / "templates"), "uea/reporting/templates"),
    (str(ROOT / "uea" / "rules"), "uea/rules"),
]

# Parsers are found at run time by walking uea.parsers, so PyInstaller cannot see them by
# following imports. Collect every uea module explicitly or the .exe would have no parsers.
hidden = collect_submodules("uea")

# Libraries the parsers / reports use. Missing ones are left out and that feature reports
# "not installed" at run time, exactly as when running from source.
optional = {
    "pytsk3": "disk images (raw/dd, file systems)",
    "pyewf": "E01 images",
    "Registry": "Windows registry parsers",
    "Evtx": "Windows event log parser",
    "dissect.esedb": "SRUM parser",
    "jinja2": "HTML reports",
    "yaml": "Sigma rules",
    "docx": "Word reports",
    "segno": "QR code in reports",
    "yara": "YARA scanning",
    "tzdata": "time-zone names on Windows",
}
for name, feature in optional.items():
    try:
        __import__(name)
    except ImportError:
        print(f"[uea.spec] optional package '{name}' not installed: {feature} left out")
        continue
    hidden += collect_submodules(name)
    if name == "docx":
        datas += collect_data_files("docx")  # Word's default template inside python-docx
    if name == "tzdata":
        datas += collect_data_files("tzdata")  # the zone files themselves

a = Analysis(
    [str(ROOT / "uea" / "__main__.py")],
    pathex=[str(ROOT)],
    datas=datas,
    hiddenimports=hidden + ["PySide6.QtSvg", "PySide6.QtSvgWidgets"],
    excludes=["tkinter", "pytest", "pytestqt", "matplotlib"],
    # python-docx finds its header/footer templates via "docx/parts/../templates", which only
    # works if the docx/parts folder really exists next to the .exe. Ship its .py files too.
    module_collection_mode={"docx": "pyz+py"},
    noarchive=False,
)
pyz = PYZ(a.pure)

gui_exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="UnifiedEvidenceAnalyzer",
    console=False,          # GUI program: no black console window
    upx=False,
)
cli_exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="uea",
    console=True,           # command line program: uea.exe new-case ..., uea.exe parse ...
    upx=False,
)
coll = COLLECT(gui_exe, cli_exe, a.binaries, a.datas, name="UnifiedEvidenceAnalyzer", upx=False)

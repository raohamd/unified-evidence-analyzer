import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_tool():
    spec = importlib.util.spec_from_file_location("make_sample_evidence",
                                                  ROOT / "tools" / "make_sample_evidence.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["make_sample_evidence"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def samples(tmp_path_factory):
    """Synthetic evidence built once per test run (see tools/make_sample_evidence.py)."""
    tool = _load_tool()
    out = tmp_path_factory.mktemp("evidence")
    tool.make_windows(out / "windows_c_drive")
    tool.make_macos(out / "macos_collection.zip")
    tool.make_android(out / "android_backup.ab")
    tool.make_usb(out / "usb_stick.dd", out / "usb_stick.E01")
    has_ext4 = bool(shutil.which("mkfs.ext4") and shutil.which("debugfs"))
    if has_ext4:
        tool.make_linux_image(out / "linux_disk.img")
    return {"dir": out, "has_image": has_ext4}

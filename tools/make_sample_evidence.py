"""Build small, synthetic test evidence for development and demos.

    python tools/make_sample_evidence.py            # writes into ./evidence/

Creates (all fake data for an invented "data exfiltration" scenario, 20-22 Nov 2026):

    windows_c_drive/       logical folder copy of a Windows C: drive (Chrome history, prefetch)
    macos_collection.zip   zip of macOS plists: user account, Wi-Fi, Bluetooth, LaunchAgent
    android_backup.ab      'adb backup' file with an SMS database
    usb_stick.dd           raw disk image: MBR partition table + FAT16 file system,
                           including one deleted file (works on every OS)
    usb_stick.E01          the same disk as an EnCase E01 image
    linux_disk.img         raw disk image: MBR partition table + ext4 file system,
                           including one deleted file (needs mkfs.ext4 + debugfs,
                           i.e. Linux or WSL; skipped on plain Windows)

Never put real evidence in Git: the evidence/ folder is git-ignored.
"""

from __future__ import annotations

import io
import os
import plistlib
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

from disk_images import build_usb_image, write_e01


def utc(*a) -> datetime:
    return datetime(*a, tzinfo=timezone.utc)


def write(root: Path, rel: str, data: bytes | str, when: datetime) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data.encode() if isinstance(data, str) else data)
    os.utime(p, (when.timestamp(), when.timestamp()))
    return p


def sqlite_bytes(build) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "x.db"
        con = sqlite3.connect(db)
        build(con)
        con.commit()
        con.close()
        return db.read_bytes()


# ------------------------------------------------------------------ Windows folder
def chrome_history(con):
    con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
                " visit_count INTEGER, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER)")
    con.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,"
                " from_visit INTEGER, transition INTEGER, visit_duration INTEGER)")
    # Chrome/WebKit time = microseconds since 1601-01-01 UTC
    def webkit(dt):
        return int((dt - utc(1601, 1, 1)).total_seconds() * 1_000_000)
    rows = [
        ("https://mail.example.com/inbox", "Inbox", 12, utc(2026, 11, 20, 9, 2)),
        ("https://drive.example.com/upload", "Upload files", 3, utc(2026, 11, 21, 22, 41)),
        ("https://www.example.org/how-to-wipe-usb", "How to wipe a USB drive", 1,
         utc(2026, 11, 21, 23, 5)),
    ]
    con.executemany("INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?,?,?,?)",
                    [(u, t, c, webkit(d)) for u, t, c, d in rows])
    con.execute("INSERT INTO visits (url, visit_time, from_visit, transition, visit_duration)"
                " SELECT id, last_visit_time, 0, 1, 30000000 FROM urls")


def make_windows(root: Path) -> None:
    if root.exists():
        shutil.rmtree(root)
    write(root, "Windows/System32/drivers/etc/hosts", "127.0.0.1 localhost\n", utc(2026, 1, 5, 8))
    write(root, "Windows/Prefetch/CMD.EXE-0BD30981.pf", b"MAM\x04" + b"\0" * 60,
          utc(2026, 11, 21, 22, 30))
    write(root, "Windows/Prefetch/7Z.EXE-A1B2C3D4.pf", b"MAM\x04" + b"\0" * 60,
          utc(2026, 11, 21, 22, 35))
    write(root, "Users/bob/Documents/Q4_customer_list.xlsx", b"PK\x03\x04fake-xlsx",
          utc(2026, 11, 20, 14, 10))
    write(root, "Users/bob/Documents/archive.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 32,
          utc(2026, 11, 21, 22, 36))
    write(root, "Users/bob/AppData/Local/Google/Chrome/User Data/Default/History",
          sqlite_bytes(chrome_history), utc(2026, 11, 21, 23, 6))


# ------------------------------------------------------------------ macOS zip
def _naive(when: datetime) -> datetime:
    """plistlib stores dates as naive UTC."""
    return when.astimezone(timezone.utc).replace(tzinfo=None)


def make_macos(path: Path) -> None:
    """macOS collection with the plists the macOS parser reads (macos_plist.py).

    Gives user-account, Wi-Fi, Bluetooth and LaunchAgent (persistence) artifacts, plus a
    plain file for the file-system timeline.
    """
    policy = plistlib.dumps({
        "creationTime": utc(2026, 3, 2, 10, 15).timestamp(),
        "passwordLastSetTime": utc(2026, 11, 20, 22, 40).timestamp(),
        "failedLoginTimestamp": utc(2026, 11, 21, 18, 5).timestamp(),
        "failedLoginCount": 2,
    }, fmt=plistlib.FMT_BINARY)
    user = {
        "name": ["carol"], "realname": ["Carol Diaz"], "uid": ["501"],
        "home": ["/Users/carol"], "shell": ["/bin/zsh"], "accountPolicyData": [policy],
    }
    wifi = {
        "wifi.network.ssid.Office-5G": {
            "SSID": b"Office-5G", "SupportedSecurityTypes": "WPA2 Personal",
            "AddedAt": _naive(utc(2026, 3, 2, 10, 30)),
            "JoinedByUserAt": _naive(utc(2026, 11, 20, 8, 55)),
        },
        "wifi.network.ssid.CoffeeShop_Free": {
            "SSID": b"CoffeeShop_Free", "SupportedSecurityTypes": "Open",
            "AddedAt": _naive(utc(2026, 11, 21, 18, 2)),
            "JoinedByUserAt": _naive(utc(2026, 11, 21, 18, 2)),
        },
    }
    bluetooth = {
        "PairedDevices": ["a4-83-e7-12-34-56"],
        "DeviceCache": {
            "a4-83-e7-12-34-56": {"Name": "Bob's iPhone", "VendorID": 76,
                                  "LastNameUpdate": _naive(utc(2026, 11, 21, 18, 12))},
            "00-1a-7d-da-71-13": {"Name": "Conference Speaker",
                                  "LastInquiryUpdate": _naive(utc(2026, 11, 19, 14, 0))},
        },
    }
    agent = {
        "Label": "com.apple.updatehelper",
        "ProgramArguments": ["/Users/carol/.cache/sync.sh", "--quiet"],
        "RunAtLoad": True, "KeepAlive": True,
    }
    files = {
        "private/var/db/dslocal/nodes/Default/users/carol.plist": (
            plistlib.dumps(user), utc(2026, 11, 21, 18, 5)),
        "Library/Preferences/com.apple.wifi.known-networks.plist": (
            plistlib.dumps(wifi, fmt=plistlib.FMT_BINARY), utc(2026, 11, 21, 18, 2)),
        "Library/Preferences/com.apple.Bluetooth.plist": (
            plistlib.dumps(bluetooth, fmt=plistlib.FMT_BINARY), utc(2026, 11, 21, 18, 12)),
        "Users/carol/Library/LaunchAgents/com.apple.updatehelper.plist": (
            plistlib.dumps(agent), utc(2026, 11, 21, 18, 25)),
        "Library/Preferences/SystemConfiguration/preferences.plist": (
            plistlib.dumps({"System": {"System": {"ComputerName": "Carols-MacBook"}}}),
            utc(2026, 10, 1, 9)),
        "Users/carol/Library/Preferences/com.apple.recentitems.plist": (
            plistlib.dumps({"RecentDocuments": ["Q4_customer_list.xlsx", "notes.txt"]}),
            utc(2026, 11, 21, 18, 20)),
        "Users/carol/Desktop/notes.txt": (b"meet bob friday\n", utc(2026, 11, 21, 18, 19)),
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, (data, when) in files.items():
            info = zipfile.ZipInfo(name, date_time=when.timetuple()[:6])
            z.writestr(info, data)


# ------------------------------------------------------------------ Android backup
def sms_db(con):
    con.execute("CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER,"
                " type INTEGER, body TEXT)")
    rows = [
        ("+15550101", utc(2026, 11, 21, 21, 58), 1, "Did you get the file?"),
        ("+15550101", utc(2026, 11, 21, 23, 15), 2, "Uploaded. Delete this chat."),
    ]
    con.executemany("INSERT INTO sms (address, date, type, body) VALUES (?,?,?,?)",
                    [(a, int(d.timestamp() * 1000), t, b) for a, d, t, b in rows])


def make_android(path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        members = {
            "apps/com.android.providers.telephony/db/mmssms.db": (sqlite_bytes(sms_db),
                                                                  utc(2026, 11, 21, 23, 15)),
            "apps/com.android.providers.telephony/_manifest": (b"1\n", utc(2026, 11, 22, 8)),
        }
        for name, (data, when) in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = int(when.timestamp())
            tar.addfile(ti, io.BytesIO(data))
    header = b"ANDROID BACKUP\n5\n1\nnone\n"
    path.write_bytes(header + zlib.compress(buf.getvalue()))


# ------------------------------------------------------------------ USB stick (raw + E01)
def make_usb(raw_path: Path, e01_path: Path) -> None:
    media = build_usb_image([
        ("README.TXT", b"Bob's USB stick\r\n", datetime(2026, 10, 2, 9, 30), False),
        ("BACKUP/CUSTLIST.7Z", b"7z\xbc\xaf\x27\x1c" + bytes(range(256)) * 40,
         datetime(2026, 11, 21, 22, 50), False),
        ("BACKUP/PLAN.TXT", b"wipe this stick on saturday\r\n",
         datetime(2026, 11, 21, 22, 55), True),
    ])
    raw_path.write_bytes(media)
    write_e01(e01_path, media, case_number="DEMO", evidence_number="USB-1", examiner="Hamd",
              description="Synthetic USB stick")


# ------------------------------------------------------------------ Linux disk image
def make_linux_image(path: Path) -> bool:
    if not (shutil.which("mkfs.ext4") and shutil.which("debugfs")):
        print("  skipped linux_disk.img: needs mkfs.ext4 and debugfs (run in Linux/WSL)")
        return False
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "root"
        write(src, "etc/os-release", 'NAME="Ubuntu"\nVERSION="24.04 LTS"\n', utc(2026, 4, 25))
        write(src, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"
              "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n", utc(2026, 9, 3, 10))
        write(src, "etc/hostname", "dev-server\n", utc(2026, 9, 3, 10))
        write(src, "var/log/auth.log",
              "Nov 21 22:10:04 dev-server sshd[812]: Accepted password for alice from 10.0.0.7\n"
              "Nov 21 22:12:31 dev-server sudo: alice : COMMAND=/usr/bin/tar czf /tmp/db.tgz\n",
              utc(2026, 11, 21, 22, 12))
        write(src, "home/alice/.bash_history",
              "cd /srv/db\ntar czf /tmp/db.tgz customers/\nscp /tmp/db.tgz bob@10.0.0.9:\n"
              "rm /tmp/db.tgz\nhistory -c\n", utc(2026, 11, 21, 22, 20))
        write(src, "home/alice/notes/todo.txt", "send export to bob\n", utc(2026, 11, 19, 17))
        write(src, "home/alice/secret_plan.txt", "move the data friday night\n",
              utc(2026, 11, 20, 20))
        part = Path(d) / "part.img"
        subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "rootfs", "-d", str(src), str(part), "30M"],
                       check=True)
        # Delete one file inside the image so there is something to recover.
        subprocess.run(["debugfs", "-w", "-R", "rm /home/alice/secret_plan.txt", str(part)],
                       check=True, capture_output=True)
        part_bytes = part.read_bytes()
    start = 2048  # first partition at 1 MiB, like real installers
    sectors = len(part_bytes) // 512
    entry = struct.pack("<B3sB3sII", 0x80, b"\0\0\0", 0x83, b"\0\0\0", start, sectors)
    mbr = bytearray(512)
    mbr[440:444] = b"UEA1"  # disk signature
    mbr[446:462] = entry
    mbr[510:512] = b"\x55\xaa"
    with open(path, "wb") as f:
        f.write(mbr)
        f.write(b"\0" * (start * 512 - 512))
        f.write(part_bytes)
        f.write(b"\0" * (1024 * 1024))
    return True


def main(out: str = "evidence") -> int:
    root = Path(out)
    root.mkdir(exist_ok=True)
    print(f"Writing synthetic evidence to {root.resolve()}")
    make_windows(root / "windows_c_drive")
    print("  windows_c_drive/       logical folder (Windows)")
    make_macos(root / "macos_collection.zip")
    print("  macos_collection.zip   zip archive (macOS)")
    make_android(root / "android_backup.ab")
    print("  android_backup.ab      Android backup (adb)")
    make_usb(root / "usb_stick.dd", root / "usb_stick.E01")
    print("  usb_stick.dd           raw disk image, MBR + FAT16 (USB stick)")
    print("  usb_stick.E01          the same USB stick as an E01 image")
    if make_linux_image(root / "linux_disk.img"):
        print("  linux_disk.img         raw disk image, MBR + ext4 (Linux)")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))

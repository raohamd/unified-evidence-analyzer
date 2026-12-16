"""Windows registry parser (owner: Ahmed).

Reads the hives with python-registry and extracts:

  * UserAssist (NTUSER.DAT): programs a user started from Explorer, run count, last run.
  * ShellBags (UsrClass.dat, NTUSER.DAT): folders a user browsed, including ones on USB
    drives and network shares that may no longer exist.
  * USB storage devices (SYSTEM): vendor, product, serial, first install, last connect and
    last removal times.
  * Run / RunOnce keys (SOFTWARE, NTUSER.DAT): programs set to start automatically.
  * Installed programs (SOFTWARE and NTUSER.DAT ``...\\CurrentVersion\\Uninstall``): name,
    version, publisher, install date and location of each installed program.
  * RecentDocs (NTUSER.DAT): documents and folders the user opened recently, in order.

Registry keys only store a "last written" time. Where an event has no time of its own, that
time is used and ``timestamp_desc`` says so.

The extraction functions take python-registry ``RegistryKey`` objects (or anything with the
same methods), so they can be tested without a real hive.
"""

from __future__ import annotations

import codecs
import io
import logging
import re
import struct
from datetime import datetime, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes
from uea.core.timeutil import from_filetime
from uea.parsers.windows_linux._common import user_from_path

NAME = "Windows Registry"
log = logging.getLogger(__name__)

USERASSIST = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
RUN_KEYS_SOFTWARE = (
    "Microsoft\\Windows\\CurrentVersion\\Run",
    "Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
)
RUN_KEYS_USER = (
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
)
UNINSTALL_SOFTWARE = (
    "Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
)
UNINSTALL_USER = ("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",)
RECENTDOCS = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"
SHELLBAG_KEYS = {
    "usrclass": "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
    "ntuser": "Software\\Microsoft\\Windows\\Shell\\BagMRU",
}
# Known folder GUIDs that show up in UserAssist names and ShellBags.
KNOWN_FOLDERS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "%System32%",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": "%ProgramFiles%",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "%ProgramFiles(x86)%",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "%Windows%",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "%Programs%",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "%StartMenuPrograms%",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "%UserPinned%",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "%System32(x86)%",
    "{20D04FE0-3AEA-1069-A2D8-08002B30309D}": "My Computer",
    "{59031A47-3F72-44A7-89C5-5595FE6B30EE}": "Users",
    "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}": "Network",
    "{450D8FBA-AD25-11D0-98A8-0800361B1103}": "My Documents",
    "{374DE290-123F-4565-9164-39C4925E467B}": "Downloads",
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "Desktop",
    "{645FF040-5081-101B-9F08-00AA002F954E}": "Recycle Bin",
    "{26EE0668-A00A-44D7-9371-BEB064C98683}": "Control Panel",
    "{21EC2020-3AEA-1069-A2DD-08002B30309D}": "Control Panel",
    "{031E4825-7B94-4DC3-B131-E946B44C8DD5}": "Libraries",
    "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": "User Profile",
    "{018D5C66-4533-4307-9B53-224DE2ED1FE6}": "OneDrive",
    "{679F85CB-0220-4080-B29B-5540CC05AAB6}": "Quick Access",
    "{088E3905-0323-4B02-9826-5D99428E115F}": "Downloads",
    "{D3162B92-9365-467A-956B-92703ACA08AF}": "Documents",
    "{24AD3AD4-A569-4530-98E1-AB02F9417AA8}": "Pictures",
}
_USBSTOR = re.compile(
    r"(?P<type>[^&]+)&Ven_(?P<ven>[^&]*)&Prod_(?P<prod>[^&]*)(?:&Rev_(?P<rev>.*))?")
USB_PROPS = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
USB_TIMES = (("0064", "First Install"), ("0066", "Last Connected"), ("0067", "Last Removed"))


def _utc(ts: datetime | None) -> datetime | None:
    if ts is None:
        return None
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _subkey(key, path: str):
    """``key.subkey`` for a backslash path, or None when any part is missing."""
    try:
        for part in path.split("\\"):
            key = key.subkey(part)
        return key
    except Exception:  # noqa: BLE001 - python-registry raises its own not-found error
        return None


def _known(path: str) -> str:
    for guid, name in KNOWN_FOLDERS.items():
        if path.upper().startswith(guid):
            return name + path[len(guid):]
    return path


# --------------------------------------------------------------------------- UserAssist

def userassist(ntuser_root) -> list[dict]:
    """Entries from UserAssist: program, run_count, focus_count/time and last_run."""
    out = []
    ua = _subkey(ntuser_root, USERASSIST)
    if ua is None:
        return out
    for guid_key in ua.subkeys():
        count = _subkey(guid_key, "Count")
        if count is None:
            continue
        for value in count.values():
            name = codecs.decode(value.name(), "rot_13")
            data = value.raw_data()
            entry = {"program": _known(name), "guid": guid_key.name()}
            if len(data) >= 72:  # Windows 7 and later
                _, runs, focus, focus_ms = struct.unpack_from("<IIII", data, 0)
                entry.update(run_count=runs, focus_count=focus, focus_seconds=focus_ms // 1000,
                             last_run=from_filetime(struct.unpack_from("<Q", data, 60)[0]))
            elif len(data) == 16:  # XP
                _, runs, ft = struct.unpack_from("<IIQ", data, 0)
                entry.update(run_count=max(runs - 5, 0), last_run=from_filetime(ft))
            else:
                continue
            if entry["last_run"] is not None and entry["last_run"].year > 1980 \
                    and not name.startswith("UEME_"):
                out.append(entry)
    return out


# --------------------------------------------------------------------------- ShellBags

def _dos_time(date: int, time: int) -> datetime | None:
    if not date:
        return None
    try:
        return datetime(1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F,
                        time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2, tzinfo=timezone.utc)
    except ValueError:
        return None


def shell_item(data: bytes) -> dict:
    """Name (and times, for file entries) of one shell item."""
    if len(data) < 3:
        return {"name": "?"}
    kind = data[2]
    if kind == 0x1F and len(data) >= 20:  # root folder (GUID)
        guid = _guid(data[4:20])
        return {"name": KNOWN_FOLDERS.get(guid, guid)}
    if kind & 0x70 == 0x20:  # volume / drive letter
        return {"name": data[3:].split(b"\0", 1)[0].decode("ascii", errors="replace")
                .rstrip("\\") or "?"}
    if kind & 0x70 == 0x30 and len(data) >= 14:  # file entry (folder or file)
        mdate, mtime = struct.unpack_from("<HH", data, 8)
        unicode = bool(kind & 0x04)
        off = 14
        if unicode:
            end = off
            while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
                end += 2
            short = data[off:end].decode("utf-16-le", errors="replace")
            off = end + 2
        else:
            end = data.find(b"\0", off)
            short = data[off:end].decode("cp1252", errors="replace")
            off = end + 1 + ((end + 1) % 2)
        item = {"name": short, "modified": _dos_time(mdate, mtime)}
        item.update(_beef0004(data, off))
        return item
    if kind == 0x71 and len(data) >= 30:  # control panel item
        guid = _guid(data[14:30])
        return {"name": KNOWN_FOLDERS.get(guid, guid)}
    if kind == 0x01 and len(data) >= 12:  # control panel category
        return {"name": f"Control Panel category {struct.unpack_from('<I', data, 8)[0]}"}
    if kind & 0x70 == 0x40:  # network location
        text = data[5:].split(b"\0", 1)[0].decode("cp1252", errors="replace")
        return {"name": text or "?"}
    ext = _beef0004(data, 3)  # e.g. 0x74 delegate items wrap a file entry
    return ext if "name" in ext else {"name": f"<item 0x{kind:02X}>"}


def _beef0004(data: bytes, start: int) -> dict:
    """Created/accessed times and long name from a 0xBEEF0004 extension block."""
    sig = data.find(b"\x04\x00\xef\xbe", start)
    if sig < 4:
        return {}
    ext = sig - 4
    ext_size, ext_ver = struct.unpack_from("<HH", data, ext)
    if ext + 16 > len(data):
        return {}
    cdate, ctime, adate, atime = struct.unpack_from("<HHHH", data, ext + 8)
    out: dict = {"created": _dos_time(cdate, ctime), "accessed": _dos_time(adate, atime)}
    name_off = ext + (46 if ext_ver >= 9 else 42 if ext_ver >= 8 else 26
                      if ext_ver >= 7 else 22 if ext_ver >= 3 else 18)
    end = name_off
    while end + 1 < min(ext + ext_size, len(data)) and data[end:end + 2] != b"\0\0":
        end += 2
    long_name = data[name_off:end].decode("utf-16-le", errors="replace")
    if long_name and long_name.isprintable():
        out["name"] = long_name
    return out


def _guid(b: bytes) -> str:
    a, b2, c = struct.unpack_from("<IHH", b, 0)
    rest = b[8:16].hex().upper()
    return f"{{{a:08X}-{b2:04X}-{c:04X}-{rest[:4]}-{rest[4:]}}}"


def shellbags(bagmru) -> list[dict]:
    """Every folder in a BagMRU tree: path, key last written time and shell item times."""
    out: list[dict] = []

    def walk(key, parts: list[str], depth: int) -> None:
        if depth > 40:
            return
        values = {v.name(): v for v in key.values()}
        for sub in key.subkeys():
            value = values.get(sub.name())
            if value is None:
                continue
            try:
                item = shell_item(value.raw_data())
            except (struct.error, IndexError):
                item = {"name": "?"}
            path = parts + [item["name"]]
            out.append({"path": "\\".join(path).replace("My Computer\\", ""),
                        "key_written": _utc(sub.timestamp()), "modified": item.get("modified"),
                        "created": item.get("created"), "accessed": item.get("accessed")})
            walk(sub, path, depth + 1)

    walk(bagmru, [], 0)
    return out


# --------------------------------------------------------------------------- USB devices

def _current_control_set(system_root) -> str:
    select = _subkey(system_root, "Select")
    if select is not None:
        for v in select.values():
            if v.name() == "Current":
                return f"ControlSet{int(v.value()):03d}"
    return "ControlSet001"


def usb_devices(system_root) -> list[dict]:
    """USB storage devices from ``Enum\\USBSTOR``."""
    out = []
    usbstor = _subkey(system_root, _current_control_set(system_root) + "\\Enum\\USBSTOR")
    if usbstor is None:
        return out
    for dev in usbstor.subkeys():
        m = _USBSTOR.match(dev.name())
        for inst in dev.subkeys():
            values = {v.name(): v for v in inst.values()}
            friendly = values.get("FriendlyName")
            entry = {
                "device": dev.name(),
                "vendor": m["ven"] if m else None,
                "product": m["prod"] if m else None,
                "revision": m["rev"] if m else None,
                "serial": inst.name().rsplit("&", 1)[0] if "&" in inst.name()[2:] else inst.name(),
                "friendly_name": friendly.value() if friendly else None,
                "key_written": _utc(inst.timestamp()),
                "times": {},
            }
            props = _subkey(inst, USB_PROPS)
            for code, label in USB_TIMES:
                k = _subkey(props, code) if props is not None else None
                if k is None:
                    continue
                for v in k.values():
                    raw = v.raw_data()
                    if len(raw) >= 8:
                        ts = from_filetime(struct.unpack_from("<Q", raw, 0)[0])
                        if ts:
                            entry["times"][label] = ts
            out.append(entry)
    return out


# --------------------------------------------------------------------------- Run keys

def run_keys(root, paths) -> list[dict]:
    out = []
    for path in paths:
        key = _subkey(root, path)
        if key is None:
            continue
        for v in key.values():
            out.append({"key": path, "name": v.name() or "(Default)", "command": str(v.value()),
                        "key_written": _utc(key.timestamp())})
    return out


# --------------------------------------------------------------------------- installed programs

def _values(key) -> dict:
    out = {}
    for v in key.values():
        try:
            out[v.name()] = v.value()
        except Exception:  # noqa: BLE001 - one bad value must not hide the others
            continue
    return out


def installed_programs(root, paths) -> list[dict]:
    """Programs listed under the Uninstall keys (entries without a DisplayName are skipped)."""
    out = []
    for path in paths:
        key = _subkey(root, path)
        if key is None:
            continue
        for sub in key.subkeys():
            v = _values(sub)
            name = v.get("DisplayName")
            if not name or str(v.get("SystemComponent", "0")) == "1":
                continue
            install_date = str(v.get("InstallDate") or "").strip()
            date = None
            if re.fullmatch(r"\d{8}", install_date):
                try:
                    date = datetime.strptime(install_date, "%Y%m%d").replace(tzinfo=timezone.utc)
                except ValueError:
                    date = None
            out.append({"key": path, "subkey": sub.name(), "name": str(name),
                        "version": v.get("DisplayVersion"), "publisher": v.get("Publisher"),
                        "install_date": date, "install_location": v.get("InstallLocation"),
                        "uninstall": v.get("UninstallString"),
                        "key_written": _utc(sub.timestamp()),
                        "wow64": path.startswith("Wow6432Node")})
    return out


# --------------------------------------------------------------------------- RecentDocs

def _mru_order(key) -> list[str]:
    for v in key.values():
        if v.name() == "MRUListEx":
            raw = v.raw_data()
            order = []
            for i in range(0, len(raw) - 3, 4):
                (n,) = struct.unpack_from("<I", raw, i)
                if n == 0xFFFFFFFF:
                    break
                order.append(str(n))
            return order
    return []


def _recent_name(raw: bytes) -> str | None:
    end = 0
    while end + 1 < len(raw) and raw[end:end + 2] != b"\0\0":
        end += 2
    name = raw[:end].decode("utf-16-le", errors="replace")
    return name or None


def recent_docs(ntuser_root) -> list[dict]:
    """Recently opened items, newest first. Only the newest item of a key has a known time
    (the key's last written time); the others were opened before it."""
    root = _subkey(ntuser_root, RECENTDOCS)
    if root is None:
        return []
    newest_in_ext: dict[str, datetime] = {}
    for sub in root.subkeys():  # per-extension keys, e.g. ".docx", "Folder"
        order = _mru_order(sub)
        vals = {v.name(): v for v in sub.values()}
        if order and order[0] in vals:
            name = _recent_name(vals[order[0]].raw_data())
            if name:
                newest_in_ext[name] = _utc(sub.timestamp())
    vals = {v.name(): v for v in root.values()}
    out = []
    for pos, idx in enumerate(_mru_order(root)):
        if idx not in vals:
            continue
        name = _recent_name(vals[idx].raw_data())
        if not name:
            continue
        if pos == 0:
            ts, how = _utc(root.timestamp()), "Opened (RecentDocs newest)"
        elif name in newest_in_ext:
            ts, how = newest_in_ext[name], "Opened (newest of its type)"
        else:
            ts, how = _utc(root.timestamp()), "Opened before (RecentDocs list)"
        out.append({"name": name, "position": pos, "time": ts, "how": how})
    return out


# --------------------------------------------------------------------------- parse

def _hive_kind(path: str) -> str | None:
    p = path.lower()
    name = p.rsplit("/", 1)[-1]
    if name == "ntuser.dat":
        return "ntuser"
    if name == "usrclass.dat":
        return "usrclass"
    if p.endswith("/config/system"):
        return "system"
    if p.endswith("/config/software"):
        return "software"
    return None


def artifacts_from_hive(kind: str, root, evidence_id: str, source_path: str | None = None,
                        source_hash: str | None = None) -> list[Artifact]:
    """All artifacts from one opened hive (``root`` is its root key)."""
    user = user_from_path(source_path or "") if kind in ("ntuser", "usrclass") else None
    arts: list[Artifact] = []

    def add(ts, desc, ts_desc, extra):
        if ts is None:
            return
        arts.append(Artifact(timestamp=ts, source=SourcePlatform.WINDOWS,
                             artifact_type=ArtifactType.REGISTRY, description=desc,
                             evidence_id=evidence_id, source_path=source_path,
                             source_hash=source_hash, timestamp_desc=ts_desc, user=user,
                             extra=extra))

    if kind == "ntuser":
        for e in userassist(root):
            runs = f" ({e['run_count']} times)" if e["run_count"] else ""
            add(e["last_run"], f"Program run (UserAssist): {e['program']}{runs}", "Last Run",
                {"key": "UserAssist", "program": e["program"], "run_count": e["run_count"],
                 "focus_count": e.get("focus_count"), "focus_seconds": e.get("focus_seconds")})
        for e in run_keys(root, RUN_KEYS_USER):
            add(e["key_written"], f"Autostart (HKCU\\...\\{e['key'].rsplit(chr(92), 1)[-1]}):"
                f" {e['name']} = {e['command']}", "Key Last Written", {**e, "key_written": None})
    if kind == "ntuser":
        for e in recent_docs(root):
            add(e["time"], f"Recent document or folder (RecentDocs #{e['position'] + 1}): "
                f"{e['name']}", e["how"],
                {"key": "RecentDocs", "name": e["name"], "mru_position": e["position"]})
    if kind in ("ntuser", "software"):
        for e in installed_programs(root, UNINSTALL_USER if kind == "ntuser"
                                    else UNINSTALL_SOFTWARE):
            ver = f" {e['version']}" if e["version"] else ""
            pub = f" ({e['publisher']})" if e["publisher"] else ""
            extra = {k: (v.isoformat() if isinstance(v, datetime) else v)
                     for k, v in e.items() if k != "key_written"}
            extra["key"] = "Uninstall"
            ts, how = (e["install_date"], "Install Date (day only)") if e["install_date"] \
                else (e["key_written"], "Key Last Written")
            add(ts, f"Program installed: {e['name']}{ver}{pub}", how, extra)
    if kind in SHELLBAG_KEYS:
        bag = _subkey(root, SHELLBAG_KEYS[kind])
        for e in shellbags(bag) if bag is not None else []:
            extra = {"key": "ShellBags", "path": e["path"],
                     **{k: e[k].isoformat() for k in ("modified", "created", "accessed")
                        if e[k]}}
            add(e["key_written"], f"ShellBag entry: {e['path']}",
                "ShellBag Key Last Written", extra)
    if kind == "system":
        for e in usb_devices(root):
            name = e["friendly_name"] or f"{e['vendor']} {e['product']}"
            extra = {k: v for k, v in e.items() if k not in ("times", "key_written")}
            extra["times"] = {k: v.isoformat() for k, v in e["times"].items()}
            if e["times"]:
                for label, ts in e["times"].items():
                    add(ts, f"USB device {label.lower()}: {name} (serial {e['serial']})",
                        label, extra)
            else:
                add(e["key_written"], f"USB device seen: {name} (serial {e['serial']})",
                    "Key Last Written", extra)
    if kind == "software":
        for e in run_keys(root, RUN_KEYS_SOFTWARE):
            add(e["key_written"], f"Autostart (HKLM\\...\\{e['key'].rsplit(chr(92), 1)[-1]}):"
                f" {e['name']} = {e['command']}", "Key Last Written", {**e, "key_written": None})
    return arts


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    try:
        from Registry import Registry
    except ImportError as e:  # pragma: no cover - depends on install
        raise RuntimeError("python-registry is not installed: pip install python-registry") from e

    artifacts: list[Artifact] = []
    for entry in evidence.walk():
        if entry.is_dir or entry.deleted:
            continue
        kind = _hive_kind(entry.path)
        if kind is None:
            continue
        try:
            data = evidence.read_file(entry.path)
            if data[:4] != b"regf":
                log.warning("Registry parser: %s is not a registry hive (no regf header)",
                            entry.path)
                continue
            hive = Registry.Registry(io.BytesIO(data))
            artifacts.extend(artifacts_from_hive(kind, hive.root(), evidence_id, entry.path,
                                                 hash_bytes(data)))
        except Exception as exc:  # noqa: BLE001 - damaged hive: skip it, keep the others
            log.warning("Registry parser: could not read %s: %s", entry.path, exc)
            continue
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts

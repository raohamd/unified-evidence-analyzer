"""macOS property-list (plist) artifacts (owner: Hafsah).

Reads the plists that carry forensic timestamps. Each returns ``ArtifactType.PLIST``
records from ``SourcePlatform.MACOS``, with ``extra["plist_kind"]`` saying which one:

    user_account   /private/var/db/dslocal/nodes/Default/users/<name>.plist
                   account created, password last set, last failed login
    wifi           /Library/Preferences/com.apple.wifi.known-networks.plist      (macOS 12+)
                   /Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist
                   network added / last joined
    bluetooth      /Library/Preferences/com.apple.Bluetooth.plist
                   paired or seen devices
    persistence    LaunchAgents / LaunchDaemons *.plist (programs that start automatically,
                   a common malware trick). Timestamp = file modified time.

    recent_items   ~/Library/Preferences/com.apple.recentitems.plist (macOS 10.10 and older)
                   ~/Library/Application Support/com.apple.sharedfilelist/*.sfl, .sfl2, .sfl3
                   recently opened documents, applications and servers, newest first.
                   Timestamp = file modified time (when the newest item was added).
    login_items    ~/Library/Preferences/com.apple.loginitems.plist, and the
                   AutoLaunchedApplicationDictionary of com.apple.loginwindow.plist:
                   programs started when the user logs in. Timestamp = file modified time.

plistlib (standard library) reads both XML and binary plists. The .sfl2 and .sfl3 files are
NSKeyedArchiver plists; item names are taken from their "Name" values or, where an item has
only a bookmark, from the file name stored inside the bookmark.
"""

from __future__ import annotations

import logging
import plistlib
import struct
from datetime import datetime
from pathlib import Path, PurePosixPath

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    evidence_mtime,
    iter_evidence_files,
    plist_date,
    sha256_file,
    shorten,
    unix_s_to_utc,
    user_from_path,
)

log = logging.getLogger(__name__)

_WIFI_NEW = "com.apple.wifi.known-networks.plist"
_WIFI_OLD = "com.apple.airport.preferences.plist"
_BLUETOOTH = "com.apple.Bluetooth.plist"
_RECENT_OLD = "com.apple.recentitems.plist"
_LOGINITEMS = ("com.apple.loginitems.plist", "com.apple.loginwindow.plist")
_SFL = (".sfl", ".sfl2", ".sfl3")


def _kind(path: str) -> str | None:
    p = PurePosixPath(path)
    if p.suffix in _SFL and "com.apple.sharedfilelist" in path:
        return "recent_items"
    if p.suffix != ".plist":
        return None
    if p.name == _RECENT_OLD:
        return "recent_items"
    if p.name in _LOGINITEMS:
        return "login_items"
    if "/dslocal/nodes/Default/users/" in path:
        return "user_account"
    if p.name in (_WIFI_NEW, _WIFI_OLD):
        return "wifi"
    if p.name == _BLUETOOTH:
        return "bluetooth"
    if p.parent.name in ("LaunchAgents", "LaunchDaemons"):
        return "persistence"
    return None


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find the supported plists in the evidence and return their artifacts."""
    out: list[Artifact] = []
    for ev_path, local in iter_evidence_files(evidence, lambda p: _kind(p) is not None):
        kind = _kind(ev_path)
        try:
            with open(local, "rb") as fh:
                data = plistlib.load(fh)
            base = dict(
                source=SourcePlatform.MACOS,
                artifact_type=ArtifactType.PLIST,
                evidence_id=evidence_id,
                source_path=ev_path,
                source_hash=sha256_file(local),
                parser=__name__,
            )
            if kind == "user_account":
                out.extend(_user_account(data, base))
            elif kind == "wifi":
                out.extend(_wifi(data, base))
            elif kind == "bluetooth":
                out.extend(_bluetooth(data, base))
            elif kind in ("recent_items", "login_items"):
                mtime = evidence_mtime(evidence, ev_path, local)
                fn = _recent_items if kind == "recent_items" else _login_items
                out.extend(fn(data, base, mtime, ev_path))
            else:
                mtime = evidence_mtime(evidence, ev_path, local)
                out.extend(_persistence(data, base, mtime, ev_path))
        except Exception as exc:
            log.warning("macOS plist parser: could not read %s: %s", ev_path, exc)
    out.sort(key=lambda a: a.timestamp)
    return out


def _first(v):
    """dslocal user plists store every value inside a one-item list."""
    return v[0] if isinstance(v, list) and v else v


# --------------------------------------------------------------------------- user accounts


def _user_account(data: dict, base: dict) -> list[Artifact]:
    name = _first(data.get("name"))
    policy_raw = _first(data.get("accountPolicyData"))
    if not name or policy_raw is None:  # system/service accounts have no policy data
        return []
    policy = plistlib.loads(policy_raw) if isinstance(policy_raw, bytes) else policy_raw
    info = {
        "plist_kind": "user_account",
        "account": name,
        "real_name": _first(data.get("realname")),
        "uid": _first(data.get("uid")),
        "home": _first(data.get("home")),
        "shell": _first(data.get("shell")),
        "failed_login_count": policy.get("failedLoginCount"),
    }
    events = [
        ("creationTime", "Account Created", "macOS user account created"),
        ("passwordLastSetTime", "Password Last Set", "macOS password last set"),
        ("failedLoginTimestamp", "Last Failed Login", "macOS failed login"),
    ]
    out = []
    for key, desc, text in events:
        ts = unix_s_to_utc(policy.get(key))
        if ts is None:
            continue
        out.append(Artifact(timestamp=ts, description=f"{text}: {name}", timestamp_desc=desc,
                            user=name, extra=dict(info), **base))
    return out


# --------------------------------------------------------------------------- Wi-Fi


def _wifi(data: dict, base: dict) -> list[Artifact]:
    out = []
    networks = data.get("KnownNetworks")  # old airport format
    if isinstance(networks, dict):
        items = [(n.get("SSIDString") or key, n) for key, n in networks.items()]
        keys = [("AddedAt", "Added"), ("LastConnected", "Last Connected"),
                ("LastAutoJoinAt", "Last Auto-Joined")]
    else:  # new known-networks format: top-level keys "wifi.network.ssid.<name>"
        items = []
        for key, n in data.items():
            if isinstance(n, dict):
                ssid = n.get("SSID")
                ssid = ssid.decode("utf-8", "replace") if isinstance(ssid, bytes) else ssid
                items.append((ssid or key.rsplit(".", 1)[-1], n))
        keys = [("AddedAt", "Added"), ("JoinedByUserAt", "Joined by User"),
                ("JoinedBySystemAt", "Joined by System")]

    for ssid, n in items:
        security = n.get("SecurityType") or n.get("SupportedSecurityTypes")
        for key, desc in keys:
            ts = plist_date(n.get(key))
            if ts is None:
                continue
            out.append(Artifact(
                timestamp=ts,
                description=f"Wi-Fi network {desc.lower()}: {ssid}",
                timestamp_desc=desc,
                extra={"plist_kind": "wifi", "ssid": ssid, "security": security,
                       "hidden": n.get("Hidden"), "captive_portal": n.get("CaptiveNetwork")},
                **base,
            ))
    return out


# --------------------------------------------------------------------------- Bluetooth


def _bluetooth(data: dict, base: dict) -> list[Artifact]:
    out = []
    paired = set(data.get("PairedDevices", []) or [])
    for address, dev in (data.get("DeviceCache") or {}).items():
        if not isinstance(dev, dict):
            continue
        dates = [d for d in (plist_date(dev.get(k)) for k in
                             ("LastNameUpdate", "LastInquiryUpdate", "LastServicesUpdate"))
                 if d is not None]
        if not dates:
            continue
        name = dev.get("Name") or dev.get("displayName") or address
        is_paired = address in paired
        out.append(Artifact(
            timestamp=max(dates),
            description=f"Bluetooth device {'paired' if is_paired else 'seen'}: {name}",
            timestamp_desc="Last Seen",
            extra={"plist_kind": "bluetooth", "address": address, "name": name,
                   "paired": is_paired, "vendor_id": dev.get("VendorID"),
                   "product_id": dev.get("ProductID")},
            **base,
        ))
    return out


# --------------------------------------------------------------------------- persistence


def _persistence(data: dict, base: dict, mtime: datetime | None,
                 ev_path: str) -> list[Artifact]:
    if mtime is None or not isinstance(data, dict):
        return []
    label = data.get("Label") or PurePosixPath(ev_path).stem
    args = data.get("ProgramArguments") or []
    program = data.get("Program") or (args[0] if args else "")
    kind = "LaunchDaemon" if "/LaunchDaemons/" in ev_path else "LaunchAgent"
    scope = "user" if user_from_path(ev_path) else "system"
    return [Artifact(
        timestamp=mtime,
        description=f"{kind} ({scope}) {label}: {shorten(program, 80)}",
        timestamp_desc="File Modified",
        user=user_from_path(ev_path),
        extra={
            "plist_kind": "persistence",
            "launch_type": kind,
            "scope": scope,
            "label": label,
            "program": program,
            "arguments": [str(a) for a in args],
            "run_at_load": data.get("RunAtLoad"),
            "keep_alive": data.get("KeepAlive") if isinstance(data.get("KeepAlive"), bool)
            else bool(data.get("KeepAlive")),
            "disabled": data.get("Disabled"),
        },
        **base,
    )]


# --------------------------------------------------------------------------- recent and login items


def _bookmark_name(data: bytes) -> str | None:
    """Last path component stored in a macOS bookmark ("book" blob), best effort.

    Bookmark items are a 4-byte length, a 4-byte type and the data padded to 4 bytes;
    type 0x0101 is a UTF-8 string. The path components are the first run of strings.
    """
    if not isinstance(data, bytes) or len(data) < 64 or data[:4] not in (b"book", b"alis"):
        return None
    (hdr,) = struct.unpack_from("<I", data, 12)
    parts: list[str] = []
    off = hdr if 16 <= hdr < len(data) else 48
    while off + 8 <= len(data):
        length, typ = struct.unpack_from("<II", data, off)
        if typ != 0x0101 or length == 0 or off + 8 + length > len(data):
            if parts:
                break
            off += 4
            continue
        parts.append(data[off + 8:off + 8 + length].decode("utf-8", "replace"))
        off += 8 + length + (-length % 4)
    return "/" + "/".join(parts) if parts else None


def _keyed_archive_items(data: dict) -> list[str]:
    """Item names from an NSKeyedArchiver .sfl2/.sfl3 file, in stored order."""
    objs = data.get("$objects") or []

    def deref(v):
        uid = getattr(v, "data", None)
        return objs[uid] if isinstance(uid, int) and 0 <= uid < len(objs) else v

    names = []
    for o in objs:
        if not isinstance(o, dict):
            continue
        if "NS.keys" in o and "NS.objects" in o:  # NSDictionary: keys and values are references
            d = {str(deref(k)): deref(v)
                 for k, v in zip(o["NS.keys"], o["NS.objects"], strict=False)}
        else:  # archived object: its fields are references
            d = {k: deref(v) for k, v in o.items()}
        name = d.get("Name") or d.get("name")
        if not isinstance(name, str):
            bm = d.get("Bookmark")
            bm = bm.get("NS.data") if isinstance(bm, dict) else bm
            name = _bookmark_name(bm) if isinstance(bm, bytes) else None
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names


def _list_items(section) -> list[str]:
    items = (section or {}).get("CustomListItems") if isinstance(section, dict) else None
    out = []
    for it in items or []:
        if isinstance(it, dict):
            name = it.get("Name") or _bookmark_name(it.get("Bookmark") or it.get("Alias"))
            if name:
                out.append(str(name))
    return out


def _recent_items(data, base: dict, mtime: datetime | None, ev_path: str) -> list[Artifact]:
    if mtime is None:
        return []
    groups: list[tuple[str, list[str]]] = []
    if isinstance(data, dict) and "$objects" in data:
        stem = PurePosixPath(ev_path).stem.replace("com.apple.LSSharedFileList.", "")
        groups.append((stem, _keyed_archive_items(data)))
    elif isinstance(data, dict):
        for key, label in (("RecentDocuments", "RecentDocuments"),
                           ("RecentApplications", "RecentApplications"),
                           ("RecentServers", "RecentServers"), ("Hosts", "Hosts")):
            groups.append((label, _list_items(data.get(key))))
    user = user_from_path(ev_path)
    out = []
    for label, names in groups:
        for pos, name in enumerate(names):
            out.append(Artifact(
                timestamp=mtime,
                description=f"macOS recent item ({label} #{pos + 1}): {shorten(name, 100)}",
                timestamp_desc="File Modified (newest item)" if pos == 0
                else "File Modified (opened before)",
                user=user,
                extra={"plist_kind": "recent_items", "list": label, "name": name,
                       "mru_position": pos},
                **base,
            ))
    return out


def _login_items(data, base: dict, mtime: datetime | None, ev_path: str) -> list[Artifact]:
    if mtime is None or not isinstance(data, dict):
        return []
    names = _list_items(data.get("SessionItems"))
    for it in data.get("AutoLaunchedApplicationDictionary") or []:
        if isinstance(it, dict) and it.get("Path"):
            names.append(str(it["Path"]))
    user = user_from_path(ev_path)
    return [Artifact(
        timestamp=mtime,
        description=f"macOS login item (starts at login): {shorten(name, 100)}",
        timestamp_desc="File Modified",
        user=user,
        extra={"plist_kind": "login_items", "name": name, "scope": "user" if user else "system"},
        **base,
    ) for name in names]


def parse_plist_file(path: str | Path, evidence_id: str) -> list[Artifact]:
    """Convenience for one plist file on disk (kind decided from its path)."""
    return parse(Path(path), evidence_id)

"""Linux user accounts: /etc/passwd, /etc/shadow and /etc/group.

For every login account (a login shell, and UID 0, UID 1000 and above, or a home folder under
/home) it records:

  * "Password Last Changed" from the third field of /etc/shadow (days since 1 Jan 1970).
    For an account that was never changed after it was made, this is when it was created.
  * "Account Listed" at the modified time of /etc/passwd, so every account appears on the
    timeline even when /etc/shadow is missing. The time only says the account existed by then.

Groups (and whether the account can use sudo: groups sudo, wheel or admin) go in ``extra``.
Password hashes are never copied: only whether a password is set, empty or locked.
System accounts (a nologin shell, or UID 1 to 999 without a home under /home) are left out to
keep the timeline readable.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes

NAME = "Linux user accounts"
log = logging.getLogger(__name__)

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
ADMIN_GROUPS = {"sudo", "wheel", "admin"}
NOLOGIN = ("nologin", "/bin/false", "/usr/bin/false", "/sbin/halt", "/bin/sync",
           "/sbin/shutdown")


def parse_passwd(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) < 7 or not f[2].isdigit():
            continue
        out.append({"account": f[0], "uid": int(f[2]), "gid": int(f[3]) if f[3].isdigit()
                    else None, "comment": f[4], "home": f[5], "shell": f[6]})
    return out


def parse_shadow(text: str) -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        f = line.split(":")
        if len(f) < 3:
            continue
        pw = f[1]
        state = ("locked" if pw.startswith(("!", "*")) else "empty" if pw == ""
                 else "set")
        changed = None
        if f[2].isdigit() and int(f[2]) > 0:
            changed = EPOCH + timedelta(days=int(f[2]))
        out[f[0]] = {"password": state, "changed": changed}
    return out


def parse_group(text: str) -> dict[str, list[str]]:
    """account -> supplementary groups."""
    member: dict[str, list[str]] = {}
    for line in text.splitlines():
        f = line.split(":")
        if len(f) < 4:
            continue
        for user in filter(None, f[3].split(",")):
            member.setdefault(user.strip(), []).append(f[0])
    return member


def is_login_account(acc: dict) -> bool:
    if any(acc["shell"].endswith(s) for s in NOLOGIN):
        return False
    if acc["uid"] == 0 or acc["home"].startswith("/home/"):
        return True  # e.g. the Ubuntu live-session user "ubuntu" has UID 999
    return acc["uid"] >= 1000 and acc["uid"] != 65534


def _read(evidence: Evidence, entries: dict, root: str, name: str):
    e = entries.get(f"{root}/etc/{name}")
    if e is None:
        return None, None
    try:
        return evidence.read_file(e.path), e
    except Exception as exc:  # noqa: BLE001
        log.warning("Linux accounts parser: could not read %s: %s", e.path, exc)
        return None, None


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    entries = {e.path.lower(): e for e in evidence.walk() if not e.is_dir and not e.deleted}
    roots = [p[: -len("/etc/passwd")] for p in entries if p.endswith("/etc/passwd")]
    artifacts: list[Artifact] = []
    for root in roots:
        pdata, pentry = _read(evidence, entries, root, "passwd")
        if not pdata:
            continue
        accounts = parse_passwd(pdata.decode("utf-8", errors="replace"))
        if not accounts:
            continue
        sdata, sentry = _read(evidence, entries, root, "shadow")
        shadow = parse_shadow(sdata.decode("utf-8", errors="replace")) if sdata else {}
        gdata, _ = _read(evidence, entries, root, "group")
        groups = parse_group(gdata.decode("utf-8", errors="replace")) if gdata else {}
        gid_names = {}
        if gdata:
            for line in gdata.decode("utf-8", errors="replace").splitlines():
                f = line.split(":")
                if len(f) >= 3 and f[2].isdigit():
                    gid_names[int(f[2])] = f[0]
        for acc in accounts:
            if not is_login_account(acc):
                continue
            name = acc["account"]
            grp = sorted(set(groups.get(name, [])) | ({gid_names[acc["gid"]]}
                                                      if acc["gid"] in gid_names else set()))
            sh = shadow.get(name, {})
            admin = acc["uid"] == 0 or bool(ADMIN_GROUPS & set(grp))
            extra = {**acc, "groups": grp, "admin": admin,
                     "password": sh.get("password"),
                     "password_changed": sh["changed"].date().isoformat()
                     if sh.get("changed") else None}
            label = f"{name} (UID {acc['uid']}, {acc['shell']}{', admin' if admin else ''})"
            if sh.get("changed"):
                artifacts.append(Artifact(
                    timestamp=sh["changed"], source=SourcePlatform.LINUX,
                    artifact_type=ArtifactType.USER_ACCOUNT,
                    description=f"Linux account password last changed: {label}",
                    evidence_id=evidence_id, source_path=sentry.path,
                    source_hash=hash_bytes(sdata), timestamp_desc="Password Last Changed",
                    user=name, extra={**extra, "date_only": True}))
            if pentry.mtime is not None:
                artifacts.append(Artifact(
                    timestamp=pentry.mtime, source=SourcePlatform.LINUX,
                    artifact_type=ArtifactType.USER_ACCOUNT,
                    description=f"Linux account listed in /etc/passwd: {label}",
                    evidence_id=evidence_id, source_path=pentry.path,
                    source_hash=hash_bytes(pdata), timestamp_desc="passwd File Modified",
                    user=name, extra=extra))
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts

"""Android contacts (owner: Hafsah).

Source file: ``contacts2.db``, usually at
    /data/data/com.android.providers.contacts/databases/contacts2.db

Tables used: ``raw_contacts`` (one row per contact per account), ``data`` + ``mimetypes``
(phone numbers, emails, organisation), ``contacts`` (last-updated time).

A contact goes on the timeline at its most meaningful time, in this order:
``last_time_contacted`` ("Last Contacted"), then ``contact_last_updated_timestamp``
("Last Updated"). Contacts with neither timestamp cannot be placed on a timeline; they are
counted in the log so the investigator knows they exist.
"""

from __future__ import annotations

import logging
from pathlib import Path

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    has_tables,
    is_sqlite,
    open_sqlite_copy,
    parse_named_sqlite,
    sha256_file,
    table_columns,
    unix_ms_to_utc,
)

log = logging.getLogger(__name__)

FILENAMES = ["contacts2.db"]

_MIME_PHONE = "vnd.android.cursor.item/phone_v2"
_MIME_EMAIL = "vnd.android.cursor.item/email_v2"
_MIME_ORG = "vnd.android.cursor.item/organization"
_MIME_NOTE = "vnd.android.cursor.item/note"


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every ``contacts2.db`` in the evidence and return its contacts."""
    return parse_named_sqlite(evidence, evidence_id, FILENAMES, parse_contacts_db, log)


def _col(cols: set[str], table: str, name: str) -> str:
    return f"{table}.{name}" if name in cols else "NULL"


def parse_contacts_db(path: str | Path, evidence_id: str,
                      source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    with open_sqlite_copy(path) as conn:
        if not has_tables(conn, ["raw_contacts"]):
            return []
        rc = table_columns(conn, "raw_contacts")
        cc = table_columns(conn, "contacts") if has_tables(conn, ["contacts"]) else set()
        join = ("LEFT JOIN contacts ON raw_contacts.contact_id = contacts._id"
                if cc and "contact_id" in rc else "")
        cc = cc if join else set()
        rows = conn.execute(
            f"""
            SELECT raw_contacts._id AS raw_id,
                   {_col(rc, 'raw_contacts', 'display_name')} AS display_name,
                   {_col(rc, 'raw_contacts', 'account_name')} AS account_name,
                   {_col(rc, 'raw_contacts', 'account_type')} AS account_type,
                   {_col(rc, 'raw_contacts', 'deleted')} AS deleted,
                   {_col(rc, 'raw_contacts', 'starred')} AS starred,
                   COALESCE({_col(rc, 'raw_contacts', 'times_contacted')},
                            {_col(cc, 'contacts', 'times_contacted')}) AS times_contacted,
                   COALESCE({_col(rc, 'raw_contacts', 'last_time_contacted')},
                            {_col(cc, 'contacts', 'last_time_contacted')}) AS last_contacted,
                   {_col(cc, 'contacts', 'contact_last_updated_timestamp')} AS last_updated
            FROM raw_contacts {join}
            """
        ).fetchall()

        details: dict[int, dict[str, list[str]]] = {}
        if has_tables(conn, ["data", "mimetypes"]):
            for d in conn.execute(
                "SELECT data.raw_contact_id AS rid, mimetypes.mimetype AS mt, data.data1 AS v "
                "FROM data JOIN mimetypes ON data.mimetype_id = mimetypes._id "
                "WHERE mimetypes.mimetype IN (?,?,?,?)",
                (_MIME_PHONE, _MIME_EMAIL, _MIME_ORG, _MIME_NOTE),
            ):
                key = {_MIME_PHONE: "phones", _MIME_EMAIL: "emails",
                       _MIME_ORG: "organisation", _MIME_NOTE: "notes"}[d["mt"]]
                if d["v"]:
                    details.setdefault(d["rid"], {}).setdefault(key, []).append(d["v"])

    base = dict(
        source=SourcePlatform.ANDROID,
        artifact_type=ArtifactType.CONTACT,
        evidence_id=evidence_id,
        source_path=source_path or str(path),
        source_hash=sha256_file(path),
        parser=__name__,
    )
    out, undated = [], 0
    for r in rows:
        ts, desc = unix_ms_to_utc(r["last_contacted"]), "Last Contacted"
        if ts is None:
            ts, desc = unix_ms_to_utc(r["last_updated"]), "Last Updated"
        if ts is None:
            undated += 1
            continue
        info = details.get(r["raw_id"], {})
        name = r["display_name"] or (info.get("phones") or ["(no name)"])[0]
        phones = info.get("phones", [])
        deleted = bool(r["deleted"])
        out.append(Artifact(
            timestamp=ts,
            description=f"Contact{' (deleted)' if deleted else ''}: {name}"
                        + (f" {phones[0]}" if phones and phones[0] != name else ""),
            timestamp_desc=desc,
            user=r["account_name"],
            extra={
                "raw_contact_id": r["raw_id"],
                "name": r["display_name"],
                "phones": phones,
                "emails": info.get("emails", []),
                "organisation": info.get("organisation", []),
                "notes": info.get("notes", []),
                "account_name": r["account_name"],
                "account_type": r["account_type"],
                "deleted": deleted,
                "starred": bool(r["starred"]),
                "times_contacted": r["times_contacted"],
            },
            **base,
        ))
    if undated:
        log.info("%s: %d contact(s) in %s have no timestamp and were not added to the "
                 "timeline", __name__, undated, base["source_path"])
    out.sort(key=lambda a: a.timestamp)
    return out

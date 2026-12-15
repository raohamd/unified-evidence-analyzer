"""Tests for the Android parsers (SMS/MMS, calls, contacts, WhatsApp).

Databases are built here with the real Android table layouts and fake data.
"""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos import (
    android_calls,
    android_contacts,
    android_sms,
    android_whatsapp,
)
from uea.parsers.browser_android_macos._common import sha256_file

UTC = timezone.utc
T1 = datetime(2024, 4, 10, 9, 30, 0, tzinfo=UTC)
T2 = datetime(2024, 4, 10, 9, 45, 0, tzinfo=UTC)
T3 = datetime(2024, 4, 11, 18, 0, 0, tzinfo=UTC)


def ms(dt):
    return int(dt.timestamp() * 1000)


def db(path: Path, script: str, rows: list[tuple[str, tuple]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(script)
    for sql, params in rows:
        con.execute(sql, params)
    con.commit()
    con.close()
    return path


def check_common(arts, path):
    assert arts, "expected artifacts"
    assert all(a.source is SourcePlatform.ANDROID for a in arts)
    assert all(a.timestamp.utcoffset() == timedelta(0) for a in arts)
    assert [a.timestamp for a in arts] == sorted(a.timestamp for a in arts)
    assert all(a.source_hash == sha256_file(path) for a in arts)
    for a in arts:
        json.dumps(a.extra)


# --------------------------------------------------------------------------- SMS / MMS


def make_mmssms(path):
    return db(path, """
        CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT,
            person INTEGER, date INTEGER, date_sent INTEGER, protocol INTEGER, read INTEGER,
            status INTEGER, type INTEGER, subject TEXT, body TEXT, service_center TEXT,
            locked INTEGER, seen INTEGER);
        CREATE TABLE pdu (_id INTEGER PRIMARY KEY, thread_id INTEGER, date INTEGER,
            date_sent INTEGER, msg_box INTEGER, read INTEGER, sub TEXT, m_type INTEGER);
        CREATE TABLE addr (_id INTEGER PRIMARY KEY, msg_id INTEGER, address TEXT,
            type INTEGER, charset INTEGER);
        CREATE TABLE part (_id INTEGER PRIMARY KEY, mid INTEGER, seq INTEGER, ct TEXT,
            name TEXT, cl TEXT, _data TEXT, text TEXT);
    """, [
        ("INSERT INTO sms VALUES (1,1,'+923001234567',NULL,?,?,0,1,-1,1,NULL,"
         "'Meet at 5?','+923000000000',0,1)", (ms(T2), ms(T2) - 4000)),
        ("INSERT INTO sms VALUES (2,1,'+923001234567',NULL,?,0,0,1,-1,2,NULL,'OK done',"
         "NULL,0,1)", (ms(T3),)),
        ("INSERT INTO pdu VALUES (5,2,?,0,1,0,NULL,132)", (int(T1.timestamp()),)),
        ("INSERT INTO addr VALUES (1,5,'+923119998888',137,106)", ()),
        ("INSERT INTO addr VALUES (2,5,'insert-address-token',151,106)", ()),
        ("INSERT INTO part VALUES (1,5,-1,'application/smil',NULL,'smil.xml',NULL,'<smil/>')",
         ()),
        ("INSERT INTO part VALUES (2,5,0,'image/jpeg',NULL,'IMG_01.jpg',"
         "'/data/user_de/0/com.android.providers.telephony/app_parts/PART_1',NULL)", ()),
        ("INSERT INTO part VALUES (3,5,0,'text/plain',NULL,'text_0.txt',NULL,'look at this')",
         ()),
    ])


def test_sms_and_mms(tmp_path):
    root = tmp_path / "phone"
    path = make_mmssms(root / "data/data/com.android.providers.telephony/databases/mmssms.db")
    before = sha256_file(path)
    arts = android_sms.parse(root, "EV100")
    check_common(arts, path)
    assert sha256_file(path) == before
    assert all(a.artifact_type is ArtifactType.SMS for a in arts)

    mms, received, sent = arts
    assert mms.timestamp == T1 and mms.extra["message_kind"] == "mms"
    assert mms.extra["from"] == ["+923119998888"] and mms.extra["to"] == []
    assert mms.extra["body"] == "look at this"
    assert mms.extra["attachments"][0]["content_type"] == "image/jpeg"
    assert "MMS received from +923119998888" in mms.description

    assert received.timestamp == T2 and received.extra["direction"] == "received"
    assert received.description == "SMS received from +923001234567: Meet at 5?"
    assert received.extra["date_sent"] == (T2 - timedelta(seconds=4)).isoformat()
    assert sent.extra["direction"] == "sent" and sent.timestamp_desc == "Sent"


# --------------------------------------------------------------------------- calls


def make_calllog(path):
    return db(path, """
        CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, presentation INTEGER,
            date INTEGER, duration INTEGER, type INTEGER, features INTEGER, name TEXT,
            countryiso TEXT, geocoded_location TEXT, is_read INTEGER,
            subscription_id TEXT);
    """, [
        ("INSERT INTO calls VALUES (1,'+923001234567',1,?,125,2,0,'Ayesha','PK','Pakistan',"
         "1,'1')", (ms(T1),)),
        ("INSERT INTO calls VALUES (2,'',2,?,0,3,0,NULL,'PK',NULL,0,'1')", (ms(T2),)),
        ("INSERT INTO calls VALUES (3,'+15550100',1,?,30,1,1,NULL,'US',NULL,1,'2')",
         (ms(T3),)),
    ])


def test_call_log(tmp_path):
    path = make_calllog(tmp_path / "calllog.db")
    arts = android_calls.parse(path, "EV101")
    check_common(arts, path)
    assert all(a.artifact_type is ArtifactType.CALL_LOG for a in arts)

    out, missed, video = arts
    assert out.description == "Call outgoing: Ayesha (+923001234567), 0:02:05"
    assert out.extra["end_time"] == (T1 + timedelta(seconds=125)).isoformat()
    assert missed.extra["call_type"] == "missed"
    assert "restricted" in missed.description  # hidden caller ID
    assert video.extra["video_call"] is True and video.extra["call_type"] == "incoming"


def test_calls_ignored_in_db_without_calls_table(tmp_path):
    path = db(tmp_path / "contacts2.db", "CREATE TABLE raw_contacts (_id INTEGER);", [])
    assert android_calls.parse(path, "EV102") == []


# --------------------------------------------------------------------------- contacts


def make_contacts2(path):
    return db(path, """
        CREATE TABLE contacts (_id INTEGER PRIMARY KEY, name_raw_contact_id INTEGER,
            times_contacted INTEGER, last_time_contacted INTEGER,
            contact_last_updated_timestamp INTEGER);
        CREATE TABLE raw_contacts (_id INTEGER PRIMARY KEY, account_name TEXT,
            account_type TEXT, contact_id INTEGER, deleted INTEGER, starred INTEGER,
            display_name TEXT);
        CREATE TABLE mimetypes (_id INTEGER PRIMARY KEY, mimetype TEXT);
        CREATE TABLE data (_id INTEGER PRIMARY KEY, mimetype_id INTEGER,
            raw_contact_id INTEGER, data1 TEXT);
    """, [
        ("INSERT INTO contacts VALUES (1,1,4,?,?)", (ms(T3), ms(T1))),
        ("INSERT INTO contacts VALUES (2,2,0,0,?)", (ms(T2),)),
        ("INSERT INTO contacts VALUES (3,3,0,0,0)", ()),  # no timestamps at all
        ("INSERT INTO raw_contacts VALUES (1,'user@gmail.com','com.google',1,0,1,'Ayesha')",
         ()),
        ("INSERT INTO raw_contacts VALUES (2,NULL,NULL,2,1,0,'Old Number')", ()),
        ("INSERT INTO raw_contacts VALUES (3,NULL,NULL,3,0,0,'Undated')", ()),
        ("INSERT INTO mimetypes VALUES (5,'vnd.android.cursor.item/phone_v2')", ()),
        ("INSERT INTO mimetypes VALUES (1,'vnd.android.cursor.item/email_v2')", ()),
        ("INSERT INTO data VALUES (1,5,1,'+923001234567')", ()),
        ("INSERT INTO data VALUES (2,1,1,'ayesha@example.com')", ()),
        ("INSERT INTO data VALUES (3,5,2,'+923335550000')", ()),
    ])


def test_contacts(tmp_path):
    path = make_contacts2(tmp_path / "contacts2.db")
    arts = android_contacts.parse(path, "EV103")
    check_common(arts, path)
    assert len(arts) == 2  # undated contact skipped
    deleted, ayesha = arts

    assert deleted.timestamp == T2 and deleted.timestamp_desc == "Last Updated"
    assert deleted.extra["deleted"] is True
    assert deleted.description == "Contact (deleted): Old Number +923335550000"

    assert ayesha.timestamp == T3 and ayesha.timestamp_desc == "Last Contacted"
    assert ayesha.extra["phones"] == ["+923001234567"]
    assert ayesha.extra["emails"] == ["ayesha@example.com"]
    assert ayesha.extra["times_contacted"] == 4 and ayesha.extra["starred"] is True
    assert ayesha.user == "user@gmail.com"
    assert ayesha.artifact_type is ArtifactType.CONTACT


# --------------------------------------------------------------------------- WhatsApp


def test_whatsapp_new_schema(tmp_path):
    path = db(tmp_path / "msgstore.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER,
            key_id TEXT, sender_jid_row_id INTEGER, timestamp INTEGER, message_type INTEGER,
            text_data TEXT, starred INTEGER);
        CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, media_name TEXT);
    """, [
        ("INSERT INTO jid VALUES (1,'923001234567','s.whatsapp.net',"
         "'923001234567@s.whatsapp.net')", ()),
        ("INSERT INTO jid VALUES (2,'1203630','g.us','1203630@g.us')", ()),
        ("INSERT INTO chat VALUES (1,1,NULL)", ()),
        ("INSERT INTO chat VALUES (2,2,'FYP Group')", ()),
        ("INSERT INTO message VALUES (1,1,1,'A1',0,?,0,'Salam! kahan ho?',0)", (ms(T1),)),
        ("INSERT INTO message VALUES (2,2,0,'A2',1,?,1,NULL,1)", (ms(T2),)),
        ("INSERT INTO message VALUES (3,1,0,'A3',0,0,7,NULL,0)", ()),  # system row, no time
        ("INSERT INTO message_media VALUES (2,'IMG-2024.jpg')", ()),
    ])
    arts = android_whatsapp.parse(path, "EV104")
    check_common(arts, path)
    sent, group_img = arts
    assert sent.description == "WhatsApp sent to 923001234567: Salam! kahan ho?"
    assert sent.extra["message_kind"] == "whatsapp"
    assert group_img.description == "WhatsApp received from 923001234567 in FYP Group: [image]"
    assert group_img.extra["group_chat"] is True
    assert group_img.extra["media_name"] == "IMG-2024.jpg"
    assert group_img.extra["starred"] is True


def test_whatsapp_legacy_schema(tmp_path):
    path = db(tmp_path / "msgstore.db", """
        CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT,
            key_from_me INTEGER, key_id TEXT, data TEXT, timestamp INTEGER,
            media_wa_type TEXT, media_name TEXT, remote_resource TEXT, starred INTEGER);
    """, [
        ("INSERT INTO messages VALUES (1,'-1',0,'x',NULL,?,'0',NULL,NULL,0)", (ms(T1),)),
        ("INSERT INTO messages VALUES (2,'923001234567@s.whatsapp.net',0,'y','hello',?,"
         "'0',NULL,NULL,0)", (ms(T2),)),
    ])
    arts = android_whatsapp.parse(path, "EV105")
    assert len(arts) == 1
    assert arts[0].description == "WhatsApp received from 923001234567: hello"
    assert arts[0].timestamp == T2
    assert arts[0].extra["media_type"] == "text"

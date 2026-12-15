# Writing a parser (Ahmed, Hafsah)

A parser is one Python file with one function. It reads files from the evidence and returns a
list of `Artifact` records. The core engine opens the evidence, runs your parser, stores the
results and logs the run, so your parser does none of that itself.

## Quick start

1. Set the project up (see the [README](../README.md)) and create your branch:
   ```powershell
   git checkout main
   git pull
   git checkout -b ahmed/prefetch-parser
   ```
2. Copy the template that fits and give the copy a new name:
   - files and logs: `uea/parsers/windows_linux/example_parser.py`
   - SQLite databases: `uea/parsers/browser_android_macos/example_sqlite_parser.py`
3. Check that the tool finds it, then run only your parser:
   ```powershell
   python -m uea parsers
   python tools/make_sample_evidence.py
   python -m uea new-case cases/DEV --name Dev --examiner Ahmed
   python -m uea add-evidence cases/DEV evidence/windows_c_drive
   python -m uea parse cases/DEV --all --only prefetch
   python -m uea timeline cases/DEV --type prefetch
   ```

You can run `parse` as often as you like. Each run replaces your parser's earlier results.

## The rules

- Define `parse(evidence, evidence_id)` and return a list of `Artifact` objects.
- Pass the `evidence_id` you were given to every `Artifact`.
- Every timestamp needs a time zone and should be UTC. Use the converters below.
- Read evidence only through the `evidence` object, so the parser works on disk images, folders,
  zip/tar files and Android backups alike.
- If nothing is found, return an empty list.
- If one record is damaged, skip it and carry on. An exception that leaves `parse` marks the whole
  parser as failed, and nothing from that run is stored. Other parsers still run.

Two optional settings at the top of the file:

```python
NAME = "Prefetch"                  # shown in the CLI and GUI
SUPPORTED_KINDS = ("raw", "e01")   # leave out to accept every kind of evidence
```

## Reading evidence

Paths inside evidence start with `/` and use `/`, also for Windows images. If an image has several
file systems, they appear as `/p1`, `/p2` and so on, so start search patterns with `*/`.

| Call | Result |
|---|---|
| `evidence.find("*/Prefetch/*.pf")` | Matching files. Not case-sensitive, and `*` also matches `/`. |
| `evidence.walk()` | Every file and folder |
| `evidence.exists(path)` | `True` or `False` |
| `evidence.stat(path)` | The entry for one path, e.g. `evidence.stat(path).mtime` for its last-modified time |
| `evidence.read_file(path)` | The contents as `bytes` |
| `evidence.open_file(path)` | A file object, e.g. for `Registry.Registry(...)` |
| `evidence.temp_copy(path)` | A temporary real file, for libraries that need a path |
| `evidence.open_sqlite(path)` | A SQLite connection to a temporary copy |
| `evidence.read_entry(entry)` | Contents of an entry from `find` or `walk`. Use it for deleted files. |

`find` and `walk` return entries with `path`, `name`, `size`, `is_dir`, `deleted`, `mtime`,
`atime`, `ctime`, `crtime` and `extra`. `str(entry)` is its path. `walk` also returns folders and
deleted files, so check `is_dir` and `deleted` before you open an entry by path.

Any of the four times can be `None`. When `entry.extra.get("local_time")` is true (FAT and ZIP), the
time was stored without a time zone, so it is the device's local time and not real UTC.

```python
# Windows event log: python-evtx needs a real file
with evidence.temp_copy(entry.path) as real_path:
    with Evtx(str(real_path)) as log:
        for record in log.records():
            ...

# SQLite: columns can be read by name
with evidence.open_sqlite(entry.path) as db:
    for row in db.execute("SELECT address, date, body FROM sms"):
        ...
```

## Timestamps

`uea.core.timeutil` turns stored values into UTC datetimes. Each function returns `None` for an
empty or impossible value.

| Function | Stored value | Used by |
|---|---|---|
| `from_unix` | seconds since 1970 | Linux |
| `from_unix_ms` | milliseconds since 1970 | Android SMS and call log |
| `from_prtime` | microseconds since 1970 | Firefox |
| `from_webkit` | microseconds since 1601 | Chrome, Edge |
| `from_filetime` | 100 ns ticks since 1601 | Registry, LNK, prefetch |
| `from_cocoa` | seconds since 2001 | macOS, Safari |

## The Artifact record

The fields are listed in the [README](../README.md#shared-artifact-record-format). Put anything
specific to your parser in `extra`. If you need a new `ArtifactType`, ask Hamd to add it, because
that file is shared by everyone.

## Testing

Add at least one test per parser. The `samples` fixture builds small synthetic evidence:

```python
from uea.core.evidence import open_evidence
from uea.parsers.windows_linux.prefetch import parse


def test_prefetch(samples):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        artifacts = parse(ev, "EV001")
    assert len(artifacts) == 2
```

| Sample | Contains |
|---|---|
| `windows_c_drive` | Windows folder with Chrome history, prefetch files and documents |
| `macos_collection.zip` | macOS preference plists and a text file |
| `android_backup.ab` | Android backup with an SMS database |
| `usb_stick.dd`, `usb_stick.E01` | FAT16 USB stick with one deleted file |
| `linux_disk.img` | ext4 disk with logs and shell history. Only built on Linux or WSL. |

The sample prefetch files are placeholders, so a real prefetch parser needs its own small test
file in `tests/data/`.

Before you push, run:

```powershell
ruff check .
pytest
```

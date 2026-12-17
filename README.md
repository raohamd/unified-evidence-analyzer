# Unified Evidence Analyzer

A Python digital forensics tool that loads disk images and device backups from **Windows, Linux,
macOS and Android**, extracts artifacts from each, and merges them into **one unified timeline**
with an **HTML/PDF report**.

Final-year project. Team of 4.

## Team and ownership

| Member | Area | Folder |
|---|---|---|
| **Hamd** (lead) | Core engine: evidence loading (pytsk3 / libewf), hashing, chain of custody, SQLite case DB, shared artifact format, repo + integration | `uea/core/` |
| **Ahmed** | Windows + Linux artifacts: registry, event logs, prefetch, LNK, syslog/auth.log, shell history | `uea/parsers/windows_linux/` |
| **Hafsah** | Browser (Chrome/Firefox/Edge), Android (SMS, calls, contacts), macOS (plists, unified logs) | `uea/parsers/browser_android_macos/` |
| **Ali** | GUI, timeline view, reporting (HTML/PDF) | `uea/gui/`, `uea/reporting/` |

## Project layout

```
uea/
  core/
    artifact.py      # shared Artifact record format (everyone uses this)
    evidence.py      # open raw/E01 images, folders, Android backups
    hashing.py       # MD5/SHA-1/SHA-256 of evidence and files
    timeutil.py      # Chrome, Firefox, Windows, Android, macOS times -> UTC
    runner.py        # finds and runs parsers
    case.py          # Case: the entry point for the CLI and GUI
    case_db.py       # SQLite case DB: evidence, chain of custody, artifacts
    filehash.py      # hash every file inside the evidence, look up hash lists
    keyword_search.py  # search file contents (text, UTF-16, inside .docx/.xlsx/.pptx)
    triage.py        # one-click triage: add, verify, parse, hash, search, report
  parsers/
    windows_linux/          # Ahmed
    browser_android_macos/  # Hafsah
  gui/                      # Ali
  reporting/                # Ali (templates/ for HTML reports)
tests/
evidence/   # local test images (git-ignored)
cases/      # local case databases (git-ignored)
docs/
```

## How the pieces fit

```
evidence image / backup
      │  uea.core.evidence  (open + hash + log custody)
      ▼
parsers (windows_linux, browser_android_macos)  ──►  list[Artifact]
      │
      ▼
uea.core.case_db (SQLite)  ──►  GUI timeline (Ali)  ──►  HTML/PDF report (Ali)
```

## Shared artifact record format

Every parser returns `list[Artifact]` (defined in `uea/core/artifact.py`). This is the contract
between all four modules. Changes to it need Hamd's review.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `timestamp` | `datetime` (tz-aware) | yes | When the event happened. Converted to UTC automatically. Naive datetimes are rejected. |
| `source` | `SourcePlatform` | yes | `windows`, `linux`, `macos`, `android`, `browser`, `unknown` |
| `artifact_type` | `ArtifactType` | yes | e.g. `registry`, `event_log`, `prefetch`, `browser_history`, `sms`, `plist`, ... |
| `description` | `str` | yes | One-line human-readable summary shown on the timeline |
| `evidence_id` | `str` | yes | ID of the evidence item in the case DB |
| `source_path` | `str` | no | Path of the file inside the evidence it came from |
| `source_hash` | `str` | no | SHA-256 of that source file |
| `parser` | `str` | no | Parser module that produced it (use `__name__`) |
| `timestamp_desc` | `str` | no | Meaning of the timestamp: `Created`, `Last Run`, `Last Visited`, ... |
| `user` | `str` | no | User account associated with the event |
| `extra` | `dict` | no | Parser-specific fields (must be JSON-serialisable) |
| `artifact_id` | `str` | auto | UUID, generated automatically |

Example:

```python
from datetime import datetime, timezone
from uea.core.artifact import Artifact, ArtifactType, SourcePlatform

Artifact(
    timestamp=datetime(2024, 3, 2, 14, 5, tzinfo=timezone.utc),
    source=SourcePlatform.WINDOWS,
    artifact_type=ArtifactType.PREFETCH,
    description="CMD.EXE executed (run count 7)",
    evidence_id="EV001",
    source_path="/Windows/Prefetch/CMD.EXE-0BD30981.pf",
    parser=__name__,
    timestamp_desc="Last Run",
    extra={"run_count": 7},
)
```

Template parsers are in `uea/parsers/windows_linux/example_parser.py` (files) and
`uea/parsers/browser_android_macos/example_sqlite_parser.py` (SQLite).

## Quick install on Windows (no Python needed)

Every push to `main` builds a ready-to-run Windows program
([build-exe workflow](.github/workflows/build-exe.yml)).

1. Open the repository's **Actions** tab, pick the latest green **build-exe** run, and download
   `UnifiedEvidenceAnalyzer-<version>-windows` under *Artifacts* (a zip holding both files below).
   Tagged versions (`v0.2.0`, ...) are also on the **Releases** page.
2. Either run **`UnifiedEvidenceAnalyzer-<version>-setup.exe`** (installs for your user, no admin
   password, adds Start-menu shortcuts), or unzip **`UnifiedEvidenceAnalyzer-<version>-windows.zip`**
   anywhere and open `UnifiedEvidenceAnalyzer.exe` (portable, nothing installed).
3. The folder has two programs that share the same libraries:
   - `UnifiedEvidenceAnalyzer.exe`: the GUI (`--sample` opens the demo case).
   - `uea.exe`: the command line, same commands as `python -m uea`
     (`uea new-case ...`, `uea parse ...`, `uea triage ...`). The installer's
     *command prompt* shortcut puts it on the PATH.

The installer keeps cases and reports in `Documents\Unified Evidence Analyzer`. Windows
SmartScreen may warn the first time because the program is not code-signed: click
*More info*, then *Run anyway*.

To build it yourself from a working setup (below):
```powershell
pip install pyinstaller
powershell -ExecutionPolicy Bypass -File tools\build_exe.ps1     # dist\UnifiedEvidenceAnalyzer\
iscc tools\installer.iss                                         # optional setup .exe (Inno Setup 6)
```

## Setup on Windows

1. Install **Python 3.12** (3.11 also fine) from python.org. Tick *Add python.exe to PATH*.
2. Install **Git** and clone:
   ```powershell
   git clone https://github.com/raohamd/unified-evidence-analyzer.git
   cd unified-evidence-analyzer
   ```
3. Create and activate a virtual environment:
   ```powershell
   py -3.12 -m venv .venv
   .venv\Scripts\Activate.ps1
   # If PowerShell blocks scripts: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   python -m pip install --upgrade pip
   ```
4. Install dependencies:
   ```powershell
   pip install -r requirements-dev.txt
   ```
   `pytsk3` and `libewf-python` currently publish prebuilt Windows wheels for Python 3.10 to 3.14,
   so no compiler should be needed. If pip ever tries to *build* them from source and fails,
   install **Visual Studio Build Tools** ("Desktop development with C++" workload) and retry,
   or use the WSL2 fallback below.
5. Check it works:
   ```powershell
   python -c "import pytsk3, pyewf; print('ok')"
   pytest
   python -m uea commands
   ```

### WSL2 fallback (if pytsk3/libewf won't install on Windows)

```powershell
wsl --install -d Ubuntu
```
Then inside Ubuntu:
```bash
sudo apt update && sudo apt install -y python3-venv python3-dev build-essential
git clone https://github.com/raohamd/unified-evidence-analyzer.git
cd unified-evidence-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
```
Windows drives are visible at `/mnt/c/...`, so you can keep images on Windows and analyse them
from WSL. For the GUI under WSL, Windows 11 WSLg displays Qt windows automatically.

## Using the core engine (command line)

```powershell
python tools/make_sample_evidence.py             # synthetic test evidence into evidence/
python -m uea new-case cases/DEMO --name "Demo case" --examiner Hamd
python -m uea inspect evidence/usb_stick.E01      # partitions + files, without adding it
python -m uea verify-image evidence/usb_stick.E01 # check an E01 against its stored hashes
python -m uea add-evidence cases/DEMO evidence/usb_stick.E01 --label "USB stick"
                                                  # refuses evidence already in the case
                                                  # (same SHA-256) unless --allow-duplicate
python -m uea parse cases/DEMO --all              # run every parser, store artifacts
python -m uea timeline cases/DEMO --from 2026-11-21 --limit 30   # --limit 0 = all rows
python -m uea verify cases/DEMO                   # re-hash, prove evidence unchanged
python -m uea custody cases/DEMO                  # chain-of-custody log
python -m uea export cases/DEMO --format csv -o timeline.csv
python -m uea report cases/DEMO -o reports/demo.html   # or .docx / .pdf; same filters as timeline
python -m uea summary cases/DEMO                  # plain-English summary of the case
```

### Automation

```powershell
# One step: create the case, add + verify the evidence, run every parser, hash every file,
# check the hash lists, search for keywords, flag events and write the report.
python -m uea triage cases/JEAN evidence/nps-2008-jean.E01 --examiner Hamd `
    --bad-hashes lists/bad.txt --good-hashes lists/NSRLFile.txt --keywords m57 invoice

python -m uea hashset cases/DEMO add lists/bad.txt --kind known-bad    # or known-good
python -m uea hash-files cases/DEMO          # MD5/SHA-1/SHA-256 of every file, flag matches
python -m uea hash-lookup cases/DEMO         # matching files and events (Amcache SHA-1 too)
python -m uea keyword-search cases/DEMO invoice "jean smith" --file words.txt
```

Hash lists are plain files you supply (one hash per line, `md5sum`/`sha256sum`/`Get-FileHash`
output, the NSRL `NSRLFile.txt` CSV or any CSV with an md5/sha1/sha256 column); nothing is sent
to an online service. The report has a "Case summary in plain English" section written from
the timeline; each sentence is a count or list that can be checked against the events.

`python -m uea commands` lists every command. `python -m uea` on its own opens the GUI, and
`python -m uea --help` shows the GUI options (`--sample`, `--case`, `--sample-report`, `--import`).

### Guides for the team

- [Writing a parser](docs/parser-guide.md) (Ahmed, Hafsah), with two templates to copy
- [Using the core from the GUI and reports](docs/gui-and-report-guide.md) (Ali)

### Writing a parser in short

Drop a module anywhere under `uea/parsers/` with a `parse(evidence, evidence_id)` function; it is
discovered automatically (`python -m uea parsers`). Read files only through the `evidence` object:

```python
for entry in evidence.find("*/Windows/Prefetch/*.pf"):   # case-insensitive glob
    data = evidence.read_file(entry.path)                  # bytes
```

This works the same for disk images (raw/E01), folders, zip/tar and Android backups.

## Test data

Never commit evidence. Use public images, for example NIST CFReDS
(https://cfreds.nist.gov) and Digital Corpora (https://digitalcorpora.org), and keep them in
`evidence/` locally or in the team Google Drive.

## Working together

See [CONTRIBUTING.md](CONTRIBUTING.md): branch per member, PR into `main`, one reviewer, tests pass.

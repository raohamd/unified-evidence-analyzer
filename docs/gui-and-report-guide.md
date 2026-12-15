# Using the core engine from the GUI and reports (Ali)

Everything goes through one class, `Case`. The command line uses the same class, so `uea/cli.py`
is a working example of each call.

## Cases and evidence

```python
from uea.core import Case, CaseError, EvidenceError

case = Case.create("cases/CASE-001", name="Laptop theft", examiner="Ali")
case = Case.open("cases/CASE-001")

record = case.add_evidence("evidence/usb_stick.E01", label="USB stick", progress=on_bytes)
result = case.verify_evidence(record.evidence_id)       # result.ok, result.mismatched
case.run_parsers(record.evidence_id, on_result=on_parser_done)
case.close()
```

- `progress` is called with the number of bytes hashed so far. It is not called for folders.
- `on_result` is called after each parser with `.parser`, `.status` (`ok`, `skipped` or `error`),
  `.artifacts`, `.seconds` and `.error`.
- `CaseError` and `EvidenceError` messages can be shown to the user as they are.

Adding, verifying and parsing are written to the chain-of-custody log automatically. If you add an
action of your own, such as saving a report, log it:

```python
case.db.log_custody("Report exported", None, case.examiner, "report.html")
```

## The timeline

```python
page = case.db.timeline(source=["windows", "browser"], start=start, end=end,
                        search="invoice", limit=200, offset=0)
total = case.db.count_artifacts(source=["windows", "browser"], start=start, end=end,
                                search="invoice")
```

Every filter is optional, and they can be combined. These methods take the same filters:

| Method | Use it for |
|---|---|
| `timeline(..., limit, offset, newest_first)` | One page of the table, as `Artifact` objects |
| `count_artifacts(...)` | The total number of rows for the same filters |
| `histogram("day", ...)` | Events per period, for a chart: `[("2026-11-21", 14), ...]` |
| `report_data(...)` | Everything a report needs, in one dictionary |

| Filter | Accepts |
|---|---|
| `source`, `artifact_type`, `evidence_id`, `user`, `parser` | One value or a list |
| `start`, `end` | `datetime` with a time zone. Both ends are included. |
| `search` | Text in the description, file path or user |

Other calls:

| Method | Returns |
|---|---|
| `case.db.filter_values()` | The values present in this case, for filter drop-downs |
| `case.db.get_artifact(artifact_id)` | One artifact, for the detail pane |
| `case.db.list_evidence()` | Evidence records with their hashes |
| `case.db.custody()` | The chain-of-custody log |
| `case.db.stats()` | Counts per evidence item, platform and type |
| `case.db.parser_runs()` | Every parser run and its result |

`artifact_id` changes when a parser is run again, so do not keep it between runs.

All times are UTC. When `artifact.extra.get("local_time")` is true, the evidence stored the time
without a time zone, so label it as local time.

## Keeping the window responsive

Hashing and parsing can take a long time, so run them in a worker thread. A SQLite connection
only works in the thread that opened it, so the worker opens the case itself:

```python
class ParseWorker(QThread):
    parser_done = Signal(str, str, int)

    def __init__(self, folder, evidence_id):
        super().__init__()
        self.folder, self.evidence_id = folder, evidence_id

    def run(self):
        with Case.open(self.folder) as case:
            case.run_parsers(self.evidence_id, on_result=lambda r: self.parser_done.emit(
                r.parser, r.status, len(r.artifacts)))
```

When the worker finishes, reload the timeline through the window's own `Case`.

## Reports

```python
data = case.db.report_data(source="windows")
html = template.render(**data)
```

| Key | Contents |
|---|---|
| `case` | Name, examiner, case number, description, created time, tool version |
| `evidence` | `EvidenceRecord` objects: `evidence_id`, `label`, `path`, `kind`, `md5`, `sha1`, `sha256` |
| `custody_log` | Dictionaries: `at`, `evidence_id`, `examiner`, `action`, `notes` |
| `parser_runs` | Dictionaries: `parser`, `evidence_id`, `status`, `artifact_count`, `error` |
| `stats` | Dictionaries: `evidence_id`, `source`, `artifact_type`, `n`, `first`, `last` |
| `artifacts` | `Artifact` objects. Only this key is affected by the filters. |

File names and messages in the report come from evidence, so a suspect may have written them. Turn
on autoescaping in Jinja2 so they cannot run as HTML:
`Environment(loader=..., autoescape=True)`.

## Test data without waiting for the parsers

```powershell
python tools/make_sample_evidence.py
python -m uea new-case cases/DEMO --name "Demo case" --examiner Ali
python -m uea add-evidence cases/DEMO evidence/windows_c_drive
python -m uea add-evidence cases/DEMO evidence/usb_stick.E01
python -m uea parse cases/DEMO --all
```

The file system parser already fills the timeline, so you can build the GUI and reports against
`cases/DEMO` now.

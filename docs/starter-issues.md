# Starter issues (one per line item; create them on GitHub and assign)

## Hamd (core)
- Open raw/dd images with pytsk3 and list partitions + files
- Open E01 images with pyewf through pytsk3
- Hash evidence on load (MD5/SHA-1/SHA-256) and record in case DB + custody log
- Parser runner: discover parser modules, run them, store artifacts in CaseDB

## Ahmed (Windows + Linux)
- Registry parser: UserAssist, RecentDocs, USB devices (python-registry)
- Event log parser: logons 4624/4625, service installs 7045 (python-evtx)
- Prefetch parser: executable name, run count, last run times
- Linux logs: auth.log / syslog logins and sudo, bash history

## Hafsah (Browser, Android, macOS)
- Chrome/Edge history + downloads (SQLite, WebKit timestamps -> UTC)
- Firefox history (places.sqlite, PRTime -> UTC)
- Android: SMS (mmssms.db), call log, contacts
- macOS: plist parsing (recent items, login items), unified logs

## Ali (GUI + reporting)
- Main window (PySide6): create/open case, add evidence
- Timeline table: sort, filter by platform/type/date, search
- HTML report with Jinja2: case info, evidence hashes, custody log, timeline
- PDF export of the report

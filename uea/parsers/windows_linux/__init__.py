"""Windows + Linux artifact parsers (owner: Ahmed).

Windows: prefetch.py, event_logs.py (EVTX), lnk.py (LNK + Jump Lists), registry.py
(UserAssist, ShellBags, USB devices, Run keys), amcache.py (Amcache.hve with SHA-1),
shimcache.py (AppCompatCache), srum.py (SRUDB.dat network and program usage).
Linux: auth_log.py (auth.log / secure), shell_history.py, syslog.py, cron.py, wtmp.py
(wtmp / btmp).
Shared helpers live in _common.py and _xpress.py (skipped by parser discovery).
"""

"""A small Sigma rule engine that runs on Artifacts (no Qt, no network).

Sigma (https://sigmahq.io) is the standard YAML format for detection rules. This module
supports the parts of Sigma that make sense for a forensic timeline:

    logsource.product   windows / linux / macos / android (limits the rule to that platform)
    detection           named selections (a map = AND of fields, a list = OR,
                        a list of plain strings = keywords searched in the description)
    field modifiers     |contains |startswith |endswith |re |all
    condition           and / or / not / ( ) / "1 of sel*" / "all of sel*" / "1 of them"
    tags                attack.tXXXX (technique) and attack.<tactic>

Rule files are read from uea/rules/sigma/ (bundled) and from any folder the examiner
loads with ``load_rules_dir()``. PyYAML is needed; without it no Sigma rules run.

This module returns plain tuples so it doesn't import analysis.py (analysis imports us).
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from uea.core.artifact import Artifact

BUNDLED_DIR = Path(__file__).resolve().parent.parent / "rules" / "sigma"

# Common Sigma field names -> where that value lives on an Artifact.
FIELD_ALIASES = {
    "eventid": "event_id",
    "image": "description", "commandline": "description", "message": "description",
    "keywords": "description",
    "targetfilename": "source_path", "filename": "source_path", "path": "source_path",
    "user": "user", "username": "user", "subjectusername": "user", "targetusername": "user",
}
_ATTRS = ("description", "source_path", "user", "parser", "timestamp_desc", "evidence_id",
          "artifact_type", "source", "source_hash")


@dataclass
class SigmaRule:
    title: str
    path: str
    detection: dict[str, Any]
    condition: str
    product: str | None = None
    level: str = "medium"
    rule_id: str = ""
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)

    @property
    def technique(self) -> str | None:
        return self.techniques[0] if self.techniques else None

    @property
    def tactic(self) -> str | None:
        return self.tactics[0] if self.tactics else None

    def matches(self, a: Artifact) -> bool:
        if self.product and self.product != a.source.value:
            return False
        try:
            return _Condition(self.condition, self.detection, a).evaluate()
        except (ValueError, re.error):
            return False


@dataclass(frozen=True)
class SigmaHit:
    title: str
    technique: str | None
    tactic: str | None
    level: str


_loaded: list[SigmaRule] | None = None
_extra_dirs: list[Path] = []
_errors: list[str] = []


def rules() -> list[SigmaRule]:
    """All active rules (bundled + loaded folders). Cached after the first call."""
    global _loaded
    if _loaded is None:
        _loaded = []
        _errors.clear()
        for folder in [BUNDLED_DIR, *_extra_dirs]:
            _loaded.extend(_read_dir(folder))
    return _loaded


def load_rules_dir(folder: str | Path) -> int:
    """Add the .yml / .yaml rules in ``folder``. Returns how many rules were read."""
    folder = Path(folder)
    if folder not in _extra_dirs:
        _extra_dirs.append(folder)
    reset()
    return len(_read_dir(folder))


def reset() -> None:
    """Forget cached rules (they are re-read on the next call to ``rules()``)."""
    global _loaded
    _loaded = None


def errors() -> list[str]:
    rules()
    return list(_errors)


def available() -> bool:
    try:
        import yaml  # noqa: F401
    except ImportError:
        return False
    return True


def match(a: Artifact) -> list[SigmaHit]:
    return [SigmaHit(r.title, r.technique, r.tactic, r.level) for r in rules() if r.matches(a)]


# ------------------------------------------------------------------ loading

_TACTIC_NAMES = {
    "initial-access": "Initial Access", "execution": "Execution",
    "persistence": "Persistence", "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion", "credential-access": "Credential Access",
    "discovery": "Discovery", "lateral-movement": "Lateral Movement",
    "collection": "Collection", "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration", "impact": "Impact",
}


def parse_rule(doc: dict, path: str = "") -> SigmaRule:
    det = dict(doc.get("detection") or {})
    condition = det.pop("condition", None)
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    if not condition or not det:
        raise ValueError("rule has no detection/condition")
    techniques, tactics = [], []
    for tag in doc.get("tags") or []:
        tag = str(tag).lower()
        if not tag.startswith("attack."):
            continue
        name = tag[len("attack."):]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", name):
            techniques.append(name.upper())
        elif name in _TACTIC_NAMES:
            tactics.append(_TACTIC_NAMES[name])
    product = ((doc.get("logsource") or {}).get("product") or "").lower() or None
    if product not in (None, "windows", "linux", "macos", "android"):
        product = None
    return SigmaRule(title=str(doc.get("title") or Path(path).stem), path=path,
                     detection=det, condition=str(condition), product=product,
                     level=str(doc.get("level") or "medium"), rule_id=str(doc.get("id") or ""),
                     techniques=techniques, tactics=tactics)


def _read_dir(folder: Path) -> list[SigmaRule]:
    try:
        import yaml
    except ImportError:
        return []
    out = []
    if not folder.is_dir():
        return out
    for p in sorted([*folder.rglob("*.yml"), *folder.rglob("*.yaml")]):
        try:
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and "detection" in doc:
                    out.append(parse_rule(doc, str(p)))
        except Exception as exc:  # a broken rule file must not stop the others
            _errors.append(f"{p.name}: {exc}")
    return out


# ------------------------------------------------------------------ matching

def _field_value(a: Artifact, name: str) -> str | None:
    key = FIELD_ALIASES.get(name.lower(), name)
    if key in _ATTRS:
        v = getattr(a, key)
        v = getattr(v, "value", v)
        return None if v is None else str(v)
    for k, v in a.extra.items():
        if k.lower() == key.lower():
            return str(v)
    return None


def _value_matches(actual: str, expected: Any, mods: list[str]) -> bool:
    if expected is None:
        return actual in ("", "None")
    exp = str(expected)
    if "re" in mods:
        return re.search(exp, actual, re.IGNORECASE) is not None
    act, exp = actual.lower(), exp.lower()
    if "contains" in mods:
        return exp in act
    if "startswith" in mods:
        return act.startswith(exp)
    if "endswith" in mods:
        return act.endswith(exp)
    if "*" in exp or "?" in exp:
        return fnmatch.fnmatchcase(act, exp)
    return act == exp


def _match_map(a: Artifact, sel: dict) -> bool:
    for key, expected in sel.items():
        name, *mods = str(key).split("|")
        actual = _field_value(a, name)
        if actual is None:
            return False
        values = expected if isinstance(expected, list) else [expected]
        test = all if "all" in mods else any
        if not test(_value_matches(actual, v, mods) for v in values):
            return False
    return True


def _match_selection(a: Artifact, sel: Any) -> bool:
    if isinstance(sel, dict):
        return _match_map(a, sel)
    if isinstance(sel, list):
        if all(isinstance(s, dict) for s in sel):
            return any(_match_map(a, s) for s in sel)
        text = a.description.lower()  # keyword list
        return any(str(k).lower() in text for k in sel)
    return str(sel).lower() in a.description.lower()


class _Condition:
    """Recursive-descent evaluator for Sigma conditions."""

    _TOKEN = re.compile(r"\(|\)|[^\s()]+")

    def __init__(self, text: str, detection: dict, a: Artifact):
        self.tokens = self._TOKEN.findall(text)
        self.pos = 0
        self.det = detection
        self.a = a

    def evaluate(self) -> bool:
        result = self._or()
        if self.pos != len(self.tokens):
            raise ValueError("unexpected text in condition")
        return result

    def _peek(self) -> str | None:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _or(self) -> bool:
        result = self._and()
        while self._peek() == "or":
            self._take()
            right = self._and()
            result = result or right
        return result

    def _and(self) -> bool:
        result = self._not()
        while self._peek() == "and":
            self._take()
            right = self._not()
            result = result and right
        return result

    def _not(self) -> bool:
        if self._peek() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise ValueError("condition ended early")
        if tok == "(":
            self._take()
            result = self._or()
            if self._peek() != ")":
                raise ValueError("missing )")
            self._take()
            return result
        if tok in ("1", "all", "any") and self.pos + 2 < len(self.tokens) \
                and self.tokens[self.pos + 1].lower() == "of":
            quant = self._take().lower()
            self._take()
            pattern = self._take()
            names = list(self.det) if pattern.lower() == "them" else \
                [n for n in self.det if fnmatch.fnmatchcase(n, pattern)]
            results = (_match_selection(self.a, self.det[n]) for n in names)
            return all(results) if quant == "all" else any(results)
        name = self._take()
        if name not in self.det:
            raise ValueError(f"unknown selection {name}")
        return _match_selection(self.a, self.det[name])

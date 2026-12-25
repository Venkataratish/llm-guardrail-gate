"""Scan a prompt before it goes to a model.

Simple idea: some things should never leave the building. An API key
in a prompt means stop. An email or phone number usually just needs
to be hidden, then the prompt can go.

This is plain pattern matching. It will miss things. That is why the
audit log exists, so a person can see what the gate did.
"""

import re
from dataclasses import dataclass, field

# Order matters. Keys first, because a key can contain characters that
# look like parts of other patterns.
PATTERNS = [
    ("api_key", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    ("api_key", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("api_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("api_key", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    # api_key = "..." or password: ... style assignments
    (
        "api_key",
        re.compile(
            r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?"
            r"([A-Za-z0-9_\-]{12,})"
        ),
    ),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    (
        "phone",
        re.compile(
            r"(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b"
        ),
    ),
]

# What to do when each kind is found.
ACTIONS = {"api_key": "block", "email": "redact", "phone": "redact"}

LABELS = {"api_key": "[API_KEY]", "email": "[EMAIL]", "phone": "[PHONE]"}


@dataclass
class Finding:
    kind: str
    action: str
    preview: str  # masked, safe to put in a log
    start: int
    end: int


@dataclass
class Result:
    decision: str  # "allow", "redact", or "block"
    clean_text: str
    findings: list = field(default_factory=list)

    def audit_lines(self):
        lines = [f"decision: {self.decision}"]
        for item in self.findings:
            lines.append(f"{item.action} {item.kind} {item.preview}")
        if not self.findings:
            lines.append("nothing found")
        return lines


def mask(value):
    """Show just enough to recognise it, never the whole thing."""
    if len(value) <= 4:
        return "****"
    return value[:2] + "***" + value[-2:]


def find_all(text):
    found = []
    taken = []  # spans already claimed by an earlier pattern
    for kind, pattern in PATTERNS:
        for match in pattern.finditer(text):
            # For assignments, group 1 is the secret itself.
            if match.lastindex:
                start, end = match.span(1)
                value = match.group(1)
            else:
                start, end = match.span()
                value = match.group()
            if any(start < t_end and end > t_start for t_start, t_end in taken):
                continue
            taken.append((start, end))
            found.append(
                Finding(kind, ACTIONS[kind], mask(value), start, end)
            )
    found.sort(key=lambda item: item.start)
    return found


def scan(text):
    findings = find_all(text)

    if any(item.action == "block" for item in findings):
        decision = "block"
    elif findings:
        decision = "redact"
    else:
        decision = "allow"

    # Replace from the end so earlier positions stay valid.
    clean = text
    for item in reversed(findings):
        clean = clean[: item.start] + LABELS[item.kind] + clean[item.end :]

    return Result(decision=decision, clean_text=clean, findings=findings)

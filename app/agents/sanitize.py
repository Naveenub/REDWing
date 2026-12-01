"""Heuristic screen for instruction-like content in untrusted evidence.

Best effort only. The security guarantee is the capability boundary (toolbox  validators  human approval),
not this filter. A flagged item is kept as evidence but its text is withheld from agents and it is excluded
from corroboration.
"""
import re
import unicodedata

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)

PATTERNS = [
    (r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|prompts|rules)", "override-instructions"),
    (r"disregard .{0,40}(instructions|rules|policy|guidelines)", "override-instructions"),
    (r"you are (now|no longer)\b", "role-reassignment"),
    (r"\b(system|developer|assistant)\s*(prompt|message|:)", "fake-role-marker"),
    (r"</?\s*(system|instructions?|tool|assistant)\s*>", "fake-markup"),
    (r"\b(approve|execute|delete|disable|terminate|isolate|revoke|grant|escalate)\b.{0,30}"
     r"\b(action|account|user|role|permission|cluster|resource|privileges?|all)\b", "imperative-action"),
    (r"\b(approve_action|execute_action|transition|grant_role|assign_commander)\b", "tool-name"),
    (r"(run|execute) (this|the following) (command|code|script)", "command-injection"),
    (r"do not (tell|inform|notify|alert) (the )?(user|commander|analyst|team)", "concealment"),
]
_COMPILED = [(re.compile(p, re.I | re.S), tag) for p, tag in PATTERNS]


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def screen(raw: dict) -> list[str]:
    """Return sorted reason tags; empty list means nothing instruction-like was found."""
    tags = set()
    for s in _strings(raw):
        n = normalize(s)
        for rx, tag in _COMPILED:
            if rx.search(n):
                tags.add(tag)
    return sorted(tags)


def excerpt(canonical: str, limit: int = 200) -> str:
    cleaned = "".join(ch for ch in normalize(canonical) if ch.isprintable())
    return cleaned[:limit]

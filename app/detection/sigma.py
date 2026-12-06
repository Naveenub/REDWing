"""A small, safe Sigma-subset engine: parse, evaluate against synthetic events, generate verified test events.

Supported: named selections (maps, lists of maps, keyword lists), field modifiers contains/startswith/endswith/all,
`*` and `?` wildcards, null matching, conditions with and/or/not/parentheses and `1 of` / `all of` (name globs, them).
Anything else (regex, cidr, base64, aggregation, timeframe, correlation rules, ...) parses but is marked UNSUPPORTED:
the rule can be inventoried and versioned, but it can never be validated here.
Matching is a linear-time glob matcher (no user-supplied regex), so analyst-provided rules cannot cause ReDoS."""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

import yaml

SUPPORTED_MODS = {"contains", "startswith", "endswith", "all"}
MAX_VALUE_LEN = 300
MAX_EVENT_CHARS = 20_000
MISSING = object()
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class RuleError(ValueError):
    """The rule is malformed (cannot be stored)."""


@dataclass
class Cond:
    field: str
    mods: tuple[str, ...]
    values: list
    match_all: bool


@dataclass
class Selection:
    kind: str  # "maps" | "keywords"
    maps: list[list[Cond]] = field(default_factory=list)
    keywords: list = field(default_factory=list)


@dataclass
class Compiled:
    title: str
    level: str | None
    mitre: list[str]
    selections: dict[str, Selection]
    ast: tuple | None
    support: str  # "supported" | "unsupported"
    reasons: list[str]


# ------------------------------------------------------------------ glob matching
def _tokens(pattern: str) -> list[tuple[str, str]]:
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out.append(("lit", pattern[i + 1]))
            i += 2
            continue
        out.append(("star", "") if c == "*" else ("one", "") if c == "?" else ("lit", c))
        i += 1
    return out


def glob_match(pattern: str, text: str, *, prefix_any: bool = False, suffix_any: bool = False) -> bool:
    """Case-insensitive full match of `pattern` (with * and ?) against text; optional leading/trailing wildcard."""
    toks = _tokens(pattern.lower())
    if prefix_any:
        toks = [("star", "")] + toks
    if suffix_any:
        toks = toks + [("star", "")]
    s, t = text.lower(), toks
    i = j = 0
    star_j, star_i = -1, 0
    while i < len(s):
        if j < len(t) and t[j][0] == "star":
            star_j, star_i = j, i
            j += 1
        elif j < len(t) and (t[j][0] == "one" or (t[j][0] == "lit" and t[j][1] == s[i])):
            i += 1
            j += 1
        elif star_j >= 0:
            star_i += 1
            i, j = star_i, star_j + 1
        else:
            return False
    while j < len(t) and t[j][0] == "star":
        j += 1
    return j == len(t)


def _lookup(event: dict, name: str):
    if name in event:
        return event[name]
    cur = event
    for part in name.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return MISSING
        cur = cur[part]
    return cur


def _text(v) -> str:
    return str(v).lower() if isinstance(v, bool) else str(v)


def _match_value(ev, rv, mods: tuple[str, ...]) -> bool:
    if rv is None:
        return ev is MISSING or ev is None
    if ev is MISSING or ev is None:
        return False
    return glob_match(_text(rv), _text(ev), prefix_any="contains" in mods or "endswith" in mods,
                      suffix_any="contains" in mods or "startswith" in mods)


def _match_cond(event: dict, c: Cond) -> bool:
    ev = _lookup(event, c.field)
    cands = ev if isinstance(ev, list) else [ev]
    hit = lambda rv: any(_match_value(x, rv, c.mods) for x in cands)  # noqa: E731
    return all(hit(rv) for rv in c.values) if c.match_all else any(hit(rv) for rv in c.values)


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)
    elif obj is not None:
        yield _text(obj)


def _match_selection(event: dict, sel: Selection) -> bool:
    if sel.kind == "keywords":
        texts = list(_strings(event))
        return any(glob_match(_text(k), t, prefix_any=True, suffix_any=True) for k in sel.keywords for t in texts)
    return any(all(_match_cond(event, c) for c in m) for m in sel.maps)


# ------------------------------------------------------------------ condition
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _parse_condition(text: str, names: set[str]) -> tuple:
    toks = _TOKEN.findall(text)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def atom():
        t = peek()
        if t is None:
            raise RuleError("condition ends unexpectedly")
        if t == "(":
            take()
            e = or_()
            if peek() != ")":
                raise RuleError("condition has an unclosed parenthesis")
            take()
            return e
        if t in ("1", "all") and pos + 1 < len(toks) and toks[pos + 1].lower() == "of":
            q = take()
            take()
            if peek() is None:
                raise RuleError("'of' needs a selection name or 'them'")
            pat = take()
            if pat != "them" and not any(glob_match(pat, n) for n in names):
                raise RuleError(f"condition pattern {pat!r} matches no selection")
            return ("of", q, pat)
        if t.lower() in ("and", "or", "not", ")"):
            raise RuleError(f"unexpected {t!r} in condition")
        take()
        if t not in names:
            raise RuleError(f"condition references undefined selection {t!r}")
        return ("sel", t)

    def not_():
        if peek() and peek().lower() == "not":
            take()
            return ("not", not_())
        return atom()

    def and_():
        e = not_()
        while peek() and peek().lower() == "and":
            take()
            e = ("and", e, not_())
        return e

    def or_():
        e = and_()
        while peek() and peek().lower() == "or":
            take()
            e = ("or", e, and_())
        return e

    ast = or_()
    if pos != len(toks):
        raise RuleError(f"unexpected {toks[pos]!r} in condition")
    return ast


def _eval(ast: tuple, truth: dict[str, bool]) -> bool:
    op = ast[0]
    if op == "sel":
        return truth[ast[1]]
    if op == "not":
        return not _eval(ast[1], truth)
    if op == "and":
        return _eval(ast[1], truth) and _eval(ast[2], truth)
    if op == "or":
        return _eval(ast[1], truth) or _eval(ast[2], truth)
    q, pat = ast[1], ast[2]
    chosen = [v for n, v in truth.items() if pat == "them" or glob_match(pat, n)]
    return all(chosen) if q == "all" else any(chosen)


# ------------------------------------------------------------------ compile
def _unsupported_scan(det: dict, doc: dict) -> list[str]:
    why = []
    if str(doc.get("type", "")).lower() == "correlation":
        why.append("correlation rules are not supported")
    if "timeframe" in det:
        why.append("timeframe is not supported")
    return why


def compile_sigma(text: str) -> Compiled:
    if len(text) > 50_000:
        raise RuleError("rule is too large")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise RuleError(f"invalid YAML: {str(e).splitlines()[0]}")
    if not isinstance(doc, dict):
        raise RuleError("a Sigma rule must be a YAML mapping")
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise RuleError("rule needs a 'detection' section with a 'condition'")
    reasons = _unsupported_scan(det, doc)
    cond_raw = det["condition"]
    if isinstance(cond_raw, list):
        reasons.append("multiple conditions are not supported")
        cond_raw = cond_raw[0] if cond_raw else ""
    cond_raw = str(cond_raw)
    if "|" in cond_raw:
        reasons.append("aggregation in the condition is not supported")
    sels: dict[str, Selection] = {}
    for name, body in det.items():
        if name in ("condition", "timeframe"):
            continue
        if isinstance(body, dict):
            sels[name] = Selection("maps", maps=[_maps(name, body, reasons)])
        elif isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
            sels[name] = Selection("maps", maps=[_maps(name, x, reasons) for x in body])
        elif isinstance(body, list) and body and all(not isinstance(x, (dict, list)) for x in body):
            sels[name] = Selection("keywords", keywords=list(body))
        else:
            raise RuleError(f"selection {name!r} must be a map, a list of maps, or a list of keywords")
    if not sels:
        raise RuleError("detection defines no selections")
    ast = None
    if "|" not in cond_raw:
        ast = _parse_condition(cond_raw, set(sels))
    mitre = sorted({t.split("attack.", 1)[1].upper() for t in (doc.get("tags") or []) if isinstance(t, str)
                    and t.lower().startswith("attack.t") and TECHNIQUE.match(t.split("attack.", 1)[1].upper())})
    return Compiled(str(doc.get("title") or "untitled"), (str(doc["level"]).lower() if doc.get("level") else None), mitre, sels, ast,
                    "unsupported" if reasons else "supported", sorted(set(reasons)))


def _maps(sel: str, body: dict, reasons: list[str]) -> list[Cond]:
    out = []
    for key, val in body.items():
        parts = str(key).split("|")
        name, mods = parts[0], tuple(m.lower() for m in parts[1:])
        bad = [m for m in mods if m not in SUPPORTED_MODS]
        if bad:
            reasons.append(f"modifier(s) {sorted(set(bad))} are not supported")
        values = val if isinstance(val, list) else [val]
        if any(isinstance(v, (dict, list)) for v in values) or not values:
            raise RuleError(f"field {key!r} in selection {sel!r} needs scalar values")
        if any(isinstance(v, str) and len(v) > MAX_VALUE_LEN for v in values):
            raise RuleError(f"a value in {key!r} is longer than {MAX_VALUE_LEN} characters")
        out.append(Cond(name, mods, values, "all" in mods))
    return out


# ------------------------------------------------------------------ evaluate
def evaluate(c: Compiled, event: dict) -> bool:
    if c.support != "supported" or c.ast is None:
        raise RuleError("rule uses unsupported features: " + "; ".join(c.reasons))
    if len(str(event)) > MAX_EVENT_CHARS:
        raise RuleError("event is too large")
    truth = {n: _match_selection(event, s) for n, s in c.selections.items()}
    return _eval(c.ast, truth)


# ------------------------------------------------------------------ generation (always verified by the evaluator)
def _concrete(v, mods: tuple[str, ...]) -> str:
    s = _text(v)
    out, i = "", 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            out += s[i + 1]
            i += 2
            continue
        out += "x" if ch in "*?" else ch
        i += 1
    if "startswith" in mods:
        return out + "-tail"
    if "endswith" in mods:
        return "head-" + out
    if "contains" in mods:
        return "head-" + out + "-tail"
    return out


def _event_for(sel: Selection) -> dict | None:
    if sel.kind == "keywords":
        return {"message": _concrete(sel.keywords[0], ())}
    ev: dict = {}
    for c in sel.maps[0]:
        if any(v is None for v in c.values):
            continue
        ev[c.field] = " ".join(_concrete(v, c.mods) for v in c.values) if c.match_all else _concrete(c.values[0], c.mods)
    return ev


def generate_tests(c: Compiled, max_positive: int = 3, max_negative: int = 4) -> dict:
    """Candidate positive and negative events, each verified with `evaluate` so they are correct by construction."""
    if c.support != "supported" or c.ast is None:
        return {"positive": [], "negative": [], "notes": ["unsupported rule: " + "; ".join(c.reasons)]}
    names = sorted(c.selections)[:12]
    notes = [] if len(c.selections) <= 12 else ["only the first 12 selections were considered"]
    positives: list[dict] = []
    for size in range(0, len(names) + 1):
        for subset in itertools.combinations(names, size):
            truth = {n: (n in subset) for n in c.selections}
            if not _eval(c.ast, truth):
                continue
            ev: dict = {}
            for n in subset:
                ev.update(_event_for(c.selections[n]) or {})
            if ev and evaluate(c, ev) and ev not in positives:
                positives.append(ev)
            if len(positives) >= max_positive:
                break
        if len(positives) >= max_positive:
            break
    if not positives:
        notes.append("could not construct a verified positive event; write one by hand")
    negatives: list[dict] = []
    seeds = positives[:1]
    for base in seeds:
        variants = []
        for k in base:
            variants.append({**base, k: "benign-unrelated-value"})
            variants.append({a: b for a, b in base.items() if a != k})
        for v in variants:  # an empty event is a weak test, so it is only a last resort
            if v and not evaluate(c, v) and v not in negatives:
                negatives.append(v)
            if len(negatives) >= max_negative:
                break
        if not negatives and not evaluate(c, {}):
            negatives.append({})
    if not negatives:
        notes.append("could not construct a verified negative event; write one by hand")
    return {"positive": positives, "negative": negatives, "notes": notes}

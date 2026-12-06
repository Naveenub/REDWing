import pytest

from app.detection import sigma as sg

RULE = """
title: Suspicious admin sign-in
level: high
tags: [attack.initial_access, attack.t1078.004, attack.T1110]
detection:
  selection:
    event.type: signin
    user.role|contains: admin
  filter_corp:
    src_ip|startswith: '10.'
  condition: selection and not filter_corp
"""


def run(text, event):
    return sg.evaluate(sg.compile_sigma(text), event)


def test_compile_extracts_metadata_and_mitre_only_from_valid_tags():
    c = sg.compile_sigma(RULE)
    assert c.title == "Suspicious admin sign-in" and c.level == "high" and c.support == "supported"
    assert c.mitre == ["T1078.004", "T1110"]


def test_equality_contains_startswith_and_not_semantics():
    hit = {"event": {"type": "SignIn"}, "user.role": "Global-Admin-2", "src_ip": "203.0.113.5"}
    assert run(RULE, hit) is True  # case-insensitive, nested + dotted lookup, contains
    assert run(RULE, {**hit, "src_ip": "10.1.2.3"}) is False  # filter_corp
    assert run(RULE, {"event.type": "signin", "user.role": "viewer"}) is False


def test_wildcards_escaping_and_numbers():
    t = "title: t\ndetection:\n  s:\n    cmd: 'powershell*-enc?'\n    code: 4688\n  condition: s\n"
    assert run(t, {"cmd": "PowerShell.exe -enc1", "code": 4688}) is True
    assert run(t, {"cmd": "powershell -enc", "code": 4688}) is False  # ? needs one char
    esc = "title: t\ndetection:\n  s:\n    p: 'a\\*b'\n  condition: s\n"
    assert run(esc, {"p": "a*b"}) is True and run(esc, {"p": "axb"}) is False


def test_value_lists_are_or_and_all_modifier_is_and():
    t = "title: t\ndetection:\n  any_of:\n    f: [one, two]\n  all_of:\n    g|contains|all: [alpha, beta]\n  condition: any_of or all_of\n"
    assert run(t, {"f": "two"}) is True
    assert run(t, {"g": "xx alpha yy"}) is False
    assert run(t, {"g": "alpha and beta"}) is True


def test_null_matches_missing_and_event_lists_match_any_element():
    t = "title: t\ndetection:\n  s:\n    mfa: null\n    tag: red\n  condition: s\n"
    assert run(t, {"tag": ["blue", "red"]}) is True
    assert run(t, {"tag": "red", "mfa": "yes"}) is False


def test_keyword_selection_and_list_of_maps():
    t = "title: t\ndetection:\n  kw:\n    - mimikatz\n    - 'sekurlsa::*'\n  m:\n    - {a: 1}\n    - {b: 2}\n  condition: kw or m\n"
    assert run(t, {"anything": {"nested": "ran MIMIKATZ here"}}) is True
    assert run(t, {"b": 2}) is True
    assert run(t, {"c": 3}) is False


def test_of_patterns():
    t = "title: t\ndetection:\n  sel_a: {x: 1}\n  sel_b: {y: 2}\n  other: {z: 3}\n  condition: 1 of sel_* and not other\n"
    assert run(t, {"y": 2}) is True and run(t, {"y": 2, "z": 3}) is False
    t2 = t.replace("1 of sel_* and not other", "all of sel_*")
    assert run(t2, {"x": 1}) is False and run(t2, {"x": 1, "y": 2}) is True
    t3 = t.replace("1 of sel_* and not other", "all of them")
    assert run(t3, {"x": 1, "y": 2, "z": 3}) is True


@pytest.mark.parametrize("bad", [
    "not: [valid", "just a string", "title: t", "title: t\ndetection:\n  s: {a: 1}\n",
    "title: t\ndetection:\n  s: {a: 1}\n  condition: s and ghost\n", "title: t\ndetection:\n  s: {a: 1}\n  condition: (s\n",
    "title: t\ndetection:\n  s: {a: 1}\n  condition: s s\n", "title: t\ndetection:\n  s: {a: 1}\n  condition: 1 of nothing_*\n",
    "title: t\ndetection:\n  s: {a: {nested: 1}}\n  condition: s\n", "title: t\ndetection:\n  condition: x\n",
])
def test_malformed_rules_are_rejected(bad):
    with pytest.raises(sg.RuleError):
        sg.compile_sigma(bad)


@pytest.mark.parametrize("text,why", [
    ("title: t\ndetection:\n  s:\n    a|re: '.*'\n  condition: s\n", "modifier"),
    ("title: t\ndetection:\n  s: {a: 1}\n  condition: s | count() > 3\n", "aggregation"),
    ("title: t\ndetection:\n  s: {a: 1}\n  timeframe: 5m\n  condition: s\n", "timeframe"),
    ("title: t\ntype: correlation\ndetection:\n  s: {a: 1}\n  condition: s\n", "correlation"),
])
def test_unsupported_features_parse_but_can_never_be_evaluated(text, why):
    c = sg.compile_sigma(text)
    assert c.support == "unsupported" and why in " ".join(c.reasons)
    with pytest.raises(sg.RuleError, match="unsupported"):
        sg.evaluate(c, {"a": 1})
    assert sg.generate_tests(c)["positive"] == []


def test_no_regex_means_no_redos_and_matching_is_fast():
    import time
    t = "title: t\ndetection:\n  s:\n    a|contains: '*a*a*a*a*a*a*a*a*b'\n  condition: s\n"
    start = time.time()
    assert run(t, {"a": "a" * 5000}) is False
    assert time.time() - start < 2


def test_limits():
    with pytest.raises(sg.RuleError):
        sg.compile_sigma("title: t\ndetection:\n  s: {a: '" + "x" * 400 + "'}\n  condition: s\n")
    c = sg.compile_sigma("title: t\ndetection:\n  s: {a: 1}\n  condition: s\n")
    with pytest.raises(sg.RuleError, match="too large"):
        sg.evaluate(c, {"a": "x" * 30000})


@pytest.mark.parametrize("text", [RULE,
    "title: t\ndetection:\n  a: {x|startswith: 'pre'}\n  b: {y|endswith: 'suf'}\n  c: {z|contains|all: [p, q]}\n  condition: (a and b) or c\n",
    "title: t\ndetection:\n  kw: [evil-tool]\n  condition: kw\n",
    "title: t\ndetection:\n  s: {a: 'v*lue?'}\n  n: {b: null}\n  condition: s and n\n",
    "title: t\ndetection:\n  s1: {a: 1}\n  s2: {b: 2}\n  f: {c: 3}\n  condition: 1 of s* and not f\n"])
def test_generated_events_are_verified_by_the_evaluator(text):
    c = sg.compile_sigma(text)
    g = sg.generate_tests(c)
    assert g["positive"] and g["negative"], g["notes"]
    assert all(sg.evaluate(c, e) for e in g["positive"])
    assert not any(sg.evaluate(c, e) for e in g["negative"])

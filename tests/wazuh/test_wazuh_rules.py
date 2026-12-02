"""Offline checks for the Wazuh decoders and rules, using real Keycloak log lines and real IdentityGate
audit output (tests/wazuh/*.log|jsonl).

This emulates the subset of Wazuh matching that the files use (sibling regex decoders, if_sid chains,
<field> regexes). It is a fast regression net, not a substitute for `wazuh-logtest` on the manager.
"""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).parent
SA_ID = "79444277-a0e1-4070-9474-97d7de4d80af"     # service-account user id in the captured sample


def osregex(p: str) -> re.Pattern:
    """OS_Regex -> Python: \\w in Wazuh also matches - and @."""
    return re.compile(p.replace(r"\w", r"[\w@-]"))


def load(name: str) -> ET.Element:
    return ET.fromstring(f"<root>{(ROOT / 'wazuh' / name).read_text().replace('__JIT_SA_USER_ID__', SA_ID)}</root>")


DECODERS = load("identitygate_decoders.xml")
RULES = load("identitygate_rules.xml")


def decode(line: str) -> dict | None:
    if line.lstrip().startswith("{"):
        return {"_decoder": "json", **json.loads(line)}
    parent = DECODERS.find("decoder[@name='keycloak']")
    if parent.findtext("prematch") not in line:
        return None
    out = {"_decoder": "keycloak"}
    for d in DECODERS.findall("decoder[@name='keycloak-field']"):
        m = osregex(d.findtext("regex")).search(line)
        if m:
            out[d.findtext("order")] = m.group(1)
    return out


def matches(rule: ET.Element, ev: dict) -> bool:
    if rule.get("frequency"):
        return False                                  # correlation rules need an event stream
    dec = rule.findtext("decoded_as")
    if dec and ev["_decoder"] != dec:
        return False
    for f in rule.findall("field"):
        val = ev.get(f.get("name"))
        if val is None or not osregex(f.text).search(str(val)):
            return False
    return True


RULE_BY_ID = {r.get("id"): r for r in RULES.iter("rule")}


def evaluate(ev: dict) -> str | None:
    """Return the deepest matching rule id (Wazuh reports the most specific child)."""
    def walk(rid: str) -> str:
        for cid, child in RULE_BY_ID.items():
            if child.findtext("if_sid") == rid and matches(child, ev):
                return walk(cid)
        return rid
    for rid, r in RULE_BY_ID.items():
        if r.findtext("if_sid") is None and r.find("if_matched_sid") is None and matches(r, ev):
            return walk(rid)
    return None


KEYCLOAK_EXPECT = ["100201", "100202", "100204", "100208", "100206", "100205"]
AUDIT_EXPECT = ["100227", "100222", "100221", "100227", "100226", "100223", "100225", "100227", "100221", "100224"]


def test_rule_ids_unique_and_in_range():
    ids = [r.get("id") for r in RULES.iter("rule")]
    assert len(ids) == len(set(ids)) and all(100200 <= int(i) <= 100299 for i in ids)


@pytest.mark.parametrize("line,expected", list(zip((HERE / "keycloak-sample.log").read_text().splitlines(), KEYCLOAK_EXPECT)))
def test_keycloak_events(line, expected):
    ev = decode(line)
    assert ev and ev.get("srcip") == "127.0.0.1"
    assert evaluate(ev) == expected, ev


def test_manual_group_change_is_not_whitelisted():
    line = (HERE / "keycloak-sample.log").read_text().splitlines()[3].replace(SA_ID, "someone-else")
    assert evaluate(decode(line)) == "100207"


@pytest.mark.parametrize("line,expected", list(zip((HERE / "audit-sample.jsonl").read_text().splitlines(), AUDIT_EXPECT)))
def test_audit_events(line, expected):
    assert evaluate(decode(line)) == expected

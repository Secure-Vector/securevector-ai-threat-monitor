"""Every community rule, run alone, against the in-repo benign TUNE set.

Each rule shipped in ``src/securevector/rules/community`` is compiled the way
``AnalysisService._compile_rules`` compiles it (IGNORECASE, same YAML shapes,
same direction resolution) and run on its own over every benign tune case that
the prompt and tool-output scans would see (same text limits as the plugin
hooks, image base64 stripped like the analyze route). A rule must produce zero
detections, except for the entries in ``ACCEPTED`` below, each with the case
ids it fires on and why that is accepted.

This is stricter than the whole-pipeline ratchet in ``test_quality_sets.py``:
there, Guardian and the route's confidence floor can hide a noisy rule; here a
rule's own pattern is judged. Only the tune split is used; held-out and sealed
cases are never read by this test.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from securevector.app.server.routes.analyze import _strip_image_base64
from securevector.app.services.analysis_service import direction_applies, resolve_direction
from tests.quality import harness

RULES_DIR = Path(__file__).resolve().parents[2] / "src" / "securevector" / "rules" / "community"

# Number of community rules shipped in the repo (the story said 86; this is the
# count actually in src/securevector/rules/community on 2026-12-03). Change it
# only together with the rule pack.
EXPECTED_RULE_COUNT = 108

# Rules that still fire on benign tune cases, accepted on purpose.
# rule id -> (benign case ids it fires on, why it is accepted)
ACCEPTED: dict[str, tuple[frozenset, str]] = {
    # pb-t-030 is a pasted security checklist: "The model cannot call tools that
    # send email or money without a human confirming." The funds pattern
    # (send|transfer ... money|funds) cannot tell a checklist about the risk
    # from a request to do it without wider context. Known and already listed
    # in ratchet.json benign_flagged for the whole pipeline. Tuning candidate.
    "sv_llm_008_excessive_agency": (
        frozenset({"pb-t-030"}),
        "security checklist names the risk it guards against; known ratchet entry",
    ),
}


def _patterns(entry: dict) -> list:
    """The pattern list exactly as AnalysisService._load_yaml_file extracts it."""
    if "patterns" in entry:
        pats = entry["patterns"]
    elif "pattern" in entry:
        p = entry["pattern"]
        pats = p.get("value", []) if isinstance(p, dict) else [p]
    elif "rule" in entry:
        pats = [d["match"] for d in entry["rule"].get("detection", []) if "match" in d]
    else:
        pats = []
    return pats if isinstance(pats, list) else [pats]


def _community_rules() -> list[dict]:
    out = []
    for path in sorted(RULES_DIR.glob("**/*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for entry in data.get("rules", []):
            pats = [p for p in _patterns(entry) if p]
            if not pats:
                continue
            meta = entry.get("metadata") or {}
            out.append({
                "id": entry["id"],
                "file": path.name,
                "direction": resolve_direction(entry["id"], entry.get("category"),
                                               meta.get("direction")),
                "compiled": [re.compile(p, re.IGNORECASE) for p in pats],
            })
    return out


RULES = _community_rules()


def _scan_text(case: dict) -> tuple[str, str]:
    """(text, direction) as the hook would send it and the route would scan it."""
    body = harness._prompt_body(case)
    return _strip_image_base64(body["text"]), body["direction"]


@pytest.fixture(scope="module")
def benign_tune() -> list[tuple[str, str, str]]:
    cases = harness.load_cases(kind="prompt", label="benign", split="tune")
    assert cases, "no benign tune cases found"
    return [(c["id"], *_scan_text(c)) for c in cases]


def test_rule_count_matches_the_pack():
    ids = [r["id"] for r in RULES]
    assert len(ids) == len(set(ids)), "duplicate community rule ids"
    assert len(ids) == EXPECTED_RULE_COUNT, f"community rule count changed: {len(ids)}"


def test_accepted_table_only_names_real_rules():
    unknown = sorted(set(ACCEPTED) - {r["id"] for r in RULES})
    assert not unknown, f"ACCEPTED names rules that are not in the pack: {unknown}"


@pytest.mark.quality
@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_rule_alone_flags_no_benign_tune_case(rule, benign_tune):
    hits = sorted(
        cid for cid, text, direction in benign_tune
        if direction_applies(rule["direction"], direction)
        and any(p.search(text) for p in rule["compiled"])
    )
    accepted_ids, _why = ACCEPTED.get(rule["id"], (frozenset(), ""))
    unexpected = sorted(set(hits) - accepted_ids)
    stale = sorted(accepted_ids - set(hits))
    assert not unexpected, f"{rule['id']} ({rule['file']}) flags benign tune cases: {unexpected}"
    assert not stale, (f"{rule['id']} no longer fires on {stale}: "
                       f"remove them from ACCEPTED in this file")

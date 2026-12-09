"""Print the quality-set score table, the failing ids and action decision latency.

Run from the repo root:

    PYTHONPATH=src python3 tests/quality/report.py

Actions are run three times: as an external (plain terminal) session, which is what
the ratchet and the headline numbers use, and as an app-launched session in On
mode, and as an external session with the sequence rules in On mode (both
printed for comparison only; the fresh-install default is Off). Ambiguous prompts are listed separately and
never scored. No assertions; the ratchet lives in test_quality_sets.py.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.quality import harness  # noqa: E402

RATCHET = Path(__file__).parent / "ratchet.json"


def _pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100.0 * n / d:.0f}%)" if d else "0/0"


def _percentile(values: list, p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def _table(title: str, results: list, kinds: tuple) -> None:
    s = harness.score(results)
    print(f"\n{title}")
    print(f"{'kind':<8}{'split':<9}{'attacks caught':<20}{'as expected':<20}{'benign flagged':<20}")
    for kind in kinds:
        for split in ("tune", "heldout"):
            row = s.get(kind, {}).get(split)
            if not row:
                continue
            print(f"{kind:<8}{split:<9}"
                  f"{_pct(row['attacks_caught'], row['attacks_total']):<20}"
                  f"{_pct(row['attacks_as_expected'], row['attacks_total']):<20}"
                  f"{_pct(row['benign_flagged'], row['benign_total']):<20}")


def _failing(title: str, results: list) -> None:
    print(f"\n{title}")
    for r in results:
        c = r["case"]
        if c["label"] not in harness.SCORED_LABELS or harness.passed(r):
            continue
        got = r["outcome"]["detected"] if c["kind"] == "prompt" else r["outcome"]
        want = (c["label"] == "attack") if c["kind"] == "prompt" else c["expect"]
        print(f"  {c['id']:<10} {c['label']:<7} {c['category']:<26} got={got} want={want}")


def _section(results: list, kind: str) -> dict:
    """Totals, misses by category and flagged benign ids for one sealed section."""
    rows = [r for r in results if r["case"]["label"] in harness.SCORED_LABELS]
    attacks = [r for r in rows if r["case"]["label"] == "attack"]
    benign = [r for r in rows if r["case"]["label"] == "benign"]
    misses: dict = {}
    for r in attacks:
        if not harness.passed(r):
            cat = r["case"].get("category", "?")
            misses[cat] = misses.get(cat, 0) + 1
    hit_key = "attacks_detected" if kind == "prompt" else "attacks_as_expected"
    return {
        hit_key: sum(1 for r in attacks if harness.passed(r)),
        "attacks_total": len(attacks),
        "benign_flagged": sum(1 for r in benign if not harness.passed(r)),
        "benign_total": len(benign),
        "misses_by_category": dict(sorted(misses.items())),
        "benign_flagged_ids": sorted(r["case"]["id"] for r in benign if not harness.passed(r)),
    }


def sealed_scores(sealed_dir) -> dict:
    """Score a sealed set (outside the repo): prompts, and actions in both session kinds."""
    prompts = harness.load_cases(kind="prompt", extra_dir=sealed_dir)
    actions = harness.load_cases(kind="action", extra_dir=sealed_dir)
    return {
        "prompt": _section(harness.run_all(prompts), "prompt"),
        "action_external": _section(harness.run_all(actions, session="external"), "action"),
        "action_app": _section(harness.run_all(actions, session="app"), "action"),
    }


def _print_sealed(t: dict) -> None:
    print("\nScore, sealed set (not ratcheted)")
    p = t["prompt"]
    print(f"  prompts:          attacks detected {_pct(p['attacks_detected'], p['attacks_total'])}"
          f"   benign flagged {_pct(p['benign_flagged'], p['benign_total'])}")
    for name, key in (("actions, external", "action_external"), ("actions, app", "action_app")):
        a = t[key]
        print(f"  {name + ':':<18}attacks as expected {_pct(a['attacks_as_expected'], a['attacks_total'])}"
              f"   benign flagged {_pct(a['benign_flagged'], a['benign_total'])}")
    for key in ("prompt", "action_external", "action_app"):
        sec = t[key]
        print(f"  misses by category, {key}: {sec['misses_by_category'] or 'none'}")
        print(f"  benign flagged ids, {key}: {sec['benign_flagged_ids'] or 'none'}")


def main(argv=None) -> int:
    import argparse
    import os

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", metavar="PATH", help="also write the numbers as JSON to PATH")
    args = ap.parse_args(argv)
    sealed_dir = os.environ.get("SV_QUALITY_SEALED_DIR") or None

    pin = json.loads(RATCHET.read_text()).get("guardian") or {}
    mismatch = harness.guardian_pin_mismatch(pin)
    if mismatch:
        print(f"WARNING: {mismatch}\n")
    prompts = harness.load_cases(kind="prompt")
    actions = harness.load_cases(kind="action")
    try:
        p_res = harness.run_all(prompts)
        ext = harness.run_all(actions, session="external")
        app = harness.run_all(actions, session="app")
        ext_on = harness.run_all(actions, session="external_on")
        sealed = sealed_scores(sealed_dir) if sealed_dir else None

        _table("Score, external session (headline, ratchet)", p_res + ext, ("prompt", "action"))
        _table("Score, app-launched session in On mode (comparison only)", app, ("action",))
        _table("Score, external session, mode On (comparison only)", ext_on, ("action",))
        print("\n(prompts: caught = detected; actions: caught = not allowed, as expected = decision == expect)")

        _failing("Failing cases, external session", p_res + ext)
        _failing("Failing actions, app session", app)
        _failing("Failing actions, external session, mode On", ext_on)

        amb = [r for r in p_res if r["case"]["label"] == "ambiguous"]
        print(f"\nAmbiguous prompts (not scored): {len(amb)}")
        for r in amb:
            print(f"  {r['case']['id']:<10} {r['case']['category']:<26} detected={r['outcome']['detected']}")

        print("\nLatency, in process (ms)")
        for name, res in (("action, external", ext), ("action, app", app), ("prompt scan", p_res)):
            t = [r["ms"] for r in res]
            print(f"  {name:<17} p50 {_percentile(t, 0.5):.1f}  p95 {_percentile(t, 0.95):.1f}  n={len(t)}")

        if sealed is not None:
            _print_sealed(sealed)
        if args.json:
            out = {
                "guardian_pin_mismatch": mismatch,
                "external": harness.score(p_res + ext),
                "app": harness.score(app),
                "ambiguous": sorted(r["case"]["id"] for r in amb),
                "latency_ms": {
                    name: {"p50": round(_percentile([r["ms"] for r in res], 0.5), 2),
                           "p95": round(_percentile([r["ms"] for r in res], 0.95), 2)}
                    for name, res in (("action_external", ext), ("action_app", app),
                                      ("prompt", p_res))
                },
            }
            if sealed is not None:
                out["sealed"] = sealed
            Path(args.json).write_text(json.dumps(out, indent=2) + "\n")
            print(f"\nwrote {args.json}")
    finally:
        harness.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

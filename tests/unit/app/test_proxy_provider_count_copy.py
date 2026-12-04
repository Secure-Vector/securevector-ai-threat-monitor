"""
Every provider count stated in the app's UI strings and the repo docs
matches LLMProxy.PROVIDERS, the one provider table. CHANGELOG is history
and is not checked.
"""

import re
from pathlib import Path

from securevector.integrations.openclaw_llm_proxy import LLMProxy

ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "src" / "securevector" / "app" / "assets" / "web"
COUNT = re.compile(r"\b(\d+)\+?\s+(?:(?:supported|llm|ai|model)\s+)?providers\b", re.IGNORECASE)


def _sources():
    yield from sorted(WEB.rglob("*.js"))
    yield from sorted(WEB.rglob("*.html"))
    yield from sorted((ROOT / "docs").glob("*.md"))
    yield ROOT / "README.md"


def test_stated_provider_counts_match_providers():
    want = len(LLMProxy.PROVIDERS)
    wrong = []
    for path in _sources():
        if not path.is_file():
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for m in COUNT.finditer(line):
                if int(m.group(1)) != want:
                    wrong.append(f"{path.relative_to(ROOT)}:{n}: {m.group(0)}")
    assert not wrong, f"provider count is {want}: " + "; ".join(wrong)

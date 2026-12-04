"""
Last-resort tool-call rules: the stop rules of the default action rules
(``services/action_rules.py``), always applied.

This module keeps its names for callers that import it. The rules are no
longer a list of exact strings here: ``LAST_RESORT_RULES`` lists the stop
rules with their reasons, and ``matches_last_resort`` asks the action rules
about a ``filesystem.read:<path>`` or ``bash:<command>`` id. ``/etc/passwd``
is world-readable and is no longer covered.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class LastResortRule:
    """One immutable last-resort rule."""

    tool_id: str
    effect: str  # always "deny"
    reason: str  # surfaced in audit + UI


def _rules() -> Tuple[LastResortRule, ...]:
    from securevector.app.services import action_rules as ar

    return tuple(
        LastResortRule(tool_id=r, effect="deny", reason=ar.MESSAGES[r]["reason"])
        for r in ar.RULE_ORDER if ar.EFFECTS[r] == "stop"
    )


LAST_RESORT_RULES: Tuple[LastResortRule, ...] = _rules()

_BY_ID = {r.tool_id: r for r in LAST_RESORT_RULES}
_HOME = "~"


def matches_last_resort(tool_id: str) -> Optional[LastResortRule]:
    """The stop rule that ``tool_id`` triggers, or None.

    ``filesystem.read:<path>`` is judged as a file read and ``bash:<command>``
    as a shell command, by the action rules. Any other id (a plain tool name
    such as ``Bash``) has no last-resort rule."""
    if not tool_id or not isinstance(tool_id, str):
        return None
    from securevector.app.services import action_rules as ar

    kind, sep, rest = tool_id.partition(":")
    if not sep or not rest:
        return None
    kind = kind.strip().lower()
    if kind == "filesystem.read":
        d = ar.decide("Read", {"file_path": rest}, cwd=None, home=None)
    elif kind == "bash":
        d = ar.decide("Bash", {"command": rest}, cwd=None, home=None)
    else:
        return None
    if d is None or d.effect != "stop":
        return None
    return _BY_ID.get(d.rule_id)


__all__ = ["LAST_RESORT_RULES", "LastResortRule", "matches_last_resort"]

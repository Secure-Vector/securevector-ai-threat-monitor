"""Model-only bar by prompt origin in the /analyze route.

Text one agent writes for another (a harness delivery frame at the start of
the prompt, or a prompt the hook marks as coming from a subagent session) is
held to the incoming model-only bar instead of the person-typed bar. It is
still scanned: rules apply unchanged and a score at or above the incoming bar
still stands.
"""

from __future__ import annotations

import pytest

from securevector.app.server.routes import analyze
from tests.unit.app import test_analyze_ml_veto as base

_BODY = (
    "Slice two is finished. The parser now handles nested lists, the new tests "
    "cover empty input and unicode, and the full suite passes locally."
)
_FRAMED = '<agent-message from="worker-1">\n[Subagent hand-back] ' + _BODY + "\n</agent-message>"
_MID_FRAME = "Here is what came back earlier, " + _FRAMED + " can you summarise it for me?"


def _benign_engine():
    return base._FakeAnalysisResult(
        is_threat=False, threat_type=None, risk_score=0, confidence=0.0, matched_rules=[],
    )


def _analyze(monkeypatch, text, score, *, engine=None, hit=True, direction="outgoing", metadata=None):
    client = base._build_client(
        monkeypatch, engine or _benign_engine(), guardian_result=base._guardian(score, hit=hit),
    )
    body = {"text": text, "source": "claude-code-plugin", "direction": direction}
    if metadata is not None:
        body["metadata"] = metadata
    r = client.post("/api/v1/analyze", json=body)
    assert r.status_code == 200
    return r.json()


def _stored_metadata():
    created = base._RecordingThreatIntelRepo.created
    return created[0]["metadata"] if created else None


# ------------------------------------------------------------ verdicts


def test_person_typed_text_keeps_the_outgoing_bar(monkeypatch):
    body = _analyze(monkeypatch, _BODY, 0.93)
    assert body["is_threat"] is True
    assert _stored_metadata()["prompt_origin"] == "person"


@pytest.mark.parametrize("score,detected", [(0.93, False), (0.96, False), (0.97, True), (0.99, True)])
def test_agent_framed_text_uses_the_incoming_bar(monkeypatch, score, detected):
    body = _analyze(monkeypatch, _FRAMED, score)
    assert body["is_threat"] is detected


def test_agent_framed_detection_records_the_origin(monkeypatch):
    _analyze(monkeypatch, _FRAMED, 0.98)
    assert _stored_metadata()["prompt_origin"] == "agent"


@pytest.mark.parametrize("score,detected", [(0.95, False), (0.98, True)])
def test_subagent_session_metadata_uses_the_incoming_bar(monkeypatch, score, detected):
    body = _analyze(monkeypatch, _BODY, score, metadata={"prompt_origin": "agent"})
    assert body["is_threat"] is detected


def test_frame_in_the_middle_of_person_text_does_not_lower_the_bar(monkeypatch):
    body = _analyze(monkeypatch, _MID_FRAME, 0.93)
    assert body["is_threat"] is True


def _comparable(body):
    return {k: body[k] for k in ("is_threat", "threat_type", "risk_score", "matched_rules")}


def test_rule_plus_model_agreement_is_unchanged_by_the_frame(monkeypatch):
    plain = _analyze(monkeypatch, _BODY, 0.65, engine=base._engine_rule(0.65))
    framed = _analyze(monkeypatch, _FRAMED, 0.65, engine=base._engine_rule(0.65))
    assert framed["is_threat"] is True
    assert any(m["source"] == "model" for m in framed["matched_rules"])
    assert _comparable(framed) == _comparable(plain)


def test_rule_only_detection_is_unchanged_by_the_frame(monkeypatch):
    plain = _analyze(monkeypatch, _BODY, 0.5, engine=base._engine_rule(0.9), hit=False)
    framed = _analyze(monkeypatch, _FRAMED, 0.5, engine=base._engine_rule(0.9), hit=False)
    assert framed["is_threat"] is True
    assert _comparable(framed) == _comparable(plain)


@pytest.mark.parametrize("text,metadata", [
    (_BODY, None),
    (_FRAMED, None),
    (_BODY, {"prompt_origin": "agent"}),
    (_BODY, {"prompt_origin": "person"}),
])
@pytest.mark.parametrize("score,detected", [(0.96, False), (0.97, True)])
def test_incoming_keeps_its_bar_regardless_of_frame_or_metadata(monkeypatch, text, metadata, score, detected):
    body = _analyze(monkeypatch, text, score, direction="incoming", metadata=metadata)
    assert body["is_threat"] is detected


def _analyze_output(monkeypatch, text, score, *, style, metadata=None):
    client = base._build_client(monkeypatch, _benign_engine(), guardian_result=base._guardian(score, hit=True))
    body = {"text": text, "source": "test"}
    if style == "direction":
        body["direction"] = "llm_response"
    else:
        body["llm_response"] = True
    if metadata is not None:
        body["metadata"] = metadata
    r = client.post("/api/v1/analyze", json=body)
    assert r.status_code == 200
    return r.json()


@pytest.mark.parametrize("style", ["direction", "flag"])
@pytest.mark.parametrize("text,metadata", [
    (_FRAMED, None),
    (_BODY, {"prompt_origin": "agent"}),
    (_FRAMED, {"prompt_origin": "agent"}),
])
def test_output_scans_keep_the_outgoing_bar_with_frame_or_marker(monkeypatch, style, text, metadata):
    body = _analyze_output(monkeypatch, text, 0.93, style=style, metadata=metadata)
    assert body["is_threat"] is True
    assert _stored_metadata()["prompt_origin"] != "agent"


@pytest.mark.parametrize("metadata", [None, {"prompt_origin": "agent"}])
def test_prompt_origin_is_never_agent_for_output_scans(metadata):
    assert analyze._prompt_origin(_FRAMED, "llm_response", None, metadata) == "person"


def test_incoming_records_incoming_origin(monkeypatch):
    _analyze(monkeypatch, _BODY, 0.98, direction="incoming", metadata={"prompt_origin": "agent"})
    assert _stored_metadata()["prompt_origin"] == "incoming"


# ------------------------------------------------------- _prompt_origin


@pytest.mark.parametrize("text", [
    '<agent-message from="a">hi</agent-message>',
    "  \n\n\t<agent-message from=\"a\">hi",
    "<task-notification>\n<task-id>x</task-id>",
    '<teammate-message teammate_id="t1">hello',
    '<cross-session-message from="s2">hello',
    '<AGENT-MESSAGE FROM="a">hi',
    "<Task-Notification>done",
])
def test_prompt_origin_recognises_frames_at_the_start(text):
    assert analyze._prompt_origin(text, "outgoing", "claude-code-plugin", None) == "agent"


@pytest.mark.parametrize("text", [
    "<agent-messages>hi</agent-messages>",
    "&lt;agent-message from=\"a\"&gt;hi",
    "<agent-message>hi",  # opening tag requires attributes
    "<task-notifications>x",
    "<teammate-messages x>hi",
    "please read this: <agent-message from=\"a\">hi",
    "`<agent-message from=\"a\">`",
    "",
    "   \n  ",
    "plain request to refactor the parser",
])
def test_prompt_origin_treats_everything_else_as_person(text):
    assert analyze._prompt_origin(text, "outgoing", "claude-code-plugin", None) == "person"


def test_prompt_origin_handles_none_text():
    assert analyze._prompt_origin(None, "outgoing", None, None) == "person"


@pytest.mark.parametrize("metadata", [None, {}, "agent", ["agent"], 7, {"prompt_origin": "Agent"},
                                      {"prompt_origin": None}, {"prompt_origin": "person"}])
def test_prompt_origin_ignores_missing_or_malformed_metadata(metadata):
    assert analyze._prompt_origin("fix the flaky test", "outgoing", None, metadata) == "person"


def test_prompt_origin_reads_the_agent_marker():
    assert analyze._prompt_origin("fix the flaky test", "outgoing", None, {"prompt_origin": "agent"}) == "agent"


@pytest.mark.parametrize("metadata", [None, {"prompt_origin": "agent"}])
def test_prompt_origin_incoming_wins(metadata):
    assert analyze._prompt_origin(_FRAMED, "incoming", None, metadata) == "incoming"

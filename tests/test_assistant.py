import json
from unittest.mock import patch

import pytest

from defensive_ai_config_auditor.assistant import ModelError, prepare, proposal, run_review

MODELS = ["ollama:sample", "cloud:example"]
DATA = {
    "model": MODELS[0],
    "domain": "docker",
    "text": "services:\n  PRIVATE_NAME:\n    image: PRIVATE_IMAGE\n    privileged: true\n    environment: [PRIVATE_ENV]\n# PRIVATE_NOTE\n",
}
ANSWER = {
    "decision": "review",
    "confidence": 0.8,
    "finding_ids": ["privileged-container"],
    "explanation": "Check this.",
    "recommendation": "Review.",
}


def test_projection_has_no_raw_user_metadata():
    data = prepare(DATA, MODELS)
    assert "PRIVATE" not in json.dumps(data)
    assert "privileged" in json.dumps(data)
    assert "rule_findings" not in json.dumps(prepare(dict(DATA, mode="compare"), MODELS))
    with pytest.raises(ModelError):
        prepare(DATA, [])


def test_confirmed_unchanged_review_only():
    data = prepare(DATA, MODELS)
    with patch(
        "defensive_ai_config_auditor.assistant._transport", return_value=(json.dumps(ANSWER), 3, 5)
    ) as call:
        with pytest.raises(ModelError):
            run_review(data, MODELS)
        data["confirm"] = True
        assert run_review(data, MODELS)["result"] == ANSWER
        data["request"]["model"] = MODELS[1]
        with pytest.raises(ModelError):
            run_review(data, MODELS)
        assert call.call_count == 1


@pytest.mark.parametrize(
    "response",
    [
        {},
        dict(ANSWER, confidence=2),
        dict(ANSWER, finding_ids=["other"]),
        dict(ANSWER, commands=["ignored"]),
    ],
)
def test_untrusted_model_cannot_supply_extra_fields(response):
    with patch(
        "defensive_ai_config_auditor.assistant._transport", return_value=(json.dumps(response), 2, 3)
    ):
        with pytest.raises(ModelError):
            run_review({**prepare(DATA, MODELS), "confirm": True}, MODELS)


def test_cloud_disabled_without_a_key(monkeypatch):
    monkeypatch.delenv("AUDITOR_API_KEY", raising=False)
    preview = prepare(dict(DATA, model=MODELS[1]), MODELS)
    with pytest.raises(ModelError):
        run_review({**preview, "confirm": True}, MODELS)


def test_local_patch_is_limited_to_allowed_rules():
    assert proposal(DATA)["text"] == DATA["text"].replace("privileged: true", "privileged: false")
    assert proposal(dict(DATA, rules=["root-user-default"]))["text"] == DATA["text"]

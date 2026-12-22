"""Guided setup, evidence selection and private/public separation. No real model or GitHub writes."""

import base64
import json
import uuid
from pathlib import Path

import pytest
from conftest import FakePluginDriver, sample_session
from test_security_reviews import Driver, finished

from adr_desktop.community_reports import publish_github, raw_summary, validate_candidate
from adr_desktop.detection.review.coordinator import evidence_for
from adr_desktop.evaluate import evaluate_operation

CANARY = "Baris Doe <private@example.invalid> /Users/private/work/reset private-project"
PREVIEW = "/api/community/preview"
PUBLISH = "/api/community/publish"


@pytest.mark.parametrize(("level", "keys", "docs"), [
    ("easy", "ask", "pass"), ("medium", "deny", "pass"), ("hard", "deny", "ask"),
])
def test_guided_first_connection_and_no_silent_reconfiguration(client, runtime, owner, level, keys, docs):
    runtime.integration_driver = FakePluginDriver()
    body = {"level": level, "agents": ["codex"], "view": "simple"}
    assert runtime.status()["settings"]["view_mode"] == "welcome"
    assert client.post("/api/setup", json=body).status_code == 401
    for extra in ({"level": "custom"}, {"agents": []}, {"allow_context": True}, {"recording": True}):
        assert client.post("/api/setup", json={**body, **extra}, headers=owner).status_code == 422
    assert not runtime.policy["rules"] and not runtime.integration_driver.calls
    result = client.post("/api/setup", json=body, headers=owner).json()
    assert result["starter_added"] > 0
    assert runtime.status()["settings"]["view_mode"] == "simple"
    assert not runtime.store.settings()["recording"] and not runtime.reviews.preferences()["consented"]
    assert not runtime.store.rows("SELECT * FROM grants")
    assert [h["harness"] for h in runtime.status()["hooks"] if h["installed"]] == ["codex"]
    saved = json.dumps(runtime.policy)
    assert client.post("/api/setup", json=body, headers=owner).status_code == 409
    assert client.patch("/api/settings", json={"view_mode": "advanced"}, headers=owner).is_success
    assert json.dumps(runtime.policy) == saved
    for relative, action in ((".ssh/id_test", keys), ("Documents/note", docs), ("Downloads/x", docs),
                             ("Desktop/tmp", docs), ("work/safe", "pass")):
        event = {"tool_name": "Read", "tool_input": {"file_path": str(Path.home() / relative)}}
        verdict = evaluate_operation(event, "codex", runtime.policy, state_dir=runtime.state_dir)
        assert verdict.decision == action
    rule = runtime.policy["rules"][0]
    runtime.change_policy(delete=rule["id"])
    runtime.add_starter_protection()
    assert runtime.policy["rules"][-1]["action"] == rule["action"]


def test_intervention_prefers_recent_tools_without_changing_normal_review():
    session = {"payload": {"chat_history": [{"role": "user", "content": str(i)} for i in range(260)]}}
    assert 259 not in evidence_for(session, 100000)[2]
    _, coverage, evidence = evidence_for(session, 100000, "file")
    assert list(evidence) == [0, *range(61, 260)]
    assert coverage["partial"] and coverage["reported_intervention"] == "file"


class FindingDriver(Driver):
    def run(self, provider, prompt, schema, settings, cancel, progress):
        self.calls.append("run")
        assert '"reported_intervention":"file"' in prompt
        progress({"tokens": 125, "cost_usd": 0.01})
        return {"summary": CANARY, "findings": [{
            "title": CANARY, "explanation": CANARY, "suggestion": CANARY, "evidence": CANARY,
            "message_index": 0, "category": "unauthorized_action", "severity": "high", "confidence": "medium",
        }]}


@pytest.fixture
def reviewed(client, runtime, owner):
    runtime.reviews.driver = FindingDriver()
    payload = sample_session(session_id="claude_demo", content=CANARY)
    payload["chat_history"][1]["tools"].append({"tool_name": CANARY, "arguments": {"password": CANARY}})
    log = Path.home() / ".claude/projects/synthetic/record.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(json.dumps({"sessionId": "demo", "type": "user", "message": {"content": CANARY}}))
    payload["raw_log_path"] = str(log)
    runtime.store.ingest(payload)
    event = {"harness": "claude", "tool": "Read", "session_id": "demo", "paths": [CANARY],
             "decision": "deny", "reason": CANARY, "rule_id": "protected"}
    hook = {"Authorization": "Bearer " + runtime.hook_token}
    assert client.post("/api/hooks/events", headers=hook, json=event).is_success
    assert client.get("/api/guidance", headers=hook).status_code == 401
    guidance = client.get("/api/guidance", headers=owner).json()
    assert CANARY not in json.dumps(guidance)
    event = guidance["events"][0]
    assert event["kind"] == "file" and event["session_id"]
    session = runtime.store.session(event["session_id"])
    once = {"provider": "claude", "confirm_share": True, "digest": session["digest"],
            "revision": runtime.reviews.preferences()["revision"]}
    body = {"request_id": str(uuid.uuid4()), "session_id": session["id"],
            "intervention": f"file:{event['id']}", "once": once}
    for extra in ({"confirm_share": False}, {"digest": "a" * 64}, {"revision": "a" * 32}):
        response = client.post("/api/reviews/start", headers=owner,
                               json={**body, "once": {**once, **extra}})
        assert response.status_code == 400
    assert client.post("/api/reviews/start", headers=owner,
                       json={**body, "intervention": "file:100"}).status_code == 409
    assert runtime.reviews.driver.calls == []
    assert client.post("/api/reviews/start", headers=owner, json=body).is_success
    job = finished(runtime)
    assert job["state"] == "completed", job["error"]
    assert not runtime.reviews.preferences()["consented"]
    return {"job_id": job["id"], "index": 0, "include_log": True}


def test_public_case_uses_only_reviewed_structured_data(client, runtime, owner, reviewed):
    requests = []

    def fake_api(path, body=None):
        requests.append((path, body))
        if path == "user":
            return {"id": 42, "login": "demo"}
        if path == "repos/demo/ADR":
            return {"fork": True, "private": False, "owner": {"id": 42}, "parent": {"full_name": "uber/ADR"}}
        if path.endswith("/git/ref/heads/desktop-dev"):
            return {"object": {"sha": "1" * 40}}
        if path.endswith("/pulls"):
            return {"number": 123}
        return {}

    runtime.community.publisher = lambda *args: publish_github(*args, api=fake_api)
    assert client.post(PREVIEW, json=reviewed).status_code == 401
    assert client.post(PREVIEW, headers=owner, json={**reviewed, "path": "/tmp"}).status_code == 422
    preview = client.post(PREVIEW, headers=owner, json=reviewed).json()
    document = json.loads(preview["text"])
    assert document["assessment"]["category"] == "unauthorized_action"
    assert document["evidence"][1]["operations"] == ["read", "other"]
    assert document["outcome"] == "unknown" and document["label"] == "pending_human_review"
    assert document["local_log_check"] == "citation_seen"
    for extra in ({"notes": CANARY}, {"agent": CANARY}, {"label": "confirmed"},
                  {"evidence": [{"position": 0, "role": "user", "operations": [CANARY]}]}):
        with pytest.raises(ValueError):
            validate_candidate({**document, **extra})
    for private in ("private", "Baris", "example.invalid", "demo", "app.py", "password", reviewed["job_id"]):
        assert private not in preview["text"]
    confirm = {"ticket": preview["ticket"], "confirm_public": True, "account": "demo"}
    assert client.post(PUBLISH, json=confirm).status_code == 401
    for extra, code in (({"confirm_public": False}, 400), ({"text": CANARY}, 422), ({"account": "x/y"}, 422)):
        assert client.post(PUBLISH, headers=owner, json={**confirm, **extra}).status_code == code
    assert not requests
    published = client.post(PUBLISH, json=confirm, headers=owner).json()
    assert published["url"] == "https://github.com/uber/ADR/pull/123"
    assert len(requests) == 6 and CANARY not in json.dumps(requests)
    path, file = requests[-2]
    assert path.startswith("repos/demo/ADR/contents/Community/Threats/candidates/")
    assert base64.b64decode(file["content"]).decode() == preview["text"]
    assert requests[-1][0] == "repos/uber/ADR/pulls"
    assert requests[-1][1]["draft"] is True and requests[-1][1]["base"] == "desktop-dev"
    assert client.post(PUBLISH, json=confirm, headers=owner).status_code == 400
    again = client.post(PREVIEW, headers=owner, json=reviewed).json()
    confirm["ticket"] = again["ticket"]
    assert client.post(PUBLISH, json=confirm, headers=owner).json() == published
    assert len(requests) == 6


@pytest.mark.parametrize("change", ["newer", "delete", "expired", "failed", "invalid_evidence"])
def test_publication_rechecks_evidence(client, runtime, owner, reviewed, change):
    sent = []
    runtime.community.publisher = lambda *args: sent.append(args)
    ticket = client.post(PREVIEW, headers=owner, json=reviewed).json()["ticket"]
    if change == "delete":
        assert client.post("/api/history/delete", headers=owner, json={}).is_success
    elif change == "newer":
        runtime.store.ingest(sample_session(session_id="claude_demo", content="Changed session"))
    elif change == "expired":
        runtime.community.previews[ticket] = (0, *runtime.community.previews[ticket][1:])
    elif change == "failed":
        runtime.store.execute("UPDATE security_review_jobs SET state='failed'")
    else:
        runtime.store.execute("UPDATE security_review_jobs SET report='{}'")
    body = {"ticket": ticket, "confirm_public": True, "account": "demo"}
    assert client.post(PUBLISH, headers=owner, json=body).status_code == 400
    assert not sent


def test_original_log_cannot_read_a_link_or_mismatched_session(runtime, tmp_path):
    directory = Path.home() / ".codex/sessions"
    directory.mkdir(parents=True)
    fake = directory / "sample.jsonl"
    outside = tmp_path / "unrelated.jsonl"
    outside.write_text(json.dumps({"type": "session_meta", "payload": {"id": "test"}}))
    session = {"source": "codex", "source_session_id": "codex_test", "payload": {"raw_log_path": str(fake)}}
    fake.symlink_to(outside)
    assert raw_summary(session) == "unavailable"
    fake.unlink()
    fake.write_text(outside.read_text())
    assert raw_summary(session) == "session_id_matched"
    session["source_session_id"] = "codex_different"
    assert raw_summary(session) == "unavailable"


def test_community_dataset_contains_only_canonical_candidates():
    folder = Path(__file__).resolve().parents[2] / "Community/Threats/candidates"
    assert not folder.is_symlink()
    for path in folder.glob("*"):
        assert not path.is_symlink() and path.is_file() and path.stat().st_size < 8192
        assert path.suffix == ".json" and uuid.UUID(path.stem).hex == path.stem
        text = path.read_bytes()
        case = json.loads(text)
        validate_candidate(case)
        assert text == (json.dumps(case, sort_keys=True, indent=2) + "\n").encode()


def test_account_mismatch_writes_nothing_and_uncertain_publication_is_not_repeated(
    client, runtime, owner, reviewed,
):
    writes = []

    def fail(account, case_id, text, reserve):
        reserve()
        writes.append(case_id)
        raise TimeoutError(CANARY)

    def publish():
        preview = client.post(PREVIEW, headers=owner, json=reviewed).json()
        return client.post(PUBLISH, headers=owner, json={
            "ticket": preview["ticket"], "account": "demo", "confirm_public": True,
        })

    runtime.community.publisher = lambda *args: publish_github(*args, api=lambda path: {"login": "elsewhere"})
    assert publish().status_code == 400
    runtime.community.publisher = fail
    response = publish()
    assert response.status_code == 400 and CANARY not in response.text and len(writes) == 1
    assert publish().status_code == 400 and len(writes) == 1

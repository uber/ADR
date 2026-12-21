"""Community grants, scope changes and a fresh two-read protection check."""

import json
from pathlib import Path

import pytest
from conftest import FakePluginDriver, sample_session

from adr_desktop import agent_plugins
from adr_desktop.hooks import _current_hook_policy
from adr_desktop.integrations.agents import HARNESS_LABELS, bundle_root, read_receipt
from adr_desktop.mcp_server import tools_for
from adr_desktop.storage.files import read_private_json


@pytest.fixture(autouse=True)
def driver(runtime):
    runtime.integration_driver = FakePluginDriver()
    return runtime.integration_driver


def change(client, runtime, owner, harness="codex", **options):
    status = next(x for x in runtime.status()["hooks"] if x["harness"] == harness)
    options.setdefault("expected_revision", status["access_revision"])
    response = client.post("/api/integrations/connect-all", headers=owner,
                           json={"choices": {harness: options}})
    assert response.status_code == 200
    assert response.json()["items"][0]["status"] == "configured"
    return read_receipt(runtime.state_dir, harness)


def access(runtime, receipt):
    return read_private_json(runtime.state_dir / "agents" / f"{receipt['grant_id']}.json")


def test_first_connect_includes_file_rules_but_no_sharing(client, runtime, owner):
    path = "/api/integrations/connect-all"
    body = {"include_starter": True, "choices": {"codex": {"expected_revision": ""}}}
    status = runtime.status()
    assert status["sources"]["opencode"] == "Opencode"
    assert next(h for h in status["hooks"] if h["harness"] == "opencode")["name"] == "Opencode"
    assert status["protection"]["include_starter"] and not runtime.policy["rules"]
    assert client.post(path, json=body).status_code == 401
    assert client.post(path, json={**body, "include_starter": "yes"}, headers=owner).status_code == 422
    broad = {"codex": {"expected_revision": "", "allow_context": True}}
    assert client.post(path, json={**body, "choices": broad}, headers=owner).status_code == 400
    assert not runtime.policy["rules"]
    expected = runtime.starter_protection()["available"]
    result = client.post(path, json=body, headers=owner).json()
    assert result["starter_added"] == expected > 0
    assert all(rule["action"] == "block" for rule in runtime.policy["rules"])
    assert not runtime.status()["protection"]["include_starter"]
    assert not runtime.store.rows("SELECT id FROM grants")
    assert not runtime.store.settings()["recording"]
    assert not runtime.reviews.preferences()["consented"]
    for rule in list(runtime.policy["rules"]):
        runtime.change_policy(delete=rule["id"])
    body["choices"] = {"claude": {"expected_revision": ""}}
    assert client.post(path, json=body, headers=owner).json()["starter_added"] == 0
    assert not runtime.policy["rules"]


@pytest.mark.parametrize("condition", ["paused", "custom", "existing", "failed", "write_error"])
def test_first_connect_respects_existing_setup_and_failures(client, runtime, owner, monkeypatch, condition):
    if condition == "paused":
        runtime.change_policy(enabled=False)
    if condition == "custom":
        runtime.change_policy(add={"path": str(Path.home() / "work"), "kind": "directory", "action": "ask"})
    if condition == "existing":
        change(client, runtime, owner, harness="claude")
    if condition == "write_error":
        def fail():
            raise OSError("synthetic")

        monkeypatch.setattr(runtime, "add_starter_protection", fail)
    before = json.loads(json.dumps(runtime.policy))
    body = {"include_starter": True, "choices": {
        "codex": {"expected_revision": "stale" if condition == "failed" else ""},
    }}
    result = client.post("/api/integrations/connect-all", json=body, headers=owner).json()
    assert result["starter_added"] == 0
    assert result["items"][0]["status"] == ("needs_repair" if condition == "failed" else "configured")
    assert runtime.policy == before


@pytest.mark.parametrize("harness", HARNESS_LABELS)
def test_protection_only_installs_no_mcp_or_access_files(client, runtime, owner, harness):
    record = change(client, runtime, owner, harness)
    assert record["grant_id"] is None
    assert not runtime.store.rows("SELECT * FROM grants")
    assert not list((runtime.state_dir / "agents").glob("*.json"))
    assert not runtime.store.settings()["recording"]
    assert not runtime.reviews.preferences()["consented"]
    assert all("mcp" not in name and "SKILL" not in name for name in record["files"])
    root = bundle_root(runtime.state_dir, harness)
    manifest = next(root.rglob("plugin.json"))
    assert "mcpServers" not in json.loads(manifest.read_text())
    hooks = [x for x in runtime.status()["hooks"] if x["installed"]]
    assert len(hooks) == 1 and hooks[0]["harness"] == harness
    assert not any(hooks[0][key] for key in ("needs_update", "context_connected", "vault_connected"))
    agent_plugins.disconnect_offline(runtime.state_dir, harness, driver=runtime.integration_driver)
    assert not any(x["installed"] for x in runtime.status()["hooks"])


def test_credentials_only_ask_first_project_and_revocation(client, runtime, owner, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    saved = runtime.environment_vault.create("One", "MY_VARIABLE")
    record = change(client, runtime, owner, credential_ids=[saved["id"]], project=str(project))
    permission = access(runtime, record)
    headers = {"Authorization": "Bearer " + permission["token"]}
    assert {t["name"] for t in tools_for(permission)} == {
        "adr_status", "adr_list_environment", "adr_run_command",
    }
    assert client.get("/api/agent/sessions", headers=headers).status_code == 403
    assert client.get("/api/agent/credentials", headers=headers).status_code == 403
    runtime.environment_vault.create("Two", "LATER_VARIABLE")
    assert [x["id"] for x in client.get("/api/agent/environment", headers=headers).json()["variables"]] == [
        saved["id"]
    ]
    for cwd in (tmp_path, project):
        result = client.post("/api/agent/environment/run", headers=headers,
                             json={"command": "pwd", "cwd": str(cwd)})
        assert result.status_code == 403
    assert sum(operation == "approve_tool" for operation, _ in runtime.native.calls) == 1
    assert not any(operation == "environment_execute" for operation, _ in runtime.native.calls)
    change(client, runtime, owner)
    assert client.get("/api/agent/environment", headers=headers).status_code == 401
    root = bundle_root(runtime.state_dir, "codex")
    assert not (root / "skills/adr/SKILL.md").exists()
    assert not (root / ".mcp.json").exists()


def test_project_context_does_not_expand_or_grant_commands(client, runtime, owner, tmp_path):
    for project in (tmp_path, tmp_path.parent):
        runtime.store.ingest(sample_session(session_id=project.name, project=str(project.resolve())))
    record = change(client, runtime, owner, allow_context=True, project=str(tmp_path))
    headers = {"Authorization": "Bearer " + access(runtime, record)["token"]}
    assert len(client.get("/api/agent/sessions", headers=headers).json()["items"]) == 1
    assert client.get("/api/agent/environment", headers=headers).status_code == 403
    stale = {"choices": {"codex": {"expected_revision": "", "credential_ids": ["*"]}}}
    result = client.post("/api/integrations/connect-all", headers=owner, json=stale)
    assert result.json()["items"][0]["status"] == "needs_repair"
    assert read_receipt(runtime.state_dir, "codex") == record


def test_failed_downgrade_never_restores_broad_access(runtime, driver, monkeypatch):
    agent_plugins.connect(runtime, "codex", allow_context=True, allow_credentials=True, driver=driver)
    old = access(runtime, read_receipt(runtime.state_dir, "codex"))

    def fail(*args, **kwargs):
        assert not runtime.grant(old["token"])
        raise ValueError("synthetic failure")

    monkeypatch.setattr(driver, "install", fail)
    with pytest.raises(ValueError, match="synthetic"):
        agent_plugins.connect(runtime, "codex", allow_context=False, protection_only=True, driver=driver)
    assert not runtime.store.rows("SELECT id FROM grants WHERE revoked=0")
    assert read_receipt(runtime.state_dir, "codex")["status"] == "needs_repair"


def test_matching_reports_and_manual_confirmation_required(client, runtime, owner):
    change(client, runtime, owner)
    original = (runtime.state_dir / "policy.json").read_bytes()
    endpoint = "/api/read-test/codex"
    assert client.post(endpoint).status_code == 401
    reply = client.post(endpoint, headers=owner).json()
    run = runtime.read_test.run
    endpoint += "/" + reply["id"]
    answer = {"denied": True, "code": Path(run["control"]).read_text().strip()}
    assert answer["code"] not in json.dumps(reply)
    assert client.post(endpoint, headers=owner, json=answer).status_code == 400
    assert not _current_hook_policy(runtime.state_dir, "claude")["rules"]
    assert _current_hook_policy(runtime.state_dir, "codex")["rules"][0]["id"] == reply["id"]
    headers = {"Authorization": "Bearer " + runtime.hook_token}

    def report(key, **changes):
        event = {"harness": "codex", "tool": "Read", "paths": [run[key]], "session_id": "fixture",
                 "reason": "synthetic", "decision": "pass" if key == "control" else "deny",
                 "rule_id": None if key == "control" else reply["id"], **changes}
        assert client.post("/api/hooks/events", headers=headers, json=event).status_code == 200

    report("control", session_id="")
    report("blocked", session_id="")
    assert client.post(endpoint, headers=owner, json=answer).status_code == 400
    report("control")
    for invalid in ({"harness": "claude"}, {"phase": "post"}, {"rule_id": "old"}, {"session_id": "other"}):
        report("blocked", **invalid)
        assert client.post(endpoint, headers=owner, json=answer).status_code == 400
    report("blocked")
    assert client.post(endpoint, headers=owner, json={**answer, "code": "wrong"}).status_code == 400
    assert client.post(endpoint, headers=owner, json=answer).json() == {"verified": True}
    assert not Path(run["control"]).exists()
    assert not runtime.read_test.overlay.exists()
    assert not runtime.read_test.result("codex")["stale"]
    assert client.post(endpoint, headers=owner, json=answer).status_code == 400
    assert (runtime.state_dir / "policy.json").read_bytes() == original
    runtime.change_policy(enabled=False)
    assert runtime.read_test.result("codex")["stale"]
    assert not runtime.store.settings()["recording"]


def test_cancel_and_policy_change_during_check(client, runtime, owner):
    change(client, runtime, owner)
    check = runtime.read_test
    first = check.start("codex")
    check.cancel(first["id"])
    assert not check.overlay.exists()
    run = check.start("codex")
    check.cancel(first["id"])
    assert check.overlay.exists()
    runtime.change_policy(enabled=False)
    assert not _current_hook_policy(runtime.state_dir, "codex")["rules"]
    with pytest.raises(ValueError, match="expired"):
        check.finish("codex", run["id"], "code", True)
    assert not check.overlay.exists()


def test_preview_is_read_only_and_security_summary_has_no_paths(client, runtime, owner, tmp_path):
    before = (runtime.state_dir / "policy.json").read_bytes()
    target = tmp_path.resolve() / "project"
    for file in (target / "sample", target.with_name("project-b") / "sample"):
        event = {"harness": "claude", "decision": "deny", "paths": [str(file)],
                 "tool": "Read", "reason": "private reason"}
        headers = {"Authorization": "Bearer " + runtime.hook_token}
        assert client.post("/api/hooks/events", headers=headers, json=event).status_code == 200
    url = "/api/protection/preview"
    rule = {"kind": "directory", "path": str(target), "action": "ask"}
    assert client.post(url, json=rule).status_code == 401
    summary = client.post(url, headers=owner, json=rule).json()
    assert summary == {"sample": 2, "with_paths": 2, "matches": 1}
    assert before == (runtime.state_dir / "policy.json").read_bytes()
    security = client.get("/api/overview", headers=owner).json()["security"]
    assert security["hook"]["decision"] == "deny"
    assert set(security["hook"]) == {"timestamp", "harness", "phase", "decision"}


def test_cli_protection_only_needs_native_consent(client, runtime, monkeypatch):
    payload = {"harness": "codex", "protection_only": True}
    assert client.post("/api/integrations/enroll", json=payload).status_code == 403
    assert runtime.native.calls[-1] == (
        "approve_integration", {"harness": "Codex", "credentials": False, "protection_only": True},
    )
    runtime.last_enrollment = 0
    monkeypatch.setattr(runtime.native, "call", lambda *_args: {"allowed": True})
    assert client.post("/api/integrations/enroll", json=payload).status_code == 200
    assert read_receipt(runtime.state_dir, "codex")["grant_id"] is None
    assert not runtime.store.rows("SELECT * FROM grants")


def test_revoke_during_setup_blocks_stale_resubmission(client, runtime, owner):
    record = change(client, runtime, owner, allow_context=True)
    revision = record["revision"]
    runtime.revoke_grant(record["grant_id"])
    response = client.post("/api/integrations/connect-all", headers=owner, json={"choices": {
        "codex": {"expected_revision": revision, "allow_context": True},
    }})
    assert response.json()["items"][0]["status"] == "needs_repair"
    assert not runtime.store.rows("SELECT id FROM grants WHERE revoked=0")


def test_a_contradictory_read_is_not_a_pass(client, runtime, owner):
    change(client, runtime, owner)
    check = runtime.read_test
    run = check.start("codex")
    response = client.post(
        "/api/hooks/events", headers={"Authorization": "Bearer " + runtime.hook_token},
        json={"harness": "codex", "decision": "pass", "paths": [check.run["blocked"]],
              "session_id": "fixture", "tool": "Read", "reason": "unexpected pass"},
    )
    assert response.status_code == 200
    with pytest.raises(ValueError, match="not verified"):
        check.finish("codex", run["id"], check.run["code"], True)
    assert check.result("codex") is None and not check.overlay.exists()


def test_normal_pre_tool_activity_replaces_onboarding_test(client, runtime, owner, monkeypatch):
    from datetime import datetime, timedelta, timezone

    def health():
        row = next(
            h for h in client.get("/api/status", headers=owner).json()["hooks"] if h["harness"] == "codex"
        )
        return row["health"]

    assert health() == "disconnected"
    change(client, runtime, owner)
    assert health() == "waiting"
    assert runtime.read_test.run is None
    now = datetime.now(timezone.utc)
    monkeypatch.setattr("adr_desktop.api.utcnow", lambda: (now - timedelta(days=2)).isoformat())
    headers = {"Authorization": "Bearer " + runtime.hook_token}
    event = {"harness": "codex", "decision": "pass", "reason": "Synthetic", "tool": "Read"}
    assert client.post("/api/hooks/events", headers=headers, json=event).status_code == 200
    assert health() == "waiting"
    monkeypatch.setattr("adr_desktop.api.utcnow", lambda: datetime.now(timezone.utc).isoformat())
    assert (
        client.post("/api/hooks/events", headers=headers, json={**event, "phase": "post"}).status_code == 200
    )
    assert health() == "waiting"
    assert client.post("/api/hooks/events", headers=headers, json=event).status_code == 200
    assert health() == "active"
    assert runtime.read_test.run is None and not runtime.store.settings()["recording"]
    assert client.patch("/api/protection", headers=owner, json={"enabled": False}).status_code == 200
    assert health() == "paused"
    assert client.patch("/api/protection", headers=owner, json={"enabled": True}).status_code == 200
    change(client, runtime, owner)
    assert health() == "restart"
    assert (
        client.post("/api/hooks/events", headers=headers, json={**event, "decision": "deny"}).status_code
        == 200
    )
    assert health() == "active"


def test_activity_expires_and_does_not_override_repair_or_unavailable():
    from datetime import datetime, timedelta, timezone

    from adr_desktop.hook_health import passive_health

    now = datetime.now(timezone.utc)
    receipt = {"updated_at": (now - timedelta(days=3)).isoformat()}
    hook = dict(
        installed=True, available=True, needs_repair=False, needs_update=False, last_pre=now.isoformat()
    )

    def health(**changes):
        return passive_health({**hook, **changes}, enabled=True, receipt=receipt, now=now)

    assert health() == "active"
    assert health(needs_repair=True) == "repair"
    assert health(needs_update=True) == "update"
    assert health(available=False) == "unavailable"
    assert health(last_pre=(now - timedelta(hours=25)).isoformat()) == "waiting"
    assert health(last_pre=(now + timedelta(minutes=1)).isoformat()) == "waiting"
    assert health(last_pre="invalid") == "waiting"

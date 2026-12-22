"""Offline wire fixtures for Community hooks. No agent enrollment, network or model required."""

import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import FakePluginDriver

from adr_desktop import agent_plugins, hook_health, hooks
from adr_desktop.evaluate import evaluate_operation
from adr_desktop.guard import install_guard, publish_target
from adr_desktop.integrations.agents import bundle_root, configuration_path, read_receipt
from adr_desktop.integrations.events import hook_output
from adr_desktop.protection.contracts import Decision


def invoke(runtime, guard, harness, event, phase="pre"):
    result = subprocess.run(
        [str(guard), harness, str(runtime.state_dir), phase],
        input=json.dumps(event), text=True, capture_output=True, timeout=7, check=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("tool,fields", [
    ("Read", {"type", "file"}), ("Bash", {"stdout", "stderr", "interrupted", "isImage"}),
    ("Edit", {"filePath", "oldString", "newString", "structuredPatch", "originalFile",
              "userModified", "replaceAll"}),
    ("Write", {"type", "filePath", "content", "structuredPatch", "originalFile"}),
    ("Grep", {"mode", "filenames", "numFiles", "content"}),
    ("Glob", {"filenames", "numFiles", "durationMs", "truncated"}),
    ("WebFetch", {"durationMs", "bytes", "url", "code", "codeText", "result"}),
    ("WebSearch", {"query", "results", "durationSeconds"}), ("mcp__sample__test", None),
    ("Unrecognized", None),
])
def test_claude_native_and_python_use_closed_output_shapes(runtime, tool, fields):
    marker = "ghp_" + "a" * 36
    event = {"tool_name": tool, "tool_input": {}, "tool_response": {"content": marker},
             "hook_event_name": "PostToolUse", "session_id": "fixture"}
    actual = invoke(runtime, install_guard(runtime.state_dir), "claude", event, "post")
    assert actual == hook_output(Decision("deny", marker, tool=tool, phase="post"), "claude")
    assert marker not in json.dumps(actual)
    if tool == "Unrecognized":
        assert actual["continue"] is False and "hookSpecificOutput" not in actual
        return
    replacement = actual["hookSpecificOutput"]["updatedToolOutput"]
    if fields:
        assert set(replacement) == fields
    else:
        assert isinstance(replacement, str)
    if tool == "Read":
        assert replacement["type"] == "text"
        assert set(replacement["file"]) == {"filePath", "content", "numLines", "startLine", "totalLines"}


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
@pytest.mark.parametrize("stopped", [None, False, True], ids=["legacy", "completed", "interrupted"])
def test_claude_search_results_with_optional_stop_marker(runtime, tool, stopped):
    # SDK 0.3.355 adds stoppedByMessage to both search outputs. A partial
    # result still needs checking; never copy the original fields into a rewrite.
    guard = install_guard(runtime.state_dir)
    output = {"filenames": ["example.txt"], "numFiles": 1}
    if tool == "Glob":
        output.update(durationMs=12, truncated=False)
    else:
        output.update(mode="content", content="ordinary text")
    if stopped is not None:
        output["stoppedByMessage"] = stopped
    event = {"tool_name": tool, "tool_input": {"pattern": "example"}, "tool_response": output,
             "hook_event_name": "PostToolUse", "session_id": "fixture"}
    assert invoke(runtime, guard, "claude", event, "post") == {}

    marker = "ghp_" + "a" * 36
    if tool == "Glob":
        output["filenames"] = [marker]
    else:
        output["content"] = marker
    actual = invoke(runtime, guard, "claude", event, "post")
    assert actual == hook_output(Decision("deny", marker, tool=tool, phase="post"), "claude")
    replacement = actual["hookSpecificOutput"]["updatedToolOutput"]
    assert replacement["filenames"] == [] and replacement["numFiles"] == 0
    assert "stoppedByMessage" not in replacement
    assert marker not in json.dumps(actual)


def test_bad_claude_post_selector_cannot_echo_or_allow(runtime):
    guard = install_guard(runtime.state_dir)
    publish_target(runtime.state_dir, [sys.executable, "-c", "print('claude:unexpected')"])
    result = invoke(runtime, guard, "claude", {}, "post")
    assert result["continue"] is False and "unexpected" not in json.dumps(result)
    result = invoke(runtime, guard, "claude", {})
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("harness", ["claude", "codex"])
def test_only_owned_claude_pre_and_prompt_hooks_block_on_launcher_failure(runtime, harness):
    target = configuration_path(harness)
    target.parent.mkdir(parents=True, exist_ok=True)
    other = {"hooks": [{"type": "command", "command": "echo other"}]}
    target.write_text(json.dumps({"hooks": {"PreToolUse": [other]}}))
    hooks.install(harness, runtime.state_dir)
    direct = json.loads(target.read_text())["hooks"]
    assert direct["PreToolUse"][0] == other
    agent_plugins.connect(runtime, harness, allow_context=False, protection_only=True,
                          driver=FakePluginDriver())
    root = bundle_root(runtime.state_dir, harness)
    plugin = json.loads((root / "hooks/hooks.json").read_text())["hooks"]
    for groups in (direct, plugin):
        for phase in ("PreToolUse", "UserPromptSubmit", "PostToolUse"):
            expected = "block" if harness == "claude" and phase != "PostToolUse" else None
            assert groups[phase][-1]["hooks"][0].get("onFailure") == expected


def replay(runtime, monkeypatch, capsys, event, phase="pre"):
    calls = []
    stream = io.BytesIO(json.dumps(event).encode())
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=stream))
    monkeypatch.setattr(hooks, "request", lambda *a, **kw: calls.append(a[2]))
    assert hooks.run_hook(runtime.state_dir, "codex", phase=phase) == 0
    assert calls == []
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("action", ["block", "ask"])
def test_review_only_is_never_a_live_receipt_or_dialog(runtime, monkeypatch, capsys, action):
    path = str(runtime.state_dir.parent / "fixture")
    runtime.change_policy(add={"kind": "file", "path": path, "action": action})
    event = {"tool_name": "Read", "tool_input": {"file_path": path}, "review_only": True}
    response = replay(runtime, monkeypatch, capsys, event)
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert not runtime.native.calls


def test_remote_does_not_touch_local_targets_or_claim_proof(runtime, monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        pytest.fail("attempted local target inspection")

    monkeypatch.setattr("adr_desktop.evaluate.identify_operation", unexpected)
    monkeypatch.setattr("adr_desktop.evaluate.evaluate", unexpected)
    monkeypatch.setattr("adr_desktop.evaluate.trusted_tool", unexpected)
    monkeypatch.setattr(hooks, "check_file", unexpected)
    event = {"tool_name": "Read", "tool_input": {"path": "sample"}, "tool_target_is_remote": True}
    assert replay(runtime, monkeypatch, capsys, event) == {}
    event["tool_response"] = "ghp_" + "a" * 36
    assert replay(runtime, monkeypatch, capsys, event, phase="post")["decision"] == "block"


def patch_event(harness, cwd, text):
    tool, key = ("apply_patch", "command") if harness == "codex" else ("patch", "patchText")
    return {"tool_name": tool, "tool_input": {key: text}, "cwd": str(cwd), "session_id": "fixture"}


@pytest.mark.parametrize("harness", ["opencode", "codex"])
@pytest.mark.parametrize("protected", ["old", "new", "added", "deleted"])
def test_patch_checks_all_declared_paths_and_move_destinations(runtime, tmp_path, harness, protected):
    text = ("*** Begin Patch\r\n*** Update File: old\r\n*** Move to: new\r\n@@\r\n-a\r\n+b\r\n"
            "*** Add File: added\r\n+*** Delete File: content\r\n*** Delete File: deleted\r\n*** End Patch")
    event = patch_event(harness, tmp_path, text)
    if harness == "codex":
        event.update(tool_target_is_remote=False, workspace_cwd=str(tmp_path.parent),
                     workspace_roots=[str(tmp_path.parent)], parent_tool_use_id="outer")
    runtime.change_policy(add={"kind": "file", "path": str(tmp_path / "content"), "action": "block"})

    def check():
        return evaluate_operation(event, harness, runtime.policy, state_dir=runtime.state_dir)

    assert check().decision == "pass"
    runtime.change_policy(add={"kind": "file", "path": str(tmp_path / "old"), "action": "ask"})
    assert check().decision == "ask"
    runtime.change_policy(add={"kind": "file", "path": str(tmp_path / protected), "action": "block"})
    decision = check()
    assert decision.decision == "deny" and decision.reason_code == "protected_path"
    assert [Path(p).name for p in decision.paths] == ["old", "new", "added", "deleted"]
    assert "content" not in json.dumps(decision.as_dict())


@pytest.mark.parametrize("text", [
    "", "*** Begin Patch\n*** End Patch", "*** Add File: path",
    "*** Begin Patch\n*** Move to: a\n*** End Patch",
    "*** Begin Patch\n*** Delete File: a\n*** Unknown: b\n*** End Patch",
    "*** Begin Patch\n*** Environment ID: another\n*** Delete File: a\n*** End Patch",
    "*** Begin Patch\n" + "*** Delete File: sample\n" * 65 + "*** End Patch",
    "*** Begin Patch\n*** Add File: large\n+" + "x" * 1048576 + "\n*** End Patch",
], ids=["empty", "no-targets", "incomplete", "move", "unknown-header", "environment", "targets", "bytes"])
def test_incomplete_or_unbounded_patches_denied_as_a_unit(runtime, tmp_path, text):
    decision = evaluate_operation(patch_event("codex", tmp_path, text), "codex", runtime.policy,
                                  state_dir=runtime.state_dir)
    assert decision.decision == "deny" and decision.reason_code == "invalid_request"


def test_codex_diagnostic_is_owner_only_and_checks_exact_definition(client, runtime, owner, monkeypatch):
    driver = FakePluginDriver()
    runtime.integration_driver = driver
    agent_plugins.connect(runtime, "codex", allow_context=False, protection_only=True, driver=driver)
    market = read_receipt(runtime.state_dir, "codex")["market"]
    definitions = json.loads((bundle_root(runtime.state_dir, "codex") / "hooks/hooks.json").read_text())
    items = []
    for key, groups in definitions["hooks"].items():
        command = groups[0]["hooks"][0]
        items.append({"eventName": key[0].lower() + key[1:], "pluginId": "adr-agent@" + market,
                      "source": "plugin", "handlerType": "command", "command": command["command"],
                      "matcher": groups[0].get("matcher"), "timeoutSec": command["timeout"], "async": False,
                      "enabled": True, "trustStatus": "trusted"})

    class Fixture:
        def __init__(self, *args, **kwargs):
            assert "OPENAI_API_KEY" not in kwargs["env"]

        def call(self, method, params):
            assert method == "hooks/list"
            return {"data": [{"hooks": items, "errors": []}]}

        def close(self):
            pass

    monkeypatch.setenv("OPENAI_API_KEY", "fixture-only")
    monkeypatch.setattr(hook_health, "CodexConnection", Fixture)
    endpoint = "/api/integrations/codex/inspect"
    assert client.post(endpoint).status_code == 401
    assert client.post(endpoint, headers=owner).json()["state"] == "trusted"
    items[0]["command"] = "unrelated private fixture"
    items[1]["trustStatus"] = "untrusted"
    items[2]["enabled"] = False
    result = client.post(endpoint, headers=owner)
    assert result.json()["state"] == "review"
    assert set(result.json()["checks"].values()) == {"modified", "untrusted", "disabled"}
    assert "private fixture" not in result.text and market not in result.text


def test_opencode_retries_cold_start_and_never_claims_enforcement(monkeypatch, tmp_path):
    expected = configuration_path("opencode")
    lines = iter(["No plugins found", f"adr-desktop-protection local {expected}"])
    monkeypatch.setattr(hook_health.time, "sleep", lambda _: None)

    def run(command, **options):
        assert command == ["opencode", "plugin", "list"] and options["cwd"] == tmp_path
        return SimpleNamespace(stdout=next(lines, "adr-desktop-protection local /other").encode())

    monkeypatch.setattr(hook_health.subprocess, "run", run)
    assert hook_health.opencode_status("opencode", tmp_path) == {"state": "listed"}
    assert hook_health.opencode_status("opencode", tmp_path) == {"state": "pending"}

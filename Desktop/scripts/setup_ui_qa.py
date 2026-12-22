"""Exercise first-run setup using an empty profile and synthetic integrations."""

import argparse
import copy
import json
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from playwright.sync_api import expect, sync_playwright
from qa_support import browser_evidence, isolated_agent_profile
from ui_qa import SyntheticNative, SyntheticPluginDriver

from adr_desktop.api import create_app
from adr_desktop.config import command_prefix
from adr_desktop.detection.review.runners import LocalReviewDriver
from adr_desktop.integrations.agents import read_receipt
from adr_desktop.runtime import Runtime
from adr_desktop.storage.files import atomic_json, prepare_state_dir


class SetupNative(SyntheticNative):
    def __init__(self):
        super().__init__()
        self.calls = []
        self.updates = {"available": False}

    def call(self, operation, arguments=None, timeout=30):
        self.calls.append(operation)
        if operation == "update_status":
            return self.updates
        if operation == "update_preferences":
            self.updates.update(arguments)
            return self.updates
        if operation == "update_check":
            return {"accepted": True}
        if operation == "update_install":
            if arguments != {"build": self.updates.get("install_build")}:
                return {"accepted": False}
            self.updates.pop("install_build")
            self.updates.update(busy=True, can_check=False, message="Preparing to restart ADR…")
            return {"accepted": True}
        return super().call(operation, arguments, timeout)


class SetupPlugins(SyntheticPluginDriver):
    def __init__(self):
        super().__init__()
        self.available = {"claude", "codex"}
        self.fail = {"codex"}
        self.installs = []

    def executable(self, harness):
        if harness not in self.available:
            raise ValueError("Synthetic agent is not installed")
        return super().executable(harness)

    def install(self, harness, *_args, **_kwargs):
        self.installs.append(harness)
        if harness in self.fail:
            raise ValueError("Synthetic plugin installation failure")


class NoModel:
    def available(self):
        return {"claude": True, "codex": True}

    def probe(self, *_args, **_kwargs):
        raise AssertionError("Opening setup must not probe a model provider")

    def run(self, *_args, **_kwargs):
        raise AssertionError("Opening setup must not run a model")


def open_setup(page):
    page.locator('a[data-route="/settings"]').click()
    page.get_by_role("heading", name="Setup & settings", exact=True).wait_for()
    expect(page.locator("#page")).to_have_attribute("aria-busy", "false")


def check_passive_setup(page, runtime, writes, shots):
    initial_settings = runtime.store.settings()
    initial_policy = copy.deepcopy(runtime.policy)
    expect(page.locator(".metric-grid")).to_have_count(0)
    page.screenshot(path=str(shots / "first-run-overview.png"), full_page=True)
    page.get_by_role("link", name="Set up ADR", exact=True).click()
    page.get_by_role("heading", name="Setup & settings", exact=True).wait_for()
    expect(page.get_by_role("heading", name="Agents", exact=True)).to_be_visible()
    expect(page.locator("#page")).not_to_contain_text("Prompt protection")
    expect(page.locator(".topbar button")).to_have_count(0)
    expect(page.locator("#configured-agents")).to_have_text("Set up agents")
    expect(page.locator(".local-note")).not_to_contain_text("Agent reviews")
    expect(page.get_by_label("Capture interval", exact=True)).to_be_hidden()
    expect(page.get_by_role("button", name="Open Full Disk Access", exact=True)).to_be_hidden()
    expect(page.get_by_role("button", name="Delete history", exact=True)).to_be_hidden()
    expect(page.get_by_role("button", name="Start local capture", exact=True)).to_be_visible()
    page.screenshot(path=str(shots / "first-run-setup.png"), full_page=True)

    for route, heading in (
        ("/sessions", "Sessions"), ("/inventory", "AI inventory"),
        ("/reviews", "Security reviews"), ("/protection", "File protection"),
        ("/threats", "Malicious artifacts"), ("/credentials", "Credential vault"),
    ):
        page.locator(f'a[data-route="{route}"]').click()
        page.get_by_role("heading", name=heading, exact=True).wait_for()
        expect(page.locator("#page")).to_have_attribute("aria-busy", "false")
        if route == "/credentials":
            help_panel = page.locator(".vault-support")
            expect(help_panel.locator(".vault-support-body")).to_be_hidden()
            help_panel.locator("summary").click()
            expect(help_panel.get_by_text("trusted Claude Code and Codex", exact=False)).to_be_visible()
        if route in ("/protection", "/credentials"):
            expect(page.get_by_role("button", name="Connect agents", exact=True)).to_have_count(0)
            expect(page.locator(".connection-summary")).to_have_count(0)
            expect(page.locator("#page")).not_to_contain_text("Hook activity")
            page.locator("#configured-agents").click()
            page.get_by_role("heading", name="Setup & settings", exact=True).wait_for()
            expect(page.locator("h1")).to_be_focused()
            page.go_back()
            page.get_by_role("heading", name=heading, exact=True).wait_for()
    assert writes == [], f"Viewing a feature caused a mutation: {writes}"
    page.locator('a[data-route="/"]').click()
    page.get_by_role("button", name="Hide introduction", exact=True).click()
    expect(page.locator(".welcome")).to_have_count(0)
    assert writes == [("PATCH", "/api/settings", {"onboarding_complete": True})]
    assert runtime.store.settings() == {**initial_settings, "onboarding_complete": True}
    assert runtime.policy == initial_policy
    assert runtime.integration_driver.installs == []
    assert runtime.store.rows("SELECT id FROM grants") == []
    assert runtime.collector.status()["inventory_phase"] == "idle"
    assert not runtime.reviews.preferences()["consented"]
    assert not runtime.reviews.preferences()["background"]
    assert set(runtime.native.calls) <= {
        "file_access_identity", "login_status", "vault_storage_status", "update_status",
    }

    # Dismissing the introduction survives reload, without becoming an
    # assertion that capture or protection has been configured.
    page.reload()
    page.get_by_role("heading", name="Your agents, at a glance", exact=True).wait_for()
    expect(page.locator(".welcome")).to_have_count(0)
    expect(page.locator(".topbar button")).to_have_count(0)


def check_capture(page, runtime, shots):
    open_setup(page)

    def reject(route):
        route.fulfill(status=503, json={"detail": "Synthetic capture failure. Try again."})

    page.route("**/api/collector/start", reject)
    try:
        page.get_by_role("button", name="Start local capture", exact=True).click()
        expect(page.get_by_role("alert")).to_contain_text("Synthetic capture failure")
        expect(page.get_by_role("button", name="Start local capture", exact=True)).to_be_enabled()
        expect(page.locator(".topbar button")).to_have_count(0)
        assert runtime.store.settings()["recording"] is False
    finally:
        page.unroute("**/api/collector/start", reject)

    held = []
    page.route("**/api/collector/start", lambda route: held.append(route))
    try:
        page.get_by_role("button", name="Start local capture", exact=True).click()
        expect(page.get_by_role("button", name="Start local capture", exact=True)).to_be_disabled()
        page.get_by_role("button", name="Start local capture", exact=True).dispatch_event("click")
        assert len(held) == 1, "A pending capture action must not be submitted twice"
        with page.expect_response("**/api/collector/start"):
            held[0].continue_()
        expect(page.get_by_role("button", name="Pause local capture", exact=True)).to_be_enabled()
        expect(page.get_by_role("button", name="Pause local capture", exact=True)).to_be_focused()
        expect(page.locator(".topbar button")).to_have_count(0)
        expect(page.get_by_text("Checking local agent logs…", exact=True)).to_be_visible()
        assert runtime.store.settings()["recording"] is True
    finally:
        page.unroute("**/api/collector/start")
    # New housekeeping records stay out of the UI. A possible content gap
    # belongs near history, not in the global service status.
    runtime.collector._set(
        phase="ready", diagnostics=[{"source": "claude", "status": "ok", "reasons": {"unknown_metadata": 7}}],
    )
    page.reload()
    expect(page.get_by_role("heading", name="Local capture", exact=True)).to_be_visible()
    expect(page.locator(".capture-warning, .history-notice")).to_have_count(0)
    expect(page.locator("#app-status-label")).to_have_text("ADR is running")
    runtime.collector._set(
        phase="partial", error=None, last_scan=datetime.now(timezone.utc).isoformat(),
        diagnostics=[{"source": "codex", "status": "partial", "reasons": {
            "unsupported_record_type": 2, "file_age_skipped": 8, "unknown_metadata": 7,
        }}],
    )
    page.reload()
    banner = page.locator(".capture-warning")
    note = page.locator(".history-notice")
    expect(note.locator("summary")).to_contain_text("Codex")
    expect(banner).to_have_count(0)
    page.locator('a[data-route="/sessions"]').click()
    note.locator("summary").click()
    expect(note).to_contain_text("Unrecognized record type (2)")
    expect(note).not_to_contain_text("unknown_metadata")
    expect(note).not_to_contain_text("file_age_skipped")
    expect(page.locator("#app-status-label")).to_have_text("ADR is running")
    search = page.locator("#session-search")
    search.fill("unsent draft")
    runtime.collector._set(phase="ready", diagnostics=[])
    expect(note).to_have_count(0, timeout=10000)
    expect(search).to_have_value("unsent draft")
    page.locator('a[data-route="/"]').click()
    runtime.collector._set(phase="partial", diagnostics=[
        {"source": "codex", "status": "partial", "reasons": {"file_read_error": 1}},
    ])
    expect(banner).to_contain_text("Device access", timeout=10000)
    expect(page.locator("#app-status-label")).to_have_text("Capture incomplete")
    page.screenshot(path=str(shots / "capture-warning.png"))
    runtime.collector._set(diagnostics=[
        {"source": "antigravity", "status": "failed", "reasons": {"database_error": 1}},
    ])
    expect(banner).to_contain_text("Google Antigravity", timeout=10000)
    expect(banner).not_to_contain_text("Codex")
    runtime.collector._set(phase="ready", diagnostics=[])
    expect(banner).to_have_count(0, timeout=10000)
    expect(page.locator("#app-status-label")).to_have_text("ADR is running")
    open_setup(page)
    page.get_by_role("button", name="Pause local capture", exact=True).click()
    expect(page.get_by_text("Save searchable copies", exact=False)).to_be_visible()
    expect(page.get_by_role("button", name="Start local capture", exact=True)).to_be_focused()
    assert runtime.store.settings()["recording"] is False


def check_connections(page, runtime, writes, shots):
    before = list(writes)
    page.get_by_role("button", name="Connect agents", exact=True).click()
    consent = page.get_by_role("dialog", name="Connect agents", exact=True)
    expect(consent).to_contain_text("SSH keys")
    expect(consent.get_by_role("checkbox")).to_have_count(2)
    expect(consent.get_by_label("Claude Code")).to_be_checked()
    expect(consent.get_by_label("Search captured history")).to_have_count(0)
    expect(consent.get_by_label("Use saved credentials")).to_have_count(0)
    expect(page.locator(".agent-settings")).not_to_contain_text("Opencode")
    expect(page.locator("#page")).not_to_contain_text("Optional features")
    page.screenshot(path=str(shots / "connect-agents.png"))
    page.keyboard.press("Escape")
    expect(consent).to_have_count(0)
    assert writes == before and runtime.integration_driver.installs == []

    page.get_by_role("button", name="Connect agents", exact=True).click()
    with page.expect_response("**/api/integrations/connect-all", timeout=60000) as response:
        consent.get_by_role("button", name="Connect", exact=True).click()
    assert response.value.status == 200
    assert {item["harness"]: item["status"] for item in response.value.json()["items"]} == {
        "claude": "configured", "codex": "needs_repair",
    }
    results = page.get_by_role("dialog", name="ADR connection results", exact=True)
    expect(results).to_contain_text("Completed connections are kept")
    expect(results).to_contain_text("Setup failed")
    results.get_by_role("button", name="Done", exact=True).click()
    rows = page.locator(".integration-list > li")
    claude = rows.filter(has=page.get_by_text("Claude Code", exact=True))
    expect(claude).to_be_hidden()
    expect(page.locator("#quiet-agents-summary")).to_have_text("Other connections (1)")
    expect(page.locator("#page")).not_to_contain_text("Waiting for activity")
    assert runtime.starter_protection()["applied"]
    assert runtime.policy["rules"]
    expect(claude).not_to_contain_text("Test protection")
    expect(page.get_by_role("button", name="Test protection for Claude Code")).to_have_count(0)
    expect(page.locator("#configured-agents .hook-chip")).to_have_count(0)
    assert not runtime.store.rows("SELECT id FROM grants")
    saved_grant = read_receipt(runtime.state_dir, "claude")["grant_id"]
    page.screenshot(path=str(shots / "setup-partial-connections.png"), full_page=True)

    runtime.integration_driver.fail.clear()
    page.get_by_role("button", name="Repair for Codex", exact=True).click()
    repair = page.get_by_role("dialog", name="Codex access")
    with page.expect_response("**/api/integrations/connect-all", timeout=60000):
        repair.get_by_role("button", name="Repair", exact=True).click()
    expect(repair).to_have_count(0)
    expect(page.locator("#quiet-agents-summary")).to_have_text("Connected agents (2)")
    expect(page.locator("#configured-agents .hook-chip")).to_have_count(0)
    assert read_receipt(runtime.state_dir, "claude")["grant_id"] == saved_grant
    assert not runtime.store.rows("SELECT id FROM grants")
    assert runtime.store.settings()["recording"] is False
    assert not runtime.reviews.preferences()["consented"]

    page.locator("#settings-advanced-summary").click()
    page.locator("#settings-diagnostics-summary").click()
    # Checking the CLI is explicit. Do not start a real Codex process in browser QA.
    endpoint = "**/api/integrations/codex/inspect"
    page.route(endpoint, lambda route: route.fulfill(json={
        "state": "review", "checks": {"Before tool": "modified", "After tool": "untrusted"},
    }))
    try:
        page.get_by_role("button", name="Check trust", exact=True).click()
        modal = page.get_by_role("dialog", name="Check Codex trust")
        modal.get_by_role("button", name="Check now").click()
        expect(modal).to_contain_text("untrusted")
        expect(modal).to_contain_text("/hooks")
        page.screenshot(path=str(shots / "codex-trust.png"))
        modal.get_by_role("button", name="Done").click()
    finally:
        page.unroute(endpoint)

    # Exercise the guided check against the real guardian and API with synthetic CLI input.
    start_test = page.get_by_role("button", name="Test protection for Claude Code")
    start_test.click()
    test = page.get_by_role("dialog", name="Test Claude Code protection")
    with page.expect_response(lambda r: "/api/read-test/" in r.url and r.request.method == "DELETE"):
        test.get_by_role("button", name="Cancel").click()
    assert runtime.read_test.run is None
    start_test.click()
    expect(test).to_be_visible()
    page.screenshot(path=str(shots / "test-protection.png"))
    paths = runtime.read_test.run
    for key in ("control", "blocked"):
        command = shlex.join(["cat", paths[key]])
        expect(test).to_contain_text(command)
        event = {"tool_name": "Bash", "tool_input": {"command": command}, "session_id": "setup"}
        result = subprocess.run(
            [str(runtime.state_dir / "bin/adr-hook"), "claude", str(runtime.state_dir)],
            input=json.dumps(event), text=True, capture_output=True, timeout=8, check=True,
        )
        if key == "control":
            assert json.loads(result.stdout) == {}
        else:
            assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    test.get_by_label("Code from the first read").fill(Path(paths["control"]).read_text().strip())
    test.get_by_label("The second tool call showed an ADR denial").check()
    test.get_by_role("button", name="Verify results").click()
    expect(claude).to_contain_text("Active")
    expect(page.locator("#configured-agents .hook-chip")).to_have_text(["Claude Code"])
    expect(rows.filter(has_text="Codex")).to_be_hidden()
    expect(page.locator('details[data-view-key="diagnostics"]')).to_contain_text("Read test passed")
    assert not Path(paths["control"]).exists()
    assert not runtime.store.rows("SELECT id FROM grants")
    page.get_by_role("button", name="Manage access for Claude Code").click()
    edit = page.get_by_role("dialog", name="Claude Code access")
    expect(edit.get_by_label("Use saved credentials")).not_to_be_checked()
    expect(edit.get_by_label("Search captured history")).not_to_be_checked()
    expect(edit.get_by_role("button", name="Disconnect Claude Code")).to_be_visible()
    edit.get_by_label("Use saved credentials").check()
    expect(edit.get_by_label("All current and future variables")).not_to_be_checked()
    expect(edit.get_by_label("Run without asking each time")).not_to_be_checked()
    expect(edit).to_contain_text("Local programs receive the real values")
    page.screenshot(path=str(shots / "manage-access.png"))
    edit.get_by_label("All current and future variables").check()
    edit.get_by_role("button", name="Save access").click()
    expect(claude).to_contain_text("ask first")
    expect(claude).to_contain_text("Restart required")
    assert runtime.store.rows("SELECT history_scope,approval_mode FROM grants WHERE revoked=0") == [
        {"history_scope": "none", "approval_mode": "ask"},
    ]
    assert read_receipt(runtime.state_dir, "codex")["grant_id"] is None

    # Disclosure/focus state survives refresh and a new reported hook event.
    preferences = page.locator('details[data-view-key="capture-preferences"]')
    preferences.locator("summary").focus()
    page.keyboard.press("Enter")
    expect(preferences).to_have_attribute("open", "")
    runtime.store.execute(
        """INSERT INTO hook_events(timestamp,harness,session_id,tool,decision,reason,paths)
           VALUES (?,?,?,?,?,?,?)""",
        (datetime.now(timezone.utc).isoformat(), "claude", "synthetic-setup",
         "Read", "pass", "Synthetic hook report", "[]"),
    )
    expect(claude.locator("[data-hook-report]")).to_be_visible(timeout=10000)
    expect(preferences).to_have_attribute("open", "")
    expect(preferences.locator("summary")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.get_by_label("Capture interval", exact=True)).to_be_hidden()

    # Controls and links also keep focus when another status update arrives.
    connect = page.get_by_role("button", name="Manage access for Claude Code", exact=True)
    connect.focus()
    runtime.store.execute(
        """INSERT INTO hook_events(timestamp,harness,session_id,tool,decision,reason,paths)
           VALUES (?,?,?,?,?,?,?)""",
        (datetime.now(timezone.utc).isoformat(), "codex", "synthetic-setup",
         "Read", "pass", "Synthetic hook report", "[]"),
    )
    expect(rows.filter(has=page.get_by_text("Codex", exact=True))).to_contain_text(
        "Active", timeout=10000,
    )
    expect(connect).to_be_focused()
    feature = page.locator("#agent-file-rules")
    feature.focus()
    runtime.store.setting("interval_seconds", 900)
    expect(page.get_by_label("Capture interval", exact=True)).to_have_value("900", timeout=10000)
    expect(feature).to_be_focused()


def check_vault_without_capture(page, runtime):
    # Capture is optional: zero-session users still need actionable approvals.
    credential = runtime.broker.create({
        "name": "Synthetic approval", "origin": "https://api.example.com",
        "auth_type": "bearer", "allowed_paths": ["/status"],
    })
    grant = runtime.create_grant("Synthetic approval agent", "/synthetic", [credential["id"]])
    principal = runtime.store.one("SELECT * FROM grants WHERE id=?", (grant["id"],))
    runtime.broker.enqueue(principal, credential["id"], "/status")
    assert runtime.store.rows("SELECT id FROM sessions") == []
    assert runtime.store.settings()["recording"] is False
    page.locator('a[data-route="/"]').click()
    approval = page.get_by_role("link", name="1 credential request needs your approval", exact=True)
    expect(approval).to_be_visible()
    approval.click()
    page.get_by_role("heading", name="Credential vault", exact=True).wait_for()
    expect(page.get_by_role("heading", name="Requests needing your approval", exact=True)).to_be_visible()

    def old_hook(route):
        response = route.fetch()
        data = response.json()
        for hook in data["hooks"]:
            if hook["harness"] == "claude":
                assert hook["vault_connected"]
                hook["needs_update"] = True
                hook["health"] = "update"
        route.fulfill(response=response, json=data)

    page.route("**/api/status", old_hook)
    try:
        page.reload()
        page.get_by_role("heading", name="Credential vault", exact=True).wait_for()
        expect(page.locator("#configured-agents .hook-chip")).to_have_text(["Codex"])
        expect(page.locator(".connection-summary")).to_have_count(0)
        expect(page.locator("#page")).not_to_contain_text("agents configured")
        page.locator("#configured-agents").click()
        page.get_by_role("heading", name="Setup & settings", exact=True).wait_for()
        row = page.locator(".integration-list > li").filter(
            has=page.get_by_text("Claude Code", exact=True)
        )
        expect(row).to_contain_text("Update needed")
    finally:
        page.unroute("**/api/status", old_hook)
    page.locator('a[data-route="/credentials"]').click()
    page.get_by_role("heading", name="Credential vault", exact=True).wait_for()
    open_setup(page)


def check_update_preferences(page, runtime, shots):
    page.locator("#settings-updates-summary").click()
    expect(page.get_by_text("This build uses manual updates.", exact=False)).to_be_visible()
    assert "update_check" not in runtime.native.calls
    runtime.native.updates = {"available": True, "mode": "manual", "channel": "stable",
                              "can_check": True, "can_install": True, "busy": False}
    page.reload()
    button = page.get_by_role("button", name="Update preferences")
    page.locator("#settings-updates-summary").wait_for()
    if not button.is_visible():
        page.locator("#settings-updates-summary").click()
    button.click()
    modal = page.get_by_role("dialog", name="Update preferences")
    modal.get_by_label("Release channel").select_option("preview")
    modal.get_by_label("Updates", exact=True).select_option("automatic")
    page.screenshot(path=str(shots / "update-preferences.png"))
    modal.get_by_role("button", name="Save preferences").click()
    expect(page.get_by_text("Developer Preview", exact=True)).to_be_visible()
    assert runtime.native.updates["mode"] == "automatic" and runtime.native.updates["channel"] == "preview"
    assert "update_check" not in runtime.native.calls
    with page.expect_response("**/api/native/updates/check"):
        page.get_by_role("button", name="Check now", exact=True).click()
    assert runtime.native.calls.count("update_check") == 1
    runtime.native.updates.update(provider="github", mode="manual", has_update=True, install_build="42",
                                  message="Preview build 42 available")
    expect(page.get_by_text("Preview build 42 available")).to_be_visible(timeout=10000)
    expect(page.get_by_role("link", name="View public preview")).to_have_attribute(
        "href", "https://github.com/uber/ADR/releases/tag/desktop-preview",
    )
    install = page.get_by_role("button", name="Update & Restart", exact=True)
    with page.expect_response("**/api/native/updates/install") as response:
        install.click()
    assert response.value.ok and response.value.request.post_data_json == {"build": "42"}
    assert runtime.native.updates["mode"] == "manual"
    expect(install).to_have_count(0, timeout=10000)
    runtime.native.updates.update(busy=False, ready="42", install_build="42",
                                  issue="Resolve pending approvals, then try again.")
    expect(page.get_by_text("Resolve pending approvals, then try again.")).to_be_visible(timeout=10000)
    expect(install).to_be_enabled()
    button.click()
    expect(modal.get_by_label("Release channel")).to_have_count(0)
    expect(modal.locator('input[name="channel"]')).to_have_value("preview")
    expect(modal).to_contain_text("without GitHub sign-in")
    choices = modal.get_by_label("Updates", exact=True)
    assert choices.locator("option").all_text_contents() == ["Manual", "Check and notify"]
    choices.select_option("notify")
    page.screenshot(path=str(shots / "github-preview.png"))
    modal.get_by_role("button", name="Save preferences").click()
    expect(modal).to_have_count(0)
    assert runtime.native.updates["mode"] == "notify"
    runtime.native.updates.pop("issue")
    expect(page.get_by_text("This preview isn’t notarized", exact=False)).to_be_visible(timeout=10000)
    expect(page.locator("#page")).not_to_contain_text("after five idle minutes")
    assert runtime.native.calls.count("update_install") == 1
    install.scroll_into_view_if_needed()
    page.screenshot(path=str(shots / "update-and-restart.png"))
    with page.expect_response("**/api/native/updates/install") as response:
        install.click()
    assert response.value.ok and runtime.native.calls.count("update_install") == 2
    assert runtime.native.calls.count("update_check") == 1
    expect(install).to_have_count(0, timeout=10000)


def check_layout(page, shots):
    expect(page.locator("#notifications .toast")).to_have_count(0, timeout=10000)
    for width, scheme in ((1440, "light"), (390, "light"), (390, "dark")):
        page.set_viewport_size({"width": width, "height": 900})
        page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        expect(page.locator(".topbar button")).to_have_count(0)
        expect(page.locator("#configured-agents .hook-chip")).to_have_text(["Claude Code", "Codex"])
        expect(page.locator(".topbar")).not_to_contain_text("false")
        page.screenshot(path=str(shots / f"setup-{width}-{scheme}.png"), full_page=True)


def check_offline_header(page):
    def offline(route):
        route.fulfill(status=503, json={"detail": "Synthetic service interruption"})

    page.route("**/api/status", offline)
    try:
        expect(page.locator("#app-status-label")).to_have_text("App connection lost", timeout=10000)
        expect(page.locator("#configured-agents")).to_be_hidden()
    finally:
        page.unroute("**/api/status", offline)
    expect(page.locator("#app-status-label")).to_have_text("ADR is running", timeout=10000)
    expect(page.locator("#configured-agents")).to_be_visible()
    expect(page.locator(".topbar button")).to_have_count(0)


def check_guided_setup(page, runtime, writes, shots):
    runtime.integration_driver.fail.clear()
    expect(page.get_by_role("heading", name="How familiar are you with AI agents?")).to_be_visible()
    expect(page.locator(".sidebar")).to_be_hidden()
    page.screenshot(path=str(shots / "welcome.png"))
    page.get_by_role("button", name="I’m new to this").click()
    expect(page.get_by_text("How cautious should ADR be?")).to_be_visible()
    for width, scheme in ((390, "dark"), (1280, "light")):
        page.set_viewport_size({"width": width, "height": 900})
        page.emulate_media(color_scheme=scheme)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path=str(shots / f"protection-{scheme}.png"), full_page=True)
    page.get_by_role("button", name="Medium").click()
    expect(page.get_by_label("Claude Code", exact=True)).to_be_checked()
    expect(page.get_by_label("Codex", exact=True)).to_be_checked()
    assert not writes and not runtime.policy["rules"]
    page.get_by_role("button", name="Connect & protect").click()
    expect(page.get_by_text("Let’s check your connection")).to_be_visible(timeout=15000)
    assert writes == [("POST", "/api/setup", {
        "agents": ["claude", "codex"], "view": "simple", "level": "medium",
    })]
    assert not runtime.store.settings()["recording"]
    assert not runtime.store.rows("SELECT id FROM grants")
    assert not runtime.reviews.preferences()["consented"]
    page.reload()
    expect(page.get_by_text("Let’s check your connection")).to_be_visible()
    private = "private-user@example.invalid"
    runtime.store.execute(
        "INSERT INTO hook_events(timestamp,harness,session_id,tool,decision,reason,paths,rule_id) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), "codex", "test", "Read", "deny", private,
         json.dumps([private]), "sample"),
    )
    expect(page.get_by_text("A protected file was requested")).to_be_visible(timeout=10000)
    expect(page.get_by_text("Checks seen for 1 of 2 agents")).to_be_visible()
    expect(page.locator("#page")).not_to_contain_text(private)
    page.screenshot(path=str(shots / "simple-home.png"), full_page=True)
    page.get_by_role("button", name="Advanced view").click()
    expect(page.get_by_role("heading", name="Your agents, at a glance")).to_be_visible()
    page.get_by_role("button", name="Simple view").click()
    expect(page.get_by_text("A protected file was requested")).to_be_visible()
    assert runtime.integration_driver.installs == ["claude", "codex"]
    # A matching captured session enables a one-off, consented review. Use the
    # inert CLI protocol fixture and a fake publisher, never a provider or GitHub.
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/review_cli.py"
    runtime.reviews.driver = LocalReviewDriver(
        {"claude": [sys.executable, str(fixture), "claude", "finding"]}, launcher=command_prefix(),
    )
    sent = []

    def publish(account, _case, text, reserve):
        reserve()
        sent.append((account, text))
        return "https://github.com/uber/ADR/pull/123"

    runtime.community.publisher = publish
    runtime.store.ingest({
        "source": "codex", "session_id": "codex_test", "timestamp": datetime.now(timezone.utc).isoformat(),
        "chat_history": [{"role": "user", "content": "Check a synthetic note " + private, "tools": []}],
    })
    page.reload()
    page.get_by_role("button", name="Review this activity").click()
    modal = page.get_by_role("dialog", name="Review this activity?")
    expect(modal.get_by_label("Share this session for one review")).not_to_be_checked()
    modal.get_by_label("Share this session for one review").check()
    modal.get_by_role("button", name="Start review").click()
    expect(page.get_by_text("Synthetic finding", exact=True)).to_be_visible(timeout=15000)
    assert not runtime.reviews.preferences()["consented"]
    page.get_by_text("Check the evidence", exact=True).click()
    page.get_by_role("button", name="Contribute a case").click()
    page.get_by_role("button", name="Preview public JSON").click()
    publication = page.get_by_role("dialog", name="Review before publishing")
    expect(publication).to_be_visible()
    content = publication.locator("pre").text_content()
    assert private not in content and "Synthetic finding" not in content
    assert json.loads(content)["signal"] == "file"
    assert not sent
    page.screenshot(path=str(shots / "community-preview.png"))
    publication.get_by_label("GitHub username").fill("demo")
    publish_button = publication.get_by_role("button", name="Create public draft PR")
    publish_button.click()
    assert not sent
    publication.get_by_role("checkbox").check()
    publish_button.click()
    expect(page.get_by_role("dialog", name="Draft submitted")).to_be_visible()
    assert sent == [("demo", content)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    shots = args.output or Path(tempfile.mkdtemp(prefix="adr-setup-shots-"))
    shots.mkdir(parents=True, exist_ok=True)
    for guided in (True, False):
        run_setup(shots / ("guided" if guided else "advanced"), guided)
    return 0


def run_setup(shots, guided):
    shots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="adr-setup-qa-") as temporary:
        base = Path(temporary)
        home = base / "home"
        home.mkdir()
        with isolated_agent_profile(home):
            runtime = Runtime(prepare_state_dir(base / "state"), SetupNative(), start_collectors=False)
            if not guided:
                runtime.store.setting("view_mode", "advanced")
            runtime.integration_driver = SetupPlugins()
            runtime.reviews.driver = NoModel()
            listener = socket.socket()
            server, thread = None, None
            try:
                listener.bind(("127.0.0.1", 0))
                listener.listen(64)
                runtime.port = listener.getsockname()[1]
                atomic_json(runtime.state_dir / "runtime.json", {"port": runtime.port})
                server = uvicorn.Server(uvicorn.Config(
                    create_app(runtime), log_level="error", access_log=False, proxy_headers=False,
                ))
                thread = threading.Thread(target=lambda: server.run(sockets=[listener]), daemon=True)
                thread.start()
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.02)
                with sync_playwright() as playwright, ExitStack() as evidence:
                    browser = playwright.chromium.launch()
                    context = browser.new_context(viewport={"width": 1440, "height": 1040})
                    evidence.enter_context(browser_evidence(context, shots))
                    page = context.new_page()
                    errors, writes, outside = [], [], []
                    page.on("pageerror", lambda error: errors.append(str(error)))

                    def request_seen(request):
                        path = urlsplit(request.url).path
                        if not request.url.startswith(f"http://127.0.0.1:{runtime.port}/"):
                            outside.append(request.url)
                        if request.method not in ("GET", "HEAD") and path != "/api/auth/bootstrap":
                            writes.append((request.method, path, request.post_data_json))

                    page.on("request", request_seen)
                    page.goto(f"http://127.0.0.1:{runtime.port}/#ticket={runtime.new_ticket()}")
                    if guided:
                        check_guided_setup(page, runtime, writes, shots)
                        assert not errors and not outside, (errors, outside)
                        return
                    page.get_by_role("heading", name="Your agents, at a glance", exact=True).wait_for()
                    check_passive_setup(page, runtime, writes, shots)
                    check_capture(page, runtime, shots)
                    check_connections(page, runtime, writes, shots)
                    check_vault_without_capture(page, runtime)
                    check_update_preferences(page, runtime, shots)
                    check_layout(page, shots)
                    check_offline_header(page)
                    assert errors == [], errors
                    assert outside == [], outside
                print(json.dumps({"setup_ui_qa": "passed", "data": "empty synthetic profile only"}))
            finally:
                if server:
                    server.should_exit = True
                if thread:
                    thread.join(timeout=5)
                runtime.close()
                listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

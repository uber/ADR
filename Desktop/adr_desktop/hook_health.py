"""Passive activity and optional registration diagnostics. No inference or trust edits."""

import os
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .agent_plugins import NativePluginDriver
from .config import command_prefix
from .detection.review.contracts import ReviewError
from .detection.review.runners import CodexConnection
from .integrations.agents import PLUGIN_NAME, bundle_root, configuration_path, configured, read_receipt
from .storage.files import read_private_json

CODEX_EVENTS = {"preToolUse": "Before tool", "postToolUse": "After tool", "userPromptSubmit": "Prompt"}


def passive_health(hook, *, enabled, receipt, now):
    """Observed activity is not a guarantee that every tool is protected."""
    if hook["needs_repair"]:
        return "repair"
    if not hook["installed"]:
        return "disconnected" if hook["available"] else "missing"
    if not hook["available"]:
        return "unavailable"
    if hook["needs_update"]:
        return "update"
    if not enabled:
        return "paused"
    try:
        installed = datetime.fromisoformat(receipt["updated_at"]).astimezone(timezone.utc)
        if hook["last_pre"]:
            observed = datetime.fromisoformat(hook["last_pre"]).astimezone(timezone.utc)
            if installed < observed <= now and now - observed <= timedelta(days=1):
                return "active"
        elif receipt.get("reconfigured") and installed <= now < installed + timedelta(hours=1):
            return "restart"
    except (KeyError, TypeError, ValueError, OverflowError):
        pass
    return "waiting"


def diagnostic_env():
    # No review-provider environment or vault variables are needed for registration checks.
    keep = ("HOME", "USER", "PATH", "LANG", "LC_ALL", "TMPDIR", "TMP", "TEMP", "CODEX_HOME",
            "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR")
    return {k: os.environ[k] for k in keep if k in os.environ} | {"NO_COLOR": "1"}


def codex_status(report, plugin_id, definitions):
    """Only return fixed labels. Never display CLI commands, config errors or unrelated hooks."""
    groups = report.get("data", [])
    if len(groups) != 1 or groups[0].get("errors"):
        return {"state": "unknown"}
    hooks = groups[0]["hooks"]
    checks = {}
    for event, label in CODEX_EVENTS.items():
        matches = [h for h in hooks if h.get("pluginId") == plugin_id and h.get("eventName") == event]
        status = "missing"
        if len(matches) == 1:
            item = matches[0]
            status = item.get("trustStatus")
            group = definitions[event[0].upper() + event[1:]][0]
            expected = group["hooks"][0]
            if item.get("enabled") is not True:
                status = "disabled"
            elif (item.get("source") != "plugin" or item.get("handlerType") != "command"
                  or item.get("command") != expected["command"] or item.get("async") is not False
                  or item.get("matcher") != group.get("matcher")
                  or item.get("timeoutSec") != expected["timeout"]):
                status = "modified"
            elif status not in ("managed", "trusted", "modified", "untrusted"):
                status = "unknown"
        elif matches:
            status = "ambiguous"
        checks[label] = status
    ready = all(status in ("trusted", "managed") for status in checks.values())
    return {"state": "trusted" if ready else "review", "checks": checks}


def opencode_status(executable, cwd):
    # The v2 server can answer before its asynchronous plugin activation completes.
    # Use the same working directory and normal server, not a new --standalone host per retry.
    expected = str(configuration_path("opencode"))
    for delay in (0, 0.5, 1.0):
        if delay:
            time.sleep(delay)
        result = subprocess.run(
            [executable, "plugin", "list"], cwd=cwd, env=diagnostic_env(), timeout=5,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
        )
        for line in result.stdout.decode().splitlines():
            if line.split(None, 2) == ["adr-desktop-protection", "local", expected]:
                return {"state": "listed"}
    return {"state": "pending"}


def inspect_hooks(runtime, harness):
    with runtime.integration_lock:
        receipt = read_receipt(runtime.state_dir, harness)
        if not receipt or not configured(runtime.state_dir, harness):
            raise ValueError("Connect this agent first")
        driver = getattr(runtime, "integration_driver", None) or NativePluginDriver()
        try:
            executable = driver.executable(harness)
            with tempfile.TemporaryDirectory(prefix="adr-hook-check-") as cwd:
                if harness == "opencode":
                    return opencode_status(executable, cwd)
                if harness != "codex":
                    raise ValueError("Unsupported agent")
                connection = CodexConnection(
                    [executable], cwd, threading.Event(), 12, launcher=command_prefix(), env=diagnostic_env(),
                )
                try:
                    report = connection.call("hooks/list", {"cwds": [str(Path(cwd).resolve())]})
                    root = bundle_root(runtime.state_dir, harness)
                    definitions = read_private_json(root / "hooks/hooks.json")["hooks"]
                    return codex_status(report, f"{PLUGIN_NAME}@{receipt['market']}", definitions)
                finally:
                    connection.close()
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, ReviewError,
                subprocess.SubprocessError):
            return {"state": "unknown"}

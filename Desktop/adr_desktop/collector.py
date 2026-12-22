"""Reuse ADR collectors in bounded, isolated workers; never configure an exporter."""

import contextlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from .config import command_prefix, utcnow
from .storage.files import MAX_JSON_BYTES, atomic_json, strict_json
from .store import HistoryFull

SOURCE_LABELS = {
    "claude": "Claude Code",
    "cursor": "Cursor",
    "codex": "Codex",
    "copilot": "GitHub Copilot CLI",
    "dsh": "DeepSeek Harness",
    "opencode": "Opencode",
    "gemini": "Gemini CLI",
    "cline": "Cline",
    "warp": "Warp Terminal",
    "claude_desktop": "Claude Desktop",
    "antigravity": "Google Antigravity",
}

# Only present fixed Sensor reason codes. Expected skips and metadata-only
# format changes stay in diagnostics, not user-facing warnings.
CAPTURE_REASONS = {
    "file_read_error": "Could not read a log file",
    "file_stat_error": "Could not check a log file",
    "record_decode_error": "Unreadable log record",
    "record_shape_error": "Unexpected record structure",
    "unsupported_record_type": "Unrecognized record type",
    "unsupported_schema": "Unsupported log format",
    "unsupported_content_block": "Unsupported content block",
    "invalid_timestamp": "Invalid timestamp",
    "session_build_error": "Could not assemble a session",
    "database_error": "Could not read the agent’s database",
    "parser_error": "Log parser failed",
}
HISTORY_REASONS = {"unsupported_record_type", "unsupported_content_block"}
ACCESS_REASONS = {"file_stat_error", "file_read_error", "database_error"}


class CollectionError(RuntimeError):
    """A content-free message intended for the local UI."""


def capture_feedback(status):
    """Return (app warning, local history note). A mixed scan keeps its most serious issue."""
    if status["phase"] not in ("partial", "error"):
        return None, None
    details = []
    codes = set()
    history_only = status["phase"] == "partial" and not status["error"]
    if status["phase"] == "partial":
        for item in status["diagnostics"]:
            if item.get("status") not in ("partial", "failed"):
                continue
            reasons = item.get("reasons", {})
            problems = []
            if item["status"] == "failed":
                history_only = False
            for code, description in CAPTURE_REASONS.items():
                count = reasons.get(code)
                if type(count) is int and count > 0:
                    codes.add(code)
                    problems.append(f"{description} ({count})")
            if not problems:
                history_only = False
            details.append({
                "source": SOURCE_LABELS.get(item.get("source"), "ADR Sensor"),
                "status": item["status"],
                "reason": " · ".join(problems) or "No further diagnostic information",
            })
    if history_only and codes and codes <= HISTORY_REASONS:
        return None, {
            "title": "Some messages or tool calls may be missing",
            "details": details,
            "timestamp": status["last_scan"],
        }
    steps = []
    if codes & ACCESS_REASONS:
        steps.append("Check access to the agent’s logs in Setup & settings → Advanced → Device access.")
    if codes - ACCESS_REASONS:
        steps.append("Check for ADR updates. Use the agent’s own history for missing activity.")
    if status["phase"] == "error":
        steps.append("If this continues, restart the local service from ADR’s menu.")
    if status.get("history_full"):
        steps.append("Review stored history in Setup & settings → Advanced → App & local data.")
    if not steps:
        steps.append("Check the original agent history for skipped sessions.")
    return {
        "title": "Capture failed" if status["phase"] == "error" else "Capture incomplete",
        "details": details,
        "message": status["error"],
        "timestamp": status["last_scan"],
        "guidance": " ".join(steps),
    }, None


def capture_worker(destination: Path, history_days: int) -> int:
    """Only this subprocess imports parsers. Its stdout is not the native IPC channel."""
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            from adr_sensor.api import AgentObserver

            logging.getLogger("adr_sensor").setLevel(logging.CRITICAL)
            observer = AgentObserver(output_dir=destination, max_age_days=history_days)
            entries, _ = observer.ingest_all()
            diagnostics = observer.get_diagnostic_records()
        with (destination / "sessions.jsonl").open("w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry.to_dict(), ensure_ascii=False, allow_nan=False) + "\n")
        atomic_json(destination / "result.json", {"ok": True, "diagnostics": diagnostics})
        return 0
    except Exception:
        atomic_json(destination / "result.json", {"ok": False, "error": "Sensor worker failed"})
        return 1


def inventory_worker(destination: Path) -> int:
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            from adr_discovery.api import (
                Budget,
                Gate,
                Ledger,
                Policy,
                bundled_catalog,
                discover,
                for_host,
                to_json,
            )

            catalog = bundled_catalog()
            gate = Gate(
                root="/",
                ledger=Ledger(),
                budget=Budget(max_entries=15000, reserved_walk_entries=3000, max_seconds=20),
                providers=for_host(),
                env={"HOME": str(Path.home()), "PATH": os.environ.get("PATH", "")},
            )
            snapshot = discover(gate, catalog, Policy(), timestamp=utcnow())
            result = strict_json(to_json(snapshot))
        atomic_json(destination / "inventory.json", result)
        return 0
    except Exception:
        atomic_json(destination / "result.json", {"ok": False, "error": "Inventory worker failed"})
        return 1


class Collector:
    def __init__(self, store, state_dir: Path):
        self.store = store
        self.state_dir = state_dir
        self.stop_event = threading.Event()
        self.wake = threading.Event()
        self.status_lock = threading.Lock()
        self.capture_lock = threading.Lock()
        self.inventory_lock = threading.Lock()
        self.process_lock = threading.Lock()
        self.processes: set[subprocess.Popen] = set()
        self.state = {
            "phase": "idle",
            "last_scan": None,
            "last_success": None,
            "error": None,
            "diagnostics": [],
            "warning": None,
            "history_notice": None,
            "new_snapshots": 0,
            "inventory_phase": "idle",
        }
        self.thread = threading.Thread(target=self._loop, daemon=True, name="adr-collection")

    def start(self):
        self.thread.start()

    def status(self):
        with self.status_lock:
            recording = self.store.settings()["recording"]
            return {
                **self.state, "recording": recording,
                "warning": self.state["warning"] if recording else None,
                "history_notice": self.state["history_notice"] if recording else None,
            }

    def _set(self, **changes):
        with self.status_lock:
            self.state.update(changes)
            # Don't lose the explanation when the user opens Insights during a retry.
            if self.state["phase"] != "collecting":
                self.state["warning"], self.state["history_notice"] = capture_feedback(self.state)

    def _worker(self, arguments: list[str], timeout: int):
        process = subprocess.Popen(
            [*command_prefix(), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=self.state_dir,
        )
        with self.process_lock:
            self.processes.add(process)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            raise CollectionError("Collection timed out; existing history was preserved") from None
        finally:
            with self.process_lock:
                self.processes.discard(process)

    def _loop(self):
        while not self.stop_event.is_set():
            settings = self.store.settings()
            if settings["recording"]:
                self.scan()
            self.wake.wait(settings["interval_seconds"])
            self.wake.clear()

    def scan(self):
        if not self.capture_lock.acquire(blocking=False):
            return
        self._set(phase="collecting", error=None, diagnostics=[], history_full=False, last_scan=utcnow())
        try:
            staging = self.state_dir / "staging"
            staging.mkdir(exist_ok=True, mode=0o700)
            with tempfile.TemporaryDirectory(prefix="sensor-", dir=staging) as folder:
                target = Path(folder)
                code = self._worker(
                    [
                        "capture",
                        "--destination",
                        str(target),
                        "--history-days",
                        str(self.store.settings()["history_days"]),
                    ],
                    timeout=90,
                )
                result = strict_json((target / "result.json").read_bytes())
                if code != 0 or not result.get("ok"):
                    raise CollectionError("Sensor capture failed; no existing data was removed")
                changed = 0
                oversized = invalid = full = 0
                with (target / "sessions.jsonl").open("rb") as handle:
                    while line := handle.readline(MAX_JSON_BYTES + 1):
                        if not self.store.settings()["recording"] or self.stop_event.is_set():
                            self._set(phase="paused")
                            return
                        if len(line) > MAX_JSON_BYTES:
                            while line and not line.endswith(b"\n"):
                                line = handle.readline(MAX_JSON_BYTES + 1)
                            oversized += 1
                            continue
                        try:
                            session = strict_json(line)
                            if not isinstance(session, dict):
                                raise ValueError("Invalid session")
                            changed += int(self.store.ingest(session))
                        except HistoryFull:
                            full += 1
                        except (ValueError, TypeError, RecursionError):
                            invalid += 1
                skipped = []
                for count, reason in (
                    (oversized, "over the 8 MiB session limit"),
                    (invalid, "invalid session data"),
                    (full, "local history reached its 1 GiB limit"),
                ):
                    if count:
                        skipped.append(f"{count} session{'s' if count != 1 else ''} skipped: {reason}.")
                diagnostics = result.get("diagnostics", [])
                partial = bool(skipped) or any(
                    item.get("status") in ("failed", "partial") for item in diagnostics
                )
                self._set(
                    phase="partial" if partial else "ready",
                    error=" ".join(skipped) or None,
                    diagnostics=diagnostics,
                    history_full=bool(full),
                    new_snapshots=changed,
                    last_success=utcnow(),
                )
        except Exception as error:
            if not self.store.settings()["recording"]:
                self._set(phase="paused", error=None)
            else:
                self._set(
                    phase="error",
                    error=str(error) if isinstance(error, CollectionError) else "Collection failed",
                )
        finally:
            self.capture_lock.release()

    def scan_inventory(self):
        if not self.inventory_lock.acquire(blocking=False):
            return
        self._set(inventory_phase="scanning")
        try:
            staging = self.state_dir / "staging"
            staging.mkdir(exist_ok=True, mode=0o700)
            with tempfile.TemporaryDirectory(prefix="inventory-", dir=staging) as folder:
                target = Path(folder)
                code = self._worker(["capture-inventory", "--destination", str(target)], timeout=45)
                if code != 0:
                    raise RuntimeError("Inventory scan failed")
                snapshot = strict_json((target / "inventory.json").read_bytes())
                self.store.setting("inventory_snapshot", snapshot)
                self.store.setting("inventory_updated_at", utcnow())
            self._set(inventory_phase="ready")
        except Exception:
            self._set(inventory_phase="error")
        finally:
            self.inventory_lock.release()

    def pause(self):
        self.store.setting("recording", False)
        with self.process_lock:
            for process in tuple(self.processes):
                if process.poll() is None:
                    process.terminate()
        self._set(phase="paused", error=None, diagnostics=[])

    def resume(self):
        self.store.setting("recording", True)
        self.wake.set()

    def close(self):
        self.stop_event.set()
        self.wake.set()
        with self.process_lock:
            processes = tuple(self.processes)
        for process in processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        if self.thread.is_alive():
            self.thread.join(timeout=5)

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
from adr_sensor.observer import AgentObserver
from adr_sensor.parsers.claude_parser import ClaudeParser

from adr_desktop.collector import capture_worker


@pytest.mark.parametrize("seconds", [300, 900, 1800, 3600])
@pytest.mark.parametrize("recording", [True, False])
def test_loop_waits_selected_minutes_and_does_not_scan_when_paused(runtime, monkeypatch, seconds, recording):
    collector = runtime.collector
    runtime.store.setting("interval_seconds", seconds)
    runtime.store.setting("recording", recording)
    events = []

    def wait(interval):
        events.append(("wait", interval))
        collector.stop_event.set()

    monkeypatch.setattr(collector, "scan", lambda: events.append(("scan",)))
    monkeypatch.setattr(collector, "wake", Mock(wait=Mock(side_effect=wait)))
    collector._loop()
    assert events == ([("scan",)] if recording else []) + [("wait", seconds)]


def test_resume_wakes_collection_immediately_without_waiting_for_interval(runtime):
    assert not runtime.collector.wake.is_set()
    runtime.collector.resume()
    assert runtime.store.settings()["recording"] is True
    assert runtime.collector.wake.is_set()
    runtime.collector.pause()
    assert runtime.store.settings()["recording"] is False


def test_real_claude_parser_flows_through_worker_and_store(runtime, tmp_path, monkeypatch):
    logs = tmp_path / "synthetic-projects"
    logs.mkdir()
    timestamp = datetime.now(timezone.utc).isoformat()
    records = [
        {
            "type": role,
            "sessionId": "synthetic-session",
            "timestamp": timestamp,
            "cwd": "/workspace/synthetic",
            "message": {"content": text},
        }
        for role, text in [
            ("user", "Review this synthetic fixture"),
            ("assistant", "The synthetic fixture was checked."),
        ]
    ]
    (logs / "session.jsonl").write_text("\n".join(json.dumps(item) for item in records) + "\n")
    parser = ClaudeParser()
    parser.base_path = logs
    observer = AgentObserver(output_dir=tmp_path / "observer")
    observer.SOURCES = (("claude", "Claude Code"),)
    observer.claude_parser = parser
    monkeypatch.setattr("adr_sensor.api.AgentObserver", lambda **kwargs: observer)
    destination = tmp_path / "captured"
    assert capture_worker(destination, 14) == 0
    captured = [json.loads(line) for line in (destination / "sessions.jsonl").read_text().splitlines()]
    assert len(captured) == 1
    runtime.store.ingest(captured[0])
    row = runtime.store.sessions()["items"][0]
    assert (
        runtime.store.session(row["id"])["payload"]["chat_history"][0]["content"]
        == records[0]["message"]["content"]
    )
    assert json.loads((destination / "result.json").read_text())["diagnostics"][0]["source"] == "claude"


def test_real_parser_diagnostics_through_desktop_capture(runtime, tmp_path, monkeypatch):
    observer = AgentObserver(output_dir=tmp_path / "observer", max_age_days=14)
    observer.SOURCES = (("claude", "Claude Code"), ("codex", "Codex"))
    observer.claude_parser.base_path = tmp_path / "claude"
    observer.claude_parser.base_path.mkdir()
    observer.codex_parser.codex_home = tmp_path / "codex"
    observer.codex_parser.codex_home.mkdir()
    observer.codex_parser.base_path = observer.codex_parser.codex_home / "sessions"
    monkeypatch.setattr("adr_sensor.api.AgentObserver", lambda **kwargs: observer)
    monkeypatch.setattr(runtime.collector, "_worker", lambda args, timeout: capture_worker(Path(args[2]), 14))

    transcript = observer.claude_parser.base_path / "session.jsonl"
    message = {"role": "user", "content": "Synthetic question"}
    records = [
        {"type": "user", "sessionId": "synthetic", "message": message},
        {"type": "api-request-blob", "sessionId": "synthetic", "hash": "copy", "message": message},
        {"type": "api-request-route", "sessionId": "synthetic", "provider": "test", "credential": "canary"},
        {"type": "call-started", "sessionId": "synthetic", "toolUseId": "test", "name": "Read", "input": {}},
        {"type": "future-marker", "sessionId": "synthetic", "uuid": "synthetic-marker"},
    ]
    transcript.write_text("".join(json.dumps(record) + "\n" for record in records))
    catalog = observer.codex_parser.codex_home / "state_5.sqlite"
    now = datetime.now(timezone.utc)
    with sqlite3.connect(catalog) as db:
        db.execute("CREATE TABLE threads(id TEXT, rollout_path TEXT, updated_at INTEGER)")
        old = int((now - timedelta(days=45)).timestamp())
        db.execute("INSERT INTO threads VALUES ('old', 'missing.jsonl', ?)", (old,))

    runtime.collector.resume()
    runtime.collector.scan()
    status = runtime.status()["collector"]
    assert status["phase"] == "ready" and status["warning"] is None and status["history_notice"] is None
    assert status["diagnostics"][0]["reasons"] == {"unknown_metadata": 1}
    assert status["diagnostics"][0]["suspected_schema_drift"]
    assert status["diagnostics"][1]["reasons"]["file_age_skipped"] == 1
    session = runtime.store.sessions()["items"][0]
    assert len(runtime.store.session(session["id"])["payload"]["chat_history"]) == 1

    with transcript.open("a") as stream:
        stream.write('{"type":"unrecognized","sessionId":"synthetic","text":"possible message"}\n')
    runtime.collector.scan()
    status = runtime.status()["collector"]
    assert status["phase"] == "partial" and status["warning"] is None
    assert status["history_notice"]["details"] == [
        {"source": "Claude Code", "status": "partial", "reason": "Unrecognized record type (1)"},
    ]
    assert "canary" not in json.dumps(status)
    with sqlite3.connect(catalog) as db:
        db.execute("INSERT INTO threads VALUES ('new', 'recent.jsonl', ?)", (int(now.timestamp()),))
    runtime.collector.scan()
    warning = runtime.status()["collector"]["warning"]
    assert [(item["source"], item["reason"]) for item in warning["details"]] == [
        ("Claude Code", "Unrecognized record type (1)"),
        ("Codex", "Could not check a log file (1)"),
    ]
    assert runtime.status()["collector"]["history_notice"] is None


@pytest.mark.parametrize("reason", ["unsupported_record_type", "unsupported_content_block"])
def test_history_only_notes_do_not_hide_a_failed_source_or_persist_after_recovery(runtime, reason):
    from adr_sensor.diagnostics import health_record

    collector = runtime.collector
    collector.resume()
    reasons = {reason: 1, "unknown_metadata": 10}
    partial = health_record("claude", "parse", counts={"events_emitted": 1}, reasons=reasons)
    collector._set(phase="partial", diagnostics=[partial])
    note = collector.status()["history_notice"]
    assert note and collector.status()["warning"] is None
    collector._set(phase="collecting", diagnostics=[])
    assert collector.status()["history_notice"] == note
    collector._set(phase="ready")
    assert collector.status()["history_notice"] is None
    collector._set(phase="partial", diagnostics=[health_record("claude", "parse", reasons=reasons)])
    assert "Check for ADR updates" in collector.status()["warning"]["guidance"]
    assert collector.status()["history_notice"] is None
    collector._set(phase="partial", diagnostics=[partial], error="Skipped session")
    assert collector.status()["warning"]["message"] == "Skipped session"
    collector._set(phase="partial", diagnostics=[partial], error=None)
    collector.pause()
    assert collector.status()["warning"] is None and collector.status()["history_notice"] is None


@pytest.mark.parametrize("reason", ["record_decode_error", "record_shape_error", "parser_error"])
def test_real_parse_errors_are_not_metadata(runtime, reason):
    from adr_sensor.diagnostics import health_record

    collector = runtime.collector
    collector.resume()
    item = health_record("claude", "parse", counts={"events_emitted": 1}, reasons={
        "unknown_metadata": 4, reason: 1,
    })
    collector._set(phase="partial", diagnostics=[item])
    assert collector.status()["history_notice"] is None
    warning = collector.status()["warning"]
    assert "Check for ADR updates" in warning["guidance"]
    assert "unknown_metadata" not in json.dumps(warning)


def test_partial_scan_explains_sensor_diagnostics_without_a_top_level_error(runtime, monkeypatch):
    from adr_sensor.diagnostics import health_record

    records = [
        health_record("codex", "parse", counts={"events_emitted": 4}, reasons={
            "unsupported_record_type": 3, "file_age_skipped": 7, "incomplete_record": 1,
        }),
        health_record("antigravity", "parse", reasons={"file_read_error": 1}),
        health_record("claude", "parse", reasons={"input_missing": 1}),
    ]

    def worker(arguments, timeout):
        target = Path(arguments[2])
        (target / "sessions.jsonl").write_bytes(b"")
        (target / "result.json").write_text(json.dumps({"ok": True, "diagnostics": records}))
        return 0

    collector = runtime.collector
    monkeypatch.setattr(collector, "_worker", worker)
    collector.resume()
    collector.scan()
    status = runtime.status()["collector"]
    assert status["phase"] == "partial" and status["error"] is None
    assert status["warning"] == {
        "title": "Capture incomplete", "timestamp": status["last_scan"], "message": None,
        "guidance": (
            "Check access to the agent’s logs in Setup & settings → Advanced → Device access. "
            "Check for ADR updates. Use the agent’s own history for missing activity."
        ),
        "details": [
            {"source": "Codex", "status": "partial", "reason": "Unrecognized record type (3)"},
            {"source": "Google Antigravity", "status": "failed", "reason": "Could not read a log file (1)"},
        ],
    }
    collector._set(phase="collecting", error=None, diagnostics=[])
    assert collector.status()["warning"] == status["warning"]
    records[:] = [records[-1]]
    collector.scan()
    assert collector.status()["phase"] == "ready" and collector.status()["warning"] is None


def test_failed_capture_does_not_repeat_old_diagnostics_or_report_them_when_paused(runtime, monkeypatch):
    collector = runtime.collector
    collector.resume()
    collector._set(phase="partial", diagnostics=[{"source": "codex", "status": "partial"}])
    monkeypatch.setattr(collector, "_worker", Mock(side_effect=OSError("private details")))
    collector.scan()
    warning = collector.status()["warning"]
    assert warning["title"] == "Capture failed" and warning["details"] == []
    assert "restart the local service" in warning["guidance"]
    assert "private details" not in str(warning)
    collector.pause()
    assert collector.status()["warning"] is None


def test_skipped_session_reasons_are_distinct(runtime, monkeypatch):
    from adr_desktop import collector as module
    from adr_desktop.config import MAX_STATE_BYTES

    def worker(arguments, timeout):
        target = Path(arguments[2])
        (target / "result.json").write_text('{"ok":true}')
        (target / "sessions.jsonl").write_bytes(
            b"x" * 200 + b'\nnull\n{"source":"codex","session_id":"test","chat_history":[]}\n'
        )
        return 0

    collector = runtime.collector
    monkeypatch.setattr(collector, "_worker", worker)
    monkeypatch.setattr(module, "MAX_JSON_BYTES", 100)
    monkeypatch.setattr(runtime.store, "bytes_used", lambda: MAX_STATE_BYTES + 1)
    collector.resume()
    collector.scan()
    warning = collector.status()["warning"]
    assert warning["title"] == "Capture incomplete"
    assert "App & local data" in warning["guidance"]
    assert warning["message"] == (
        "1 session skipped: over the 8 MiB session limit. 1 session skipped: invalid session data. "
        "1 session skipped: local history reached its 1 GiB limit."
    )

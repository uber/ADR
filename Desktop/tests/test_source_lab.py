"""Exercise the actual source launcher without a display or the installed app."""

import json
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
COMMAND = [sys.executable, "scripts/community_ui_lab.py"]


@pytest.mark.parametrize("first_run", [True, False])
def test_source_lab_is_disposable_and_separate(tmp_path, first_run):
    info = tmp_path / "connection.json"
    args = [*COMMAND, "--connection-file", str(info)]
    if first_run:
        args.append("--first-run")
    home = tmp_path / "original-home"
    home.mkdir()
    child = subprocess.Popen(
        args, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        env={**os.environ, "HOME": str(home), "CODEX_HOME": str(home / "codex"),
             "ADR_DESKTOP_STATE_DIR": str(home / "profile")},
    )
    try:
        assert select.select([child.stdout], [], [], 20)[0], "Source lab startup timed out"
        assert b"one-use URL" in child.stdout.readline()
        assert info.stat().st_mode & 0o077 == 0
        url = urlsplit(json.loads(info.read_text())["url"])
        assert url.scheme == "http" and url.hostname == "127.0.0.1"
        with httpx.Client(base_url=f"http://127.0.0.1:{url.port}", trust_env=False) as client:
            client.cookies.set("adr_session", "synthetic-installed-app-cookie")
            deadline = time.monotonic() + 10
            while True:
                try:
                    assert client.get("/api/status").status_code == 401
                    break
                except httpx.ConnectError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            body = {"ticket": url.fragment.removeprefix("ticket=")}
            csrf = client.post("/api/auth/bootstrap", json=body).json()["csrf"]
            assert client.cookies.get("adr_session") == "synthetic-installed-app-cookie"
            assert client.cookies.get("adr_source_lab")
            status = client.get("/api/status").json()
            profile = Path(status["state_dir"])
            assert status["source_lab"] and profile.is_dir() and not profile.is_relative_to(home)
            assert not status["collector"]["recording"]
            assert status["settings"]["onboarding_complete"] is not first_run
            assert client.get("/api/native/updates").json() == {"available": False}
            assert client.get("/assets/guide.js").content == (ROOT / "adr_desktop/web/guide.js").read_bytes()
            assert client.patch("/api/settings", json={"view_mode": "simple"}).status_code == 403
            client.headers["X-ADR-CSRF"] = csrf
            for endpoint in ("inventory/scan", "community/publish", "integrations/codex/inspect",
                             "reviews/claude-usage", "integrations/enroll"):
                assert client.post("/api/" + endpoint, json={}).status_code == 403
            if first_run:
                result = client.post("/api/setup", timeout=30, json={
                    "agents": ["codex"], "view": "simple", "level": "medium",
                })
                assert result.json()["starter_added"] > 0
            else:
                assert client.get("/api/sessions").json()["total"] > 0
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGINT)
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
    assert not profile.exists()
    assert not (home / "codex").exists() and not (home / "profile").exists()


def test_source_lab_refuses_an_existing_connection_file(tmp_path):
    existing = tmp_path / "existing"
    existing.write_text("keep")
    result = subprocess.run([*COMMAND, "--connection-file", str(existing)], cwd=ROOT, timeout=15,
                            capture_output=True, check=False)
    assert result.returncode == 2 and existing.read_text() == "keep"

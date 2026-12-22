"""Run the real ADR UI/API with disposable sample data for interactive browser QA.

No real agent configuration, captured history, credential values, or OS access
settings are read or changed. The printed URL authenticates only this lab.
"""

import argparse
import json
import os
import socket
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import uvicorn
from fastapi.responses import JSONResponse
from playwright.sync_api import Error as BrowserError
from playwright.sync_api import sync_playwright
from ui_qa import SyntheticNative, SyntheticPluginDriver, seed

from adr_desktop.api import create_app
from adr_desktop.config import command_prefix
from adr_desktop.detection.review.runners import LocalReviewDriver
from adr_desktop.runtime import Runtime
from adr_desktop.storage.files import prepare_state_dir


class LabRuntime(Runtime):
    def status(self):
        return {**super().status(), "source_lab": True, "build": "Source lab"}


def lab_app(runtime):
    # Loopback cookies are shared across ports. Don't replace the installed
    # app's session, even if the manual URL is opened in the same browser.
    app = create_app(runtime, session_cookie="adr_source_lab")

    @app.middleware("http")
    async def lab_boundaries(request, call_next):
        path = request.url.path.rstrip("/")
        if path in {"/api/community/publish", "/api/inventory/scan", "/api/reviews/claude-usage",
                    "/api/integrations/enroll"} or path.endswith("/inspect"):
            return JSONResponse({"detail": "Unavailable in the disposable source lab."}, status_code=403)
        return await call_next(request)

    return app


def populate(runtime, args):
    seed(runtime)
    if args.credential_activity:
        from credential_activity_ui_qa import seed_credential_activity

        seed_credential_activity(runtime)
    if args.threats:
        from threats_ui_qa import seed_threats

        seed_threats(runtime)
    snapshot = runtime.store.settings()["inventory_snapshot"]
    snapshot["coverage"] = {
        "denied": [
            *[
                {"path": f"/var/folders/other-user/cache-{index}", "reason": "Permission denied"}
                for index in range(85)
            ],
            *[
                {"path": "/Users/sample/Library/Containers/"
                         f"example.agent-{index % 2}/item-{index}",
                 "reason": "Operation not permitted"}
                for index in range(21)
            ],
            {"path": "/Users/sample/.ssh", "reason": "personal_path"},
        ],
        "boundaries_hit": [
            {"path": "/Users/sample/project/node_modules", "boundary": "scope_excluded",
             "detail": "Dependency files are not part of the broad scan"},
            {"path": "/Users/sample/project", "boundary": "budget_exhausted",
             "detail": "Synthetic scan time limit"},
        ],
    }
    runtime.store.setting("inventory_snapshot", snapshot)
    if args.read_error:
        snapshot["coverage"]["denied"].append({
            "path": "/Users/sample/Library/Application Support/Example Agent/config.json",
            "reason": "Input/output error", "errno": 5,
        })
        runtime.store.setting("inventory_snapshot", snapshot)
    if args.vault_recovery:
        interrupted = runtime.environment_vault.create("Interrupted save", "RECOVER_ME")
        runtime.store.execute(
            "UPDATE environment_credentials SET state='unconfirmed' WHERE id=?",
            (interrupted["id"],),
        )
        damaged = runtime.environment_vault.create("Backup needs its key", "BACKUP_TOKEN")
        runtime.native.storage_errors[damaged["id"]] = "local_vault_key_missing"
        old = runtime.environment_vault.create("Earlier credential", "LEGACY_TOKEN")
        runtime.native.local_ids.discard(old["id"])
        runtime.environment_vault.publish_aliases()


def serve_window(server, listener, page, runtime):
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            if not thread.is_alive() or time.monotonic() >= deadline:
                raise RuntimeError("The source lab did not start")
            time.sleep(0.05)
        origin = f"http://127.0.0.1:{runtime.port}/"
        page.context.route("**/*", lambda route: route.continue_()
                           if route.request.url.startswith(origin) else route.abort())
        page.goto(f"{origin}#ticket={runtime.new_ticket()}")
        print("Source lab ready. Refresh for web edits. Close the window or Ctrl+C to stop.", flush=True)
        while thread.is_alive() and not page.is_closed():
            page.wait_for_timeout(300)
    except BrowserError:
        if not page.is_closed():
            raise SystemExit("Could not open the lab page. Restart the source lab.") from None
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0, help="Loopback port; 0 selects an available port")
    parser.add_argument("--first-run", action="store_true", help="Start with an empty guided setup")
    parser.add_argument(
        "--vault-recovery", action="store_true", help="Include synthetic vault recovery cases",
    )
    parser.add_argument(
        "--read-error", action="store_true", help="Include a synthetic filesystem I/O failure",
    )
    parser.add_argument(
        "--credential-activity", action="store_true", help="Include vault-to-session navigation cases",
    )
    parser.add_argument(
        "--threats", action="store_true",
        help="Include inert threat-list matches and a real synthetic denial",
    )
    launch = parser.add_mutually_exclusive_group()
    launch.add_argument("--open", action="store_true", help="Open an isolated Chromium window")
    launch.add_argument(
        "--connection-file", type=Path,
        help="Optional private JSON containing the lab URL; never point this at an ADR profile",
    )
    args = parser.parse_args()
    if args.port and not 1024 <= args.port <= 65535:
        parser.error("Use port 0 or a port between 1024 and 65535")
    if args.first_run and any((args.vault_recovery, args.read_error, args.credential_activity, args.threats)):
        parser.error("--first-run uses an empty profile. Omit it to use sample fixtures.")
    if args.connection_file and (args.connection_file.exists() or args.connection_file.is_symlink()):
        parser.error("Choose a new connection-file path; existing files are never overwritten")

    os.umask(0o077)
    with ExitStack() as stack:
        page = None
        if args.open:
            driver = stack.enter_context(sync_playwright())
            try:
                browser = driver.chromium.launch(headless=False)
            except BrowserError:
                parser.error("Install Chromium: uv run --locked --extra dev playwright install chromium")
            stack.callback(browser.close)
            page = browser.new_page(service_workers="block")
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="adr-community-lab-")))
        home = directory / "home"
        home.mkdir(mode=0o700)

        # Isolate subprocesses too, not just Python's Path.home(). Keep the
        # real browser launcher outside this environment and use a fresh context.
        env = {"HOME": str(home), "USERPROFILE": str(home), "PATH": os.defpath, "TMPDIR": str(directory)}
        with patch.dict(os.environ, env, clear=True):
            runtime = LabRuntime(
                prepare_state_dir(directory / "state"), SyntheticNative(), start_collectors=False,
            )
            runtime.integration_driver = SyntheticPluginDriver()
            fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/review_cli.py"
            runtime.reviews.driver = LocalReviewDriver({
                name: [sys.executable, str(fixture), name, scenario]
                for name, scenario in (("claude", "finding"), ("codex", "success"))
            }, launcher=command_prefix())
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if not args.first_run:
                    populate(runtime, args)
                listener.bind(("127.0.0.1", args.port))
                listener.listen(64)
                runtime.port = listener.getsockname()[1]
                server = uvicorn.Server(uvicorn.Config(
                    lab_app(runtime), log_level="warning", access_log=False, proxy_headers=False,
                ))
                if page is not None:
                    serve_window(server, listener, page, runtime)
                    return 0
                connection = {
                    "url": f"http://127.0.0.1:{runtime.port}/#ticket={runtime.new_ticket()}",
                    "port": runtime.port,
                    "data": "synthetic only",
                    "expires": "one use, within 60 seconds",
                }
                if args.connection_file:
                    with args.connection_file.open("x", encoding="utf-8") as file:
                        json.dump(connection, file)
                else:
                    print(json.dumps(connection), flush=True)
                print("Open the one-use URL in an isolated browser. Ctrl+C stops the source lab.", flush=True)
                server.run(sockets=[listener])
            finally:
                runtime.close()
                listener.close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        pass

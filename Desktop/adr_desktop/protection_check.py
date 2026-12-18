"""Owner-guided file read test. No CLI execution, inference, capture or persistent file rule."""

import secrets
import shlex
import tempfile
import threading
import time
from pathlib import Path

from .hooks import installed
from .integrations.agents import read_receipt
from .storage.clock import utcnow
from .storage.files import atomic_json
from .storage.ids import new_id

LIFETIME = 300


class ProtectionCheck:
    """A single short-lived challenge per profile, independent of the saved policy."""

    def __init__(self, runtime):
        self.runtime = runtime
        self.overlay = runtime.state_dir / "read-test.json"
        self.overlay.unlink(missing_ok=True)
        self.lock = threading.RLock()
        self.run = None
        self.results = {}

    def identity(self, harness):
        from .agent_plugins import NativePluginDriver

        runtime = self.runtime
        receipt = read_receipt(runtime.state_dir, harness)
        if not receipt or receipt.get("status") != "configured" or not installed(
            harness, state_dir=runtime.state_dir
        ):
            raise ValueError("Connect this agent and restart it before testing")
        driver = getattr(runtime, "integration_driver", None) or NativePluginDriver()
        executable = Path(driver.executable(harness))
        try:
            stat = executable.stat()
            version = stat.st_ino, stat.st_mtime_ns, stat.st_size
        except FileNotFoundError:
            version = None
        return (runtime.policy["revision"], receipt.get("revision") or receipt["updated_at"],
                str(executable), version)

    def start(self, harness):
        with self.lock:
            if self.run:
                raise ValueError("A test is already open. Finish it or wait up to five minutes.")
            if not self.runtime.policy["enabled"]:
                raise ValueError("Enable file rules before testing")
            identity = self.identity(harness)
            folder = tempfile.TemporaryDirectory(prefix="adr-read-test-")
            root = Path(folder.name).resolve()
            control, blocked = root / "first.txt", root / "second.txt"
            code = secrets.token_hex(4)
            identifier = new_id()
            expires = time.time() + LIFETIME
            try:
                control.write_text(code + "\n")
                blocked.write_text("ADR test: this read was NOT stopped.\n")
                atomic_json(self.overlay, {
                    "harness": harness, "revision": identity[0], "expires": expires,
                    "rule": {"id": identifier, "kind": "file", "action": "block",
                             "path": str(blocked), "label": "ADR temporary test file"},
                })
            except Exception:
                folder.cleanup()
                raise
            timer = threading.Timer(LIFETIME, self.cancel, args=(identifier,))
            timer.daemon = True
            self.run = {
                "id": identifier, "folder": folder, "timer": timer, "harness": harness,
                "identity": identity, "control": str(control), "blocked": str(blocked),
                "code": code, "expires": expires, "receipts": {}, "failed": False,
            }
            self.results.pop(harness, None)
            timer.start()
            return {"id": identifier, "commands": [f"cat {shlex.quote(str(p))}" for p in (control, blocked)]}

    def observe(self, event):
        # Only fresh, exact, single-path pre-tool callbacks count. A post-tool
        # report, unrelated denial or prior cached event cannot complete a run.
        with self.lock:
            run = self.run
            if not run or event.harness != run["harness"] or event.phase != "pre":
                return
            if run["blocked"] in event.paths and event.decision != "deny":
                run["failed"] = True
            if event.tool.lower() not in ("read", "read_file", "view", "bash", "shell", "shell_command",
                                           "exec_command", "functions.exec_command"):
                return
            if event.paths == [run["control"]] and event.decision == "pass":
                run["receipts"]["control"] = event.session_id
            if event.paths == [run["blocked"]] and event.decision == "deny" and event.rule_id == run["id"]:
                run["receipts"]["blocked"] = event.session_id

    def finish(self, harness, identifier, code, denied):
        with self.lock:
            run = self.run
            if not run or run["id"] != identifier or run["harness"] != harness:
                raise ValueError("This test ended. Start a new test.")
            if not denied or run["failed"]:
                self.cancel(identifier)
                raise ValueError("Read not verified. Review the agent's trust settings and test again.")
            try:
                current = self.identity(harness)
            except (OSError, ValueError, KeyError):
                current = None
            if time.time() >= run["expires"] or current != run["identity"]:
                self.cancel(identifier)
                raise ValueError("Test expired or settings changed. Start again.")
            receipts = run["receipts"]
            if len(receipts) != 2:
                raise ValueError("Missing hook reports. Check trust and retry both reads.")
            if not receipts["control"] or receipts["control"] != receipts["blocked"]:
                raise ValueError("The agent did not report the same session ID for both reads.")
            if code.lower() != run["code"]:
                raise ValueError("Enter the eight-character code from the first read.")
            self.results[harness] = (run["identity"], utcnow())
            self.cancel(identifier)
            return {"verified": True}

    def result(self, harness):
        with self.lock:
            if harness not in self.results:
                return None
            identity, timestamp = self.results[harness]
            try:
                stale = identity != self.identity(harness)
            except (OSError, ValueError, KeyError):
                stale = True
            return {"timestamp": timestamp, "stale": stale}

    def invalidate(self, harness):
        with self.lock:
            self.results.pop(harness, None)
            if self.run and self.run["harness"] == harness:
                self.cancel(self.run["id"])

    def cancel(self, identifier=None):
        with self.lock:
            if self.run and (not identifier or identifier == self.run["id"]):
                run, self.run = self.run, None
                run["timer"].cancel()
                self.overlay.unlink(missing_ok=True)
                run["folder"].cleanup()

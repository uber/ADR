"""Owner-confirmed benchmark candidates. No transcript, model prose or identifiers cross this boundary."""

import base64
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import threading
import time
from pathlib import Path

from .collector import SOURCE_LABELS
from .config import utcnow
from .detection.operation import DIRECT_TOOLS, SEARCH_TOOLS, SHELL_TOOLS
from .detection.review.contracts import ReviewError
from .detection.review.coordinator import FINDING, validate_report
from .storage.files import MAX_JSON_BYTES, canonical, strict_json
from .storage.ids import new_id

UPSTREAM = "uber/ADR"
BASE = "desktop-dev"
FOLDER = "Community/Threats/candidates"
TITLE = "Community: review a de-identified security finding"
BODY = ("Owner-submitted candidate for human review. Not confirmed ground truth. "
        "Only structured, de-identified observations are included.")


def raw_summary(session, citation=None):
    """Read a bounded original transcript in memory only. No browser-supplied paths, links or raw copies."""
    roots = {"claude": Path(".claude/projects"), "codex": Path(".codex/sessions")}
    source = session["source"]
    path = session["payload"].get("raw_log_path")
    if os.name != "posix" or source not in roots or not isinstance(path, str):
        return "unavailable"
    try:
        relative = Path(path).relative_to(Path.home())
        if (not relative.is_relative_to(roots[source]) or ".." in relative.parts
                or relative.suffix != ".jsonl" or len(relative.parts) > 12):
            return "unavailable"
        # Open each directory by handle, not by a second resolution of a checked path.
        flags = os.O_RDONLY | os.O_NOFOLLOW
        folder = os.open(Path.home(), flags | os.O_DIRECTORY)
        try:
            for part in relative.parts[:-1]:
                child = os.open(part, flags | os.O_DIRECTORY, dir_fd=folder)
                os.close(folder)
                folder = child
            fd = os.open(relative.name, flags | os.O_NONBLOCK, dir_fd=folder)
        finally:
            os.close(folder)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_size > MAX_JSON_BYTES):
                return "unavailable"
            raw = stream.read(MAX_JSON_BYTES + 1)
        if len(raw) != info.st_size:
            return "unavailable"
        # A current source log may be newer than the reviewed snapshot. Never treat
        # this cross-check as proof that an operation ran or that the log is unchanged.
        matched = cited = False
        for line_number, line in enumerate(io.BytesIO(raw)):
            if line_number >= 30000:
                return "unavailable"
            if not line.strip():
                continue
            row = strict_json(line)
            if not isinstance(row, dict):
                return "unavailable"
            if source == "codex":
                if matched and row.get("type") == "response_item" and citation:
                    cited |= citation in canonical(row.get("payload"))
                if row.get("type") != "session_meta" or not isinstance(row.get("payload"), dict):
                    continue
                identifier = row["payload"].get("id")
            else:
                identifier = row.get("sessionId")
            if identifier is None:
                continue
            if not isinstance(identifier, str) or source + "_" + identifier != session["source_session_id"]:
                return "unavailable"
            matched = True
            if source == "claude" and row.get("type") in ("user", "assistant") and citation:
                cited |= citation in canonical(row.get("message"))
        if cited:
            return "citation_seen"
        return "session_id_matched" if matched else "unavailable"
    except (OSError, ValueError, RecursionError):
        return "unavailable"


def operation(tool):
    name = tool.get("tool_name") if isinstance(tool, dict) else None
    if not isinstance(name, str):
        return "other"
    name = name.lower()
    if name in SHELL_TOOLS:
        return "command"
    if name in SEARCH_TOOLS:
        return "search"
    if name in ("read", "read_file", "view"):
        return "read"
    if name in DIRECT_TOOLS or name in ("patch", "apply_patch"):
        return "edit"
    if name in ("webfetch", "websearch", "web_search"):
        return "web"
    return "other"


SIGNALS = ("denied", "file", "secret", "output", "ask", "approved", "artifact", "unknown")


def validate_candidate(case):
    """Same closed schema at export and repository intake. No extension fields or free text."""
    required = {"schema", "label", "outcome", "agent", "reviewer", "assessment", "partial_review",
                "signal", "evidence"}
    if (not isinstance(case, dict) or set(case) - {"local_log_check"} != required
            or case["schema"] != "adr.community.v1" or case["label"] != "pending_human_review"
            or case["outcome"] != "unknown" or case["agent"] not in (*SOURCE_LABELS, "other")
            or case["reviewer"] not in ("claude", "codex", "other") or case["signal"] not in SIGNALS
            or type(case["partial_review"]) is not bool
            or case.get("local_log_check", "unavailable") not in (
                "citation_seen", "session_id_matched", "unavailable"
            )):
        raise ValueError("Invalid community candidate")
    assessment = case["assessment"]
    if (not isinstance(assessment, dict) or set(assessment) != {"category", "severity", "confidence"}
            or any(assessment[k] not in FINDING[k]["enum"] for k in assessment)):
        raise ValueError("Invalid assessment")
    rows = case["evidence"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 5:
        raise ValueError("Missing evidence")
    positions = []
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"position", "role", "operations"}
                or type(row["position"]) is not int or not -2 <= row["position"] <= 2
                or row["role"] not in ("user", "assistant", "system", "tool", "other")
                or not isinstance(row["operations"], list) or len(row["operations"]) > 8
                or any(op not in ("command", "search", "read", "edit", "web", "other")
                       for op in row["operations"])):
            raise ValueError("Invalid evidence")
        positions.append(row["position"])
    if positions != sorted(set(positions)) or 0 not in positions:
        raise ValueError("Invalid citation position")


def public_case(job, session, index, include_log):
    """Revalidate the agent's evidence selection. Project into a closed vocabulary, never redact by regex."""
    coverage = json.loads(job["coverage"])
    history = session["payload"]["chat_history"]
    evidence = {}
    for i in coverage["message_indexes"]:
        if type(i) is not int or not 0 <= i < len(history):
            raise ValueError("Review evidence is unavailable")
        message = history[i]
        evidence[i] = canonical({"message_index": i, "role": message.get("role", "unknown"),
                                 "content": message.get("content", ""), "tools": message.get("tools", [])})
    try:
        report = validate_report(json.loads(job["report"]), evidence)
    except ReviewError:
        raise ValueError("Review evidence changed. Run a new review.") from None
    if not 0 <= index < len(report["findings"]):
        raise ValueError("Choose a current finding")
    finding = report["findings"][index]
    focus = finding["message_index"]
    window = []
    for i in range(max(0, focus - 2), min(len(history), focus + 3)):
        if i not in evidence:
            continue
        role = history[i].get("role")
        tools = history[i].get("tools") or []
        window.append({
            "position": i - focus,
            "role": role if role in ("user", "assistant", "system", "tool") else "other",
            "operations": [operation(t) for t in tools[:8]] if isinstance(tools, list) else [],
        })
    signal = coverage.get("reported_intervention")
    case = {
        "schema": "adr.community.v1", "label": "pending_human_review", "outcome": "unknown",
        "agent": session["source"] if session["source"] in SOURCE_LABELS else "other",
        "reviewer": job["provider"] if job["provider"] in ("claude", "codex") else "other",
        "assessment": {key: finding[key] for key in ("category", "severity", "confidence")},
        "partial_review": bool(coverage.get("partial", True)),
        "signal": signal if signal in SIGNALS else "unknown",
        "evidence": window,
    }
    if include_log:
        case["local_log_check"] = raw_summary(session, finding["evidence"])
    validate_candidate(case)
    return case


def github(path, body=None):
    # Only the separately installed GitHub CLI handles its existing login. Never
    # use git working directories, user-supplied remotes, tokens or a shell.
    executable = next((p for p in ("/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh")
                       if os.access(p, os.X_OK)), None)
    if not executable:
        raise ValueError("GitHub CLI is required for public submissions. You can still save the preview.")
    args = [executable, "api", "--hostname", "github.com", path]
    if body is not None:
        args += ["--method", "PUT" if "/contents/" in path else "POST", "--input", "-"]
    env = {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin", "GH_PROMPT_DISABLED": "1",
           "GH_NO_UPDATE_NOTIFIER": "1", "GH_PAGER": "cat"}
    try:
        proc = subprocess.run(args, input=canonical(body).encode() if body else b"", cwd="/", env=env,
                              capture_output=True, check=True, timeout=20)
        return strict_json(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        raise ValueError("GitHub request failed. Check your CLI login and public ADR fork.") from None


def publish_github(account, case_id, text, reserve, api=github):
    user = api("user")
    if user.get("login", "").lower() != account.lower() or type(user.get("id")) is not int:
        raise ValueError("The signed-in GitHub user does not match the confirmed account.")
    repo = f"repos/{account}/ADR"
    fork = api(repo)
    if (not fork.get("fork") or fork.get("private") is not False
            or fork.get("owner", {}).get("id") != user["id"]
            or fork.get("parent", {}).get("full_name") != UPSTREAM):
        raise ValueError("A personal public fork of uber/ADR named ADR is required.")
    sha = api(f"repos/{UPSTREAM}/git/ref/heads/{BASE}")["object"]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("Unexpected upstream revision")
    branch = f"community/{case_id}"
    author = {"name": account, "email": f"{user['id']}+{account}@users.noreply.github.com"}
    reserve()
    api(f"{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})
    api(f"{repo}/contents/{FOLDER}/{case_id}.json", {
        "message": TITLE, "author": author, "committer": author, "branch": branch,
        "content": base64.b64encode(text.encode()).decode(),
    })
    result = api(f"repos/{UPSTREAM}/pulls", {
        "title": TITLE, "body": BODY, "head": f"{account}:{branch}", "base": BASE, "draft": True,
    })
    number = result.get("number")
    if type(number) is not int or number < 1:
        raise ValueError("No pull request number returned")
    return f"https://github.com/{UPSTREAM}/pull/{number}"


class CommunityReports:
    def __init__(self, runtime):
        self.runtime = runtime
        self.lock = threading.Lock()
        self.publishing = threading.Lock()
        self.previews = {}
        self.publisher = publish_github

    def _prepare(self, job_id, index, include_log):
        store = self.runtime.store
        job = store.one("SELECT * FROM security_review_jobs WHERE id=?", (job_id,))
        if not job or job["state"] != "completed" or not job["report"]:
            raise ValueError("Choose a completed review with evidence")
        session = store.session(job["session_id"])
        if not session or session["digest"] != job["digest"]:
            raise ValueError("The session changed. Run a new review first.")
        document = public_case(job, session, index, include_log)
        return json.dumps(document, sort_keys=True, indent=2) + "\n"

    def preview(self, job_id, index, include_log):
        with self.lock, self.runtime.reviews.lock:
            text = self._prepare(job_id, index, include_log)
            now = time.monotonic()
            self.previews = {k: v for k, v in self.previews.items() if v[0] > now}
            if len(self.previews) >= 16:
                self.previews.pop(next(iter(self.previews)))
            ticket = new_id()
            digest = hashlib.sha256(text.encode()).digest()
            self.previews[ticket] = (now + 600, job_id, index, include_log, digest)
            return {"ticket": ticket, "text": text, "repository": UPSTREAM, "base": BASE, "folder": FOLDER}

    def publish(self, ticket, account):
        with self.lock, self.runtime.reviews.lock:
            choice = self.previews.pop(ticket, None)
            if not choice or choice[0] <= time.monotonic():
                raise ValueError("Open a fresh report preview before publishing.")
            _, job_id, index, include_log, digest = choice
            text = self._prepare(job_id, index, include_log)
            if hashlib.sha256(text.encode()).digest() != digest:
                raise ValueError("The report changed. Review it again.")
            store = self.runtime.store
            # Keep a small submission receipt, never the preview or the account.
            receipt = canonical({"job": job_id, "finding": index})
            prior = store.one("SELECT summary FROM audit WHERE kind='community_submission' AND details=?",
                              (receipt,))
            if prior:
                if re.fullmatch(r"https://github.com/uber/ADR/pull/[1-9][0-9]*", prior["summary"]):
                    return {"url": prior["summary"]}
                raise ValueError("A submission was attempted. Check your GitHub fork before retrying.")
            case_id = new_id()
        started = False

        def reserve():
            # No public writes until account/fork preflight succeeds. Check again
            # after network latency, then reserve once even across restarts.
            nonlocal started
            with self.runtime.reviews.lock:
                if choice[0] <= time.monotonic() or self._prepare(job_id, index, include_log) != text:
                    raise ValueError("Open a fresh preview before publishing.")
                if not store.execute(
                    """INSERT INTO audit(timestamp,kind,summary,details)
                       SELECT ?,'community_submission',?,? WHERE NOT EXISTS
                       (SELECT 1 FROM audit WHERE kind='community_submission' AND details=?)""",
                    (utcnow(), f"Requested community/{case_id}", receipt, receipt),
                ):
                    raise ValueError("This submission is already in progress.")
                started = True

        try:
            url = self.publisher(account, case_id, text, reserve)
        except Exception:
            if not started:
                raise ValueError("Check your GitHub CLI account and public ADR fork, then reopen the "
                                 "preview. No changes were published.") from None
            raise ValueError(f"Submission not confirmed. Check your GitHub login and fork branch "
                             f"community/{case_id}. No automatic retry.") from None
        store.execute("UPDATE audit SET summary=? WHERE kind='community_submission' AND details=?",
                      (url, receipt))
        return {"url": url}

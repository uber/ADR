"""Decode each agent's hook event into an Operation, and encode a Decision back as its hook output."""

from pathlib import Path

from ..detection.contracts import Operation
from ..detection.operation import PATCH_INPUT
from ..protection.contracts import Decision


def codex_scope(event, harness):
    """A missing field is a legacy event, not explicit confirmation of a local filesystem."""
    if harness != "codex":
        return None, False
    remote = event.get("tool_target_is_remote")
    review = event.get("review_only", False)
    if ("tool_target_is_remote" in event and type(remote) is not bool) or type(review) is not bool:
        raise ValueError("Invalid Codex target scope")
    return remote, review


def event_fields(event: dict, harness: str) -> tuple[str, dict, str, str]:
    if harness in ("claude", "codex", "opencode"):
        tool = event.get("tool_name")
        arguments = event.get("tool_input")
        session = event.get("session_id", "")
    else:
        tool = event.get("toolName")
        arguments = event.get("toolArgs")
        session = event.get("sessionId", "")
        if isinstance(arguments, str):
            from ..storage.files import strict_json

            arguments = strict_json(arguments, max_bytes=256 * 1024)
    if not isinstance(tool, str) or not tool or not isinstance(arguments, dict):
        raise ValueError("The hook input is missing its tool name or arguments")
    # For intercepted patches cwd is already the target directory. workspace_cwd
    # and workspace_roots are metadata, not alternate bases for relative paths.
    if (harness, tool.lower()) in PATCH_INPUT and not event.get("cwd"):
        raise ValueError("Missing patch working directory")
    cwd = event.get("cwd") or str(Path.cwd())
    if not isinstance(cwd, str) or not Path(cwd).expanduser().is_absolute():
        raise ValueError("The hook working directory must be absolute")
    return tool[:200], arguments, cwd, str(session)[:512]


def event_operation(event: dict, harness: str) -> Operation:
    tool, arguments, cwd, session = event_fields(event, harness)
    full_tool = event["tool_name"] if harness in ("claude", "codex", "opencode") else event["toolName"]
    remote, _ = codex_scope(event, harness)
    return Operation(harness, tool, arguments, cwd, event.get("mcp_server"), session, full_tool, remote)


# Only these identifiers cross the private guardian protocol. Never interpolate
# a result, original path, tool name or model-supplied text into a replacement.
CLAUDE_NOTICE = "ADR withheld this tool result. Check the credential vault and hook status."
CLAUDE_STOP = "ADR cannot safely replace this result. Stop and review the tool output locally."


def claude_shape(tool: str) -> str:
    if tool.startswith("mcp__"):
        return "mcp"
    if tool in ("Bash", "Read", "Edit", "Write", "Grep", "Glob", "WebFetch", "WebSearch"):
        return tool.lower()
    return "stop"


def claude_post_output(tool: str) -> dict:
    # Match the native bridge and Claude Agent SDK's sdk-tools.d.ts. A string
    # alone is valid for MCP but may leave built-in results unchanged.
    replacements = {
        "mcp": CLAUDE_NOTICE,
        "bash": {"stdout": CLAUDE_NOTICE, "stderr": "", "interrupted": False, "isImage": False},
        "read": {"type": "text", "file": {"filePath": "[withheld]", "content": CLAUDE_NOTICE,
                                          "numLines": 1, "startLine": 1, "totalLines": 1}},
        "edit": {"filePath": "[withheld]", "oldString": "", "newString": CLAUDE_NOTICE,
                 "originalFile": None, "structuredPatch": [], "userModified": False, "replaceAll": False},
        "write": {"type": "update", "filePath": "[withheld]", "content": CLAUDE_NOTICE,
                  "structuredPatch": [], "originalFile": None},
        "grep": {"mode": "content", "numFiles": 0, "filenames": [], "content": CLAUDE_NOTICE},
        "glob": {"durationMs": 0, "numFiles": 0, "filenames": [], "truncated": True},
        "webfetch": {"bytes": 0, "code": 0, "codeText": "", "result": CLAUDE_NOTICE,
                     "durationMs": 0, "url": "https://withheld.invalid/"},
        "websearch": {"query": "[withheld]", "results": [CLAUDE_NOTICE], "durationSeconds": 0},
    }
    shape = claude_shape(tool)
    if shape == "stop":
        return {"continue": False, "stopReason": CLAUDE_STOP}
    return {"hookSpecificOutput": {
        "hookEventName": "PostToolUse", "updatedToolOutput": replacements[shape],
        "additionalContext": CLAUDE_NOTICE,
    }}


def hook_output(decision: Decision, harness: str) -> dict:
    if decision.decision == "pass":
        # Do not turn an ordinary tool into "allow": that could bypass the
        # harness's own permission checks.
        return {}
    if decision.phase == "post":
        if harness == "claude":
            return claude_post_output(decision.tool)
        if harness == "codex":
            return {"decision": "block", "reason": decision.reason}
        if harness == "opencode":
            return {"blocked": True, "message": decision.reason}
        return {}  # Copilot does not support withholding post-tool output.
    output = {
        # Unsupported "ask" can fail open in these harnesses. A native ADR
        # approval must resolve it to pass/deny before output is emitted.
        "permissionDecision": "deny"
        if decision.decision == "ask" and harness != "claude"
        else decision.decision,
        "permissionDecisionReason": decision.reason,
    }
    if harness in ("claude", "codex"):
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", **output}}
    return output

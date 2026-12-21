"""
Parser for OpenAI Codex CLI logs.
Discovers JSONL files from $CODEX_HOME/sessions/ and read-only state catalogs.

Performance-optimized: Skips rollout files older than 2 weeks by default.
"""

import json
import logging
import math
import os
import re
import sqlite3
import stat
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..schemas.agent_event_schema import AgentEvent, ChatMessage, ToolUsage
from ..utils.codex_context import codex_session_context
from ..utils.string_utils import truncate_middle
from ..utils.timestamp_utils import normalize_timestamp
from .base_parser import BaseParser

logger = logging.getLogger(__name__)

MAX_ARGUMENT_JSON_LENGTH = 100_000
MAX_NORMALIZATION_DEPTH = 8
MAX_COLLECTION_ITEMS = 100
MAX_TEXT_LENGTH = 1000
_DEPTH_LIMIT_MARKER = "[truncated: maximum depth reached]"
_MCP_NAME_PART = re.compile(r"^[A-Za-z0-9_-]+$")
_CALL_ID_KEYS = (
    "call_id",
    "callId",
    "callID",
    "tool_call_id",
    "toolCallId",
    "toolCallID",
    "id",
)
_SUCCESS_STATES = frozenset({"success", "succeeded", "completed", "complete", "done", "ok"})
_ERROR_STATES = frozenset(
    {"error", "failed", "failure", "cancelled", "canceled", "rejected", "timed_out", "timeout"}
)
_PENDING_STATES = frozenset({"pending", "in_progress", "running", "queued", "started"})
_NON_TEXT_CONTENT_TYPES = frozenset(
    {"computer_screenshot", "image", "image_url", "input_image", "output_image"}
)
_TEXT_CONTENT_TYPES = frozenset({"input_text", "output_text", "text"})
MAX_LOG_AGE_DAYS = 14
_TOKEN_USAGE_FIELDS = (
    "input_tokens",
    "cached_input_tokens",
    "cache_write_input_tokens",
    "output_tokens",
    "reasoning_output_tokens",
    "total_tokens",
)


class CodexParser(BaseParser):
    """Parser for OpenAI Codex CLI JSONL log files."""

    def __init__(self, max_age_days: int = MAX_LOG_AGE_DAYS):
        codex_home_env = os.environ.get("CODEX_HOME")
        self.codex_home = Path(codex_home_env).expanduser() if codex_home_env else Path.home() / ".codex"
        self.base_path = self.codex_home / "sessions"
        self.max_age_days = max_age_days
        self._catalog_metadata: Dict[str, dict] = {}

    def parse_all(self) -> List[AgentEvent]:
        """Parse all available Codex logs."""
        entries = []

        rollout_candidates = self._discover_rollout_files()
        if not rollout_candidates:
            self.record_diagnostic("input_missing")
            logger.info("[CODEX] No logs found under %s", self.codex_home)
            return entries

        logger.info("[CODEX] Found %s JSONL files", len(rollout_candidates))

        rollout_files = list(rollout_candidates)
        if self.max_age_days > 0:
            cutoff_time = datetime.now(timezone.utc) - timedelta(days=self.max_age_days)
            rollout_files = []
            skipped_count = 0

            for jsonl_file, activity_time in rollout_candidates.items():
                if activity_time >= cutoff_time:
                    rollout_files.append(jsonl_file)
                else:
                    skipped_count += 1

            if skipped_count > 0:
                self.record_diagnostic("file_age_skipped", skipped_count)
                logger.info("[CODEX] Skipped %s files older than %s days", skipped_count, self.max_age_days)

        logger.info("[CODEX] Processing %s files", len(rollout_files))

        for jsonl_file in rollout_files:
            try:
                entry = self.parse_jsonl_file(jsonl_file)
                if entry and entry.has_meaningful_content():
                    entries.append(entry)
            except Exception as e:
                self.record_diagnostic("session_build_error")
                logger.warning("[CODEX] Error parsing %s: %s", jsonl_file, e)

        return entries

    def _discover_rollout_files(self) -> Dict[Path, datetime]:
        """Return valid rollout paths and their latest known activity times."""
        candidates: Dict[Path, datetime] = {}
        self._catalog_metadata = {}

        try:
            for rollout_path in self.base_path.glob("**/*.jsonl"):
                self._add_rollout_candidate(candidates, rollout_path)
        except OSError as e:
            self.record_diagnostic("file_read_error")
            # Keep any files yielded before an inaccessible directory interrupted discovery.
            logger.error("[CODEX] Error discovering logs under %s: %s", self.base_path, e)

        try:
            for catalog_path in self.codex_home.glob("state_*.sqlite"):
                self._add_catalog_rollouts(candidates, catalog_path)
        except OSError as e:
            self.record_diagnostic("file_read_error")
            logger.warning("[CODEX] Error discovering state catalogs under %s: %s", self.codex_home, e)

        return candidates

    def _add_rollout_candidate(
        self,
        candidates: Dict[Path, datetime],
        rollout_path: Path,
        catalog_timestamp: Optional[datetime] = None,
    ) -> None:
        """Add one existing regular JSONL file, merging duplicate activity times."""
        try:
            if rollout_path.suffix != ".jsonl":
                return

            resolved_path = rollout_path.resolve()
            file_stat = resolved_path.stat()
            if not stat.S_ISREG(file_stat.st_mode):
                return
            file_mtime = datetime.fromtimestamp(file_stat.st_mtime, tz=timezone.utc)
        except FileNotFoundError:
            if (
                catalog_timestamp is not None
                and self.max_age_days > 0
                and catalog_timestamp < datetime.now(timezone.utc) - timedelta(days=self.max_age_days)
            ):
                self.record_diagnostic("file_age_skipped")
            else:
                self.record_diagnostic("file_stat_error")
            return
        except (OSError, RuntimeError, ValueError, OverflowError):
            self.record_diagnostic("file_stat_error")
            return

        activity_time = file_mtime
        if catalog_timestamp is not None and catalog_timestamp > activity_time:
            activity_time = catalog_timestamp

        previous_activity = candidates.get(resolved_path)
        if previous_activity is None or activity_time > previous_activity:
            candidates[resolved_path] = activity_time

    def _add_catalog_rollouts(self, candidates: Dict[Path, datetime], catalog_path: Path) -> None:
        """Read rollout paths from one compatible Codex state catalog."""
        connection = None
        try:
            if not catalog_path.is_file():
                return

            catalog_uri = f"{catalog_path.resolve().as_uri()}?mode=ro"
            connection = sqlite3.connect(catalog_uri, uri=True, timeout=0)

            columns = {str(row[1]).lower() for row in connection.execute("PRAGMA table_info(threads)")}
            if not {"id", "rollout_path"}.issubset(columns):
                self.record_diagnostic("unsupported_schema")
                return

            timestamp_columns = [name for name in ("updated_at", "updated_at_ms") if name in columns]
            metadata_columns = [
                name for name in ("name", "title", "source", "agent_path", "agent_nickname", "agent_role")
                if name in columns
            ]
            selected_columns = [
                '"id"', '"rollout_path"', *(f'"{name}"' for name in timestamp_columns + metadata_columns)
            ]
            query = f'SELECT {", ".join(selected_columns)} FROM "threads"'

            for row in connection.execute(query):
                raw_rollout_path = row[1]
                if not isinstance(raw_rollout_path, str) or not raw_rollout_path:
                    self.record_diagnostic("record_shape_error")
                    continue

                rollout_path = Path(raw_rollout_path)
                if not rollout_path.is_absolute():
                    rollout_path = self.codex_home / rollout_path

                catalog_timestamp = None
                for column_name, value in zip(timestamp_columns, row[2:]):
                    timestamp = self._parse_catalog_timestamp(value, milliseconds=column_name == "updated_at_ms")
                    if value is not None and timestamp is None:
                        self.record_diagnostic("invalid_timestamp")
                    if timestamp is not None and (catalog_timestamp is None or timestamp > catalog_timestamp):
                        catalog_timestamp = timestamp

                self._add_rollout_candidate(candidates, rollout_path, catalog_timestamp)
                if isinstance(row[0], str):
                    self._catalog_metadata[row[0]] = dict(
                        zip(metadata_columns, row[2 + len(timestamp_columns):])
                    )
        except (OSError, sqlite3.Error, ValueError) as e:
            self.record_diagnostic("database_error")
            logger.warning("[CODEX] Error reading state catalog %s: %s", catalog_path, e)
        finally:
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass

    @staticmethod
    def _parse_catalog_timestamp(value: Any, milliseconds: bool = False) -> Optional[datetime]:
        """Parse a catalog timestamp, returning None when the value is malformed."""
        if value is None or isinstance(value, bool):
            return None

        if isinstance(value, str):
            raw_value = value.strip()
            if not raw_value:
                return None
            try:
                numeric_value = float(raw_value)
            except ValueError:
                try:
                    iso_value = raw_value[:-1] + "+00:00" if raw_value.endswith(("Z", "z")) else raw_value
                    parsed = datetime.fromisoformat(iso_value)
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    return parsed.astimezone(timezone.utc)
                except (OSError, ValueError, OverflowError):
                    return None
        elif isinstance(value, (int, float)):
            try:
                numeric_value = float(value)
            except (OverflowError, ValueError):
                return None
        else:
            return None

        if not math.isfinite(numeric_value):
            return None
        if milliseconds or abs(numeric_value) >= 1e12:
            numeric_value /= 1000

        try:
            return datetime.fromtimestamp(numeric_value, tz=timezone.utc)
        except (OSError, ValueError, OverflowError):
            return None

    def parse_jsonl_file(self, file_path: Path) -> Optional[AgentEvent]:
        """Parse a single JSONL file."""
        try:
            session_data: Dict[str, Any] = {
                "id": None,
                "timestamp": None,
                "first_event_timestamp": None,
                "last_event_timestamp": None,
                "event_count": 0,
                "cwd": None,
                "model": None,
                "token_usage": None,
                "messages": [],
                "pending_tool_calls": {},
                "session_context": {},
            }

            with open(file_path, encoding="utf-8") as file:
                for line in file:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                        if not isinstance(event, Mapping):
                            self.record_diagnostic("record_shape_error")
                            continue

                        payload = event.get("payload")
                        if not isinstance(payload, Mapping):
                            self.record_diagnostic("record_shape_error")
                            continue

                        session_data["event_count"] += 1
                        self._process_event(event, payload, session_data)
                    except Exception as exc:
                        self.record_diagnostic(
                            "record_decode_error" if isinstance(exc, json.JSONDecodeError) else "record_shape_error"
                        )
                        # Rollout records evolve independently; keep a malformed
                        # record from invalidating the rest of the session.
                        continue

            if not session_data["id"]:
                if session_data["event_count"]:
                    self.record_diagnostic("record_shape_error")
                return None

            chat_history = []
            for i, msg_dict in enumerate(session_data["messages"]):
                tools = [
                    ToolUsage(
                        tool_name=tool_dict["tool_name"],
                        tool_type=tool_dict["tool_type"],
                        server_name=tool_dict.get("server_name"),
                        arguments=tool_dict["arguments"],
                        result=tool_dict.get("result"),
                        status=tool_dict.get("status"),
                        error=tool_dict.get("error"),
                    )
                    for tool_dict in msg_dict["tools"]
                ]

                sequence_id = f"{session_data['id']}_msg_{i}"

                chat_history.append(
                    ChatMessage(
                        role=msg_dict["role"],
                        content=msg_dict["content"],
                        tools=tools,
                        sequence_id=sequence_id,
                    )
                )

            return AgentEvent(
                # Keep the filename identity stable; resumed content is detected by the exporter.
                timestamp=(
                    session_data["timestamp"]
                    or session_data["first_event_timestamp"]
                    or datetime.now(timezone.utc)
                ),
                source="codex",
                session_id=f"codex_{session_data['id']}",
                project_path=session_data["cwd"],
                model=session_data["model"],
                token_usage=session_data["token_usage"],
                chat_history=chat_history,
                raw_log_path=str(file_path),
                session_context={
                    **session_data["session_context"],
                    **({
                        "last_event_at": session_data["last_event_timestamp"].isoformat(),
                        "event_count": session_data["event_count"],
                    }
                    if session_data["last_event_timestamp"]
                    else {"event_count": session_data["event_count"]}),
                },
            )

        except Exception as e:
            self.record_diagnostic(
                "file_read_error" if isinstance(e, (OSError, UnicodeError)) else "session_build_error"
            )
            logger.warning("[CODEX] Error reading %s: %s", file_path, e, exc_info=True)
            return None

    def _bound_value(self, value: Any, depth: int = 0) -> Any:
        """Bound nested values before retaining them in an event."""
        if isinstance(value, str):
            return truncate_middle(value, max_length=MAX_TEXT_LENGTH, edge_chars=400)

        if value is None or isinstance(value, (bool, int, float)):
            return value

        if depth >= MAX_NORMALIZATION_DEPTH:
            return _DEPTH_LIMIT_MARKER

        if isinstance(value, Mapping):
            bounded: Dict[str, Any] = {}
            for index, (key, item) in enumerate(value.items()):
                if index >= MAX_COLLECTION_ITEMS:
                    break
                bounded_key = truncate_middle(str(key), max_length=MAX_TEXT_LENGTH, edge_chars=400)
                bounded[bounded_key] = self._bound_value(item, depth + 1)
            return bounded

        if isinstance(value, (list, tuple)):
            return [self._bound_value(item, depth + 1) for item in value[:MAX_COLLECTION_ITEMS]]

        return truncate_middle(str(value), max_length=MAX_TEXT_LENGTH, edge_chars=400)

    def _parse_tool_arguments(self, raw_arguments: Any) -> Dict[str, Any]:
        """Coerce a tool's raw arguments into a recursively bounded dict."""
        if raw_arguments is None or raw_arguments == "":
            return {}

        if isinstance(raw_arguments, str):
            if len(raw_arguments) <= MAX_ARGUMENT_JSON_LENGTH:
                try:
                    raw_arguments = json.loads(raw_arguments)
                except (json.JSONDecodeError, RecursionError, ValueError):
                    pass

        if isinstance(raw_arguments, Mapping):
            return self._bound_value(raw_arguments)

        return {"raw": self._bound_value(raw_arguments)}

    @staticmethod
    def _decode_output_container(output: Any) -> Any:
        """Decode bounded JSON object/array strings so structural signals remain visible."""
        if not isinstance(output, str) or len(output) > MAX_ARGUMENT_JSON_LENGTH:
            return output

        try:
            decoded = json.loads(output)
        except (json.JSONDecodeError, RecursionError, ValueError):
            return output
        return decoded if isinstance(decoded, (Mapping, list)) else output

    def _flatten_result_parts(self, value: Any, depth: int = 0, in_collection: bool = False) -> List[str]:
        """Flatten common content containers without interpreting their prose."""
        if value is None:
            return []

        if isinstance(value, str):
            return [truncate_middle(value, max_length=MAX_TEXT_LENGTH, edge_chars=400)]

        if depth >= MAX_NORMALIZATION_DEPTH:
            return [_DEPTH_LIMIT_MARKER]

        if isinstance(value, list):
            parts: List[str] = []
            for item in value[:MAX_COLLECTION_ITEMS]:
                if isinstance(item, (str, list, Mapping)):
                    parts.extend(self._flatten_result_parts(item, depth + 1, in_collection=True))
            return parts

        if isinstance(value, Mapping):
            item_type = value.get("type")
            if isinstance(item_type, str):
                normalized_type = item_type.lower()
                if normalized_type in _NON_TEXT_CONTENT_TYPES:
                    return []
                if normalized_type not in _TEXT_CONTENT_TYPES:
                    try:
                        return [json.dumps(self._bound_value(value), ensure_ascii=False, separators=(",", ":"))]
                    except (TypeError, ValueError):
                        return [truncate_middle(str(value), max_length=MAX_TEXT_LENGTH, edge_chars=400)]

            for wrapper_key in ("Err", "Ok"):
                if wrapper_key in value:
                    parts = self._flatten_result_parts(value[wrapper_key], depth + 1)
                    if parts:
                        return parts

            for content_key in ("content", "text", "output", "result", "message", "error", "value"):
                if content_key in value:
                    parts = self._flatten_result_parts(value[content_key], depth + 1)
                    if parts:
                        return parts

            stream_parts: List[str] = []
            for stream_key in ("stdout", "stderr"):
                if stream_key in value:
                    stream_parts.extend(self._flatten_result_parts(value[stream_key], depth + 1))
            if stream_parts:
                return stream_parts

            try:
                return [json.dumps(self._bound_value(value), ensure_ascii=False, separators=(",", ":"))]
            except (TypeError, ValueError):
                return [truncate_middle(str(value), max_length=MAX_TEXT_LENGTH, edge_chars=400)]

        if in_collection:
            return []
        return [truncate_middle(str(value), max_length=MAX_TEXT_LENGTH, edge_chars=400)]

    def _normalize_tool_output(self, output: Any) -> Optional[str]:
        """Normalize string, list, or mapping output into bounded text."""
        if output is None:
            return None

        output = self._decode_output_container(output)
        text = "\n".join(part for part in self._flatten_result_parts(output) if part)
        return truncate_middle(text, max_length=MAX_TEXT_LENGTH, edge_chars=400) if text else text

    @staticmethod
    def _classify_tool(
        tool_name: Any, fallback_type: str, namespace: Any = None
    ) -> Tuple[str, Optional[str]]:
        """Classify well-formed encoded names or explicit MCP namespaces."""
        if not isinstance(tool_name, str):
            return fallback_type, None

        parts = tool_name.split("__")
        if (
            len(parts) == 3
            and parts[0] == "mcp"
            and _MCP_NAME_PART.fullmatch(parts[1])
            and _MCP_NAME_PART.fullmatch(parts[2])
        ):
            return "mcp_tool", parts[1]
        if isinstance(namespace, str):
            namespace_parts = namespace.split("__", 1)
            if (
                len(namespace_parts) == 2
                and namespace_parts[0] == "mcp"
                and _MCP_NAME_PART.fullmatch(namespace_parts[1])
                and _MCP_NAME_PART.fullmatch(tool_name)
            ):
                return "mcp_tool", namespace_parts[1]
        return fallback_type, None

    @staticmethod
    def _call_ids(payload: Mapping[str, Any]) -> List[str]:
        """Return distinct call identifiers from common wire aliases."""
        call_ids: List[str] = []
        for key in _CALL_ID_KEYS:
            value = payload.get(key)
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                continue
            call_id = str(value).strip()
            if call_id and call_id not in call_ids:
                call_ids.append(call_id)
        return call_ids

    @staticmethod
    def _canonical_status(value: Any) -> Optional[str]:
        if not isinstance(value, str):
            return None
        normalized = value.strip().lower().replace("-", "_").replace(" ", "_")
        if normalized in _SUCCESS_STATES:
            return "success"
        if normalized in _ERROR_STATES:
            return "error"
        if normalized in _PENDING_STATES:
            return "pending"
        return None

    def _scan_outcome(
        self,
        value: Any,
        signals: set,
        error_details: List[Any],
    ) -> None:
        """Collect outcome signals only from an explicit result envelope."""
        if not isinstance(value, Mapping):
            return

        if "Err" in value:
            signals.add("error")
            error_details.append(value.get("Err"))
        if "Ok" in value:
            signals.add("success")
            if isinstance(value.get("Ok"), Mapping):
                self._scan_outcome(value["Ok"], signals, error_details)

        for key in ("isError", "is_error"):
            is_error = value.get(key)
            if isinstance(is_error, bool):
                signals.add("error" if is_error else "success")

        for key in ("status", "state"):
            status = self._canonical_status(value.get(key))
            if status:
                signals.add(status)

        for key in ("exit_code", "exitCode", "exit_status", "exitStatus"):
            exit_code = value.get(key)
            if isinstance(exit_code, (int, float)) and not isinstance(exit_code, bool):
                if exit_code == 0:
                    signals.add("success")
                else:
                    signals.add("error")
                    error_details.append(f"Exit code: {exit_code}")

        if "error" in value and value.get("error") not in (None, False, ""):
            signals.add("error")
            error_details.append(value.get("error"))

    def _infer_tool_outcome(self, sources: List[Any], default: str) -> Tuple[str, Any]:
        """Infer a canonical status, preferring error evidence on conflicts."""
        signals = set()
        error_details: List[Any] = []
        for source in sources:
            self._scan_outcome(source, signals, error_details)

        if "error" in signals:
            return "error", next((detail for detail in error_details if detail is not None), None)
        if "success" in signals:
            return "success", None
        if "pending" in signals:
            return "pending", None
        return default, None

    def _normalize_token_usage(self, info: Any) -> Optional[Dict[str, Any]]:
        """Normalize a Codex token_count snapshot into the public session shape."""
        if not isinstance(info, dict):
            return None

        token_usage: Dict[str, Any] = {}
        for source_key, target_key in (
            ("last_token_usage", "last_turn"),
            ("total_token_usage", "cumulative"),
        ):
            raw_counts = info.get(source_key)
            if not isinstance(raw_counts, dict):
                continue

            counts = {}
            for field in _TOKEN_USAGE_FIELDS:
                value = raw_counts.get(field)
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                    counts[field] = value
            if counts:
                token_usage[target_key] = counts

        context_window = info.get("model_context_window")
        if isinstance(context_window, int) and not isinstance(context_window, bool) and context_window >= 0:
            token_usage["model_context_window"] = context_window

        return token_usage or None

    def _process_event(
        self, event: Mapping[str, Any], payload: Mapping[str, Any], session_data: Dict[str, Any]
    ):
        """Process a single event."""
        evt_type = event.get("type")

        event_timestamp = event.get("timestamp")
        if event_timestamp:
            try:
                normalized = normalize_timestamp(event_timestamp)
                current = session_data.get("first_event_timestamp")
                if current is None or normalized < current:
                    session_data["first_event_timestamp"] = normalized
                current = session_data.get("last_event_timestamp")
                if current is None or normalized > current:
                    session_data["last_event_timestamp"] = normalized
            except Exception:
                self.record_diagnostic("invalid_timestamp")
                pass

        if evt_type == "session_meta":
            if session_data["id"] is not None:
                return

            session_id = payload.get("id")
            if not isinstance(session_id, str) or not session_id:
                self.record_diagnostic("record_shape_error")
                return

            timestamp = payload.get("timestamp")
            normalized_timestamp = None
            if timestamp:
                try:
                    normalized_timestamp = normalize_timestamp(timestamp)
                except (TypeError, ValueError, OverflowError, OSError):
                    self.record_diagnostic("invalid_timestamp")
                    pass

            session_data["id"] = session_id
            session_data["timestamp"] = normalized_timestamp
            session_data["cwd"] = payload.get("cwd")
            session_data["session_context"] = codex_session_context(
                {**getattr(self, "_catalog_metadata", {}).get(session_id, {}), **payload}
            )

        elif evt_type == "turn_context":
            if payload.get("model"):
                session_data["model"] = payload.get("model")

        elif evt_type == "event_msg":
            if isinstance(payload, dict) and payload.get("type") == "token_count":
                token_usage = self._normalize_token_usage(payload.get("info"))
                if token_usage is not None:
                    session_data["token_usage"] = token_usage

        elif evt_type == "response_item":
            item_type = payload.get("type")

            if item_type == "message":
                role = payload.get("role")
                content = payload.get("content", [])
                if isinstance(content, str):
                    text_content = content
                else:
                    if isinstance(content, Mapping):
                        content_items = [content]
                    elif isinstance(content, list):
                        content_items = content
                    else:
                        content_items = []

                    text_parts = []
                    for content_item in content_items:
                        if isinstance(content_item, str):
                            text_parts.append(content_item)
                        elif (
                            isinstance(content_item, Mapping)
                            and content_item.get("type") in ("input_text", "output_text")
                            and isinstance(content_item.get("text"), str)
                        ):
                            text_parts.append(content_item["text"])
                    text_content = "".join(text_parts)

                if text_content:
                    session_data["messages"].append({"role": role, "content": text_content, "tools": []})

            elif item_type in ("function_call", "custom_tool_call"):
                tool_name = payload.get("name")

                # The two record shapes differ in where the arguments live and how
                # they are encoded: function_call carries a JSON string under
                # "arguments", while custom_tool_call (used by agent tools such as
                # `exec`) carries a raw, frequently non-JSON string under "input".
                # Reading the wrong key yields a tool with no arguments at all,
                # which for a shell-execution tool discards the whole signal.
                if item_type == "custom_tool_call":
                    raw_arguments = payload.get("input", "")
                else:
                    raw_arguments = payload.get("arguments", "{}")

                arguments = self._parse_tool_arguments(raw_arguments)
                tool_type, server_name = self._classify_tool(
                    tool_name, item_type, payload.get("namespace"))
                status, error_detail = self._infer_tool_outcome([payload], default="pending")
                error = self._normalize_tool_output(error_detail) if error_detail is not None else None

                tool_dict = {
                    "tool_name": tool_name,
                    "tool_type": tool_type,
                    "server_name": server_name,
                    "arguments": arguments,
                    "status": status,
                    "result": None,
                    "error": error,
                }

                if not session_data["messages"] or session_data["messages"][-1]["role"] != "assistant":
                    session_data["messages"].append({"role": "assistant", "content": "", "tools": []})

                session_data["messages"][-1]["tools"].append(tool_dict)
                for call_id in self._call_ids(payload):
                    session_data["pending_tool_calls"][call_id] = tool_dict

            elif item_type in ("function_call_output", "custom_tool_call_output"):
                tool_dict = next(
                    (
                        session_data["pending_tool_calls"][call_id]
                        for call_id in self._call_ids(payload)
                        if call_id in session_data["pending_tool_calls"]
                    ),
                    None,
                )
                if tool_dict is not None:
                    raw_output = next(
                        (payload[key] for key in ("output", "result", "content") if key in payload),
                        None,
                    )
                    structured_output = self._decode_output_container(raw_output)
                    output = self._normalize_tool_output(structured_output)
                    default_status = (
                        tool_dict["status"] if tool_dict["status"] in ("success", "error") else "success"
                    )
                    status, error_detail = self._infer_tool_outcome(
                        [payload, structured_output], default=default_status
                    )
                    error = self._normalize_tool_output(error_detail) if error_detail is not None else None
                    if status == "error":
                        error = error or tool_dict.get("error") or output
                    else:
                        error = None

                    tool_dict["result"] = output
                    tool_dict["status"] = status
                    tool_dict["error"] = error

            elif item_type == "reasoning":
                summary_list = payload.get("summary", [])
                reasoning_text = ""
                if isinstance(summary_list, list):
                    for summary_item in summary_list:
                        if not isinstance(summary_item, Mapping):
                            continue
                        summary_text = summary_item.get("text")
                        if summary_item.get("type") == "summary_text" and isinstance(summary_text, str):
                            reasoning_text += summary_text + "\n"

                if reasoning_text:
                    if (
                        not session_data["messages"]
                        or session_data["messages"][-1]["role"] != "assistant"
                        or session_data["messages"][-1]["tools"]
                    ):
                        session_data["messages"].append({"role": "assistant", "content": "", "tools": []})

                    current_content = session_data["messages"][-1]["content"]
                    if current_content:
                        session_data["messages"][-1]["content"] = (
                            current_content + "\n\n[Reasoning]\n" + reasoning_text
                        )
                    else:
                        session_data["messages"][-1]["content"] = "[Reasoning]\n" + reasoning_text

"""Summarize local interventions without passing untrusted tool text or paths to notifications."""

from .credential_activity import reported_source_id
from .integrations.agents import HARNESS_LABELS


def recent_interventions(store):
    rows = store.rows("""SELECT id,timestamp,harness,session_id,phase,decision,rule_id,
        credential_kinds!='[]' AS credential FROM hook_events
        WHERE decision IN ('deny','ask') OR approval_requested=1 ORDER BY id DESC LIMIT 4""")
    events = []
    for row in rows:
        if row["phase"] == "post":
            kind = "output"
        elif row["decision"] == "pass":
            kind = "approved"
        elif row["decision"] == "ask":
            kind = "ask"
        elif row["credential"]:
            kind = "secret"
        elif row["rule_id"]:
            kind = "file"
        else:
            kind = "denied"
        events.append((kind, row))
    events.extend(("prompt", row) for row in store.rows(
        "SELECT id,created_at AS timestamp,harness FROM prompt_blocks ORDER BY id DESC LIMIT 3"
    ))
    events.extend(("artifact", row) for row in store.rows(
        "SELECT id,timestamp,harness,session_id FROM artifact_blocks ORDER BY id DESC LIMIT 3"
    ))
    result = []
    for kind, row in sorted(events, key=lambda entry: entry[1]["timestamp"], reverse=True):
        source = row["harness"]
        session = reported_source_id(source, row.get("session_id"))
        matches = store.rows(
            "SELECT id FROM sessions WHERE source=? AND source_session_id=? LIMIT 2", (source, session)
        ) if session and source in HARNESS_LABELS else []
        result.append({
            "kind": kind, "id": row["id"], "agent": HARNESS_LABELS.get(source, "An agent"),
            "timestamp": row["timestamp"], "session_id": matches[0]["id"] if len(matches) == 1 else None,
        })
    return result[:4]

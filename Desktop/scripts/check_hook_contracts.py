"""Read-only upstream drift check for CI. Never install or execute a downloaded package."""

import base64
import gzip
import hashlib
import io
import json
import re
import tarfile
from urllib.request import urlopen

LIMIT = 16 * 1024 * 1024


def fetch(url):
    with urlopen(url, timeout=20) as response:
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Upstream response exceeded size limit")
    return data


def latest(package):
    metadata = json.loads(fetch(f"https://registry.npmjs.org/{package}/latest"))
    version = metadata["version"]
    if metadata["name"] != package or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Unexpected registry metadata")
    print(package, version)
    return metadata


def declarations(package, paths):
    meta = latest(package)
    url = f"https://registry.npmjs.org/{package}/-/{package.split('/')[-1]}-{meta['version']}.tgz"
    data = fetch(url)
    if meta["dist"]["integrity"] != "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode():
        raise ValueError("Package integrity check failed")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
        raw = compressed.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("Package exceeded size limit")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for path in paths:
            member = archive.getmember("package/" + path)
            if not member.isfile() or member.size > LIMIT:
                raise ValueError("Expected a regular declaration file")
            yield archive.extractfile(member).read().decode()


def check_codex():
    version = latest("@openai/codex")["version"]
    prefix = f"https://raw.githubusercontent.com/openai/codex/rust-v{version}/codex-rs/hooks/schema/generated"
    for event in ("pre-tool-use", "post-tool-use", "user-prompt-submit"):
        for direction in ("input", "output"):
            name = f"{event}.command.{direction}.schema.json"
            schema = fetch(f"{prefix}/{name}")
            # Include required fields and nested decision enums but ignore descriptions.
            def fields(pairs):
                return {k: v for k, v in pairs if k not in ("description", "title", "$schema")}

            yield name, json.dumps(json.loads(schema, object_pairs_hook=fields), sort_keys=True)


def section(text, name):
    # Only fingerprint the declarations consumed by ADR, not every unrelated SDK addition.
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    pattern = rf"^export (?:declare )?(?:type|interface) {name}\b.*?(?=^export |\Z)"
    match = re.search(pattern, text, re.M | re.S)
    if not match:
        raise ValueError(f"Missing {name}")
    return " ".join(match[0].split())


def check_types():
    tools, sdk = declarations("@anthropic-ai/claude-agent-sdk", ["sdk-tools.d.ts", "sdk.d.ts"])
    for name in ("Bash", "FileRead", "FileEdit", "FileWrite", "Glob", "Grep", "WebFetch", "WebSearch"):
        yield name, section(tools, name + "Output")
    for name in ("PreToolUseHookInput", "PostToolUseHookSpecificOutput", "UserPromptSubmitHookInput"):
        yield name, section(sdk, name)
    tool, mcp = declarations("@opencode/plugin", ["dist/promise/tool.d.ts", "dist/promise/mcp.d.ts"])
    yield "OpenCode.ToolHooks", section(tool, "ToolHooks")
    yield "OpenCode.MCPEditor", section(mcp, "MCPEditor")


def fingerprints():
    return {key: hashlib.sha256(text.encode()).hexdigest() for key, text in [*check_codex(), *check_types()]}


if __name__ == "__main__":
    from pathlib import Path

    baseline = json.loads(Path(__file__).with_name("hook_contracts.json").read_text())
    current = fingerprints()
    changed = sorted(k for k in baseline.keys() | current.keys() if baseline.get(k) != current.get(k))
    if changed:
        raise SystemExit("Review upstream hook changes before refreshing the baseline: " + ", ".join(changed))
    print(f"Checked {len(current)} upstream declarations and schemas")

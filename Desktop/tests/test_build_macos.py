import ast
import tomllib
from pathlib import Path

import pytest

from scripts.build_macos import build_identity, required_python_modules, validate_python_modules


def test_preview_identity_matches_project_version_and_selected_commit():
    revision = "a" * 40
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    identity = build_identity(42, revision)
    assert identity == {
        "CFBundleVersion": "42",
        "CFBundleShortVersionString": project["version"],
        "ADRBuildChannel": "development",
        "ADRSourceRevision": revision,
    }


def test_unstamped_local_build_does_not_claim_a_clean_commit():
    assert "ADRSourceRevision" not in build_identity(1, None)


@pytest.mark.parametrize("number,revision", [
    (0, None), (-1, None), (1, "short-sha"), (1, "main"),
    (1, "a" * 40 + "\n"), (1, "../local/path"),
])
def test_invalid_build_identity_is_rejected(number, revision):
    with pytest.raises(ValueError):
        build_identity(number, revision)


def test_bundle_validation_requires_frozen_parsers_not_just_copied_source_files():
    modules = required_python_modules()
    assert "adr_sensor.parsers.claude_parser" in modules
    assert "adr_sensor.parsers.codex_parser" in modules
    assert "adr_sensor.parsers.antigravity_parser" in modules
    listing = "\n".join(" " + name for name in modules)
    validate_python_modules(listing)
    copied_only = listing.replace("adr_sensor.parsers.codex_parser", "adr_sensor/parsers/codex_parser.py")
    with pytest.raises(ValueError, match=r"adr_sensor\.parsers\.codex_parser"):
        validate_python_modules(copied_only)


def test_bundle_validation_rejects_a_missing_runtime_dependency():
    listing = "\n".join(required_python_modules() - {"tabulate"})
    with pytest.raises(ValueError, match="tabulate"):
        validate_python_modules(listing)


def test_bundle_requires_every_sensor_and_discovery_module_desktop_imports():
    imported = set()
    for source in (Path(__file__).parents[1] / "adr_desktop").rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            else:
                continue
            imported.update(name for name in names if name.split(".")[0] in ("adr_sensor", "adr_discovery"))
    assert imported
    assert imported <= required_python_modules()


def test_stage_preview_uses_one_green_push_and_both_checksums(tmp_path):
    import hashlib
    import json

    from scripts.prepare_preview import ARCHES, identity, stage

    sha = "b" * 40
    run = {"id": 777, "head_repository": {"full_name": "uber/ADR"}, "head_branch": "desktop-dev",
           "path": ".github/workflows/desktop.yml", "event": "push", "status": "completed",
           "conclusion": "success", "head_sha": sha, "run_number": 42}
    for key, value in (("event", "pull_request"), ("head_branch", "main"), ("conclusion", "failure")):
        with pytest.raises(ValueError):
            identity({**run, key: value})
    for arch in ARCHES:
        directory = tmp_path / arch
        directory.mkdir()
        name = f"ADR-Desktop-dev-macos-{arch}-{sha}.zip"
        (directory / name).write_bytes(arch.encode())
        digest = hashlib.sha256(arch.encode()).hexdigest()
        (directory / "SHA256SUMS").write_text(f"{digest}  {name}\n")
    out = tmp_path / "dist"
    (directory / name).write_bytes(b"changed")
    with pytest.raises(ValueError, match="checksum"):
        stage(run, tmp_path, out)
    assert not out.exists()
    (directory / name).write_bytes(arch.encode())
    staged = stage(run, tmp_path, out)
    assert staged.name == "desktop-preview-42"
    assert json.loads((staged / "preview.json").read_text())["commit"] == sha
    for arch in ARCHES:
        assert (staged / f"ADR-Community-macos-{arch}.zip").read_bytes() == arch.encode()
    with pytest.raises(FileExistsError):
        stage(run, tmp_path, out)

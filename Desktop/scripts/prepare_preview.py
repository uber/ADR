"""Stage both verified Desktop CI archives for manual review. Never publish or install."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = "uber/ADR"
ARCHES = ("arm64", "x86_64")


def identity(run):
    if not (
        run["head_repository"]["full_name"] == REPO and run["head_branch"] == "desktop-dev"
        and run["path"] == ".github/workflows/desktop.yml" and run["event"] == "push"
        and run["conclusion"] == "success" and run["status"] == "completed"
        and re.fullmatch(r"[0-9a-f]{40}", run["head_sha"])
        and isinstance(run["run_number"], int) and run["run_number"] > 0
    ):
        raise ValueError("Select a successful, completed desktop-dev push from Desktop CI")
    return f"desktop-preview-{run['run_number']}", run["head_sha"]


def stage(run, source, destination):
    tag, sha = identity(run)
    files = {}
    for arch in ARCHES:
        archive = f"ADR-Desktop-dev-macos-{arch}-{sha}.zip"
        folder = source / arch
        with (folder / archive).open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if (folder / "SHA256SUMS").read_text().split() != [digest, archive]:
            raise ValueError(f"Invalid checksum or archive name for {arch}")
        files[arch] = (folder / archive, digest)
    output = destination / tag
    output.mkdir(parents=True, exist_ok=False)
    sums = []
    for arch, (path, digest) in files.items():
        name = f"ADR-Community-macos-{arch}.zip"
        shutil.copyfile(path, output / name)
        sums.append(f"{digest}  {name}\n")
    (output / "SHA256SUMS").write_text("".join(sums))
    (output / "preview.json").write_text(json.dumps({
        "tag": tag, "commit": sha, "build": run["run_number"], "run_id": run["id"],
        "sha256": {arch: digest for arch, (_, digest) in files.items()},
    }, indent=2) + "\n")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", type=int)
    args = parser.parse_args()
    run = json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/actions/runs/{args.run_id}"]))
    tag, sha = identity(run)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for arch in ARCHES:
            subprocess.run([
                "gh", "run", "download", str(args.run_id), "--repo", REPO,
                "--name", f"adr-desktop-dev-macos-{arch}-{sha}", "--dir", str(root / arch),
            ], check=True)
        staged = stage(run, root, Path(__file__).resolve().parents[1] / "dist")
    print(f"Staged {staged} for review. Tag: {tag}. Target: {sha}. Nothing published.")


if __name__ == "__main__":
    main()

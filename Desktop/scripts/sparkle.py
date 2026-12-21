"""Pinned Sparkle distribution and build-time trust root for macOS releases."""

import base64
import hashlib
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

VERSION = "2.11.0"
DOWNLOAD = f"https://github.com/sparkle-project/Sparkle/releases/download/{VERSION}/Sparkle-{VERSION}.tar.xz"
DIGEST = "34940e60a4f8a0b1c3bcbb8a6ecc15a0708b55d0b667e9a3bfc732df354bb89e"
RELEASES = "https://github.com/uber/ADR/releases/download"
ARCHES = ("arm64", "x86_64")
CHANNELS = ("stable", "preview")


def update_metadata(arch, key):
    if arch not in ARCHES:
        raise ValueError("Unsupported update architecture")
    raw = base64.b64decode(key, validate=True)
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != key:
        raise ValueError("Expected the public EdDSA key from Sparkle generate_keys")
    return {
        "SUPublicEDKey": key,
        "SUFeedURL": f"{RELEASES}/desktop-updates/stable-{arch}.xml",
        "SURequireSignedFeed": True,
        "SURequireFeedBundleIdentifier": True,
        "SUVerifyUpdateBeforeExtraction": True,
        "SUAllowsKeyRotationBeforeExtraction": False,
        "SUAllowsPackageUpdates": False,
        "SUEnableJavaScript": False,
        "SUEnableAutomaticChecks": False,
        "SUAutomaticallyUpdate": False,
        "SUScheduledCheckInterval": 86400,
        "SUEnableSystemProfiling": False,
    }


def fetch_sparkle(destination: Path):
    """Extract only the exact upstream release. Never use a mutable latest URL or cache."""
    destination.mkdir()
    with tempfile.TemporaryFile() as archive:
        with urllib.request.urlopen(DOWNLOAD, timeout=60) as source:
            if not source.url.startswith("https://"):
                raise ValueError("Sparkle download requires HTTPS")
            shutil.copyfileobj(source, archive)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha256").hexdigest() != DIGEST:
            raise ValueError("Unexpected Sparkle distribution checksum")
        archive.seek(0)
        subprocess.run(["/usr/bin/tar", "-xJf", "-", "-C", destination], stdin=archive, check=True)
    return destination / "Sparkle.framework"


def embed_sparkle(contents: Path, framework: Path, signer: str):
    target = contents / "Frameworks" / framework.name
    shutil.copytree(framework, target, symlinks=True)
    shutil.copy2(framework.parent / "LICENSE", contents / "Resources" / "Sparkle-LICENSE")
    # Re-sign inside-out with the same Developer ID as the host. Keep XPC sandbox entitlements.
    version = target / "Versions" / "B"
    for part in [*sorted((version / "XPCServices").glob("*.xpc")), version / "Autoupdate",
                 version / "Updater.app", target]:
        subprocess.run(["codesign", "--force", "--options", "runtime", "--timestamp",
                        "--preserve-metadata=entitlements", "--sign", signer, part], check=True)

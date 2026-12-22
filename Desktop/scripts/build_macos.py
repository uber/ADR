#!/usr/bin/env python3
"""Build a manual preview or a Developer ID-signed, update-capable app. Never publish."""

import argparse
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
from pathlib import Path

if __package__:
    from .sparkle import embed_sparkle, fetch_sparkle, update_metadata
else:
    from sparkle import embed_sparkle, fetch_sparkle, update_metadata

ROOT = Path(__file__).resolve().parents[1]


def build_identity(build_number, source_revision):
    """Public, reproducible identity; never copy local paths or account details."""
    if build_number < 1:
        raise ValueError("The build number must be a positive integer")
    if source_revision and not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise ValueError("The source revision must be a full lowercase Git commit SHA")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    metadata = {
        "CFBundleVersion": str(build_number),
        "CFBundleShortVersionString": project["version"],
        "ADRBuildChannel": "development",
    }
    if source_revision:
        metadata["ADRSourceRevision"] = source_revision
    return metadata


def required_python_modules():
    required = {
        "adr_desktop.api", "adr_desktop.security_reviews", "adr_desktop.protection_check",
        "adr_desktop.hook_health", "adr_desktop.guidance", "adr_desktop.community_reports",
        "adr_desktop.detection.contracts", "adr_desktop.detection.operation", "adr_desktop.detection.ports",
        "adr_desktop.detection.inline.artifacts", "adr_desktop.detection.inline.credentials",
        "adr_desktop.detection.inline.installed", "adr_desktop.detection.inline.feed.api_v1",
        "adr_desktop.detection.inline.feed.contracts", "adr_desktop.detection.inline.feed.engine",
        "adr_desktop.detection.review.contracts", "adr_desktop.detection.review.coordinator",
        "adr_desktop.detection.review.quota", "adr_desktop.detection.review.runners",
        "adr_desktop.detection.review.supervisor", "adr_desktop.detection.review.usage",
        "adr_desktop.integrations.agents", "adr_desktop.integrations.events",
        "adr_desktop.protection.contracts", "adr_desktop.protection.policy", "adr_desktop.protection.presets",
        "adr_desktop.storage.clock", "adr_desktop.storage.database", "adr_desktop.storage.files",
        "adr_desktop.storage.ids",
        "adr_desktop.vault.audit", "adr_desktop.vault.broker", "adr_desktop.vault.contracts",
        "adr_desktop.vault.environment", "adr_desktop.vault.ports",
        "adr_discovery.api", "adr_discovery.pipeline", "adr_discovery.coverage.report",
        "adr_sensor.api", "adr_sensor.observer", "tabulate", "zstandard",
    }
    # Sensor parsers are dynamically selected at runtime. A successful UI
    # launch alone does not prove that every supported collector was frozen.
    required.update(
        f"adr_sensor.parsers.{source.stem}"
        for source in (ROOT.parent / "Sensor" / "adr_sensor" / "parsers").glob("*_parser.py")
    )
    return required


def validate_python_modules(listing):
    modules = {line.strip() for line in listing.splitlines()}
    missing = required_python_modules() - modules
    if missing:
        raise ValueError("The packaged core is missing Python modules: " + ", ".join(sorted(missing)))


def verify_python_bundle(core):
    result = subprocess.run(
        [
            sys.executable, "-m", "PyInstaller.utils.cliutils.archive_viewer",
            "--list", "--recursive", "--brief", str(core),
        ],
        capture_output=True, text=True, check=True, timeout=30,
    )
    validate_python_modules(result.stdout)
    print("Verified the bundled Desktop, Discovery, Sensor parsers and runtime dependencies.")


def run(*arguments):
    subprocess.run([str(argument) for argument in arguments], check=True, cwd=ROOT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-python-build", action="store_true")
    parser.add_argument("--check-updater", action="store_true", help="Link and test the updater in CI")
    parser.add_argument("--github-preview", action="store_true", help="Enable the opt-in public CI updater")
    parser.add_argument("--sign-identity", help="Developer ID Application identity in the build keychain")
    parser.add_argument("--update-public-key", help="Public Sparkle EdDSA key, never the private key")
    parser.add_argument("--build-number", type=int, default=1, help="Positive developer build number")
    parser.add_argument("--source-revision", help="Full Git SHA for a clean CI checkout")
    parser.add_argument(
        "--output", type=Path,
        help="Build to a staging .app path without replacing the running application",
    )
    arguments = parser.parse_args()
    signer = arguments.sign_identity
    if arguments.github_preview and (signer or not arguments.source_revision or arguments.skip_python_build):
        parser.error("Public CI previews require a revision, a fresh core and no distribution identity")
    if signer is not None or arguments.update_public_key is not None:
        if not (signer and signer.startswith("Developer ID Application: ") and arguments.update_public_key
                and arguments.source_revision and not arguments.skip_python_build):
            parser.error("Update builds require Developer ID, public key, source revision and a fresh core")
    try:
        identity = build_identity(arguments.build_number, arguments.source_revision)
    except ValueError as exc:
        parser.error(str(exc))
    if sys.platform != "darwin":
        raise SystemExit("The menu-bar application must be built on macOS")
    build = ROOT / "build"
    dist = ROOT / "dist"
    target = (arguments.output or dist / "ADR.app").expanduser().absolute()
    if target.suffix != ".app" or target.is_symlink():
        raise SystemExit("Choose a non-symlink .app destination")
    target.parent.mkdir(parents=True, exist_ok=True)
    build.mkdir(exist_ok=True)
    dist.mkdir(exist_ok=True)
    machine = platform.machine()
    if machine not in ("arm64", "x86_64"):
        raise SystemExit("Unsupported macOS architecture")
    if signer:
        identity.update(update_metadata(machine, arguments.update_public_key))
        identity["ADRBuildChannel"] = "distribution"
    elif arguments.github_preview:
        identity["ADRPreviewUpdates"] = True
    if not arguments.skip_python_build:
        run(
            "/usr/bin/cc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            ROOT / "adr_desktop" / "native" / "hook_bridge.c",
            "-o",
            build / "adr-hook",
        )
        run(
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onedir",
            *(["--codesign-identity", signer] if signer else []),
            "--name",
            "ADRCore",
            "--distpath",
            build / "python-dist",
            "--workpath",
            build / "pyinstaller",
            "--specpath",
            build,
            # Static analysis cannot always follow setuptools' editable import
            # finders. Resolve every first-party package from this checkout.
            "--paths",
            ROOT,
            "--paths",
            ROOT.parent / "Sensor",
            "--collect-data",
            "adr_desktop",
            "--collect-data",
            "adr_discovery",
            "--collect-all",
            "adr_sensor",
            "--add-binary",
            f"{build / 'adr-hook'}:adr_desktop/bin",
            ROOT / "scripts" / "entry.py",
        )
    core = build / "python-dist" / "ADRCore"
    if not (core / "ADRCore").is_file():
        raise SystemExit("Build the Python core before using --skip-python-build")
    verify_python_bundle(core / "ADRCore")
    with tempfile.TemporaryDirectory(prefix="app-stage-", dir=build) as temporary:
        app = Path(temporary) / "ADR.app"
        contents = app / "Contents"
        binaries = contents / "MacOS"
        resources = contents / "Resources"
        resources.mkdir(parents=True)
        binaries.mkdir()
        shutil.copytree(core, resources / "core")
        sources = [
            ROOT / "native" / name
            for name in (
                "vault/HTTPTransport.swift",
                "vault/LocalVault.swift",
                "vault/LocalVaultSelfTests.swift",
                "FileAccess.swift",
                "MenuStatus.swift",
                "PreviewBuild.swift",
                "GitHubPreview.swift",
                "Updates.swift",
                "StatusPopover.swift",
                "vault/Vault.swift",
                "vault/EnvironmentVault.swift",
                "vault/VaultProcess.swift",
                "SelfTests.swift",
                "main.swift",
            )
        ]
        update_flags = []
        if signer or arguments.check_updater:
            framework = fetch_sparkle(Path(temporary) / "sparkle")
            flags = ["-D", "ADR_SPARKLE", "-F", framework.parent]
            if signer:
                embed_sparkle(contents, framework, signer)
                update_flags = [*flags, "-framework", "Sparkle", "-Xlinker", "-rpath",
                                "-Xlinker", "@executable_path/../Frameworks"]
            else:
                # Exercise the actual framework and optional delegate selectors without
                # shipping it in a preview or starting the updater on the CI worker.
                probe = Path(temporary) / "check-updater"
                run("xcrun", "swiftc", "-swift-version", "5", "-target",
                    f"{machine}-apple-macosx13.0", *flags, "-framework", "Sparkle",
                    "-Xlinker", "-rpath", "-Xlinker", framework.parent, *sources, "-o", probe)
                run(probe, "--self-test")
        run(
            "xcrun",
            "swiftc",
            "-swift-version",
            "5",
            "-O",
            "-target",
            f"{machine}-apple-macosx13.0",
            "-framework",
            "Cocoa",
            "-framework",
            "SwiftUI",
            "-framework",
            "Security",
            "-framework",
            "Network",
            "-framework",
            "ServiceManagement",
            "-framework",
            "CFNetwork",
            *update_flags,
            *sources,
            "-o",
            binaries / "ADR",
        )
        info = {
            "CFBundleName": "ADR",
            "CFBundleDisplayName": "ADR",
            "CFBundleExecutable": "ADR",
            "CFBundleIdentifier": "org.adr.Desktop",
            **identity,
            "CFBundlePackageType": "APPL",
            "LSUIElement": True,
            "LSMinimumSystemVersion": str(
                max(13, int(str(sysconfig.get_config_var("MACOSX_DEPLOYMENT_TARGET") or "13").split(".")[0]))
            )
            + ".0",
            "NSHighResolutionCapable": True,
            "NSHumanReadableCopyright": "ADR Project Contributors. Apache License 2.0.",
        }
        with (contents / "Info.plist").open("wb") as handle:
            plistlib.dump(info, handle)
        shutil.copy2(ROOT.parent / "LICENSE", resources / "LICENSE")
        run("codesign", "--force", "--sign", signer or "-", "--options", "runtime",
            *(["--timestamp"] if signer else []), app)
        run("codesign", "--verify", "--deep", "--strict", app)
        if target.exists():
            previous = target.with_name(f"{target.stem}.previous-{os.getpid()}.app")
            if previous.exists():
                raise SystemExit(f"Refusing to overwrite an existing backup: {previous}")
            target.rename(previous)
            print(f"Previous local build preserved at {previous}")
        shutil.move(str(app), str(target))
    print(f"Built {target}")
    print("Notarization required before distribution." if signer else "Ad-hoc developer build only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

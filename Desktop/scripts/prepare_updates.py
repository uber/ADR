"""Stage notarized macOS apps and signed Sparkle feeds. No credentials in CLI args, no publishing."""

import argparse
import plistlib
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

if __package__:
    from .sparkle import ARCHES, CHANNELS, RELEASES, fetch_sparkle, update_metadata
else:
    from sparkle import ARCHES, CHANNELS, RELEASES, fetch_sparkle, update_metadata

SPARKLE = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"


def identity(info, arch):
    key = info.get("SUPublicEDKey", "")
    build = info.get("CFBundleVersion", "")
    sha = info.get("ADRSourceRevision", "")
    expected = update_metadata(arch, key)
    if (info.get("CFBundleIdentifier") != "org.adr.Desktop" or info.get("ADRBuildChannel") != "distribution"
            or not re.fullmatch(r"[1-9][0-9]*", build) or not re.fullmatch(r"[a-f0-9]{40}", sha)
            or any(info.get(k) != v for k, v in expected.items())):
        raise ValueError("Not an update-enabled ADR distribution build for this architecture")
    return build, sha, key


def enclosure_signature(feed, build, url, size):
    """Validate generator output separately from Sparkle's own signature verification."""
    channel = ET.parse(feed).find("channel")
    if (channel is None or channel.findtext(SPARKLE + "bundleIdentifier") != "org.adr.Desktop"
            or len(channel.findall("item")) != 1 or channel.findtext("item/" + SPARKLE + "version") != build):
        raise ValueError("Unexpected appcast identity")
    enclosure = channel.find("item/enclosure")
    if (enclosure is None or enclosure.get("url") != url or enclosure.get("length") != str(size)
            or not enclosure.get(SPARKLE + "edSignature")):
        raise ValueError("Unexpected or unsigned update enclosure")
    return enclosure.get(SPARKLE + "edSignature")


def stage(apps, channel, destination):
    identities = set()
    for arch in ARCHES:
        bundle = apps[arch].resolve(strict=True)
        if bundle.name != "ADR.app":
            raise ValueError("Both bundles must be named ADR.app")
        subprocess.run(["codesign", "--verify", "--deep", "--strict", bundle], check=True)
        subprocess.run(["xcrun", "stapler", "validate", bundle], check=True)
        subprocess.run(["spctl", "--assess", "--type", "execute", bundle], check=True)
        for executable in ("MacOS/ADR", "Resources/core/ADRCore"):
            binary = bundle / "Contents" / executable
            if subprocess.check_output(["lipo", "-archs", binary], text=True).strip() != arch:
                raise ValueError(f"Unexpected executable architecture: {arch}")
        identities.add(identity(plistlib.loads((bundle / "Contents/Info.plist").read_bytes()), arch))
    if len(identities) != 1 or channel not in CHANNELS:
        raise ValueError("Choose one channel and matching revisions, build numbers and public keys")
    build, sha, _ = identities.pop()
    tag = f"desktop-{channel}-{build}"
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / tag
    if output.exists():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(dir=destination) as temporary:
        root = Path(temporary)
        fetch_sparkle(root / "sparkle")
        tools = root / "sparkle/bin"
        staged = root / tag
        staged.mkdir()
        for arch in ARCHES:
            folder = root / arch
            folder.mkdir()
            archive = folder / f"ADR-Community-macos-{arch}.zip"
            feed = staged / f"{channel}-{arch}.xml"
            prefix = f"{RELEASES}/{tag}/"
            subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", apps[arch], archive],
                           check=True)
            subprocess.run([tools / "generate_appcast", "--download-url-prefix", prefix,
                            "--maximum-deltas", "0", "-o", feed, folder], check=True)
            subprocess.run([tools / "sign_update", "--verify", feed], check=True)
            signature = enclosure_signature(feed, build, prefix + archive.name, archive.stat().st_size)
            subprocess.run([tools / "sign_update", "--verify", archive, signature], check=True)
            shutil.move(archive, staged / archive.name)
        staged.rename(output)
    print(f"Verified {tag} for {sha} in {output}. Nothing published.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for architecture in ARCHES:
        parser.add_argument(f"--{architecture}", type=Path, required=True)
    parser.add_argument("--channel", choices=CHANNELS, required=True)
    parser.add_argument("--output", type=Path, default=Path("dist"))
    args = parser.parse_args()
    stage({arch: getattr(args, arch) for arch in ARCHES}, args.channel, args.output.resolve())

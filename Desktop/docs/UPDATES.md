# ADR Desktop updates

## Using the updater

**Setup & settings → Updates** shows the running version. A developer CI build
is ad-hoc signed and has no update trust root. It remains a [manual preview](CI.md#updating-a-community-preview).
Install a signed distribution build once to enable the updater. Neither opening
Settings nor connecting an agent opts you in. No GitHub CLI, repository token,
QA relay or remote agent is needed to update a public distribution build.

In an update-capable app use **Update preferences**:

- **Manual** (default): check on request, here or via **ADR → … → Check for Updates**.
- **Check and notify**: schedule checks; decide whether to install in Sparkle’s native UI.
- **Download and install when idle**: stage a verified update in the background.
  Sparkle installs on a normal quit. While running, ADR requests a relaunch after
  five minutes of device inactivity and no recent hook activity, pending approvals,
  native operations, open popover, guided check, review, capture or inventory scan
  detected at the last successful status poll. This is a best-effort idle check,
  not a transaction with third-party agents. Keep pending work saved. An explicit
  quit is not an idle restart. Switching preferences is locked during an update.

**Stable** is the default (daily). **Developer Preview** checks hourly and can
contain experimental changes. Schedules are approximate. Changing channels
never requests a downgrade. GitHub receives ordinary download requests, not
ADR session data. Sparkle system profiling is off. The app does not run `git`,
execute downloaded scripts, accept custom feed URLs or change sharing grants.
After an app change, review any integration that indicates an update is needed.

## Release engineering

A successful `desktop-dev` push alone **never** grants code execution on users’
Macs. Normal CI links and exercises the distribution path against a checksum-pinned
[Sparkle](https://sparkle-project.org/documentation/) 2.11.0 framework and ships
manual previews only. Keep release credentials outside pull requests and
untrusted builds. Do not use the manually staged ad-hoc CI ZIPs as signed updates.

1. On dedicated release Macs, provision a Developer ID Application identity and a
   notarization keychain profile. Use Sparkle’s `bin/generate_keys` once to
   provision the release key in the signing Mac’s Keychain. Back it up securely.
   Use **only its public key** for `ADR_PUBLIC_KEY`. Keep the same app ID,
   Developer ID team and EdDSA key across builds. This integration does not
   enable key rotation before extraction. A lost signing key can require a new
   manual install. See [Sparkle signing](https://sparkle-project.org/documentation/#signing).
2. Select a reviewed green Desktop CI push. Use a clean checkout of that SHA
   on each architecture. Use a positive, globally increasing `CFBundleVersion`
   (`BUILD`), never a reused number. From `Desktop/`, on each Mac:

   ```sh
   uv sync --locked --extra dev
   uv run --locked python scripts/build_macos.py --build-number "$BUILD" \
     --source-revision "$(git rev-parse HEAD)" --sign-identity "$DEVELOPER_ID" \
     --update-public-key "$ADR_PUBLIC_KEY"
   dist/ADR.app/Contents/MacOS/ADR --self-test
   uv run --locked python scripts/package_smoke.py --app dist/ADR.app
   ditto -c -k --keepParent dist/ADR.app dist/notarize.zip
   xcrun notarytool submit dist/notarize.zip --keychain-profile "$NOTARY_PROFILE" --wait
   xcrun stapler staple dist/ADR.app
   ```

3. Transfer both stapled bundles preserving signatures and symlinks. On the
   signing Mac, stage the archives and signed XML feeds together. Use a fresh
   destination. The script runs `codesign`, `stapler`, `spctl`, `lipo`, and
   Sparkle’s `generate_appcast` and `sign_update --verify`; it does not publish.

   ```sh
   CHANNEL=preview  # or stable after release approval
   uv run --locked python scripts/prepare_updates.py --channel "$CHANNEL" \
     --arm64 /path/to/arm64/ADR.app --x86_64 /path/to/intel/ADR.app
   ```

4. Review the staged `dist/desktop-CHANNEL-BUILD` files. Release maintainers
   publish the two ZIPs first, at tag `desktop-CHANNEL-BUILD` on `uber/ADR`.
   Use a prerelease for Preview; do not mark Desktop releases as the latest
   Sensor release. Verify the published bytes before updating the feed.
   Maintain a dedicated, public `desktop-updates` prerelease for the four XML
   assets. Update only this channel’s `CHANNEL-arm64.xml` and `CHANNEL-x86_64.xml`
   there, **without editing them**. Use mutable feed assets and immutable build
   assets. If mutable release assets are not permitted, do not turn on distribution
   until a reviewed alternative feed endpoint ships. The client pins:

   ```text
   https://github.com/uber/ADR/releases/download/desktop-updates/CHANNEL-ARCH.xml
   https://github.com/uber/ADR/releases/download/desktop-CHANNEL-BUILD/ADR-Community-macos-ARCH.zip
   ```

   The XML and ZIP must both be signed and the feed must identify `org.adr.Desktop`.
   The client also checks the selected channel, CPU, filename and increasing build.
   For a regression, publish a corrected higher build rather than rolling back
   a feed or restoring old permissions. No publisher or release credentials are
   provisioned by this repository.

Before first rollout use a disposable Mac with two consecutively numbered signed
builds. Exercise manual and automatic modes, both channels, and a pending approval;
confirm deferral, profile continuity, version after relaunch and rejection of a
modified feed, modified archive, mismatched channel/architecture and lower build.
Do not use a production profile for the exercise.

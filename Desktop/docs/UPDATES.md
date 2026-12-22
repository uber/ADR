# ADR Desktop updates

## Using the updater

**Setup & settings → Updates** shows the running build. Checks are opt-in. Neither
provider needs `gh`, a GitHub login, a repository token, a QA agent or a DevPod on the Mac.
Local source builds without an update provider remain manual.

When a build is offered, click **Update & Restart** in the ADR menu bar popover
or in **Setup & settings → Updates**. This installs the displayed build and
relaunches ADR, not macOS. For a preview that hasn't downloaded yet, the same
click downloads and verifies it first. This does not change your update mode.
Reopen Insights from the menu bar after the restart. Confirm the running build
in the **…** menu or under **Updates**.

An explicit restart skips the five-minute device and recent hook inactivity
timers. ADR still checks for active work and pending approvals before installing.
If blocked, finish the task and click again. **Restart local service only**
restarts the background process, not the app, and never applies an update.
Previews 22 and 23 lack the button. For those builds, see the
[manual update instructions](CI.md#updating-a-community-preview).

## Developer Preview

CI previews use GitHub's public HTTPS endpoints, not Sparkle. Install a CI preview
with `ADRPreviewUpdates` once (builds through 21 cannot fetch it). Put `ADR.app` in
a writable folder under your home directory such as `~/Applications`. Choose:

- **Manual** (default): select **Check now** or **ADR → … → Check for Updates**.
- **Check and notify**: check hourly and show availability in the menu and settings.
  This checks metadata only. It never downloads the app, replaces it or restarts ADR.

**Only Update & Restart initiates a preview installation.** A blocked or
expired request needs another click, even if ADR subsequently becomes idle.
This does not change the separate signed distribution updater.

**Upgrading from previews 22–29:** If the running app is set to **Download
and install when idle**, change it to **Check and notify** and save now to
discard any pending automatic install. The new policy only takes effect when
the updated app runs. On its first launch the updated preview also migrates
the old automatic preference to notify. Manual and notify stay unchanged.
The app remains ad-hoc signed and not notarized. macOS may still warn or
refuse an explicit installation. Don't disable Gatekeeper or remove quarantine.
To test UI or backend changes without replacing the app, use the
[source lab](COMMUNITY_QA.md#mac-source-development).

Only opt in if you trust the `uber/ADR` repository, branch maintainers and GitHub
Actions. This is **not a publisher signature**. ADR checks the latest successful
first-party `desktop-dev` push of the pinned Desktop CI workflow, requires a higher
build number, and matches the architecture, commit, size and SHA-256 digest of
its raw artifact against the public prerelease asset. It verifies downloaded bytes
before extraction and checks the bundle ID, revision, minimum OS, architecture
and ad-hoc seal. Missing/expired CI evidence, a mismatch, GitHub rate limits or
an inaccessible release stop the update. No fallback to arbitrary URLs, PR builds,
`main`, or a different architecture. The previous app remains in a private
`.adr-preview-…` directory beside the installation. A rejected launch triggers
an attempt to swap it back. A successful OS launch does not prove core health.
Do not roll back profile data or restore old access grants.

**Maintainers:** after authorization, create one public, mutable prerelease named
**ADR Desktop Preview (rolling)**, tag `desktop-preview`, targeting a reviewed
`desktop-dev` commit. Mark it as a prerelease, not Latest. GitHub may notify
watchers. Do not use a draft: anonymous clients cannot see it. From that point,
a successful push replaces only `ADR-Community-macos-arm64.zip` and
`ADR-Community-macos-x86_64.zip`. For the first build, rerun the asset job after
creating the prerelease or let the next push populate it. Do not move the tag:
the source links describe the original anchor, while the ZIPs track green builds.
The updater ignores other tags including Sensor and Detection releases. GitHub's
public metadata is the only discovery source; the authenticated workflow token
is scoped to CI. A release is repository-wide and visible, not branch-private.
There is no automated announcement or stable promotion.

## Signed distributions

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

Signed distributions never fall back to CI previews. Normal CI links and exercises the distribution path against a checksum-pinned
[Sparkle](https://sparkle-project.org/documentation/) 2.11.0 framework and ships
ad-hoc developer previews only. Keep release credentials outside pull requests and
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

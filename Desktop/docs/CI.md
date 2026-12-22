# Desktop development CI and preview builds

Desktop work targets `desktop-dev` until community launch. The
`Desktop CI` workflow runs on every push to that branch, every pull request
targeting it, and reruns of those executions. There is no path filter that could leave a
required check waiting indefinitely after a documentation-only change.

While the workflow exists only on `desktop-dev`, start it with a push or use
**Re-run jobs** on an existing execution (`gh run rerun <run-id> --repo uber/ADR`).
GitHub requires a workflow on the default branch for a new
[`workflow_dispatch` run](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).
The trigger is declared for future use, but this setup does not add anything
to `main` or change the default branch to enable it.

## What runs

| Check | Coverage |
| --- | --- |
| Lint and workflow validation | Python lint, import boundaries (import-linter), browser/adapter JavaScript syntax, actionlint, and unchanged lockfiles |
| Desktop tests | The full unit/API/guardian/synthetic CLI suite on Linux with Python 3.11 and 3.13, and macOS with Python 3.11 |
| Shared component tests | The complete Sensor suite (including Discovery) in its own locked environment; the Sensor wheel is also installed and exercised outside the checkout without Desktop |
| Browser workflows | Fresh-profile setup and consent, overview, navigation, session retrieval, credential-to-session links, malicious artifacts, and Security reviews, using real loopback APIs and synthetic data |
| macOS preview | Separate Apple Silicon and Intel builds, frozen parser/dependency checks, archive extraction, signature verification, native self-tests, and packaged-core/MCP/guardian smoke checks |
| Desktop CI | A stable aggregate check that fails if any required job fails, is cancelled, or is skipped |

The test jobs are independent, and matrices use `fail-fast: false`. A Linux
failure does not cancel macOS testing. Preview packaging starts only after
lint and test jobs succeed. A newer push cancels an older run for the same
branch or pull request; jobs also have explicit time limits.

The native desktop target remains macOS. Linux tests validate the Python core
and POSIX integrations, not a Linux desktop application. This workflow does not
claim native Windows support.

## Dependencies and source fidelity

The shared setup action pins uv and uses `uv sync --locked --extra dev`.
An outdated lockfile fails rather than being rewritten or silently accepted.
GitHub Actions are pinned to commit SHAs, checkout does not persist GitHub
credentials, and all test and build jobs have read-only repository permissions.
Only the post-gate preview asset job on `uber/ADR` pushes to `desktop-dev`
receives `actions: read` and `contents: write`. It does not check out code, run
artifacts, create a release, edit the tag, or change Latest.

Sensor (which contains Discovery) is an editable local dependency in Desktop's uv
environment. Tests and PyInstaller therefore see the source in this checkout,
not a cached wheel from an earlier local development session. Its standalone
CI job still uses its own package definition and lockfile.
The build supplies explicit source roots to PyInstaller and rejects a bundle
missing any Sensor parser or required runtime module before creating the app.

The uv cache holds dependency downloads/builds, not the application profile or
test results. No production credentials, provider sign-ins, captured
conversations, native permission grants, or real model requests are required.
Fixtures isolate agent configuration roots instead of inheriting a runner's
`XDG_CONFIG_HOME`, `CODEX_HOME`, or Claude configuration.

## Inspecting a failure

Open the failed job before rerunning it. Every test leg retains a JUnit report
for seven days. Browser artifacts also contain each suite's log, synthetic
screenshots, a Playwright trace, and screenshots captured when a test fails.
Browser suites continue after another suite fails so one run can expose more
than the first problem.

Downloaded traces can be opened locally:

```sh
uv run --locked python -m playwright show-trace path/to/trace.zip
```

These diagnostics come only from disposable sample profiles. Do not substitute
real captured conversations or a logged-in browser in a CI fixture.

## Trying a preview

[Open successful Desktop dev builds](https://github.com/uber/ADR/actions/workflows/desktop.yml?query=branch%3Adesktop-dev+event%3Apush+is%3Asuccess).
Choose a recent successful `desktop-dev` push run, including a rerun, then open
its **Artifacts** section and choose:

- `adr-desktop-dev-macos-arm64-<commit>` for Apple Silicon.
- `adr-desktop-dev-macos-x86_64-<commit>` for Intel.

The original archives live in **GitHub Actions artifact storage**, not in Git history. [Downloading requires GitHub sign-in and repository read access](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts).
The README download entry is on `desktop-dev` only; artifacts remain accessible
through the repository's Actions page and are not branch-private.

Use a run whose aggregate **Desktop CI** check is green. Each artifact contains
an inner application ZIP and `SHA256SUMS`; verify the checksum from that
directory with `shasum -a 256 -c SHA256SUMS`. The application ZIP is created with
`ditto` and tested after extraction, retaining its executable permissions and
bundle structure.

New CI preview archives request 90 days of retention, subject to repository limits. The app's `Info.plist` records
its package version, CI build number, development channel, and source commit.
PR runs test packaging but do not upload downloadable application previews.

**These are ad-hoc-signed developer builds, not notarized distributions.**
A second, raw ZIP artifact (`archive: false`) records the exact ZIP digest in
Actions. After all checks pass, the asset job updates the two download files
only if maintainers have already published the designated [rolling public
prerelease](UPDATES.md#developer-preview). This is separate from creating a
stable release or publishing release notes.

## Updating a Community preview

Recent CI previews can opt in to [public preview updates](UPDATES.md#developer-preview).
Builds through 21 need one manual installation. Regular CI links and tests Sparkle
but never ships the distribution updater in ad-hoc builds. For manual updates:
**Setup & settings → Updates** shows the running build number and short revision
for CI builds. If there is no public preview yet, use a green
[CI preview](#trying-a-preview) or build from source.

1. Choose a newer numbered preview, not the Sensor release. Download
   `ADR-Community-macos-arm64.zip` or `ADR-Community-macos-x86_64.zip` for your
   Mac and `SHA256SUMS` from **the same tag**. In that directory run, for example,
   `grep '  ADR-Community-macos-arm64.zip$' SHA256SUMS | shasum -a 256 -c -`.
   Require `OK`; stop on missing or mismatched files. Checksums detect changed
   bytes, not publisher identity. These builds are not notarized.
2. Quit ADR and the connected agents. Keep a private backup of the profile
   and previous app. Extract the ZIP, verify `codesign --verify --deep --strict ADR.app`,
   then replace the app at the same path. Do not bypass OS security restrictions.
3. Open ADR, compare the build to `preview.json`, review configured permissions,
   restart agents and complete any required trust prompts. Check the passive status
   after using a tool. Guided diagnostics are optional.
   If necessary quit and replace the previous app. Do not restore stale access
   grants from backups or assume that a newer database supports downgrading.

### Maintainer: stage a durable preview

After launch review, select a successful push run whose artifacts are still available.
From `Desktop/`, run `python3 scripts/prepare_preview.py RUN_ID` with Python 3.11+
and an authenticated GitHub CLI. It fetches both archives from the same green
run, checks their SHA-256 values, and stages stable filenames, checksums and
source metadata under `dist/desktop-preview-N/`. It neither publishes nor installs.

After reviewing the staged bytes, an authorized maintainer can explicitly publish
a numbered prerelease. Replace `N` and `FULL_COMMIT_SHA` with the printed values:

```sh
cd dist/desktop-preview-N
gh release create desktop-preview-N --repo uber/ADR --target FULL_COMMIT_SHA \
  --prerelease --title 'ADR Community preview N' \
  --notes 'macOS developer preview. Ad-hoc signed, not notarized. Manual update only.' \
  ADR-Community-macos-arm64.zip ADR-Community-macos-x86_64.zip SHA256SUMS preview.json
```

Do not move a published tag or overwrite assets. Use a new successful build
for a replacement. Numbered release assets do not depend on Actions retention.

## Reproducing checks locally

From `Desktop/`:

```sh
uv sync --locked --extra dev --python 3.11
uv run --locked ruff check adr_desktop tests scripts
uv run --locked lint-imports
uv run --locked pytest -q
uv run --locked python -m playwright install chromium
uv run --locked python scripts/ui_qa.py --output test-results/ui
uv run --locked python scripts/setup_ui_qa.py --output test-results/setup
uv run --locked python scripts/navigation_qa.py --output test-results/navigation
uv run --locked python scripts/sessions_ui_qa.py --output test-results/sessions
uv run --locked python scripts/credential_activity_ui_qa.py --output test-results/credentials
uv run --locked python scripts/threats_ui_qa.py --output test-results/artifacts
uv run --locked python scripts/reviews_ui_qa.py --output test-results/reviews
```

On macOS, use a separate destination so testing does not replace a running app:

```sh
uv run --locked python scripts/build_macos.py --output dist/ADR-CI-preview.app
dist/ADR-CI-preview.app/Contents/MacOS/ADR --self-test
uv run --locked python scripts/package_smoke.py --app dist/ADR-CI-preview.app
```

Native self-tests include the local encrypted vault and use disposable data.
The packaged smoke test never enables capture or invokes a real model.

If branch protection is enabled, **Desktop CI** is the intended required check.
This workflow does not change repository access rules or branch protection.


## Upstream hook contract check

`python3 scripts/check_hook_contracts.py` compares the current stable Codex JSON
schemas and selected Claude Agent SDK / OpenCode v2 plugin TypeScript declarations
with `scripts/hook_contracts.json`. It downloads public definitions only, verifies
npm package integrity, and does not install or run upstream code. The reviewed
baseline matches Codex 0.179.0, Claude Agent SDK 0.3.355 and `@opencode/plugin` 2.6.7.
Compared with 0.3.352, Claude's `GlobOutput` and `GrepOutput` added only the optional
`stoppedByMessage` boolean. ADR still checks interrupted results. Its replacements
omit the flag rather than copying fields from the original result.

A mismatch is a request for manual review, not proof of a breaking change. Review
the named upstream declarations and update adapters and fixtures **before**
refreshing a fingerprint. This does not replace native trust and live agent tests.

The separate `Desktop upstream hook contracts` workflow runs on `desktop-dev`
pushes so a registry outage doesn't block the offline suite or packaging. It
also declares a weekly Monday schedule and manual trigger. Those triggers require
the workflow on the default branch; while it exists only on `desktop-dev`, use
a push, rerun an existing check, or run the script locally.

# Community threat candidates

This is a review queue, **not a blocklist or a labeled benchmark**. Do not submit
logs, screenshots, URLs, credentials, personal data, customer information or
vulnerability disclosures here. Never attach original evidence to a public PR,
including in comments. For a vulnerability use the project's private reporting process.

## Contributing from Desktop

1. Run a [Security review](../../Desktop/docs/SECURITY_REVIEWS.md) on an activity
   you are authorized to review. Check the cited evidence yourself. A blocked
   request isn't proof that the agent accessed a file or acted maliciously.
2. Expand a current finding and choose **Contribute a case**. Optionally check
   the original log locally. Preview the exact public JSON and save it locally
   or cancel without contacting GitHub.
3. If you have permission to share it publicly, use a signed-in GitHub CLI and
   your own public fork of `uber/ADR` named `ADR`. Enter the matching account,
   confirm the preview, then choose **Create public draft PR**. ADR creates a
   `community/<random-id>` branch in your fork and one candidate file, then
   requests review against `uber/ADR:desktop-dev`. This is separate from the
   anonymous update process. There is no automatic submission or merge.

The branch and your GitHub identity are public even if PR creation fails. The
commit uses GitHub's no-reply address. Inspect the fork before doing anything
else after an interrupted submission. ADR records an attempt before the first
write and does not automatically retry it. A preview expires in ten minutes;
changed or deleted evidence requires another review. Deleting local history
cannot recall information already sent to a model provider or GitHub.

## Data contract: `adr.community.v1`

`candidates/<random-uuid-hex>.json` contains a closed set of fields, validated
by [Desktop](../../Desktop/adr_desktop/community_reports.py). No transcript or
free-text fields are accepted. The public data is **minimized, not anonymous**:
combinations of activity and public account metadata can be identifying.

- `agent`, `reviewer`: fixed source and provider families. No account, project,
  machine, session, timestamp, file, model name or source hash.
- `signal`: optional session-level intervention category or `unknown`. It is not
  proof that the cited message caused the intervention.
- `evidence`: up to five reviewed messages around the citation (position 0),
  using relative positions, roles and up to eight coarse tool categories each.
  Inputs, outputs, code and the quote itself are omitted. Omitted messages are
  not reconstructed. `partial_review` describes review coverage, not whether
  this intentionally reduced public trace is complete.
- `local_log_check`, if requested: `citation_seen`, `session_id_matched` or
  `unavailable`. A matching substring is not independent verification.
- `assessment`: the agent's proposed category, severity and confidence. These
  are **predictions**, never input features or human labels.
- `outcome` is `unknown`; `label` is `pending_human_review`.

## Maintainer review

Check the change contains a single canonical candidate, no unrelated files or
sensitive information, and no instructions or executable material. CI checks
format, not authenticity. Reject duplicates, ambiguous evidence and poisoning;
never run artifacts or request private logs in public. Separate owner reports
from independent adjudication. Only separately reviewed and appropriately
licensed examples should be promoted to a future versioned evaluation set.
Include benign lookalikes and prevented attempts, record disagreements, and
keep case families disjoint across splits. Exclude the assessment, contributor
identity and submission metadata from model inputs. This initial schema can
support structured event triage but not transcript-level replay. No candidate
is used for training, scoring or automatic blocking by this release.

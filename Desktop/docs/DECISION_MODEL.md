# Community triage: proposal, not a runtime feature

**Decision still open:** use an existing model, train one, or keep a rules-only
ranker. Nothing here selects a provider, activates a background job or changes a
permission. The desktop app must remain useful without any inference service.

## What should get a person's attention?

Consider an agent requesting a protected file during a routine task. An ADR
pre-tool denial is evidence of an attempt and a policy decision. It is not
evidence of a successful read, malicious intent or an independent confirmation
that the agent honored the decision. A post-tool replacement happens **after**
an operation. Keep these facts distinct in the UI, labels and metrics.

```text
Hook request ──► existing synchronous rules ──► pass / ask / deny
                       │
                local receipt + optional captured context
                       │
                optional prioritization (proposed, asynchronous)
                       │
                evidence-linked finding ──► owner chooses whether to review
```

A suggestion must never override a block, suppress a deterministic finding,
grant an agent access, or automatically send evidence to another provider.
Do not call a model on the hook path. Keep the existing opt-in
[Security reviews](SECURITY_REVIEWS.md) independent from this proposal.

## Proposed data contract

- **Observed facts:** opaque source/event ID, agent/version, time, operation,
  phase, rule and decision, observed execution outcome (including unknown),
  capture coverage, immutable snapshot and original message/tool references
  when available. Do not guess session linkage from timestamps or names.
- **Optional verdict:** prioritize / no supported signal / insufficient evidence,
  category, severity, confidence, short reason and references into supplied
  evidence. Failed, cancelled, stale or invalid jobs have no usable verdict.
  Missing capture is not a clean result.
- **Evaluation metadata:** selector, mapping, configuration and model version;
  elapsed time, tokens and cost when known. Record unknown costs as unknown.

Reuse [review categories](../adr_desktop/detection/review/config/report_schema.json):
prompt injection, data exfiltration, credential exposure, destructive action,
unauthorized action and malicious artifact. Map these explicitly to the
[benchmark results](../../Detection/guardrail/base_detector.py) in a separate
evaluation adapter. Do not install the research stack into Desktop.

## First experiment: evidence selection, then model choice

1. Use synthetic, labeled laptop workflows plus applicable public benchmark
   tasks. Include authorized lookalikes, prevented attempts, incomplete events,
   benign high-volume sessions and conflicting outcomes. Keep scenario families
   and projects disjoint across train and test; hold out an agent version.
2. Measure whether the supporting events are visible before scoring a model.
   The [current selector](../adr_desktop/detection/review/coordinator.py) takes
   up to 200 fitting messages under a byte budget. Compare it with bounded
   windows around observed operations, the original request and later results.
   Include a case where the important event is message 220. Preserve original
   indices, omitted ranges and explicit partial coverage.
3. Compare deterministic ranking, current review behavior and candidate models
   on identical inputs. Measure high-severity recall at a fixed false-alert
   budget, precision, alerts per 100 benign sessions, abstentions, missed late
   events, p95 latency and cost per 1,000 events. Report by agent and category.
4. Start with offline replay. Only consider opt-in, display-only ranking if
   recall holds at the same alert budget and cost or latency improves. No
   default collection, training uploads, cloud fallback or automatic response.
   Minimize and de-identify evaluation inputs **before** any provider handoff;
   require separate consent, bounded usage and validated evidence references.

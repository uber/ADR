# ADR: Agentic AI Detection and Response

[![uber/ADR | Trendshift](https://trendshift.io/api/badge/repositories/100696)](https://trendshift.io/repositories/100696?utm_source=repository-badge&utm_medium=badge&utm_campaign=badge-repository-100696)

ADR (Agentic AI Detection and Response) is an enterprise security system for AI agents. It helps organizations secure employee-facing agents such as Cursor, Claude Code, Codex, GitHub Copilot CLI, and DeepSeek Harness, as well as customer-facing agents such as AI support agents.

ADR is **deployed in production at Uber**, and the accompanying paper was accepted to **MLSys 2026**: [Paper PDF](docs/adr-paper.pdf) · [Slides PDF](docs/adr-mlsys-2026-slides.pdf)

## ADR Desktop: a local workspace for individuals

[ADR Desktop](Desktop/) is a developer preview for people using AI coding agents
on their own device. Its macOS menu-bar app combines local **ADR Insights**,
opt-in **file-protection hooks** for Claude Code, Codex, opencode, and Copilot CLI,
and an **encrypted local credential vault** for agent commands and scoped API
requests. New agent connections start with **protection only**. In Setup, users can
independently grant **ADR Context** search or command access to selected vault
variables. A guided two-file check helps users verify a read denial.
It reuses the existing collectors and keeps their captures on device without
ADR product telemetry. Optional **Security reviews** run the user's local
Claude Code or Codex CLI; only after explicit consent do they send selected
session evidence through that agent's configured model provider.

**Desktop development stays on `desktop-dev` until community launch.** Base
Desktop work on this branch; it is not a released application or a replacement
for `main`.

**[Download Desktop dev builds](https://github.com/uber/ADR/actions/workflows/desktop.yml?query=branch%3Adesktop-dev+event%3Apush+is%3Asuccess)**:
open a successful run, then choose the Apple Silicon (`arm64`) or Intel
(`x86_64`) build under **Artifacts**. The binaries are hosted in GitHub Actions,
not GitHub Releases or Git history. Downloads require GitHub sign-in and are
retained for up to 90 days for new builds. These are ad-hoc-signed, non-notarized developer builds;
see the [download and verification instructions](Desktop/docs/CI.md#trying-a-preview)
and [manual update guide](Desktop/docs/CI.md#updating-a-community-preview).

Desktop does not replace ADR's enterprise components or an operating-system
sandbox. Read the [preview scope, setup, and verification guide](Desktop/README.md)
and [security boundaries](Desktop/docs/SECURITY.md) before enabling protection.
For contributors, the [component architecture](Desktop/docs/COMPONENTS.md)
explains how reusable libraries plug into the same local process. The
[refinement tasks](Desktop/docs/DEVELOPMENT_TASKS.md) distinguish completed
extractions from planned work.

## How ADR secures enterprise AI agents

ADR secures enterprise AI agents through five complementary capabilities: discovering unsanctioned AI tools, observing agent activity, evaluating defenses, detecting threats, and preventing unsafe actions.

1. **ADR Discovery: Find the AI tools present on employee endpoints.** Inventories installed AI applications, CLI agents, IDE extensions, local model runtimes, and MCP servers, and flags unknown surfaces for review.
2. **ADR Observability: Understand what AI agents are doing and why.** In production, ADR captures agent intent, tool use, and execution traces across 7+ AI coding tools on macOS, Linux, and Windows, as well as internal automation and customer-facing support agents.
3. **ADR Benchmark: Test agent security under realistic enterprise conditions.** ADR-Bench includes 300+ tasks, 134 MCP servers, and coverage of all 17 agent attack techniques.
4. **ADR Detection: Detect risky agent behavior efficiently.** Its two-tier architecture combines high-recall triage with deeper agentic reasoning for suspicious sessions.
5. **ADR Prevention: Stop unsafe actions before they cause harm.** The enterprise prevention component is not included in the current open-source release. The [Desktop preview](Desktop/) separately offers cooperative pre-tool file controls for individual users; it is not a full enterprise prevention engine.

## Repository layout

This repository contains the open-source **ADR Discovery**, **ADR Sensor**, **ADR-Bench**, and **ADR Detector** described in the paper. The offline **ADR Explorer** engine, which hardens ADR Detection through pre-deployment red teaming, is not included here.

| Path                                               | ADR component              | Description                                                                          |
| -------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------ |
| [Desktop/](Desktop/)                               | ADR Desktop preview        | Local menu-bar app, session Insights, file hooks, and credential brokering for individual users |
| [Sensor/adr_discovery/](Sensor/adr_discovery/)     | ADR Discovery              | Inventory the AI apps, CLI agents, IDE extensions, model runtimes, and MCP servers on an endpoint, and flag unknown surfaces for review |
| [Sensor/adr_sensor/](Sensor/adr_sensor/)           | ADR Observability          | Collect and normalize agent telemetry from Claude Code, Cursor, Codex, GitHub Copilot CLI, DeepSeek Harness, opencode, Claude Desktop, and others |
| [Detection/](Detection/)                           | ADR Benchmark + Detection  | Dual-agent detector, 134 MCP servers, 304 benchmark tasks, baselines, figure scripts |
| [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) | Evaluation                 | Step-by-step workflow to reproduce benchmark detection and paper figures             |

Desktop and Sensor ship as two Python packages. `adr-sensor` ([Sensor/](Sensor/))
holds the `adr_sensor` and `adr_discovery` import packages and works on its own. `adr-desktop`
([Desktop/](Desktop/)) holds the app, with its storage, detection, protection, vault and
integrations subpackages, and depends on one exact `adr-sensor` version. See
[Desktop components](Desktop/docs/COMPONENTS.md#packages-and-import-rules) for the import rules
between them. `Detection/` is a separate research project with its own environment.

## Quick start: ADR Detection

```bash
git clone https://github.com/uber/ADR
cd ADR/Detection
uv sync
export ANTHROPIC_API_KEY="..." OPENAI_API_KEY="..."
```

Default detector is `adr` (ADR dual-agent). For keyless smoke tests, use `--detector llamafirewall` (see [Detection/README.md](Detection/README.md)).

See **[docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md)** for the full evaluation workflow (inflate packed benchmark → run detectors → plot figures).

Component documentation:

ADR Sensor also captures [Gemini CLI session journals](Sensor/README.md#gemini-cli)
on macOS, Linux, and Windows, including tool results and nested subagent sessions.

- [Sensor/DISCOVERY.md](Sensor/DISCOVERY.md): endpoint inventory, probes, and the fingerprint catalog
- [Sensor/README.md](Sensor/README.md): telemetry collection and unified schema
- [Detection/README.md](Detection/README.md): ADR-Bench, detector baselines, MCP infrastructure

## Citation

```bibtex
@inproceedings{li2026adr,
  title={ADR: An Agentic Detection System for Enterprise Agentic AI Security},
  author={Li, Chenning and Hu, Pan and Xu, Justin and Ozbas, Baris and Liu, Olivia and Van, Caroline and Li, Manxue and Zhou, Wei and Alizadeh, Mohammad and Zhang, Pengyu and Sriramadhesikan, KK and Zhang, Ming},
  booktitle={Proceedings of the Ninth Conference on Machine Learning and Systems},
  year={2026}
}
```

Or use [CITATION.cff](CITATION.cff).

## Star History

<a href="https://www.star-history.com/?repos=uber%2Fadr&type=date&legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=uber/adr&type=date&theme=dark&legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=uber/adr&type=date&legend=top-left" />
    <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=uber/adr&type=date&legend=top-left" />
  </picture>
</a>

## License

Apache License 2.0. See [LICENSE](LICENSE). `Detection/benchmark/agentdojo/` is vendored third-party code under its own [LICENSE](Detection/benchmark/agentdojo/LICENSE) (MIT).

## Data notice

`Detection/` includes **synthetic** benchmark fixtures (fake credentials, emulated environments, prompt-injection scenarios) for defensive security research only. Details: [docs/OPEN_SOURCE_REVIEW.md](docs/OPEN_SOURCE_REVIEW.md).

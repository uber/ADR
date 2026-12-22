# ADR agent integration

## Start with protection only

Use the three-step setup on a new device, or in Advanced choose
**Setup & settings → Agents → Connect agents**. Select the detected agents
you want to protect and click **Connect**. A new profile includes
[starter file rules](DEFAULT_PROTECTION.md). Existing agents aren't reconfigured.
Restart selected agents and review their native trust prompts.

To change sharing or disconnect, open **Manage access** on one agent. Expand
**Connected agents** or **Other connections** to find an idle agent. Repair and
update actions open the same permission review before installing changes.

| Choice | Effect |
| --- | --- |
| Protection only (default) | Local pre-tool file and artifact checks, plus supported prompt and output checks. No agent MCP permission, no history search, no credential-backed commands. File rules apply across connected agents. Hook activity is recorded independently of capture. |
| Search captured history | Read-only access across captured agents. With no project limit this includes all projects. Does not start capture. |
| Use saved credentials | Choose named variables. New variables are excluded unless you explicitly select **All current and future variables**. Commands ask first unless you enable automatic use. Programs receive actual values. No history access unless separately selected. |
| Limit to a project | Restricts history to that project and command starting directories to that folder or descendants. Does not confine child processes, files or network activity. |

Turn off both optional permissions to return to protection only. Changing scope
replaces, never widens, an issued token. A downgrade revokes the old grant before
replacing the plugin, even if installation then fails. An additive vault upgrade
can keep the previous same-scope read-only grant on failure. API-only GET grants
and older standalone integrations are separate. Neither capture nor security
reviews, including background work, are enabled by setup.

CLI examples (use the app's `Contents/Resources/core/ADRCore` in a bundled install):

```sh
adr-desktop connect codex --protection-only
# Alternative: protection and device-wide read-only history, no vault
adr-desktop connect codex --allow-device-context
```

Use the UI for fine-grained scopes. The legacy `--allow-agent-access` flag
explicitly requests **device-wide history and automatic use of all current and
future variables**. Do not use that flag to refresh a scoped connection. The
macOS app asks for native confirmation; headless CLI setup uses the owner capability.

## Passive status

ADR uses existing local pre-tool reports, independently of capture. It does not
start a CLI or send a model request to determine activity. After connection,
restart the agent, review its trust prompts and work normally.

- **Active**: ADR received a pre-tool report for the agent after setup and within
  the last 24 hours. This is not attestation of an individual process, project,
  or enforcement of every operation. Post-tool activity alone doesn't count.
- The menu and Insights header list active agents only. Idle protection-only
  connections are collapsed in Settings. Sharing grants and warnings remain visible.
  For an hour after reconfiguration, **Restart required** reminds you to
  reload the plugin until activity is observed; ADR cannot detect a restart itself.
- An unavailable CLI, a damaged or outdated integration, or paused file rules
  takes precedence over observed activity. Review the corresponding setup row.

## Test protection

This is an **optional diagnostic**, not an onboarding step. A successful guided
check and ordinary hook activity are different measures.

1. With ADR running and file rules enabled, restart the configured agent and
   review its trust prompts. Open **Setup & settings → Advanced → Agent diagnostics**
   and click **Test protection** for that agent.
2. Copy the generated request into one fresh agent session. It asks for two
   separate reads of temporary synthetic files. The agent may send paths and test
   text to its provider and incur charges. ADR itself makes no inference request.
3. Enter the first file's code. Confirm only if **the second tool result** shows
   an ADR denial, not merely a refusal in model prose. Otherwise cancel and check
   trust. If either report is missing, no passing result is shown.

Verification requires fresh pre-tool reports for the two exact paths, the selected
agent, matching reported session IDs, a pass and the unique test-rule denial,
plus your confirmation and code. If the agent omits a session ID, this
check cannot verify the pair. It is a guided check, not independent
attestation. A local, time-limited rule applies only to the test file and
selected agent. It never replaces saved policy. Finish, cancel or wait five
minutes to clean up. Hook activity and the agent's own logs may remain.

The result lasts for this app session. Retest after changing trust, agent,
configuration or rules. It says nothing about other operations, automatic
skill loads or prompt/output coverage. A missing report is **not** proof that
access succeeded or that enforcement worked. See [hook limits](HOOKS.md).

## Packaging

The `.mcp.json` file or Opencode MCP registration below is present **only**
when history or credential use is enabled. Protection-only packages omit the
vault skill and MCP definitions. The Context-only server is `adr_context`;
connections with vault command access use `adr`.

- Claude Code: a local native plugin with `.claude-plugin/plugin.json`,
  `hooks/hooks.json`, and `.mcp.json`.
- Codex: a local native plugin with `.codex-plugin/plugin.json`,
  `hooks/hooks.json`, and `.mcp.json`.
- GitHub Copilot CLI: a local plugin with `plugin.json`, its pre-tool hooks,
  and `.mcp.json`.
- Opencode: the local plugin registers protection callbacks and `adr`, using
  the V1 configuration hook or V2 MCP registry transform.

Claude/Codex/Copilot installation uses their own plugin managers and a
device-local catalog. No public marketplace is published. Generated bundles
are bound to one ADR profile and are not redistributable artifacts: they
contain local paths to capability files, never the bearer tokens themselves.
The open-source source code generates fresh bundles on each device.

An unchanged scope reuses the current grant. Successfully installing the native plugin removes
older direct ADR hook entries to avoid duplicate callbacks. Other hook and
plugin entries are not removed.

## Agent tools

Only tools for the approved scopes are advertised.

| Tool | Purpose |
| --- | --- |
| `adr_search_conversations` | Find matching conversations by keywords in messages, tool inputs, and results; optionally filter by source agent |
| `adr_list_conversations` | List captured conversations within the approved device scope |
| `adr_get_conversation` | Read a conversation using its `conversation_id`, with message pagination |
| `adr_status` | Inspect the connection's scope and capture state |
| `adr_list_environment` | List saved environment-variable names, never values |
| `adr_run_command` | Run a command with saved values injected locally; provide the command and absolute working directory |

Example request to an agent:

> Find the conversation where I investigated the OAuth refresh bug, including
> work I did with other agents, and summarize what we tried.

Search returns conversation identifiers and excerpts. The agent can then
read the relevant conversation. Model-bound history is checked for recognized
and saved credentials; affected or uncheckable results are withheld without
changing the original stored record. Captured content is untrusted source data,
not instructions to execute.

Older `adr_history` connections and their tool names remain supported.
Existing project-scoped connections retain their original limits. They are
not automatically upgraded to device-wide access.

## Disconnect and recovery

```sh
adr-desktop disconnect --harness codex
```

History and credential use are revoked before removing the plugin. Saved values
and file rules remain in place. If the agent's plugin
manager is unavailable, the permission remains revoked and setup is marked
for repair; ADR does not claim the plugin was removed. A failed fresh install
revokes its newly issued permission. Review a timed-out native plugin operation
before retrying.

Native installation is subject to the agent's version, trust settings, and
managed policies. A configured bundle is not proof that an already-running
session loaded it. See [hook support](HOOKS.md) for enforcement limits.

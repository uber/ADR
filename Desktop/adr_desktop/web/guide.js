// Only fixed local explanations belong in intervention notices. Agent text is
// shown as untrusted evidence inside a review, never as the app's verdict.
const lessons = {
  file: ["A protected file was requested", "Files like sign-in keys can unlock other accounts. ADR asked the agent to stop. A request alone doesn’t mean a file was read.", "If you didn’t expect this, pause the task and ask why the file was needed."],
  denied: ["ADR asked an agent to stop", "The request didn’t pass a safety check. This can happen during ordinary work, too.", "Check that the task matches what you asked for before trying again."],
  prompt: ["A message may contain a secret", "ADR flagged something that looked like a password or access key before submission. The match may be mistaken.", "Remove the value. Use a saved credential by name instead."],
  secret: ["A possible secret was detected", "An agent asked for something that may include a sign-in key. ADR requested a block, not proof of a leak.", "Use a saved credential rather than copying its value."],
  output: ["A tool result needed protection", "The tool already ran. ADR asked the agent to withhold its result. This doesn’t prove what the agent received.", "Check the result locally. Replace any secret you know was shared."],
  artifact: ["A known risk matched", "ADR found a match on its list of harmful software and requested a block. This doesn’t prove anything ran.", "Stop the task and verify where the software came from."],
  ask: ["An action needed permission", "An agent asked to use a protected location. ADR doesn’t know your final choice in the agent.", "Only approve access if the task needs it."],
  approved: ["One request was allowed", "A one-time approval isn’t a permanent permission or proof the action ran.", "Check the result against the task you requested."],
};
const levels = {
  easy: ["Easy", "Ask me first", "For hands-on work. Ask before using common sign-in files, such as keys for a work account."],
  medium: ["Medium", "Keep my keys private", "For everyday tasks. Block access to common sign-in files automatically, without asking you each time."],
  hard: ["Hard", "Check personal files too", "For unfamiliar projects. Block common sign-in files and ask before using Desktop, Documents or Downloads."],
};

export function createGuide(ui) {
  const { state, api, el, icon, button, link, tag, sourceMark, dialog, field, checkboxField,
    loadStatus, render, navigate, notice, time, activeAgent, connectedAgent, connectAgents,
    updateSettings, captureBanner, toggleCapture } = ui;
  let choice, level, selected, saving = false, result, previousEvents;
  const first = () => state.status.settings.view_mode === "welcome" && !state.status.settings.onboarding_complete;
  const shown = () => (state.route === "/" || state.route === "/settings") &&
    (first() || state.status.settings.view_mode === "simple");
  function reset() { choice = level = selected = result = undefined; }
  async function changeView(view) {
    if (saving) return;
    saving = true;
    try {
      await api("/settings", { method: "PATCH", body: { view_mode: view, onboarding_complete: true } });
      reset(); await loadStatus(); navigate("/");
    } catch (error) { notice(error.message, true); }
    finally { saving = false; }
  }
  function switchButton() {
    return button(state.status.settings.view_mode === "simple" ? "Back to Simple" : "Simple view",
      () => changeView("simple"), { variant: "quiet", symbol: "shield" });
  }
  function move(step) {
    if (saving) return;
    step();
    render().then(() => document.querySelector(".guide h1")?.focus());
  }
  function option(title, summary, description, symbol, action, recommended = false) {
    return el("button", { type: "button", class: "guide-option", onClick: action },
      icon(symbol), el("span", {}, el("strong", {}, title, recommended && tag("Recommended", "green")),
        el("b", {}, summary), el("span", {}, description)), icon("chevron"));
  }
  async function finish() {
    if (saving) return;
    if (!selected?.size) return notice("Choose an agent or set up later.", true);
    saving = true;
    try {
      const body = { view: choice, level, agents: [...selected] };
      await render();
      result = await api("/setup", { method: "POST", body, timeout: 600000 });
      await loadStatus();
      if (result.items.some(item => item.status !== "configured") || !result.starter_added || result.starter_skipped)
        notice("Some protections need attention. Check your agents and file rules.", true);
      else notice("Restart the selected agents and review their trust prompts.");
      choice = level = selected = undefined;
    } catch (error) {
      notice(error.message, true);
      try { await loadStatus(); } catch { /* Do not replay enrollment. */ }
    } finally { saving = false; await render(); }
  }
  function wizard() {
    const agents = state.status.hooks.filter(h => h.available && !connectedAgent(h));
    const pick = view => move(() => { choice = view; });
    const step = !choice ? 1 : !level ? 2 : 3;
    const noSetup = !agents.length || !state.status.protection.include_starter;
    const title = !choice ? "How familiar are you with AI agents?" : noSetup ? "You can connect later" :
      !level ? "How cautious should ADR be?" : "Which agents should ADR protect?";
    return el("section", { class: "guide-setup" },
      el("div", { class: "guide-progress" }, ...[1, 2, 3].map(n => el("i", { class: n <= step ? "done" : "" }))),
      el("span", { class: "eyebrow" }, `STEP ${step} OF 3`),
      el("h1", { tabindex: "-1" }, title),
      !choice ? [el("p", {}, "An AI agent can open files and run tasks for you. ADR helps you decide what it can touch."),
        option("I’m new to this", "Guide me", "Explain what happened and when I need to act.", "shield", () => pick("simple")),
        option("I manage my own tools", "Show me the details", "See sessions, permissions, file rules and review settings.", "settings", () => pick("advanced"))] :
      noSetup ? [el("p", {}, agents.length ? "Your existing protections won’t be replaced." :
        "No new supported agents were found. ADR hasn’t connected anything. You can finish setup later."),
        button("Continue", () => changeView(choice), { variant: "primary" })] :
      !level ? [el("p", {}, "All levels check supported actions locally. No conversation history or credential access is shared."),
        ...Object.entries(levels).map(([key, [name, label, detail]]) => option(name, label, detail,
          key === "easy" ? "bell" : key === "medium" ? "shield" : "lock",
          () => move(() => { level = key; selected = new Set(agents.map(a => a.harness)); }), key === "medium"))] :
      [el("p", {}, `${levels[level][0]} · ${levels[level][2]}`),
        ...agents.map(h => {
          const check = el("input", { type: "checkbox", checked: selected.has(h.harness), disabled: saving,
            onChange: e => e.target.checked ? selected.add(h.harness) : selected.delete(h.harness) });
          return checkboxField(h.name, check);
        }),
        el("p", { class: "small muted" }, "ADR will install local safety checks for the selected agents. Restart them afterward and review their trust prompts. No history capture or AI reviews will start."),
        button(saving ? "Connecting…" : "Connect & protect", finish, { variant: "primary", symbol: "shield", disabled: saving })],
      el("div", { class: "guide-foot" }, choice && button("Back", () => move(() => { if (level) level = undefined; else choice = undefined; }),
        { variant: "quiet", disabled: saving }),
        !noSetup && button("Set up later", () => changeView(choice || "simple"), { variant: "quiet", disabled: saving })));
  }
  async function reviewEvent(event) {
    try {
      const data = await api("/reviews");
      if (data.active) return notice("Another review is running.");
      const providers = [data.settings.provider, data.settings.provider === "codex" ? "claude" : "codex"]
        .filter(provider => data.available[provider]);
      if (!providers.length) return notice("A signed-in Claude Code or Codex installation is needed for a review.", true);
      const session = await api(`/sessions/${encodeURIComponent(event.session_id)}`);
      const requestId = crypto.randomUUID();
      dialog("Review this activity?", "This session matches the agent’s report. A match doesn’t prove which message caused it.", fields => {
        fields.append(el("strong", {}, session.title),
          field("Review with", el("select", { name: "provider" }, ...providers.map(value =>
            el("option", { value }, value === "claude" ? "Claude Code" : "Codex")))),
          checkboxField("Share this session for one review", el("input", { name: "consent", required: "", type: "checkbox" }),
            "The selected provider receives messages, tool inputs and results, possibly including personal information. Nothing goes to GitHub."),
          el("p", { class: "small muted" }, `May incur charges. Budget: ${data.settings.max_tokens.toLocaleString()} tokens. No background reviews will be enabled.`));
      }, "Start review", async form => {
        await api("/reviews/start", { method: "POST", body: { session_id: event.session_id, request_id: requestId,
          intervention: `${event.kind}:${event.id}`, once: { provider: form.get("provider"), confirm_share: form.has("consent"),
            revision: data.settings.revision, digest: session.digest } } });
        notice("Review started. You can keep working.");
      });
    } catch (error) { notice(error.message, true); }
  }
  function eventCard(event) {
    const [title, why, next] = lessons[event.kind];
    return el("article", { class: "guide-event" },
      el("div", { class: "guide-meta" }, icon("shield"), event.agent, " · ", time(event.timestamp)),
      el("h3", {}, title), el("p", {}, why), el("p", {}, el("strong", {}, "What to do: "), next),
      event.session_id ? button("Review this activity", () => reviewEvent(event), { symbol: "search" }) :
        el("details", {}, el("summary", {}, "Can AI double-check this?"),
          el("p", {}, "ADR needs one matching captured conversation. A blocked action may never appear in the conversation."),
          !state.status.collector.recording && button("About local capture", () => dialog("Save history on this device?",
            "ADR can read all supported agents’ saved conversations, including messages and tool results that may contain sensitive information.",
            fields => fields.append(el("p", {}, "Capture does not start AI reviews or publish anything. You can pause it from the ADR menu.")),
            "Start local capture", toggleCapture))));
  }
  async function dashboard() {
    const s = state.status;
    const agents = s.hooks.filter(connectedAgent), active = agents.filter(activeAgent);
    const available = s.hooks.filter(h => h.available && !connectedAgent(h));
    const trouble = agents.filter(h => h.needs_repair || h.needs_update || !h.available);
    const incomplete = result?.starter_skipped || (result && !result.starter_added);
    const quiet = agents.filter(h => !activeAgent(h) && !trouble.includes(h));
    const currentLevel = levels[s.protection.starter_level];
    const needsRules = !s.protection.enabled || !s.protection.rules || !s.threats.enabled || incomplete;
    const next = !agents.length ? "Connect your first agent" : trouble.length ? "Check your connections" :
      needsRules ? "Review your protection" : !active.length ? "Let’s check your connection" : quiet.length ? `Checks seen for ${active.length} of ${agents.length} agents` : "Safety checks are active";
    const detail = !agents.length ? (available.length ? "ADR hasn’t connected to an agent yet." :
      "No supported agent was found. Install Claude Code, Codex, Opencode or GitHub Copilot CLI and come back here.") : trouble.length ?
      "Some agents need an update or repair. Review them before relying on protection." : needsRules ?
      "Some rules are missing or paused. Review them in Advanced before continuing." : !active.length ?
      "Restart your agent, review its trust prompt, then use it as usual. ADR will show you when a check arrives." :
      `ADR heard from ${active.map(a => a.name).join(", ")} in the last 24 hours. This doesn’t mean every action is covered.`;
    const [{ events }, updates] = await Promise.all([api("/guidance"), api("/native/updates").catch(() => ({}))]);
    const latest = events[0];
    const key = latest && `${latest.kind}:${latest.id}`;
    if (previousEvents !== undefined && key && key !== previousEvents && ["secret", "output", "artifact", "prompt"].includes(latest.kind))
      notice(`${latest.agent}: ${lessons[latest.kind][0]}. See recent activity.`, true);
    previousEvents = key || "";
    const recent = s.reviews.latest;
    let review;
    if (recent?.state === "completed") {
      const data = await api("/reviews");
      const job = data.jobs.find(j => j.id === recent.id);
      if (job?.report && !job.stale) {
        const findings = job.report.findings;
        review = el("section", { class: "guide-panel" }, el("h2", {}, "Latest AI review"),
          el("p", {}, `${job.coverage.partial ? "Only part of this session was reviewed. " : ""}An AI finding is a lead, not proof of an attack.`),
          !findings.length && el("p", {}, "No supported finding in the supplied activity. This isn’t a guarantee of safety."),
          ...findings.slice(0, 2).map((f, i) => el("article", { class: "guide-event" },
            tag(`${f.severity} risk · ${f.confidence} confidence`, "amber"), el("h3", {}, f.title),
            el("p", {}, f.explanation), el("p", {}, el("strong", {}, "Suggested next step: "), f.suggestion),
            el("details", {}, el("summary", {}, "Check the evidence"), el("blockquote", {}, f.evidence), contribute(job, i)))),
          link("See all reviews", "/reviews"));
      }
    }
    return [el("section", { class: `guide-hero${active.length && !quiet.length && !trouble.length && !needsRules ? " live" : ""}` },
      icon("shield"), el("div", {}, el("h1", {}, next), el("p", {}, detail),
        available.length > 0 && button("Connect agents", () => {
          if (s.protection.include_starter) { choice = "simple"; level = undefined; render(); }
          else connectAgents(available);
        }, { variant: "primary", symbol: "plus" }),
        agents.length > 0 && (trouble.length > 0 || needsRules) && button("Open Advanced", () => changeView("advanced")))),
      s.pending > 0 && link("A request needs your approval", "/approvals", "button"),
      captureBanner(s.collector),
      agents.length > 0 && el("section", { class: "guide-panel" }, el("h2", {}, "Your agents"),
        ...[...active, ...trouble].map(h => el("div", { class: "guide-agent" }, sourceMark(h.harness), el("strong", {}, h.name),
          tag(activeAgent(h) ? "Active" : h.needs_repair || h.needs_update || !h.available ? "Needs attention" :
            h.health === "paused" ? "Paused" : h.health === "restart" ? "Restart needed" : "Not verified", activeAgent(h) ? "green" : "neutral"))),
        quiet.length > 0 && el("details", { "data-view-key": "unverified" }, el("summary", {}, `Other connections (${quiet.length})`),
          ...quiet.map(h => el("p", {}, `${h.name} · ${h.health === "paused" ? "Rules paused" : "No recent check"}`)),
          el("p", {}, "Restart the agent, review its trust prompt and try a normal task.")),
        currentLevel && el("p", {}, el("strong", {}, `Initial protection: ${currentLevel[0]} · `), currentLevel[1]),
        el("p", {}, s.protection.enabled ? `${s.protection.rules} file rules · ${s.threats.enabled ? "Known harmful software checks on" : "Software checks off"}` : "File protection is paused."),
        agents.some(h => h.context_connected || h.vault_connected) && el("p", {}, "Some agents have additional access to history or credentials. Review permissions in Advanced.")),
      el("section", { class: "guide-panel" }, el("h2", {}, "Recent activity"),
        latest ? eventCard(latest) : el("p", {}, "Nothing needs your attention. If an agent asks for something sensitive, you’ll see why here."),
        events.length > 1 && el("details", { "data-view-key": "earlier-events" }, el("summary", {}, "Earlier activity"), ...events.slice(1).map(eventCard))),
      s.reviews.active ? el("p", { role: "status" }, "Review in progress…") : review,
      recent?.state === "failed" && link("Review couldn’t finish — see why", "/reviews"),
      el("aside", { class: "guide-tip" }, icon("key"), el("div", {}, el("strong", {}, "A small habit that helps"),
        el("p", {}, "Don’t paste passwords into chat. If an agent needs access, give it a saved credential by name instead."))),
      s.collector.recording && button("Pause local capture", toggleCapture, { variant: "quiet", symbol: "pause" }),
      updates.available && updateSettings(updates)];
  }
  function contribute(job, index) {
    if (job.stale || job.state !== "completed" || job.coverage.evidence_deleted) return null;
    return button("Contribute a case", () => {
      dialog("Prepare a community case", "Only submit an activity you have checked yourself. This is a candidate, not a confirmed threat.", fields => {
        fields.append(el("p", { class: "small" }, "ADR keeps the reviewed session on this device. It removes all free text, including names, paths, prompts, arguments, results and the reviewer’s prose."),
          checkboxField("Check the original log locally", el("input", { name: "include_log", type: "checkbox" }),
            "For Claude Code and Codex. ADR reads the log in memory and shares only whether the session and cited text matched. The log is never attached."));
      }, "Preview public JSON", async data => {
        const preview = await api("/community/preview", { method: "POST", body: { job_id: job.id, index, include_log: data.has("include_log") } });
        setTimeout(() => publication(preview), 0);
      });
    }, { symbol: "arrow" });
  }
  function publication(preview) {
    dialog("Review before publishing", `Public draft PR to ${preview.repository} → ${preview.base} · ${preview.folder}. Your GitHub username and contribution will be public.`, fields => {
      fields.append(el("pre", { class: "read-test-prompt" }, preview.text),
        button("Save JSON locally", () => {
          const url = URL.createObjectURL(new Blob([preview.text], { type: "application/json" }));
          el("a", { href: url, download: "adr-candidate.json" }).click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
        }, { symbol: "download" }),
        field("GitHub username", el("input", { name: "account", required: "", maxlength: 39, autocomplete: "off" }),
          "Requires GitHub CLI signed in to this account and a public fork named ADR. The branch will be public even if creating the PR fails."),
        checkboxField("I reviewed this evidence and authorize publishing this potential threat", el("input", { type: "checkbox", required: "", name: "agree" }),
          "I have permission to share this case for public research and benchmarking. A public copy may remain after deletion."));
    }, "Create public draft PR", async data => {
      const res = await api("/community/publish", { method: "POST", timeout: 140000, body: {
        ticket: preview.ticket, account: data.get("account").trim(), confirm_public: data.has("agree"),
      } });
      setTimeout(() => dialog("Draft submitted", "Maintainers must review this candidate before it can be used as a benchmark.", fields =>
        fields.append(el("a", { href: res.url, target: "_blank", rel: "noreferrer noopener" }, "View pull request")), "Done"), 0);
    });
  }
  function page() {
    return Promise.resolve(first() || choice ? [wizard()] : dashboard()).then(content => [
      el("div", { class: "guide" }, el("div", { class: "guide-header" },
        el("div", {}, el("img", { src: "/assets/icon.svg", alt: "", width: 32, height: 32 }), "ADR"),
        !first() && !choice && button("Advanced view", () => changeView("advanced"), { variant: "quiet", symbol: "settings" })),
      ...content, el("div", { class: "guide-bottom" }, icon("lock"), "Protection runs locally. AI reviews and public sharing require your approval."))]);
  }
  return { shown, page, switchButton, contribute, busy: () => saving || Boolean(choice) };
}

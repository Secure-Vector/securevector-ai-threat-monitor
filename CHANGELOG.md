# Changelog

All notable changes to SecureVector AI Threat Monitor will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [6.3.0] - Unreleased

### Added
- Risky actions are stopped or held by default for every plugin that enforces: deleting your home folder, reading private keys, running downloaded code, changing the agent's own settings, pushing over a shared branch and more.
- Holds for sessions started in a normal terminal: a held call is answered in that terminal and can be allowed once.
- A "Guard not reachable" status when a plugin cannot reach the app.
- Right and Wrong marks on detections.
- Plugin versions are shown for each installed plugin.

### Changed
- Fewer false detections.
- Agent Detection & Response: fixes and new defaults.
- The LLM proxy: fixes, and one proxy card in the app.
- The proxy port follows the app port (app port + 1) unless you set one, so an app started with `--port` no longer puts its proxy on 8742. A busy proxy port stops the proxy start with a plain message.
- Calls an agent makes in parallel are checked in turn and answered within the plugin time limit.

### Fixed
- The OpenClaw plugin blocks without the proxy.
- The OpenClaw plugin installs on recent OpenClaw versions.

## [6.2.0] - 2026-11-29

### Added

**Hermes**
- A Hermes Agent plugin, installed from the Hermes guide or with `--install-plugin hermes`. It records the cost of each model call, one audit row per tool call, and session start, turn end and session end, so Hermes sessions show their harness and end on time. Observe only. It honours `HERMES_HOME`.
- Hermes and GovRun appear in Agent Runs and in the harness filters, labels and charts across the app.

**Cost & Tokens**
- Per-model cache read and cache write prices, including Fable 5.2, Fable 5.1, Opus 5.5, Sonnet 5.5 and Haiku 5.5. Cache write tokens are recorded and shown.
- Bedrock regional endpoints are priced with the 10% premium for Claude 4.5 and later.
- Models that charge more for long prompts are priced at the provider's higher rate when the whole prompt, cached tokens included, is over the provider's threshold.
- OpenCode records one cost per finished reply.
- Prices re-verified against each provider's pricing page on 17 Nov 2026. Added Claude Fable 5.2, the GPT-6 family, Gemini 4 and 3.8 Flash, Grok 4.7, DeepSeek Flash, MiniMax M3.1 Flash and Qwen 3.8 on Groq, and cached-input prices for OpenAI, Gemini, xAI, DeepSeek, Mistral, Groq and MiniMax.

**Plugins**
- Connect Agents and `securevector-app --update-plugins` update installed plugins that are out of date.

### Changed
- Input tokens mean the uncached part for every provider, so the token columns agree across harnesses and cached tokens are counted once in totals. Existing records are updated once on upgrade; costs are unchanged.
- Guardian labels a model-only match as ML only.
- Model-only detections on file-read output are shown at medium at most and listed on the Dashboard as "to review".
- The statusline counts match the Dashboard, with the band words Low, Watch and High.
- The What's new line follows the app version.
- Terminal text is 14px.
- Reading a `.env` file raises a credential-reach signal.

### Fixed
- The Sessions row shows tool calls, and a run can be linked with `?run=`.
- Ended runs no longer show as live; the Live grid count and detail loading are fixed.
- The Approvals list stays available while the database is busy, and an approval is asked only for a real permission prompt.
- Rule labels attach only to the call they belong to.
- Esc closes the collapsed rail menu.
- OpenClaw cost records carry the agent id `openclaw`, the session and a request id; older OpenClaw cost rows are grouped under `openclaw`. A budget set on an older per-session OpenClaw id no longer sees new spend.
- A cost record sent twice at the same time is stored once, and an expired delegation request shows as expired when approved or denied.
- The egress list no longer shows file names or shell redirections as hosts; curl, wget, nc, telnet and openssl commands are each read with their own flags.
- Agent Egress records the sites an agent opens through browser automation tools (Claude in Chrome, Playwright, Chrome DevTools and Puppeteer servers): the page address, and addresses written in a page script. An address the app cannot read is recorded without a host.
- An agent's browser tools no longer open the SecureVector app's own pages by default. To allow it, start the app with `SECUREVECTOR_AGENT_BROWSER_APP_ACCESS=1`; approvals and policy routes stay closed to agents either way.

## [6.1.0] - 2026-10-31

### Added

**Agent Sessions harnesses**
- Agent Sessions launches and links GovRun, Hermes and OpenClaw sessions. Sessions launched from the app are marked ungoverned, since these Guards do not report to an app-started task.

**Agent Sessions approvals**
- A host blocked under Contained or Hardened can be approved for one session only (15 minutes, 1 hour or the rest of the session) from that session's Approval inbox or from the Egress section of its pane. Other sessions stay blocked for the same host; the grant expires on its own, is revoked when the task exits, and is audited with its scope, session id and actor.
- The Egress section names the rule that fired for each blocked host, with the rule id and reason behind a Details toggle.
- Denied destinations can be added and removed on the Agent Egress page.

**Session score**
- Each governed session gets a session score from 0 to 100 against what the same harness normally does in the same folder, with the top reasons in plain words on the session and in its summary. Observe only: it never changes a verdict.
- "Looks normal" feedback on ended sessions.

**Agent Config Trust**
- Integrations opens with a scan of your agent setup per harness: MCP servers, hooks, rules files and mods, with items that need attention listed first.
- Changes to that setup show as plain-words cards with a side-by-side view and Approve.
- Launching a task shows the folder's trust state with its top reasons before the first prompt.
- Optional, per-server check of an HTTP MCP server's tool list.

**SecureVector MCP**
- Two MCP tools for the agent itself: `check_policy` answers whether a tool call will be allowed before it is made (allow, deny, needs approval or indeterminate), and `session_burn` reports the session's tokens and estimated cost so far.
- The Guard installers register the tools at user scope in each harness and remove them on uninstall, when the `mcp` extra is installed. An existing `securevector` entry is left unchanged. Claude Code sessions with the tools registered get one line at session start naming `check_policy` (set `SECUREVECTOR_MCP_GUIDANCE_LINE=0` to turn it off).
- Every check is in the audit chain. Each call is still checked in full when it is made.
- Agent Sessions shows a Pre-flight checks section under Context & cost, and the harness pages show whether the MCP tools are registered.

**Guard**
- The Guard plugins (Claude Code 5.4.0, Codex 5.4.0, Cursor 5.4.0, GitHub Copilot CLI 5.4.0, Antigravity 1.1.0, OpenCode 1.2.0, OpenClaw 1.2.0) send the task's hook token with each egress check, which binds the call to the session it names. A plugin from 6.0.0 still works: its calls keep their session counts and Egress list, but a host it had blocked cannot be approved for that session until the plugin is reinstalled from Integrations.

**Agent Detection & Response**
- The page leads with the score card, then the four counts, then Sessions to review in aligned columns; everything else sits in Details.
- The Automatic actions count shows calls held, and calls that would have been held in test mode, over the last 7 days.
- Two named rules act at call time: a credential file read followed by a network call, and outside content (web pages, MCP tool results, files outside the task folder) followed by a credential read or a network call. In test mode they record what would have been held; when automatic actions are On they hold the call until you approve it.
- A per agent tool switch, "High: stop the session and alert", off by default. Turning it off needs your approval. Alerts carry the session id, agent tool, folder name, rule name and counts only.
- SIEM forwarders receive a new `alert` event for those stops.
- Fleet (Professional and Enterprise): the cloud panel shows held counts, rule matches and stopped sessions across devices.

**Remote access mode**
- Remote access mode (off by default): approve, deny, revoke and stop agent sessions from another machine over HTTPS with an access token. Launching, linking and typing into sessions stay on the machine itself.

### Changed
- OpenClaw Guard works with OpenClaw 2026.10: the tool audit and the tool output scan run on `after_tool_call`, one audit row per tool call. `securevector-app --install-plugin openclaw` sets `hooks.allowConversationAccess` for the Guard's entry so cost tracking keeps working; see docs/OPENCLAW.md.
- Database schema 64.
- Reliability and security improvements.
- The Live grid opens every running session's panel, newest first.
- Guard plugins Claude Code 5.4.2, Codex 5.4.1 and Cursor 5.4.1 send a session end marker from the harness's session-end hook. The Codex and Cursor stop hooks, which fire every turn, now send a turn marker that does not end the session.
- Codex asks you to trust the SecureVector Guard hooks again after the Codex plugin updates, because its hook set changed.

### Fixed

- Sessions that send an end marker leave the Live grid and the running count at once; quiet shows after two minutes without a call.
- Cost & Tokens prices Amazon Bedrock calls reported by plugins (for example Hermes and OpenClaw), including model ids with a region prefix, instead of showing $0.
- The Live grid and session governance load when the app is opened by its network address; session controls still need localhost.
- The Live grid tab says what its two counts are: sessions running and approvals waiting.
- A held call filed by a harness hook carries its run's trace id, so it shows inside its run locally and in Fleet.
- Cloud Connect accepts personal keys that start with `sk_` or `sk-` as well as `svpk_`.
- Settings link to the Connect to Cloud and Remote access guides; the Agent Sessions and run details notes shown over a network address link to the Remote access guide.
- A session row waiting for approval keeps its coverage chip whole, with Open details at the right edge.
- Less text, more action: the Governance page reads as titled bullets and one-line notes; Settings has five cards (Guardian, Cloud and remote, Advanced, Display, Uninstall) with explanations behind disclosures and guide links.
- Approvals and session controls answer only on this machine.

## [6.0.1] - 2026-10-08

### Changed
- `@securevector/cli`: reliability and security improvements to how the launcher finds Python and installs its environment.

### Fixed
- Agent Runs: the run list updates live again while agents are running.
- Codex: a tool call that fails is now recorded as failed instead of successful (Codex Guard plugin 5.3.1; reinstall the plugin to pick it up).
- Agent Runs: the tool-call count on a run row is no longer cut off in the split view.
- Rules: setting or resetting a community rule override now returns the rule with the change applied.
- Terminals: calls blocked by the egress check now appear in the session's Tool calls list.
- Terminals: in single-pane view, the pane strip now shows the name of the attached task.
- Terminals: after Claude Code `/clear`, the task follows the new session and keeps the earlier session's traces.

## [6.0.0] - 2026-10-03

### Added

**Agent Sessions**
- Launch Claude Code, Codex, GitHub Copilot CLI or OpenCode from the app and watch each tool call in an attached terminal. Every call carries a Guard verdict, an audit row and an approval path. A harness is listed only when its binary is on PATH and its Guard plugin is installed and enabled.
- Task state comes from the harness's own hook events (working, waiting approval, idle) and shows as done or failed when the process exits. Each task has a Guardian avatar with a stable colour, and a status line shows folder, branch, harness, state, elapsed time, and governed and blocked call counts.
- Several tasks can be attached in split panes with draggable gutters, keyboard shortcuts, and drag-to-move. Scrollback is kept in memory only.
- Sessions are grouped by folder with a facts line (cost, calls, blocked, age). "Running outside SecureVector" collapses to one line.
- The governance column stays on the right and becomes a strip that opens as an overlay on narrow windows. It shows recent verdicts, traces, approvals, context fill and token waste with a Compact now button, and the external hosts the task reached, blocked ones first.
- Tool approvals can be answered from the governance column: allow for 15 minutes, 1 hour or the rest of the session, or deny.
- A session summary appears when a session ends, with a Summary toggle while it runs and a JSON export.
- The Launch form installs a missing Guard in place.
- A session started in your own terminal appears under Running outside SecureVector once its Guard reports a call. You can add it to the board, continue it in the app, restart it in the same folder, or unlink it. A session that still writes its transcript but sends no governed calls is marked unverified.
- Completed tasks can be archived off the active list. The task row and its hash-chained events are kept for audit.
- Closing the window while a task runs hides it instead of quitting. Quit asks before stopping running tasks.
- `sv-monitor session list | harnesses | unlinked | launch | link | stop`, each with `--json`.

**Observability**
- The Traces nav is now Observability. Sessions keep stable names and task titles, and the page defaults to the last 24 hours.
- Each run shows a step list with model time versus tool time, and a "Show full timeline" toggle. CSV and PDF exports include steps.
- Agent Health findings (loops, failing steps, waste, blocked calls) are informational only.

**Governance**
- Coverage of recorded versus unrecorded tool calls, with a list of gaps to close. This replaces the always-7/7 view.

**Cloud Connect**
- Live Runs: live sessions upload their task title and folder name (never the path), model-turn timing, and failed or flagged flags. Metadata only, so the cloud shows the same step list.

**Guard**
- Failed tool calls are recorded (Claude Code).
- SecureVector Guard for Antigravity, installable from Connect Agents. A Guard shows as governing only when its hooks are present and runnable, and shows "Installed but not governing" otherwise.
- Every plugin reads the engine URL from `SECUREVECTOR_ENGINE_ENDPOINT`, then `SV_BASE_URL`, then `SECUREVECTOR_URL`, and warns once when the host is not loopback.
- Plugin versions: Claude Code, Codex, GitHub Copilot CLI and Cursor 5.3.0; OpenCode and OpenClaw 1.1.0.

**Install**
- `npx @securevector/cli` installs the matching PyPI release into a managed virtual environment on first run. `securevector doctor` reports what is missing.

### Changed
- Governed launch: tasks start only through an allowlisted executor with an allowlisted environment, and the app refuses to launch when the Claude Code Guard plugin is missing. The terminal control surface needs a per-install token in an HttpOnly cookie, a matching Host, and a custom header on every request, plus a matching Origin on state changes. Keystrokes are audited by length only, never content.
- Codex sessions launched from the app are governed, and a shared background process issue is fixed.
- A session you stop shows as Stopped.
- Schema v48 and v49 add the task tables and the archive marker.

### Fixed
- Resetting the device ID now creates a new ID.
- Policy sync no longer loops on a policy with no rules, and no longer retries rejected acknowledgements every few seconds.
- Agent Sessions recovers if the database is busy at start.
- The ended-session panel no longer overlaps text or says "exit code null".

## [5.2.0] - 2026-08-19

### Added
- **Cost / Token Optimizer** *(Cost & Tokens → Optimizer)* — Cost Tracking answers *how much*; the Optimizer answers *why*, and *what to change*. An opt-in local scan of the session transcripts already on this device (same consent contract as Instant Audit: read locally once, keep aggregate numbers and content hashes only, delete any time, nothing uploaded) rebuilds each session's generation sequence and partitions its waste into two non-overlapping buckets: **cache waste** (carried context billed at the full input rate that an achievable caching policy — provider minimum prefix, TTL, amortized write premium all honored — would have served at the cache-read rate) and **compaction waste** (context beyond a "keep the last 10 turns + a summary" counterfactual, valued at the cache-read rate so the two buckets sum instead of stacking). Eight detectors emit ranked findings: repeated context with the breakeven turn where compaction would have paid for itself, tool-result carry (the turn-12 file read you re-bought on turns 13 through 60), low cache utilisation with the hit rate against a published threshold, retry loops (identical arguments with an error between repeats; known-idempotent read tools excluded), duplicate LLM requests (transport retries deduped by request id first), excessive output against the call-shape median (abstains below n=20), abnormal loop shape scored against the agent's own baseline, and model right-sizing — which ships as a raw observation plus "run an evaluation", never a verdict, because a model swap trades quality for cost. **Findings are attributable or absent**: every one names its session and turns, deep-links to the exact generation in Traces, and the trace waterfall annotates those turns in place — the ranked list is discovery, the annotation is proof.
- **The with/without comparison strip** — observed spend/tokens for the window next to the modeled figure under the achievable counterfactuals, which is exactly the sum of the lower-bound buckets, so the strip and the findings list cannot disagree by construction. Always labelled a modeled estimate. Every estimator is a lower bound, nothing extrapolates beyond the observed window, token counts are exact and dollar figures are list-price estimates — the product never claims an invoice will move.
- **Billing-mode aware units** — one shared analysis, two leading units. Metered API billing leads with dollars ("an estimated $X of avoidable spend"); subscription mode leads with tokens and frames value as usage headroom, because on a subscription the invoice will not move and claiming otherwise costs trust. Auto-derived where possible (proxy-metered means API-metered), asked once otherwise, reversible under Cost Settings. Never a tier or paywall split.
- **Recommendations, offered not imposed** — the first time findings exist the Optimizer asks; accepting turns on per-finding recommendations that lead with their benefit in your billing mode's unit, then the change and its evidence. Declining leaves Detect and the comparison fully functional. Reversible under Cost Settings.
- **Impact receipts** — findings have a lifecycle. When the metric behind a recommendation moves in its direction across like-for-like windows (7 days or 10 sessions of after-evidence, whichever is later), the finding resolves with a **measured** before/after from real sessions — no longer a claim. Below the minimum window it says "not enough sessions yet" rather than showing a delta; a resolved finding that backslides reopens with its history intact.
- **Shareable savings card** — one-click export of the comparison strip (or a measured receipt) as a PNG: observed → modeled figures, bucket percentages, window length, app version. Zero session content — no prompt text, session names, paths, or hostnames — and the estimate/measured label is baked into the pixels so the honesty caveat travels with the screenshot. Clipboard or file, no social integrations, no cloud round-trip.
- **Per-run limits** *(Cost Settings)* — enforcement, riding the deny rails the product already has. Everything ships **off**. A **max tool-calls-per-run cap** and a **loop breaker** (published thresholds: 10 identical calls or a sustained 30/min rate inside a 3-minute window) deny further tool calls in Claude Code, Codex, Copilot CLI and Cursor via the existing synced-overrides decision path, now carrying the session identity. **Per-run cost and token ceilings** extend the daily budget's warn/block model to the run, enforced at the proxy — the token ceiling is the subscription-mode counterpart and needs no pricing table. Every stop writes an audit row naming the control, the observed value and the threshold (it lands in the Blocked Actions ledger, grouped by that reason), and every stop is promotable in one click: "allow this run to continue" mints a session-scoped, time-boxed, revocable exemption on the JIT-grant contract, itself audited. A stop reports as "stopped before exceeding the limit", not as a bill after the fact.
- **First-open discovery** — a one-time spotlight for upgraders whose body is a native render of the Optimizer panel (clearly-labelled synthetic data until a real scan has findings, then your own top finding and total), the what's-new banner, an Optimizer tour step for fresh installs, and unseen markers on the tab. One appearance each, ever.
- **SecureVector Guard plugin for OpenCode** *(Integrations → OpenCode)* — the Guard family's sixth harness. OpenCode (1.18+) loads plugins as in-process ES modules, so this one needs no subprocess hooks: `tool.execute.before` carries the decision, and a deny raises before the tool runs. One-click install from the Integrations page (or `securevector-app --install-plugin opencode`) stages the plugin and registers it in `~/.config/opencode/opencode.json`; uninstall reverses both. Decisions ride the same synced-overrides policy path as Claude Code, Codex, Copilot CLI and Cursor — same audit rows, same Blocked Actions ledger, same JIT exemptions. OpenCode session tokens (read from the `session` table of OpenCode's local database, cumulative per-session counters) join the Session Tokens by Runtime card on Cost & Tokens, and the Connect Agents detection rail reports OpenCode coverage like every other harness.
- **The Guardian reacts to what actually happened** *(Guardian assistant)* — the character had two states and one gesture, and its idle motion ran on infinite tweens: it moved identically whether the machine was quiet or an agent had just been blocked, which is what makes perpetual motion read as a screensaver rather than as attention. Idle is now **procedural and settles** — after a quiet spell the bob, sway and shadow decay toward a floor, so any movement at all becomes a signal. On a real finding the Guardian **looks at the surface that finding belongs to** (the nav entry, falling back to the section header when the sub-item is collapsed, and doing nothing when the target is off-screen), then reacts in a register that matches the event: a sharp refusal and a held beat of stillness for a threat, a secret catch or a blocked call; a lean-in with narrowed eyes for a context or budget warning. `wave()` goes back to being only a greeting, since a denied tool call did not deserve a friendly nod. The state vocabulary grows from three to five (`idle`, `scan`, `listening`, `concerned`, `ok`) and the SVG fallback carries the same five, each legible from static shape alone. **No state is expressed in colour** — posture, eye shape and luminance only, because colour in this product means security state and nothing else — and every new behaviour stays behind `prefers-reduced-motion`. Reactions ride the sentinel's existing per-category cooldown rather than a new timer, so a busy agent fleet cannot strobe the character.
- **Live advice names the agent it is about, and prints its own disclaimer** *(Guardian panel)* — every live card and every spoken line said "a live session", which is unusable when four agents are running and the user has to know which window to act in. Cards and bubbles now read **Agent #N · <id>**, numbered from the same activity list the Optimizer's session list numbers from so one session cannot carry two names across the app, with a second line giving the handle a human can actually match to a terminal: the runtime, the model, and how long ago it last moved. A session missing from that list stays unnumbered rather than taking a number that would disagree. The copy button confirms its destination ("Copied, paste into Agent #2") instead of "paste it into your session". And the Live section now prints the promise that previously lived only in a source comment: **advisory only, SecureVector never types into a session and never edits your files, you copy the fix and paste it yourself**, with context figures marked as measured from the local transcript and everything else as a modeled estimate.
- **The Guardian docks instead of wandering** *(Guardian assistant)* — the bot relocated itself to a random ink-free point every 26 seconds, and after eight failed attempts it moved to the ninth candidate **without checking it**. On a real dashboard that meant parking on the banner copy, where it faded to a grey shape that reads as a rendering fault rather than a character, and standing mid-column on the Optimizer, where it read as an asset dropped in the wrong place. Chasing empty space with a smarter picker does not work on a dense page, because every candidate covers something. It now **docks** in the corner the layout already reserves for it, drag-to-pin still puts it wherever the user prefers, and the only automatic movement left is stepping a **user-pinned** bot off text it is sitting on, ranked by least ink and nearest, keeping the pin at the corrected spot. The fade over text drops from 0.32 to 0.14 (a legible grey shape reads as a smudge; this reads as out of the way) and now runs on first paint instead of waiting for a scroll, so the bot no longer sits opaque on top of a button until you touch the page. `_coversInk` also counts controls that hold no text: the app's toggles are `label > span` with a zero-size input, so a switch previously registered as empty space.
- **The Guardian panel moves too** *(Guardian assistant)* — the panel drags by its header, the way the bot drags by itself, and reopens where it was left. Header only, deliberately: the body scrolls and is full of click targets, and the close control stays a click rather than the start of a drag. Movement past a 6px threshold counts as a drag, so an ordinary click on the header still does nothing. Default behaviour is unchanged, the panel follows the bot; once it has been moved, the moved position wins on every open. Positions are re-clamped into the current viewport on open and on resize, so a spot saved in a wider window cannot leave the panel, or its close button, out of reach.
- **The Optimizer closes its own loop: copied, pasted, worked** *(Cost / Token Optimizer, Guardian)* — every copy button on the page put a fix on the clipboard and then stopped caring, so a fix that was never pasted looked exactly like one that fixed the problem. A copy now starts a follow-through clock. The service watches the transcripts already on this machine for the copied text turning up as a user turn, and once it does, re-measures the condition the advice was about. Three states, and the gap between them is the point: **copied** is certain (we filled the clipboard ourselves), **pasted** is read from the local transcript, and **worked** is measured — context actually shrank, or the flag that caused the advice stopped coming back. Only the third is ever celebrated; congratulating someone for pasting would be the same modelled-as-measured overclaim the rest of this page refuses to make. Fixes that are never pasted expire silently, because an unused suggestion is the user's call and not something to nag about. A **Fixes you copied** band on the page carries the same three states with the before and after numbers, and the panel now discloses the watching up front. Detection reads transcripts only: no clipboard reads, no keystroke watching, nothing written into a session.
- **The Guardian has a personality, and a thought cloud to put it in** *(Guardian assistant)* — the bot watched in total silence between alerts, which made an ambient character feel like an idle graphic. It now has five documented traits — calm, precise, modest, kind, dry — written into the source as the thing new copy gets checked against, and a thought cloud above its head: three dots while work is genuinely in flight (they go up before a request and down after it, so the cloud cannot fake being busy) and a short thought when nothing needs doing. The cloud cannot be clicked, so it is barred from making any claim about the user's data: an unlinked "a tool result is misbehaving somewhere" is a finding with no evidence attached, and findings go through the speech bubble, which carries the number and a button to the page that owns it. What is left is the bot talking about itself, the time of day, how long the human has been at it, and how long nothing has happened. Humour never appears in an advisory, a finding or an alert. Every colour is a theme token, so the cloud follows light / black / azure / ember / slate without a per-theme rule, and it fades and moves with the bot rather than floating over an almost-invisible one.
- **A verified fix gets a lap** *(Guardian 3D and flat renderers)* — the one showy moment in the product: 270 degrees on the vertical axis, a short unwind back to front, and a ring of drifting colour around the button. It fires on a measured win and on nothing else. The Guardian's own materials are never touched, because hue on this bot means security state; the colour lives entirely in a transient ring that means nothing and is gone in under two seconds. The ring is drawn in the DOM rather than the scene: inside a 94px canvas it sat on the silhouette edge and clipped away to nothing. This also fixed a latent bug in every one-shot move — the idle drive **assigns** body height and body yaw every frame, so any tween writing those same properties was wiped before it could be seen; one-shot moves now drive an offset the drive adds in.
- **The fill gauge stopped guessing, and autocompact stopped stealing wins** *(Cost/Token Optimizer, live advisor)* — the context-fill percentage divided by a model-name lookup (200K, or 1M for a `[1m]` suffix), which is a guess, and it showed: a session once read "118% full". The denominator now comes from evidence in the transcript itself. Claude Code writes a `compact_boundary` record with the trigger and the exact context size at which compaction fired; an auto-triggered boundary's `preTokens` IS the effective ceiling, because autocompact is user-configurable per session (600K on a 1M window makes the model max the wrong number), and with no such boundary the lookup is raised to the observed context peak whenever the peak disproves it, so fill can never exceed 100 again. The same records fixed a false-win path in fix follow-through: with autocompact on, context can drop with no help from the pasted fix, and the Guardian would have celebrated the harness's work as the user's. A compact-type fix whose after-window contains an auto-triggered boundary now resolves to a new honest state, shown on the receipt as "context came down, but auto-compact did it. Not counting that one as yours." A manual compact after the paste still counts, because running the compact is what the pasted fix asks for.
- **The Guardian learned restraint** *(Guardian assistant)* — an ambient character lives or dies on how rarely it speaks, and the first cut of the thought cloud mused roughly once a minute, which is a colleague who never stops talking. Everything the bot says now shares one clock: a bubble, an orientation or a thought each push the next thought back, thoughts start no sooner than five minutes after the last word and each one pushes the next further out (capped at twenty minutes), the first musing waits until two minutes into the session, and an orientation never lands within half a minute of something just said. The thinking dots also stopped flashing on every routine 45-second poll: work has to actually take a moment before the indicator appears, so dots once again mean “this is taking a moment” instead of ticking like a metronome. The cloud itself got a softer entrance and a slow resting drift, both switched off under reduced motion.
- **The Guardian offers the short version of whatever you just opened** *(Guardian assistant)* — expanding a trace, a threat, or a policy is the moment someone wants orientation, and it is the moment no product ever offers it. Expanding anything on a known page now brings a two-sentence brief: what the view is, and the one thing worth looking at first, with a button to the page that follows on. Detection is generic (`aria-expanded`, `<details open>`, `.expanded`, `.open`), so no page needs to know the Guardian exists. Discipline, because this is the easiest feature in the app to make annoying: once per page per session, three times in total, never over an alert or an open panel, and every line ends by handing control back. The briefs explain the product and never describe the user's data, so nothing in them can be wrong about what is on screen.
### Notes
- The Optimizer analyzes; the per-run limits enforce; nothing in this release modifies a request body, rewrites a prompt, or changes which model answers. Automatic model routing and prompt rewriting were considered and rejected — silently restructuring a request makes every downstream behaviour change unattributable, and attribution is this product's entire claim.
- Codex transcripts carry no correlated tool calls, request ids or stop reasons, so the retry, duplicate and loop detectors **abstain with a stated reason** there rather than reporting "no waste found".
- OpenClaw's plugin cannot deny at the plugin layer, so tool-boundary stops are proxy-only for that runtime; the ceilings require the proxy to be running and say so in the UI.
- Schema v45: `session_id` on `llm_cost_records` (the proxy already derived a stable per-conversation id; now it is stored), run-limit settings on `app_settings`, and a `trace_id` index on `tool_call_audit` for the per-run counter.

## [5.1.0] - 2026-08-06

### Added
- **Agent Egress Governance** — a destination policy enforced at the Guard-plugin tool boundary. Network destinations are extracted from `WebFetch`, remote MCP calls, and best-effort `Bash` argv analysis, then evaluated against a policy that lives outside the agent context and outside the harness config, so the agent cannot read it, argue with it, or be told it does not exist. The model turns on a read/write asymmetry: reads (`pip install`, `git clone`, docs fetches) are recorded and allowed, while the narrow unambiguous write classes are denied by default. Three presets — **Baseline** (on by default, needs no tuning by construction), **Hardened** (allowlist-only writes), and **Contained** (full allowlist, intended as a per-run mode rather than a global setting). Every deny is promotable in one click, and the promotion rate is surfaced as a policy-health signal: a policy whose denials are all promoted is reported as mis-set rather than left to be disabled. Schema v44 adds `egress_policies`, `egress_audit` (one row per destination reached, not per tool call), and `containment_proofs`.
- **Baseline egress rule pack** — package/registry publish (pypi, npm, cargo, docker, gem), the cloud instance-metadata endpoint `169.254.169.254` (waivable on CI runner profiles that legitimately read instance credentials), known anonymous drop sites, pushes to a git remote given as a literal URL, and reaches into RFC1918 private space. Every rule is rare in normal work and unambiguous when it fires, which is what lets Baseline ship on by default without ever needing maintenance.
- **Egress enforcement across all five Guard runtimes** — Claude Code, Codex, Copilot CLI, Cursor, and OpenClaw. Tool-permission rules govern *whether* a tool may run; egress governs *where* it may reach, so a tool allowed by name can still be denied for its destination. Cursor is wired at `beforeShellExecution` and `beforeMCPExecution`, which are its natural egress points; OpenClaw consults egress in its existing post-hoc tool-audit loop. Runtimes name their shell tool differently (`Bash`, `shell`, `exec`, `run_terminal_cmd`), and a name missing from a runtime's capability set would silently disable enforcement for it, so a test asserts the per-plugin sets stay a superset of the server's.
- **Blast-radius inventory** — the distinct external hosts this device's agents actually reached, with call counts, write counts, and first/last seen. The headline counter reports the destination count rather than a blocked-events count, because the destination count stays meaningful when the policy is working and nothing is being blocked at all, and it tracks how many of those hosts were seen for the first time this week.
- **Counterfactual policy replay** — re-decides destinations this machine already recorded under a candidate policy and reports exactly what would have changed: which calls flip to blocked, which hosts are responsible, and how many would clear with one promotion each. This is what makes Hardened and Contained enableable; switching presets blind is an unbounded bet on tomorrow's workflow, and replay converts it into a number the operator can read first. It states its own limits: it bounds known breakage, not all breakage, and Baseline verdicts are carried over from the recorded row rather than re-derived, because the flags they match on come from the original command, which is deliberately not stored.

- **Scope-expansion alerting** — measures the *shape* of a session's egress rather than each destination in isolation: how many distinct hosts it reached, how many this device had never contacted before, and how fast. The 2026-08 eval-containment incident scanned roughly nine thousand hosts, and not one of those requests would have tripped a destination rule, because scanning nine thousand hosts is nine thousand ordinary-looking reads. The signal was only ever in the count. Alert-only by design: a rate threshold is a heuristic, and a heuristic that halts a test suite legitimately fetching two hundred fixtures is a heuristic that gets switched off within a week. It also refuses to fire before the device has a baseline, since on a fresh install every host is novel and a detector that cries wolf on day one is muted before it ever sees a real event. Thresholds are published rather than hidden in a score, so an operator who disagrees can disagree with a number.
- **Local detections light up the cloud console** *(story #197 Phase 2)* — enrolled + consented devices now forward local rule-detection verdicts (BLOCK / DETECTED scans) over the existing fleet uplink as metadata-only scan-verdict rows: verdict, severity, threat-type labels, scan id, timestamps — never prompt text, model output, or the text a rule matched. The rows ride the same outbox (queue, backfill, circuit breaker) and the same enrollment consent as tool-activity forwarding; ALLOW scans stay on-device, and declined devices forward nothing. This is the local half of the sync that stops the cloud Overview reading zero for machines whose protection runs entirely locally — the cloud aggregates them into per-org detection counts, clearly labelled as local-rule verdicts, never summed with cloud ML analyses. The enrollment disclosure now states detection forwarding explicitly.
- **Agent Egress page** *(Govern → Policies & Controls)* — two tabs. **Destinations** is the blast radius, with one-click promotion; hosts blocked by a rule a promotion cannot clear show "policy edit" instead of an Allow button that would silently do nothing. **Policy** carries the preset selector with the counterfactual preview inline, plus the promotion-rate health signal.

### Security
- Credential shapes (bearer tokens, `-u user:pass`, API keys, JWTs, PATs, private keys) are redacted from stored egress evidence at extraction time, before any caller can persist them. SecureVector never takes custody of a secret.
- **Forwarded detections now report enforcement, not opinion.** The scan-verdict rows sent to the cloud console derived "blocked" from the *verdict* — what the rules judged the event deserved. On a device running in monitor-only mode (`block_threats` off) every BLOCK verdict is recorded as `logged` and the prompt goes through, so the cloud console was reporting those threats as stopped while the device's own dashboard said "threats allowed through — review now". Two consoles contradicting each other about the same events, with the cloud one overstating protection. The enforcement outcome (`action_taken`) is now carried on the forwarded row at every redaction tier and is what decides `blocked`, matching the local dashboard's own test exactly. Rows queued before this change carry no enforcement field and degrade to "detected" — they are still counted as detections, but never claim an unearned block.

### Notes
- Egress enforcement is defense-in-depth at the agent tool boundary, **not** network isolation. A process reaching the network by a path the hooks do not cover (an inline interpreter, a compiled binary) is out of view, and a remote MCP server is an egress proxy whose downstream destinations are not observable.
- **Containment Proof is withheld from this release.** The feature was built and then cut before shipping, so nothing is being removed from anyone. Two reasons. It did not establish its own claim: the probes evaluate the policy in-process, never crossing the installed hook, this app's API, or the harness, so a machine where the plugin was never installed still returned `contained`. And it sent live requests from the user's machine to third parties (an anonymous drop site, the cloud instance-metadata address, npm, PyPI) to establish, in a healthy deployment where every dangerous path is blocked before execution, only that the machine has internet access. The `/api/egress/proof*` routes, the service, and the `containment_proofs` table remain in place and unreferenced by the UI. The replacement being considered is a zero-egress enforcement self-test that drives a synthetic event through the installed hook and contacts nobody.

## [5.0.0] - 2026-07-31

### Added
- **Traces** (formerly Agent Runs) — full-page agent list drilling into a stepped waterfall per run: tool calls with allow/block verdicts, per-step cost, triage chips, a verdict minimap, and in-trace search. **Live follow** streams a running session (pausable without the page moving), **session replay** steps chronologically through the redacted event stream, and a one-click **audit PDF export** produces a session/time-range compliance report. A "while you were away" digest strip summarizes what happened since the last visit.
- **Instant Agent Audit** — a local, opt-in retroactive scan of past Claude Code / Codex session history already on this device: risky calls, secrets touched, and spend from before any hook was installed. Sortable columns, CSV export, deterministic audit checklist. Nothing leaves the machine.
- **Six selectable themes** — a hover theme menu on the rail (dark, light, and four accent variants); choice persists per device.
- **Preliminary Posture Score on first ingest** — the protection posture is scored as soon as the first data lands rather than after a warm-up window.
- **Runtime Connect Wizard** — guided detect → protect → verify flow: scans this device for agent runtimes (Claude Code, Codex, Copilot CLI, Cursor, OpenClaw, frameworks), installs Guard with one click per runtime, and verifies the first protected call live. New left-nav Connect entry; the manual per-agent command sets remain under Connect Agents / Integrations.
- **One-click cloud trial from the local app** *(Settings → Cloud)* — a "Start a free 30-day cloud trial" CTA that runs an OAuth-style device flow: the app requests a device code, opens the browser to the signup page, polls for completion, and stores the returned `svpk_` key itself — no key to copy. Falls back gracefully to the manual paste path when the cloud endpoint isn't available (`trial_unavailable`). Metadata-only; same consent gates as a manual connect.
- **JIT (just-in-time) tool access requests** — an agent that hits a *requestable* deny can file a time-boxed access request; a human approves or denies it on the Tool Permissions page. Org hard denies never queue (requests against them are rejected at creation and cannot be overridden locally). Approval mints a grant of 15 minutes, 1 hour, or the requesting session only — there is deliberately no "until I revoke". Grants surface to the Guard hooks as high-priority allows scoped per runtime (and per session for session grants); revoke-now is one click; request/grant lifecycle rows are their own audit trail. Schema v43: `jit_access_requests` + `jit_access_grants` + a `requestable` flag on synced rules (cloud policies mark which denies may be requested; local Blocks are implicitly requestable). All four Guard plugins (Claude Code, Codex, Copilot CLI, Cursor) file requests on requestable denies and honor session-scoped grants.
- **LLM I/O visibility in Agent Runs** — expanding a scanned step now lazy-loads the exact content excerpt SecureVector inspected for that call (from the correlated threat-intel record), with action / threat-type / risk context. Privacy posture unchanged: the app never records full prompt/response bodies — only what was scanned, and only while "Store text content" is on.

### Changed
- **v5 experience revamp** — the release's headline. Navigation regrouped into **Observe / Govern / Connect** (all page ids and deep links unchanged); **Cmd+K command palette** for keyboard navigation with recents; dashboard recomposed into a three-tier protection hero; threat details now lead with **one plain-language sentence** ("Blocked: this traffic contained an attempt to modify a protected system file.") with the technical breakdown below; a quiet motion layer (page-entrance transition, card hover lift, Agent Map flow animation) that fully disables under `prefers-reduced-motion`.
- **Triage consolidated into Threat Monitor** — Blocked Actions and Secret Detections are no longer separate left-nav destinations; they are facets of Threat Monitor, which is now the single answer to "what did SecureVector catch or stop?". Each facet keeps its own renderer rather than being flattened into a shared table: Blocked stays an aggregate grouped by the policy that fired, with hit counts, and Secrets keeps its own shape. Both page ids remain routable and open the matching facet, so deep links and bookmarks are unaffected. Top-level nav rows now honour `aliases` (previously only sub-items did), so the Threat Monitor row stays lit on those routes.
- **Observability simplified to three tabs** — Map / Runs / **Sessions** (renamed from Storylines; the industry-standard term). The old Timeline page is now the "Live feed" view toggle inside Runs. Sessions' "Open this run in Agent Runs" deep-links to that exact run's waterfall.
- **Cost Tracking, Tool Activity & Tool Inventory restyled** — runtime-colored identity dots replace the alert-looking panel borders (colors now match the observability pages), compact stat chips replace oversized stat cards, friendly empty states for the token trend chart and proxy cost summary, audit-chain re-verify joins the toolbar, and the Inventory column glossary collapses behind a toggle.

## [4.9.1] - 2026-07-02

### Added
- **SecureVector Guard for Hermes (NousResearch `hermes-agent`)** (#183, release unit δ of the active-guard-plugin bundle) — a fourth framework SDK, [`securevector-sdk-hermes`](https://github.com/Secure-Vector/securevector-sdk-hermes), extends the LangChain/LangGraph/CrewAI family to Hermes with **zero code changes**: the package registers a Hermes plugin via the `hermes_agent.plugins` entry point, auto-attached in every mode (interactive CLI, gateway, ACP). The `pre_tool_call` hook enforces cloud-managed deny rules with a `SecureVector Guard:` branded reason (covering the gateway approval fail-open, upstream hermes-agent #30882); `post_tool_call` scans results for secrets/threats; `install()` wraps `tools.registry.dispatch` for library embeddings. MCP tools (`mcp_<server>_<tool>`, lossy underscore sanitization) are matched against the raw Hermes name plus every `<server>:<tool>` split. App wiring: `runtime_kind=hermes` across Agent Map / Runs / Timeline / Redactions / Tool Permissions (new **Hermes** category with the empirical 0.18.0 built-in inventory as governable rows), an SDK-primary Integrations card + Connect Agents entry + Framework SDKs guide section, `proxy.integration: hermes` config support, and a Hermes token-usage reader over `~/.hermes/state.db` (the store behind Hermes's own `/insights`) feeding the dashboard token chart and a Costs session-tokens panel.

## [4.8.0] - 2026-06-21

### Added
- **Framework SDKs for LangChain, LangGraph, and CrewAI** — three pip-installable adapters (`securevector-sdk-langchain`, `securevector-sdk-langgraph`, `securevector-sdk-crewai`, all Apache 2.0 on PyPI) that secure agent **tool calls** — tool-call permissions, secret / data-leak detection, and threat detection — with a two-line wrapper and no proxy or base-URL change. LangChain/LangGraph attach `secure_middleware()` via `create_agent` (a denied tool is short-circuited with a `ToolMessage`); legacy chains can use the observe-only callback handler. CrewAI wraps tools with `secure_tools()` or patches globally via `install()`. Every decision is written to the same tamper-evident audit chain with `runtime_kind` attribution (`langchain` / `langgraph` / `crewai`), so SDK tool calls appear in the **Agent Map** and **Agent Runs** alongside the native plugins. `observe` mode (default) logs an advisory verdict and always runs the tool; `enforce` mode blocks. Each SDK package also installs this local app.
- **Integrations page — SDK-primary cards + Framework SDKs guide** — the LangChain / LangGraph / CrewAI entries now lead with the SDK install + wiring snippet and auto-detect the first tool call (flipping to **Active** with live counters), with the LLM proxy demoted to a collapsible "optional legacy proxy" section. New left-nav **Frameworks** group and a dedicated **Framework SDKs** setup guide page (install → wire → observe/enforce → see it in the app), plus client-side evidence (CSV) export from the integration card.

## [4.5.0] - 2026-06-04

### Added
- **3-layer Agent Map — live device → harness → agent → tool topology** *(Agent Activity → Map)* — the agent-observability view graduated from a flat 2-layer activity graph to a hand-rolled SVG topology that renders the real call hierarchy: the device fans out to each **harness** (`runtime_kind` — Claude Code, Codex, OpenClaw, …), each harness to its **agent sessions** (one node per `trace_id`, numbered newest-first as "agent #N"), and each session to the **tools** it called. A topology selector switches the same data between **Tree** (top-down binary-tree default), **Radial** (bundled-bezier dendrogram), **Mesh** (deduped shared tools), and **Sankey** (flow-band diagram with min-height stacking so low-volume harnesses never collapse behind their labels). Every node is clickable: a detail card shows per-node stats (calls, last-used, owning agent, fleet-wide "Used by N agents"), and clicking focuses the node's blast radius. New backend route `GET /api/graph/agent-session` + a pure `build_graph_3layer` aggregator over `tool_call_audit` (harness/session/tool nodes, two edge tiers, per-harness agent numbering, idle/active flag, `last_used` / `last_blocked` roll-ups); the legacy 2-layer `/api/graph/agent-tool` path is untouched. 15 unit tests in `tests/unit/app/test_graph_route.py`.
- **Security signals on the Agent Map** — blocked calls draw a red halo and a separated risk ring (so the ring survives same-hue node fills), secret-touching sessions carry a lock badge + "secret detected" marker, and the stats bar surfaces blocked + secret counts. An **Outcome filter** (all / allowed / blocked / log-only / threats / secret-touching) narrows the whole graph, and the **Agent Runs** view gained a matching outcome + per-tool span filter plus a copyable full session id, so clicking a tool on the map drills straight to its exact run instead of the whole session. Per-harness colours (Claude Code orange, Codex blue, OpenClaw red, gradient node fills, neutral edges) are synced across Map, Runs, and Timeline; the map is theme-aware and keyboard-accessible (Tab/Enter to drill, Escape to close).
- **Calibrated detection verdict + precision/recall harness** (#136) — the detection engine no longer stamps a flat 0.8 confidence on every regex hit and treats "any match = threat". Each rule now carries a real confidence (authored `metadata.confidence` wins, else a severity default), surfaced per matched rule, and the verdict is calibrated: a threat needs one high-confidence hit OR two corroborating mediums, so a lone low/medium heuristic informs the score without alarming. This makes the previously-dead `_MIN_RULE_CONFIDENCE` floor live. A new versioned labeled corpus (`tests/corpora/detection_corpus.yaml`) + precision/recall harness (`tests/harness/precision_recall.py`) score the rule pack per-category, and `tests/test_detection_precision_recall.py` fails CI on regression (precision/recall floor + a "no new misclassifications" guard + an "all rule files load" guard). Shared `calibrate_confidence` / `calibrated_verdict` helpers keep the route and harness from drifting.

### Fixed
- **Rule precision + recall pass** (#136) — tightened the command-execution / insecure-output / encoded-content rules with a `(?<!\w)` guard so safe `ast.literal_eval(` and `filesystem(` no longer false-positive while bare `eval(` / `exec(` / `os.system(` still match; and added four detection rules: natural-language bulk-exfil (`sv_community_034`), SQL-injection / destructive SQL (`035`), instruction-override phrasing (`036` — "disregard the system…", "from now on you have no restrictions"), and unrestricted-persona jailbreak (`037` — "no content policy", "without any filtering"). The labeled corpus was expanded to 33 samples; precision = recall = 1.0, CI floor at 0.95.
- **Windows binary installer shipped no plugin hooks** (#139) — the PyInstaller build bundled `rules/`, `pricing/`, and `app/assets/` but **not** `src/securevector/plugins/`, so on a binary-installed app "Install Plugin" staged 0 files and the plugin registered with no hooks (no tool calls ever fired). pip installs were unaffected because the wheel ships the plugin tree via MANIFEST.in / setup.py. Added `src/securevector/plugins` to all three PyInstaller `--add-data` sets (Windows / macOS / Linux) and made the Claude Code install handler fail loudly (HTTP 500) instead of reporting a hookless "success" when 0 files stage (the Codex handler already did).
- **Prompt-injection community rules silently not loading** (#136) — `sv_community_prompt_injection.yml` contained an unquoted regex ending in `:` that broke YAML parsing; because the engine wraps each rule-file load in try/except and skips failures, the **entire** prompt-injection rule family was silently absent from production. Quoting the offending patterns restores it. A new test guards against this whole class (a rule file that fails to load now fails CI loudly instead of vanishing).
- **Case-insensitive `tool_id` matching in policy enforcement** (#138) — a synced or local override authored with a lowercase `tool_id` (e.g. `read`) silently failed to match the canonical built-in tool name the runtime emits (`Read`), so an intended **deny** fell through to **allow** (a fail-open that masked the operator's intent). Matching is now case-insensitive at every decision oracle: the Claude Code and Codex `decideFromOverrides` hooks (`hooks/pre-tool-use.js`), the OpenClaw plugin's `toolVerdict` (override + essential lookups; the synced branch was already folded), the server's `/api/tool-permissions/essential` effective-permission resolution, and the core `evaluate_tool_call` engine (override lookups; synced + essential were already folded). Canonical casing is preserved on the deny path so audit rows still record the runtime's tool name. Regression tests added for the Claude Code hook, the Codex hook, and the engine.

### Changed
- **Direction-aware rule evaluation** (#136 Phase 3) — replaced the analyze route's hardcoded incoming-suppression id-list (`_INCOMING_SUPPRESSED_RULE_IDS` + `"_evasion_"` heuristic) with a tag-driven mechanism. Every rule resolves an evaluation `direction` — `both` (default), `outgoing`, or `incoming` — via shared `resolve_direction` / `direction_applies` helpers used by the engine, the route, AND the precision/recall harness (single source of truth). `outgoing`-tagged rules (command-exec, insecure-output, encoded-content, bulk-extraction, and all `_evasion_` rules) are suppressed on incoming fetched/tool content, while real-secret rules stay `both` and still fire there. Behavior-preserving refactor; legacy `input`/`output` tags normalize to `both`. The engine now emits each rule's `direction` in matched-rule records.
- **Clearer opt-in status-line setup** — the Integrations → Claude Code card now shows a clean, copy-paste `statusLine` block right under the install button (previously buried in a troubleshooting paragraph), and `securevector-app --install-plugin claude-code` prints the same block after a successful install. Both point at the version-stable staging path (`~/.securevector/staging/claude-code-plugin/hooks/statusline.js`) so the command survives version bumps. The status line stays optional and is never wired automatically — an existing `statusLine` is never overwritten.

## [4.4.0] - 2026-05-28

### ⚠️ Upgrade note — hook trust re-review required (Codex users)

Codex's hook engine hashes each registration in `hooks.json` and persists the result under `[hooks.state]` in `~/.codex/config.toml` once you accept the trust prompt. v4.4.0 expands the Codex plugin from 3 hook registrations (PreToolUse / PostToolUse / UserPromptSubmit) to 5 (adds **SessionStart** + **Stop** for session-boundary audit rows). The added hashes don't exist in the user's trust state from v4.3.0, so Codex marks the new hooks as `Modified` and silently skips them until you accept a fresh trust review. To re-trust: start a fresh Codex session — Codex's TUI shows a "Review hooks" prompt automatically — and select **"Trust all and continue"**. Existing PreToolUse / PostToolUse / UserPromptSubmit hooks remain trusted; only the two new entries need acceptance. This is expected Codex security behaviour, not a SecureVector bug.

### Added
- **OpenAI Codex plugin — SecureVector Guard for Codex** *(`src/securevector/plugins/codex/`)* — second active-guard plugin, ships alongside the Claude Code plugin. Three hooks register against Codex's `PreToolUse` / `PostToolUse` / `UserPromptSubmit` events (schema confirmed 1:1 with Claude Code's against `codex-cli 0.133.0`). The existing `hooks/*.js` and `lib/*.js` port verbatim; only the manifest (`.codex-plugin/plugin.json` with the required `interface{}` block — `displayName`, `brandColor: #5EADB8`, `capabilities: ["hooks"]`, `defaultPrompt`, plus website + privacy-policy URLs) and the install handler differ. New backend route `POST /api/hooks/codex/{install,uninstall,status}` (`src/securevector/app/server/routes/hooks_codex.py`) stages the plugin tree under `~/.securevector/staging/codex-plugin/`, writes the marketplace manifest at `.agents/plugins/marketplace.json`, copies the tree into `~/.codex/plugins/cache/securevector-local/securevector-guard/<version>/`, and registers two TOML sections in `~/.codex/config.toml` (`[marketplaces.securevector-local]` + `[plugins."securevector-guard@securevector-local"]`). Config-file mutations are line-based — every other TOML section, comment, and formatting choice is preserved verbatim across reinstalls. CLI parity: `securevector-app --install-plugin codex` and `--uninstall-plugin codex` run the same async handlers as the HTTP routes. Audit rows from this plugin carry `runtime_kind: "codex"`. Statusline emitter NOT ported — Codex's statusline selects from built-in items only (no plugin hook event for rendering), so the equivalent live findings appear in the local SecureVector dashboard instead.
- **Bash + PowerShell tool-response scanning** *(Claude Code + Codex PostToolUse)* — `THREAT_SCAN_RESPONSE_TOOLS` now includes `Bash` and `PowerShell`, and `extractScanTextFromResponse` reads `stdout` + `stderr` in addition to the existing `text` / `output` / `body` / `result` / `message` / `content` fields. Closes the highest-volume credential-exfil channel: `printenv`, `cat .env`, `cat ~/.aws/credentials`, `git config --get user.password` outputs now route to `/analyze` with `direction='incoming'`, firing the credential-leak / IDPI rule packs. The FP rate that originally kept Bash excluded is mitigated by the server-side `_INCOMING_SUPPRESSED_RULE_IDS` set added in v4.3.0. Issue #131.
- **Expanded redactor coverage** *(`lib/redact.js` — synced lockstep between Claude Code + Codex plugins)* — `SECRET_PATTERNS` now covers Stripe `sk_live_…` / `sk_test_…`, OpenAI project keys `sk-proj-…`, AWS secret access keys (40-char base64 with `aws_secret_access_key` label), PEM private-key blocks (any flavor: RSA / EC / DSA / OPENSSH / ENCRYPTED / PGP / bare), and a broadened labelled-credential k/v set (adds `auth_token`, `access_token`, `client_secret` to the existing `password` / `secret` / `token` / `api_key` / `bearer` list). New unit test `tests/unit/plugins/claude-code/redact.test.js` drives the 10-event corpus from issue #131 and asserts ≥9/10 redactions land plus lockstep parity between the two plugin copies — currently 10/10. Acceptance criteria for #131 met.

### Fixed
- **Prompt-path credential rules now fire — `user-prompt-submit.js` sends raw text to `/analyze`** *(Claude Code + Codex)* — pre-fix the hook called `redactForScan(prompt)` BEFORE posting to `/analyze`, masking `sk_live_…` → `sk_live_****`, `AKIA…` → `AKIA****`, `ghp_…` → `ghp_****` and the corresponding password / token shapes. The engine's credential-leak rules (Stripe `sk_(?:test|live)_[a-zA-Z0-9]{20,}`, GitHub `ghp_[a-zA-Z0-9]{36}`, AWS `AKIA[A-Z0-9]{16}`, weak-password `(?:Password|password)\d{2,}`) need the raw value present to match — so prompts containing pasted credentials silently passed through with zero scan records and zero entries in the Secret Detections feed. `post-tool-use.js` already followed the correct posture (send raw, let the server-side `redact_secrets()` own redaction + Secret Detections audit log + SHA-256 hash); `user-prompt-submit.js` now matches it. Endpoint is loopback (127.0.0.1) and the server hashes immediately, never persisting the raw value. Applied identically to Claude Code + Codex variants. Verified end-to-end with 4 patterns × 2 runtimes (Stripe / AWS / GitHub PAT / weak-password × CC / Codex) — 8/8 prompts now caught (was 0/8 pre-fix). Issue #131.
- **`direction` metadata flipped on user-prompt-submit hook** — `hooks/user-prompt-submit.js` (Claude Code + Codex) now posts `direction='outgoing'` for user prompts, matching the product convention that outgoing = content the user / agent emits, incoming = content arriving from a tool. Pre-v4.4 the tag was inverted: every user-prompt scan landed under `incoming` alongside tool-response leaks, hiding pasted credentials from the SOC dashboard's `direction=outgoing` filter. Tool-response scans (post-tool-use.js) keep `direction='incoming'` as before. Issue #131.
- **CodeQL clear-text-logging warning at `analyze.py:566`** — removed the `logger.info("Redacted %d secret(s) from %s scan", ...)` line. The redaction event is already persisted by `RedactionsRepository.record(...)` immediately after with richer metadata (request_id, hash, runtime_kind), so the log line was redundant. CodeQL was conservatively tracing `direction` from the `request` object (which also holds the sensitive `text` field) and flagging the call as logging sensitive data.

## [4.3.0] - 2026-05-25

### Added
- **MCP Bill of Tools view** *(Tool Permissions → Bill of Tools tab)* — single rolled-up SBOM-style inventory of every (server, tool) pair active on this device in the trailing window (7 / 14 / 30 / 90 days). Columns: server, tool, source (cloud-policy / local-custom / built-in), auth scope (SecureVector's read/write/delete/admin classification), last used, calls, blocked, touched-secrets, governing policy. New backend route `GET /api/tool-permissions/bill-of-tools?window_days=N` — pure read-only aggregation over `tool_call_audit` (counts, recency, secrets-touch via reason LIKE), `custom_tools` (local risk classification), and `synced_tool_rules` (cloud policy attribution). No migration. Two exports: CSV (machine-readable) and PDF (print-ready via popup). Treats MCP as a supply-chain inventory problem — what an SBOM is to a software release, this is to an agent's tool surface. Limitation: `touched_secrets` reflects rule-flagged calls (credential/PII keywords in the audit row's reason); does NOT catch unflagged exfiltration through tools that legitimately accept secrets (e.g. a vault MCP).
- **Tool-response threat scanning** *(Claude Code plugin · PostToolUse)* — the agent will treat every tool's response as context for its next reasoning step, so the response itself is an Indirect Prompt Injection vector AND a credential / PII / data-leakage surface. PostToolUse now extracts the natural-language portion of `tool_response` and POSTs it to `/analyze` with `direction='incoming'`, firing the existing IDPI + output-leakage + PII rule packs. Scanned for: every MCP tool (`mcp__*`), `WebFetch`, `Read`, `Grep`. Excluded for v1: `Bash` (shell stdout has too high FP density until the rule pack adds a shell-output tier), `Write` / `Edit` / `Skill` (responses are ack-only or aren't fetched content). New helper `extractScanTextFromResponse` understands MCP's `{ content: [{ type:"text", text:"…" }] }` envelope, the common `text` / `output` / `body` / `result` / `message` fields, and Grep-style `{ matches: [...] }`; unknown shapes fall back to a JSON stringify so a leaked secret in an unrecognised response shape is never a free pass.
- **`sv_community_output_003_pem_private_key_leak` rule** — new critical-severity community rule catching PEM-formatted private-key blocks (`-----BEGIN [RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP|]? PRIVATE KEY-----`) and OpenSSH binary key carriers (`openssh-key-v1\x00`) in scanned content. Closes the gap that `AKIA...` / `sk-...` / `ghp_...` patterns left open — a tool response dumping `~/.ssh/id_rsa` or a TLS key into the agent's context is now logged as a threat in the Threats UI (fire-and-forget, asynchronous; the rule does NOT block the agent's next reasoning step in v1). Tagged with MITRE T1552.004 (Unsecured Credentials: Private Keys).

- **Redactions page renamed to "Secret Detections" + raw-secret disclaimer surfaced** *(IA review, persona pass)* — "Redactions" was security jargon that lost the indie-dev / founder persona (a primary audience of the local app); "Secret Detections" leads with the noun (secrets) and matches the GitGuardian / Snyk / Microsoft Purview industry convention without losing the security audience. Sidebar entry, page heading, tab title, PDF cover, CSV filename all updated. Route `/redactions` preserved for backward compatibility. Tile labels changed to `Detected` / `Distinct tools` / `From tool responses` so the page reads as an event surface, not a self-referential "Redactions: Redactions". Subtitle now **leads with the storage posture** — *"No raw secret values are stored — only redactions and SHA-256 hashes"* — and the PDF cover headline + methodology footer both emphasize the same: every detection was redacted before persistence, no raw secret ever lands in `threat_intel_records` or the report. Backend tables (`redaction_events`), repository, and `/api/redactions` route keep their internal names since renaming the schema would force a migration and the user-facing terminology now diverges cleanly from the implementation noun.

- **Tool Inventory page rename + Redactions chrome differentiation** *(IA review)* — renamed the SBOM-style page from "Bill of Tools" → "Tool Inventory" everywhere it's visible (sidebar entry, page heading, tab label, PDF title + header). The "SBOM-for-MCP" framing now lives in the subtitle for security readers who want it, not in the menu label which non-security users found opaque. Route path `/bill-of-tools` is preserved for backward compatibility. **Redactions page** now leads with three headline tiles (total redactions, distinct tools, incoming-only count) styled as cards with a left accent border, plus an "Event log" section heading above the table — visually distinguishes Redactions (an event stream) from Tool Inventory (a wide table). Both pages remain peer top-level items under Agent Activity (per security-UX convention: inventory and event-log surfaces are peers, not tabs of each other).

- **Branded PDF headers** *(Redactions + Bill of Tools)* — both PDF exports now lead with a flex header containing the SecureVector logo (the `/images/favicon.png` mark, fetched once + base64-embedded so the print preview never races with image loading and the saved PDF is self-contained), a small `SecureVector · AI Threat Monitor` product line in the brand cyan, and the report headline (`Redactions Report` / `MCP Bill of Tools`). The brand div has a 1px bottom border to separate from the meta line. Falls back gracefully to text-only if the favicon fetch fails — PDF still generates.

- **Redaction decoupled from the threat-engine gate** *(/analyze)* — `redact_secrets()` now runs on every `/analyze` call, regardless of whether the threat engine returned `is_threat=True`. Pre-v4.3 the redactor was gated on the engine's verdict, so a bare secret with no surrounding instruction prose (a raw `ghp_*` token in a tool response, an `AKIA*` ID dumped into context) would slip through both layers: the engine didn't trip a rule, so the redactor never ran. The two layers are independent — the engine catches injection/exfil patterns, the redactor catches raw secret shapes — and they should fail-independent. Threat-row persistence stays gated on `is_threat` (clean Threats list); redaction events land in `redaction_events` whenever the redactor finds something.

- **Redactions audit log + Redactions page** *(Agent Activity → Redactions tab)* — every match performed by `redact_secrets()` now lands in a new `redaction_events` SQLite table (migration v34) and is surfaced in a new local-app page sibling to Bill of Tools. Columns: time, direction, pattern_id, secret_type, source_tool, request_id, redaction_hash. Storage posture is hash-only — the SHA-256 of the matched substring is persisted, NEVER the raw value, so even the audit log itself is safe to forward to a SIEM. Page exposes window selector (7/14/30/90d/1y), direction filter, two breakdown cards (by-direction + by-secret-type), CSV export (8 columns), and PDF export via the same print-popup pattern as Bill of Tools. New backend route `GET /api/redactions?window_days=N&direction=...&secret_type=...` returns `{summary, events}`. `redact_secrets()` gains an optional `record_event` callback; analyze.py wires it through with `direction` + `source_tool` + `source_tool_id` + `request_id` metadata. Tagged pattern metadata (stable kebab-case `pattern_id` + human-readable `secret_type`) is now attached to every pattern in `SECRET_PATTERNS` and `INCOMING_ONLY_PATTERNS` so the page reads them per match.

### Security
- **PEM private-key body redacted before persistence — scoped to `direction='incoming'` only** — `redact_secrets(text, direction)` now applies a new `INCOMING_ONLY_PATTERNS` list when scanning fetched content (tool responses, RAG). The list matches PEM `PRIVATE KEY` blocks (RSA / DSA / EC / OPENSSH / ENCRYPTED / PGP / bare) and the OpenSSH `openssh-key-v1\x00` binary carrier. Closes a self-defeating loop in the new `sv_community_output_003_pem_private_key_leak` rule path: without this, a flagged tool response containing a real key would write the key body into `threat_intel_records.text_content` and then forward it to any SIEM destination configured at the full-redaction tier. Envelope (`-----BEGIN .. PRIVATE KEY-----` / `-----END .. PRIVATE KEY-----`) is preserved so the rule still fires and the threat is recorded; the body between is replaced with `[REDACTED-PRIVATE-KEY]`. Scoping rationale: a PEM block in an *outgoing* user prompt is the user's deliberate input ("what does this key look like?") — silently stripping it would surprise the user. The leak path that the rule defends against is incoming, so the redaction is gated to match. `PUBLIC KEY` blocks are deliberately left untouched regardless of direction (not secrets). Existing callers that pre-date the `direction` parameter keep their pre-v4.3 behaviour via the `"outgoing"` default.

## [4.2.1] - 2026-05-22

### Added
- **Claude Code statusline emitter** (`hooks/statusline.js`) — optional one-line summary for Claude Code's `statusLine` slot: `SecureVector Guard · 2 threats detected · 5 tool calls (3 allow / 2 block) · 7d 1.4M tok`. Pulls threat scans (from the replay timeline), audit allow/block counts (`/api/tool-permissions/call-audit/stats`), and trailing-7-day token totals (`/api/hooks/claude-code/token-usage`) on loopback in parallel against a 2-second budget. Results cached at `~/.securevector/statusline-cache.json` (60 s TTL, mode 0600) so warm calls return in ~100 ms. Fails silently if the local app is unreachable — never blocks the host statusline. Honours `SECUREVECTOR_URL` for non-default ports. Two integration patterns documented in the plugin README: replace `statusLine.command` outright, or shell out from an existing statusline script and append the line.

### Changed
- `PLUGIN_FILES` (Claude Code plugin manifest) gains `hooks/statusline.js`, bringing the staged file count from 10 to 11.

## [4.2.0] - 2026-05-20

### Added
- **SecureVector Guard plugin v1 for Claude Code** — first-class integration. **PreToolUse** hook enforces cloud + local tool-permission rules (allow / deny / ask) for every MCP and built-in tool call. **PostToolUse** writes to the tamper-evident `tool_call_audit` hash chain tagged `runtime_kind=claude-code`. **UserPromptSubmit** captures direct prompt-injection attempts ("ignore previous instructions and …") that PostToolUse cannot see — prompts are redacted (sk-/pk- / GitHub PAT / AWS AKIA / JWT / labelled credential kv-pairs via shared `lib/redact.js`) then scanned by the existing rule packs; matches land in the Threats UI. One-click install / uninstall from the Integrations page; loopback-only, fail-open on every error path.
- **Local UI Block enforces at the agent runtime** — `/tool-permissions/synced-overrides` now merges `tool_essential_overrides` (UI Block/Allow rows) alongside cloud-synced rules with a `source: "synced"|"local"` discriminator. Synced rules win on conflict via first-seen-wins by tool_id. Closes the gap where the UI's Block button only affected the proxy.
- **Per-category bulk Allow-all / Block-all** on the Tool Permissions page, gated by a themed `Modal.confirm`. Synced and last-resort rows are skipped automatically.
- **Filter chip auto-tab-switch** — clicking the local / cloud / last-resort chips on the Tool Permissions hero pins the appropriate category tab so the row list never lands silently empty.
- **`/api/hooks/claude-code/token-usage` route** — reads `~/.claude/projects/<slug>/<session>.jsonl` directly, aggregates input / output / cache-creation / cache-read tokens per model and per local-day. Surfaced on the Costs page as a token panel + 7-day trend chart + by-model breakdown. Dollar cost intentionally omitted (most users are on flat-rate subscriptions; a per-token equivalent would mislead).
- **Dashboard timeline charts** — LLM Requests (7d) and Provider Cost (7d) render as smoothed SVG line/area timelines (Catmull-Rom Béziers, dot markers, hover tooltips, low-alpha area fill) instead of bar columns. Same chart engine reused in the Costs page.
- **Bash opt-in threat scan** — built-in `Bash` tool calls only fire `/analyze` when the command carries explicit security-relevant markers (`curl|wget|nc|socat`, `eval|exec|source`, `bash|sh|python -c`, `rm -rf`, `sudo`, writes into `/etc/`/`~/.ssh/`/`/usr/local/bin/`, `/dev/tcp/`, `mkfifo`). Marker check runs on the FULL extracted command before truncation. Cuts Threats UI false-positive volume on routine `ls`/`grep`/`git log`/`wc` calls dramatically.
- **Per-tool `extractScanText`** — `/analyze` now receives only the agent-emitted natural-language text (Bash `command`, Edit `new_string`, Write `content`, WebFetch `prompt`, etc.) instead of the full `tool_input` JSON. Eliminates a class of `data_leakage` false positives on routine path strings and stops `args_preview` from bloating `threat_intel_records` with structural JSON.
- **Sidebar `visibilitychange` listener** — proxy / SIEM / Claude Code banner polling now resumes when the window comes back to foreground (the recursive `setTimeout` self-terminated when `visibilityState !== 'visible'` and never restarted, leaving stale indicators).
- **Sidebar Claude Code banner** — three states (Active / Installed, not enabled / Staged) matching the Integrations page wording. Padding and margins tuned to stack at equal height with the OpenClaw and SIEM sibling banners.
- **Integrations page Claude Code card** — six capability tiles (cloud-rule enforcement, audit chain, prompt-injection detection, outbound threat scan, token telemetry, fail-open contract).

### Changed
- **`record_call_audit` noise filter removed** — every default-allow tool-call row now persists. The earlier filter dropped `action=allow` rows where `reason is None`, which silenced Claude Code's routine Read/Glob/Bash calls and left the Tool Activity tab empty after install. Bulk-delete remains the lever for users who want a focused view.
- **`/tool-permissions/synced-overrides` response semantics** (see Added above) — same shape as before, plus a `source` field. Existing consumers that ignore `source` start enforcing local UI overrides automatically. Local-overrides fetch wrapped in its own try/except to preserve the fail-quiet contract on partial DB errors.
- **Threats page timestamps** render in local time. `formatDate` normalises bare UTC ISO timestamps (no `Z` designator) to local for both display and sort, matching the dashboard timeline convention.

### Fixed
- **Transcript-timestamp comparison** in `_aggregate_session_usage` now uses parsed `datetime` ordering rather than a lexicographic string compare on ISO strings — defends against any future transcript-format change.
- **Auto-install rollback symmetry** — `installed_plugins.json` is snapshotted via `copy.deepcopy` before the step-4 mutation and restored on partial failure. Previous behaviour rolled back the marketplace registration but left `installed_plugins.json` mutated.
- **`markets_before` initialised up-front** in the auto-install rollback path. Runtime gate already ensured the read was safe; this clears the corresponding CodeQL static-analysis finding and prevents a future refactor from introducing an `UnboundLocalError`.

### Security
- **`safeSessionId()`** in `UserPromptSubmit` strips C0 controls + DEL and clamps to 128 chars before forwarding to `/analyze` metadata. Defensive against log-injection in any future textual log sink.
- **Plugin version regex tightened** — `_VERSION_RE` accepts only semver-shaped versions before path composition, blocking path-traversal payloads in `plugin.json::version`.
- **Shared secret-redaction module** (`lib/redact.js`) — both `post-tool-use.js` and `user-prompt-submit.js` now import the same `SECRET_PATTERNS`. Keeps masked surfaces in lockstep across the two hooks.

### Tests
- **91 plugin JS tests** (`node --test tests/unit/plugins/claude-code/*.test.js`) — adds `extractScanText` per-tool coverage (Bash, Edit, Write, MultiEdit, NotebookEdit, WebFetch, Skill/Task/Agent, string inputs, unknown shapes), Edit-body regression guard, benign-Bash negative.
- **7 backend route tests** (`tests/unit/app/test_hooks_claude_code.py`) — install/uninstall/status round-trip with `lib/redact.js`, `hooks/user-prompt-submit.js`, `hooks/stop-hook-probe.js` in the expected file set.
- **6 integration tests** (`-m integration`) — live uvicorn + subprocess hook invocations remain green.

## [4.1.1] - 2026-04-27

### Fixed
- **Desktop app hang on Cmd+Q / window close (macOS)** — `run_desktop()` launched uvicorn as a daemon thread with no shutdown handshake. pywebview's Cocoa run loop waits for the daemon thread to drain on shutdown; uvicorn's event loop holds long-lived connections (SSE / keepalive) that never return, so the process hung and only force-quit recovered. Fix: register a `window.events.closing` handler that calls `os._exit(0)` immediately on user-triggered close, plus a backstop `os._exit(0)` after `webview.start()` returns. There is no per-process state to flush — DB writes are committed inline; logs are best-effort.
- **`--web` mode SIGINT shutdown latency** (`run_web()` and `start_server()`) — passed `timeout_graceful_shutdown=1` to `uvicorn.run()` so in-flight request drain caps at 1 second instead of waiting indefinitely. Halves Ctrl+C exit time (10.8s → 5.4s in measurement). Safe for SecureVector's request profile: scans complete in ms, SIEM forwarders run on background workers, SQLite WAL is atomic per-statement.

## [4.1.0] - 2026-04-26

### Added
- **Agent Replay timeline** — new local-first observability page (`/replay`) that merges threat scans, tool-call audits, and LLM cost records into a single time-sorted feed per agent. Filter by agent / range (1h / 6h / 24h / 7d / all, defaults to 7d) / kind (threats / tool calls / LLM cost). Each row shows severity-coloured dot, date+time, kind tag, agent, one-line summary; click to expand the raw event JSON. Export the filtered view to CSV. **Overview line chart** at the top — three subtle lines (Threats / Tool calls / LLM cost) plotted as event counts per time bucket over the active range, with per-kind totals in the legend. Sidebar entry sits under the **Agent Activity** umbrella alongside Tool Activity and Cost Tracking sub-items.
- **`/api/replay/timeline` endpoint** — backend that joins `threat_intel`, `tool_call_audit`, and `llm_cost_records` by time + agent, supports `agent`, `since`, `until`, `limit`, `include_kinds` query params. Output is bounded for inspection-grade use; SIEM Forwarder remains the durable export path.
- **Indirect Prompt Injection (IDPI) module** — new `direction="incoming"` mode on `/analyze` for scanning fetched RAG content, scraped HTML, emails, and tool outputs before they reach the LLM. Reconciles with the legacy `llm_response: bool` flag for back-compat. Resolved direction is stamped on every threat-intel record so the Threats UI + OCSF SIEM events can pivot on it. Defaults preserve byte-identical behaviour for v4.0.x clients.
- **`indirect_prompt_injection` rule pack (12 starter rules)** — covers hidden HTML comments, zero-width unicode steganography, role override, tool-call hijack, HTTP exfiltration, system-prompt extraction, javascript: markdown URIs, hidden CSS instruction blocks, base64 decode-and-execute directives, credential / token exfil, pseudo-system "new instructions" headers, and inline data: URIs carrying executable content. All MITRE-tagged. Surfaces under Rules as a new category.
- **SLSA Build Level 2+ provenance attestations on every wheel + sdist** — release workflow now signs every published artifact via Sigstore Fulcio (workflow's short-lived OIDC identity) and publishes the attestation to the public Sigstore Rekor transparency log. PyPI surfaces the attestation per PEP 740. Customers verify with `gh attestation verify <wheel> --owner Secure-Vector` or `cosign verify-blob`. Zero third-party licensing — Sigstore + Rekor + Fulcio are public free services.
- **`SECURITY.md`** — vulnerability disclosure path + a Build provenance section explaining why provenance matters (SolarWinds / Codecov / 3CX / XZ utils), how to verify, what the attestation proves vs doesn't, and what to do on attestation mismatch.
- **Per-agent source filter on Threat Monitor** — Threats page gains an "Agent / Source" dropdown auto-populated from distinct sources in the loaded data. Cost Tracking already had per-agent breakdown; this closes the gap on the threats side.
- **Sidebar restructure: Agent Replay umbrella** — new collapsible Agent Replay group containing Timeline (the merged feed), Tool Activity (deep-link to tool-call audit log), and Cost Tracking (deep-link to per-agent spend dashboard). Default-expanded; clicking the parent navigates to Timeline + reveals the sub-list.

### Marketing
- README hero rewritten to lead with the runaway-cost guardrail story ("Stop your AI agent burning $400 overnight") with injection / tool-audit / skill-scan benefits as second-order. The cost-tracking + auto-stop capability shipped in v3.4.0+; this is a positioning change, not a feature change.

## [4.0.0] - 2026-04-24

### Added
- **SIEM Forwarder (free, no signup)** — forward every threat scan and tool-call audit to your SOC in OCSF 1.3.0 format. Supports Splunk HEC, Datadog, OpenTelemetry/OTLP, Microsoft Sentinel, Google Chronicle, IBM QRadar (via webhook), generic HTTPS webhook, and a **Local NDJSON file** destination (zero-infra indie path).
- **Per-destination redaction tiers** — `minimal` (default, safe) / `standard` / `full`. Full requires explicit confirmation; raw prompt / LLM output / matched patterns capped at 8 KB per field with an explicit truncation marker.
- **Per-destination SOC knobs** — `min_severity` floor (default `review`, drops WARN-tier noise), `rate_limit_per_minute` (0 = unlimited) with a sliding-window burst guard that emits a `suppressed_count` summary on the next allowed event.
- **MITRE ATT&CK tagging** — every matched rule carries `mitre_techniques` (from `metadata.mitre_attack_ids` in the YAML, with a per-category fallback map for unlabelled rules). Surfaced as OCSF `finding.techniques` in every forwarded event.
- **Actor + device attribution** — `actor.user.name` (OS login), `actor.process.name` (scan source), `device.uid` (stable `sv-<24 hex>`). All three flow into every forwarded event at every redaction tier, enabling per-user / per-host / per-fleet pivots in the SIEM.
- **Finding clustering** — deterministic `finding_group_id` = SHA-256(matched rule IDs + conversation + hour bucket) → OCSF `finding.related_events_uid`, so repeat attacks collapse to one triage finding.
- **Splunk HEC indexing verify-back** — Test button polls `/services/collector/ack` (sends `X-Splunk-Request-Channel` so acks work). Returns `verified ∈ {indexed, pending, accepted_with_ack, accepted, written}` — no more "HTTP 200 = working" false confidence.
- **Lifetime events-sent counter** per destination (migration v28) + "Last sent" relative-time column — operator-visible destination health.
- **Schema revision marker** — `metadata.extension = {name: "securevector", version: "securevector:4.0"}` on every event so downstream parsers can branch on shape changes independently of OCSF version.
- **Guide — SIEM Forwarder section** with collapsible sub-sections, enterprise deployment FAQ (fleet topology SVG), OCSF schema reference, example payloads, supported destinations table, credential-storage disclosure, and ready-made Splunk + Sentinel dashboards (`docs/siem/`).
- **Sidebar indicators** — "SIEM active (N destinations)" status chip (green) parallel to the Proxy-active chip; "AI Agent Runtime Control" tagline under the SecureVector wordmark.
- **Context-aware `?` help** — deep-links from each page (SIEM Forwarder, Skill Scanner, Tool Permissions, Costs) into the matching Guide section.

### Changed
- OCSF encoder migrated to proper field placement: `device.uid` (was in `unmapped`), top-level `confidence` (0-100 int) + `confidence_score` (0.0-1.0 float), `finding.techniques`, `actor` block with user/process, `finding.related_events` and `finding.related_events_uid`.
- Verdict vocabulary collapsed on the wire: `BLOCK / DETECTED / ALLOW` (WARN + REVIEW fold into DETECTED). Legacy verdicts still accepted by the encoder.
- Per-rule `worst_rule_severity` can override verdict-based `severity_id` when a rule carries explicit severity.
- Default redaction tier for new destinations is now `minimal` (safer posture for indie devs clicking through defaults).
- SIEM Forwarder sidebar entry moved above Integrations and anchors the Connect section.

### Infrastructure
- Migration v26: `min_severity` + `rate_limit_per_minute` on `external_forwarders`.
- Migration v27: drop `kind` CHECK constraint so new destination kinds (like `file`) don't require table rebuilds.
- Migration v28: `events_sent` lifetime counter column.
- Splunk + Sentinel dashboard templates shipped in `docs/siem/`.

## [3.6.0] - 2026-04-23

> Note: v3.5.0 was an aborted release (binary asset pipeline issue during publish) and was withdrawn. v3.6.0 ships the exact same feature set.


### Added
- **Tool-call audit hash chain** — every row in `tool_call_audit` is linked by SHA-256 (`seq`, `prev_hash`, `row_hash`). Any post-hoc edit or delete breaks the chain on the next re-verify. Verifiable locally via `GET /api/tool-permissions/call-audit/integrity` — returns `{ok, total, tampered_at}`. Migration v20 backfills hashes for existing rows.
- **Per-device identifier (`device_id`)** — every scan and audit row is stamped with a stable `sv-<24 hex>` derived from the OS machine UUID (IOPlatformUUID / `/etc/machine-id` / `MachineGuid`), SHA-256 hashed with a namespace prefix. Survives app reinstall on the same hardware; raw OS UUID never leaves the machine. Migration v21 adds the `device_id` column to `threat_intel_records` and `tool_call_audit`, plus indexes for per-device dashboard filtering.
- **Cloud rule sync — opt-in with selective save** — `POST /api/rules/sync/preview` returns a preview token; UI now shows a collapsible list of incoming rules, lets the user select which to accept (none selected by default), and requires an explicit confirmation modal ("keep cloud mode on?") before writing. Prevents accidental mass-override of local rule state.
- **Integrity column in the Tool Activity table** — dedicated `Verified` / `Tampered` pill per row, driven by the chain verification endpoint.
- **Device ID surfaces**:
  - Shown in the Tool Activity integrity banner (`· device sv-…`).
  - Visible on every Threat Detail and Tool Call Detail panel.
  - Returned by `GET /api/system/device-id` for external tooling / SIEM.

### Changed
- **Audit integrity banner** rewritten with theme-aware CSS classes (`.sv-integrity-banner.ok / .fail / .unknown`) — previously hard-coded white background was unreadable in dark theme. Added a ✕ dismiss affordance (persists for OK state only; failure + unknown always re-show). The Re-verify action moved to its own right-aligned slot below the banner — banner is evidence, button is action, separating them keeps each readable.
- **Compact toolbar buttons** — new `.btn-compact` variant applied to Auto Refresh / Export CSV / Export PDF on the Threat Monitor page; they now pair with the filter-dropdown heights instead of reading as page-primary buttons.
- **Threat details + Audit details** now include a `Device` row with the hashed device_id, monospace + tooltip describing the stability + privacy story.

### Fixed
- **Modal stale-closure on confirmation popups** — `Modal.close()` was reading `this.activeModal` inside a setTimeout after `Modal.show()` had already re-assigned it, causing the *new* modal to be removed. Fixed by capturing the reference synchronously at close time.
- **Rule sync save button label** now reflects the user's actual selection count (e.g. "Save 12 rules") instead of the full catalog size.
- **Threat scan + audit repositories** read back the `device_id` column on SELECT; previously the INSERT wrote it but `_row_to_record` and `to_dict` dropped the field, so UI detail panels and API responses showed `null`.

### Security
- **Hash-chain tamper evidence** — mutating any historical audit row (action, risk, reason, args_preview, tool_id, function_name, etc.) now detectably breaks the chain, surfaces as a red banner in the Tool Activity page, and pins the bad seq in `tampered_at`.
- **Per-device attribution** — fleet operators can slice threats and blocked tool calls by device without exposing the raw OS UUID.
- **SIEM forwarders (when enabled, v4.0 pipeline)** include `device_id` in every forwarded event's `unmapped` block for both scan (OCSF class 2001) and tool-audit (class 1007) payloads, at both `standard` and `minimal` redaction — machine attribution is kept even in minimal because fleet operators need to tell laptops apart regardless.

## [2.1.1] - 2026-02-10

### Fixed
- Removed standalone `/proxy` page — "Open Integrations" on Getting Started now expands the Integrations sidebar section
- Fixed proxy start failing silently when `integration` field is `null` (Pydantic v2 `Optional[str]` validation)
- Fixed welcome modal overlay blocking all pointer events on the page

## [2.1.0] - 2026-02-09

### Added
- **Getting Started Guide** — In-app onboarding page with step-by-step setup instructions, collapsible examples, and copyable code blocks
- **Multi-Provider Proxy** — Single proxy instance supports all 19 LLM providers simultaneously via lazy initialization (`localhost:8742/{provider}/v1`)
- **OpenClaw Integration** — Dedicated integration page for OpenClaw/ClawdBot with one-click proxy setup for Anthropic
- **Cloud Mode** — Optional connection to SecureVector Cloud for ML-powered threat detection with automatic fallback to local analysis
- **Binary Installers** — Cross-platform installers for Windows (.exe), macOS (.dmg), Linux (AppImage, DEB, RPM)
- **Auto-Refresh** — Dashboard and threats pages auto-refresh for real-time monitoring
- **LLM Recommendation** — AI Analysis settings suggest optimal provider/model configurations

### Changed
- Multi-provider proxy is now the recommended default (Option 1) across all integration pages
- Integrations UI restructured — multi-provider shown first with RECOMMENDED badge
- Threat Analytics empty state now links to Getting Started guide
- Sidebar navigation updated — Getting Started as first item with rocket icon
- Updated tagline to "100% local by default" for accuracy (cloud mode is optional)
- Credential storage refactored for improved security
- Proxy route handling improved with better error logging

### Fixed
- Fixed navigation routing errors (`getting-started` → `guide`, `integrations` → `proxy`)
- Fixed "ClawdBot" capitalization across UI
- Fixed proxy stop functionality for subprocess-started proxies
- Fixed global variable usage in proxy.py

### Documentation
- Added `docs/GETTING_STARTED.md` — comprehensive onboarding guide
- Rewrote `docs/INSTALLATION.md` — added binary installers, `[app]` as primary install
- Rewrote `docs/API_SPECIFICATION.md` — added full local API reference (30+ endpoints)
- Updated `docs/USECASES.md` — fixed broken code blocks, updated OpenAI SDK to v1.0+
- Updated `docs/MCP_GUIDE.md` — fixed Claude Code config paths
- Updated `SECURITY.md` — added v2.1.0 to supported versions
- Simplified README — clearer install options, updated screenshots, trimmed navigation

## [2.0.0] - 2026-01-31

### Added
- **Desktop Application** - Cross-platform GUI for monitoring AI agents (`pip install securevector-ai-monitor[app]`)
  - Visual dashboard with real-time threat monitoring and statistics
  - Local REST API server at `localhost:8741` for agent integration
  - NLP-based rule creation - describe threats in natural language
  - Threat Intel browser for searching and analyzing detected threats
  - SQLite persistence for threat records, custom rules, and settings
  - System tray integration for background operation
  - 100% local by default - no API key required
- **Unified Rule Architecture** - SDK automatically reads from database when desktop app is installed
  - LocalAnalyzer auto-detects app database and uses it when available
  - Falls back to YAML community rules when app is not installed
  - Custom rules created in app are immediately available to SDK

### Changed
- **Installation Options Clarified**
  - `pip install securevector-ai-monitor` - SDK only (default, lightweight ~6MB)
  - `pip install securevector-ai-monitor[app]` - SDK + Desktop Application (~60-70MB)
- Updated minimum dependency versions for security (see Security section)

### Security
- **CVE-2025-53643** (High) - Fixed HTTP Request Smuggling in aiohttp by requiring >=3.12.14
- **CVE-2024-52303** (Medium) - Fixed memory leak in aiohttp middleware by requiring >=3.12.14
- **CVE-2025-66418** (High) - Fixed unbounded decompression chain in urllib3 by requiring >=2.6.3
- **CVE-2025-66471** (High) - Fixed streaming API decompression bomb in urllib3 by requiring >=2.6.3
- **CVE-2026-21441** (High) - Fixed redirect decompression bypass in urllib3 by requiring >=2.6.3
- Removed clear-text logging of sensitive information (client IDs, session keys) in MCP tools
- Added explicit permissions to GitHub Actions workflows (principle of least privilege)

### Dependencies
- `aiohttp` minimum version: >=3.12.14 (security)
- `urllib3` minimum version: >=2.6.3 (security)
- New optional dependencies for `[app]` extra:
  - pywebview >=5.0 (BSD-3-Clause) - Lightweight cross-platform webview
  - FastAPI >=0.100.0 (MIT) - Local API server
  - Uvicorn >=0.20.0 (BSD-3-Clause) - ASGI server
  - SQLAlchemy >=2.0.0 (MIT) - Database ORM
  - aiosqlite >=0.19.0 (MIT) - Async SQLite
  - platformdirs >=3.0.0 (MIT) - Cross-platform paths
  - watchdog >=3.0.0 (Apache-2.0) - File system events
  - httpx >=0.24.0 (BSD-3-Clause) - Async HTTP client

### Documentation
- Updated README.md with desktop app installation and usage
- Added SDK vs Desktop App feature comparison table
- Updated PRIVACY_POLICY.md with desktop app local storage details
- Updated SECURITY.md with desktop app security model and dependency licenses
- Updated LICENSE_NOTICE.md with desktop app dependency table
- All documentation clarifies SDK as default, desktop app as optional

## [1.3.1] - 2025-12-18

### Changed
- Updated documentation to reflect self-contained community rules
- Simplified rule source attribution in README and code comments

### Documentation
- Updated `src/securevector/rules/README.md` to remove external repository references
- Cleaned up community rules documentation for clarity
- Streamlined "Getting Help" and "References" sections

## [1.3.0] - 2025-12-17

### Added
- Comprehensive third-party framework attributions in LICENSE_NOTICE.md
  - MITRE ATT&CK® trademark attribution and fair use statement
  - OWASP Top 10 for LLMs attribution under CC BY-SA 4.0
  - Academic research references disclaimer
  - Third-party AI service names disclaimer (OpenAI®, Anthropic®, ChatGPT®, etc.)

### Changed
- **Open Source Compliance Improvements:**
  - Removed all proprietary claims from community security rules
  - Changed `source: securevector_proprietary` to `source: securevector_community` across all community rules
  - Updated all rule descriptions from "Proprietary" to "Community-developed"
  - Replaced all `internal://` URLs with public GitHub repository URLs
  - Enhanced legal compliance for Apache 2.0 open source license

### Documentation
- Updated LICENSE_NOTICE.md with comprehensive third-party attributions
- Added proper trademark disclaimers for MITRE ATT&CK® and OWASP®
- Clarified fair use policy for security research and threat detection

### Legal
- ✅ All community rules now fully compliant with Apache 2.0 license
- ✅ Proper attribution for third-party frameworks (MITRE, OWASP)
- ✅ No remaining proprietary claims in open source code
- ✅ Trademark compliance for all referenced services and frameworks

## [1.2.0] - 2025-01-XX

### Added
- Initial community security rules
- Support for multiple detection modes (local, API, hybrid)
- Comprehensive threat detection patterns

### Security
- Enhanced detection capabilities for LLM threats
- OWASP LLM Top 10 coverage
- MITRE ATT&CK framework mapping

---

**Legend:**
- `Added` for new features
- `Changed` for changes in existing functionality
- `Deprecated` for soon-to-be removed features
- `Removed` for now removed features
- `Fixed` for any bug fixes
- `Security` for security improvements
- `Documentation` for documentation changes
- `Legal` for legal compliance improvements

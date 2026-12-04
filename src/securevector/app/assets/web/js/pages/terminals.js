// src/securevector/app/assets/web/js/pages/terminals.js
// Agent Tasks: launch a governed task, attach to one at a time, and keep
// governance available without taking over the workspace.
const TerminalsPage = {
    // The stage with no pane in it. Kept in one place because leaving the
    // board also repaints it, and an empty grey box is not an empty state.
    STAGE_EMPTY_HTML: `
                <div class="terminals-stage-empty">
                  <h3>Your governed agent workspace</h3>
                  <p>Launch a harness or select a task to return to its live terminal, verdicts, and approvals.</p>
                </div>`,
    // The rail's Agent Tasks row asks for the board rather than the task it
    // left attached. Read once at mount, because restoring a stored layout
    // re-attaches a task and would otherwise overrule the request.
    _wantBoard: false,
    _tasks: [],
    _executors: [],
    _pollTimer: null,
    _railTimer: null,
    _attachedAt: null,
    _error: null,
    _pendingApprovalSessions: new Set(),
    _pendingApprovalKinds: new Set(),
    // Step-up calls blocked pending an approval request, by session id.
    _heldBySession: new Map(),
    _rungModes: null,
    _railSig: '',
    _taskQuery: '',
    _gen: 0,
    _govCounts: { governed: 0, blocked: 0 },
    // Keyed to one executor id at a time: an install that requires the user
    // to paste commands into the harness leaves them showing across a
    // _renderExecutorOptions() re-render, until Check again clears it.
    _guardPending: null,
    // The same idea for the in-session banner: a manual Guard install leaves
    // its commands on screen across the 3 s poll until Check again clears it.
    _guardBannerPending: null,
    _guardBannerSig: null,
    // The page container, kept so the banner's Guard install can re-render the
    // launch form's executor options after a refetch.
    _container: null,
    // The launch form has two modes: spawn a task here, or link a harness
    // session the user started in their own terminal.
    _mode: 'launch',
    _unlinked: null,
    _linking: false,
    // Whether the attached session has reported to the Guard at all. A linked
    // task always carries a session id, so the id cannot answer that question
    // for it; null means "not known yet", which shows no banner rather than a
    // wrong one for the tick before the first read returns.
    _sessionReported: null,
    // Rebuild signatures: the 3 s poll must not blow away keyboard focus on a
    // tab by re-writing innerHTML when nothing about the strip has changed.
    _headSig: null,
    _footSig: null,
    // A tab strip is a glance, not a task list: past eight tabs the titles are
    // unreadable, so the rest collapse into one overflow tab back to the board.
    TAB_LIMIT: 8,

    // --- sessions running outside the board ------------------------------
    //
    // The same /sessions/unlinked read the link form uses, surfaced on the
    // board so a session reporting in right now is visible without the user
    // first knowing the link form exists.
    //
    // Deliberately NOT on the 3 s task cycle: unlinked_sessions() is a GROUP
    // BY over tool_call_audit with two correlated subqueries, and that table
    // takes a row for every governed tool call on the machine. Twenty seconds
    // is still well inside "I just started a session" attention.
    ADOPT_POLL_MS: 20000,
    // Claude Code mints a session id per conversation, so a working day makes
    // many unlinked rows. Without a per-session dismissal this panel is a nag
    // bar, and a nag bar gets ignored wholesale.
    ADOPT_DISMISS_KEY: 'sv-terminals-adopt-dismissed',
    ADOPT_DISMISS_V: 1,
    // Dismissals expire, so the key cannot grow for the life of the install.
    ADOPT_DISMISS_TTL_MS: 48 * 3600 * 1000,
    // Three rows is a glance; the rest are behind Show all so the panel never
    // pushes the task list itself off the screen.
    ADOPT_PREVIEW: 3,
    // Held apart from _unlinked, which belongs to the launch form: the two
    // read the same endpoint but are filtered and rendered differently, and
    // sharing the field would make the board's dismissals leak into the form.
    _adoptable: null,
    _adoptAt: 0,
    _adoptExpanded: false,
    _governingId: null,
    // Panel level rather than per row: only one adopt runs at a time, so at
    // most one message can be live.
    _adoptError: null,

    async render(container) {
        const gen = ++this._gen;
        this._destroyed = false;
        // navigating terminals -> terminals re-renders without calling destroy(),
        // so a stale attachment/timers from the outgoing DOM must be torn down here too.
        clearInterval(this._pollTimer);
        clearInterval(this._railTimer);
        this._pollTimer = null;
        this._railTimer = null;
        clearTimeout(this._removeConfirmTimer);
        this._removeConfirmTimer = null;
        this._removeConfirmId = null;
        this._cancelGovDrag();
        this._unbindGovLayoutObserver();
        this._detach();
        // The form is rebuilt below in launch mode, so the remembered mode
        // must not outlive the DOM that showed it.
        this._mode = 'launch';
        this._unlinked = null;
        this._adoptable = null;
        this._adoptAt = 0;
        this._adoptExpanded = false;
        this._adoptReviewOpen = false;
        this._governingId = null;
        this._adoptError = null;
        this._drAt = 0;
        this._container = container;
        // Opened by a network address (or already refused): no terminals
        // call, no socket and no timers, only a plain note.
        // Remote access mode: a browser signed in by the network address gets
        // the session list and Stop, nothing else.
        if (window.API && API.terminalsRemote && API.terminalsRemote() && window.RemoteAccess) {
            try { await RemoteAccess.refresh(); } catch (_) { /* reads as off */ }
            if (this._container !== container) return;
            if (RemoteAccess.signedIn()) { await this._renderRemote(container); return; }
        }
        if (window.API && API.terminalsLocked && API.terminalsLocked()) { this._renderLocalOnly(container); return; }
        container.innerHTML = `
          <div class="terminals-page">
            <section class="terminals-tasks">
              <div class="terminals-tasks-head">
                <div class="terminals-tasks-actions">
                  <input class="terminals-task-search" id="terminals-task-search" type="search" placeholder="Find a task" aria-label="Find a task" title="Filters the tasks below as you type. Clear this box to show every task again.">
                  <button class="btn btn-primary btn-sm terminals-launch-button" id="terminals-launch-btn">+ Launch</button>
                  <button class="btn btn-sm terminals-settings-btn" id="terminals-settings-btn" type="button" aria-haspopup="dialog">${this.GEAR_SVG}<span>Settings</span></button>
                </div>
              </div>
              <form class="terminals-launch" id="terminals-launch" hidden>
                <div class="terminals-launch-modes" role="group" aria-label="Launch mode">
                  <button type="button" class="terminals-launch-mode is-active" id="terminals-mode-launch" aria-pressed="true">Launch a task</button>
                  <button type="button" class="terminals-launch-mode" id="terminals-mode-link" aria-pressed="false">Link a running session</button>
                </div>
                <label>Harness
                  <select id="terminals-executor"></select>
                </label>
                <label class="terminals-link-only" id="terminals-session-field" hidden>Session id
                  <input id="terminals-session-id" class="terminals-session-input" type="text" placeholder="paste the harness session id" maxlength="128" autocomplete="off" spellcheck="false">
                </label>
                <label>Folder
                  <input id="terminals-workspace" type="text" placeholder="/path/to/project" autocomplete="off" spellcheck="false">
                </label>
                <div class="terminals-worktree" id="terminals-worktree-field">
                  <label class="terminals-worktree-check"><input type="checkbox" id="terminals-worktree" disabled> Run in its own worktree</label>
                  <div class="terminals-worktree-hint" id="terminals-worktree-hint" aria-live="polite" hidden></div>
                </div>
                <label>Title (optional)
                  <input id="terminals-title" type="text" maxlength="120">
                </label>
                <div class="terminals-launch-actions">
                  <button type="submit" class="btn btn-primary btn-sm" id="terminals-launch-submit">Launch task</button>
                  <button type="button" class="btn btn-sm" id="terminals-launch-cancel">Cancel</button>
                </div>
                <div class="terminals-launch-error" id="terminals-launch-error" hidden></div>
                <div class="terminals-trust-verdict" id="terminals-trust-verdict" hidden></div>
                <div class="terminals-executor-hint" id="terminals-executor-hint" hidden></div>
                <div class="terminals-guard-row" id="terminals-guard-row" hidden>
                  <span class="terminals-guard-text" id="terminals-guard-text"></span>
                  <button type="button" class="btn btn-sm btn-primary" id="terminals-guard-install">Install</button>
                  <button type="button" class="btn btn-sm" id="terminals-guard-recheck" hidden>Check again</button>
                </div>
                <pre class="terminals-guard-commands" id="terminals-guard-commands" hidden></pre>
                <details class="terminals-cli" id="terminals-cli">
                  <summary>From your terminal</summary>
                  <pre class="terminals-cli-cmd" id="terminals-cli-cmd"></pre>
                </details>
                <div class="terminals-unlinked" id="terminals-unlinked" hidden></div>
              </form>
              <div class="terminals-board-summary" id="terminals-board-summary" hidden></div>
              <div class="terminals-alert-row" id="terminals-alert-row" tabindex="-1" aria-live="polite" hidden></div>
              <div class="terminals-adopt" id="terminals-adopt" hidden></div>
              <div id="terminals-task-list" class="terminals-task-list"></div>
              <details class="terminals-cli terminals-board-cli" id="terminals-board-cli">
                <summary>Launch from your terminal</summary>
                <pre class="terminals-cli-cmd">${this.CLI_BIN} launch claude-code ~/project
${this.CLI_BIN} list
${this.CLI_BIN} stop &lt;id&gt;
# with npm: securevector monitor session ...</pre>
              </details>
            </section>
            <div class="terminals-workspace">
            <section class="terminals-centre">
              <div class="terminals-attached-head" id="terminals-attached-head">
                <span class="terminals-empty">Pick a task to attach, or launch one.</span>
              </div>
              <div class="terminals-attention" id="terminals-attention" hidden></div>
              <div class="terminals-guard-banner" id="terminals-guard-banner" hidden>
                <span class="terminals-guard-banner-text" id="terminals-guard-banner-text"></span>
                <span class="terminals-guard-banner-actions">
                  <button type="button" class="btn btn-sm btn-primary" id="terminals-guard-banner-install">Install SecureVector Guard</button>
                  <button type="button" class="btn btn-sm" id="terminals-guard-banner-recheck" hidden>Check again</button>
                  <button type="button" class="btn btn-sm btn-primary" id="terminals-guard-banner-restart" hidden>Restart harness</button>
                </span>
              </div>
              <pre class="terminals-guard-commands" id="terminals-guard-banner-commands" hidden></pre>
              <div class="terminals-attached-body" id="terminals-attached-body">${this.STAGE_EMPTY_HTML}
              </div>
              <div class="terminals-pane-foot" id="terminals-pane-foot" hidden></div>
            </section>
            <div class="terminals-gov-edge" id="terminals-gov-edge">
              <div class="terminals-gov-gutter" id="terminals-gov-gutter" role="separator" aria-orientation="vertical" aria-label="Resize the governance column" tabindex="0"></div>
              <button type="button" class="terminals-governance-toggle" id="terminals-governance-toggle" aria-expanded="false" aria-controls="terminals-governance-body" aria-label="Expand governance activity"><span class="terminals-governance-caret" aria-hidden="true"></span></button>
            </div>
            <section class="terminals-governance" id="terminals-governance">
              <div class="terminals-governance-head" id="terminals-governance-head">
                <span class="terminals-governance-name">Governance activity</span>
                <span class="terminals-governance-summary" id="terminals-governance-summary">Attach a task to inspect its trace</span>
              </div>
              <div class="terminals-governance-body" id="terminals-governance-body">
                <div class="terminals-gov-doing" id="terminals-gov-doing" hidden></div>
                <div class="terminals-gov-hero" id="terminals-gov-hero" hidden>
                  <div class="terminals-gov-hero-bot" id="terminals-gov-hero-bot"></div>
                  <h4 class="terminals-gov-hero-title" id="terminals-gov-hero-title"></h4>
                  <p class="terminals-gov-hero-text" id="terminals-gov-hero-text"></p>
                  <ul class="terminals-gov-hero-list">
                    <li><span class="terminals-gov-hero-k">Tool calls</span><span>every call the harness makes, with its verdict</span></li>
                    <li><span class="terminals-gov-hero-k">Traces</span><span>the full span of each governed call</span></li>
                    <li><span class="terminals-gov-hero-k">Egress</span><span>every external host the task reaches</span></li>
                    <li><span class="terminals-gov-hero-k">Context &amp; cost</span><span>context fill, waste, and a Compact now button</span></li>
                  </ul>
                </div>
                <details class="terminals-gov-section terminals-gov-context" id="terminals-gov-context">
                  <summary><h3>Context &amp; cost</h3><span class="terminals-gov-stage" id="terminals-context-stage"></span></summary>
                  <div id="terminals-context" class="terminals-context"><span class="terminals-empty">No task attached.</span></div>
                  <div id="terminals-preflight" class="terminals-preflight" hidden></div>
                </details>
                <details class="terminals-gov-section" id="terminals-gov-traces"><summary class="terminals-traces-head"><h3>Traces</h3><a href="#" class="terminals-traces-all" id="terminals-traces-all">All traces</a><span class="terminals-gov-count" id="terminals-traces-count"></span></summary><div id="terminals-traces" class="terminals-traces"><span class="terminals-empty">No task attached.</span></div></details>
                <details class="terminals-gov-section" id="terminals-gov-egress"><summary><h3>Egress</h3><span class="terminals-gov-count" id="terminals-egress-count"></span></summary><div id="terminals-egress" class="terminals-egress"><span class="terminals-empty">No task attached.</span></div></details>
                <details class="terminals-gov-section" id="terminals-gov-verdicts"><summary><h3>Tool calls</h3><span class="terminals-gov-count" id="terminals-verdicts-count"></span></summary><div id="terminals-verdicts" class="terminals-verdicts"><span class="terminals-empty">No task attached.</span></div></details>
                <details class="terminals-gov-section" id="terminals-gov-approvals"><summary><h3>Approval inbox</h3><span class="terminals-gov-count" id="terminals-approvals-count"></span></summary><div id="terminals-approvals" class="terminals-approvals"><span class="terminals-empty">Nothing waiting.</span></div></details>
              </div>
            </section>
            </div>
          </div>`;

        this._layoutRestored = false;
        try {
            this._wantBoard = sessionStorage.getItem('sv-agent-tasks-board') === '1';
            sessionStorage.removeItem('sv-agent-tasks-board');
        } catch (e) { this._wantBoard = false; }
        this._bindPaneKeys();
        this._bindGovDock();
        this._bindGovSections();
        this._applyGovSections();
        this._bindLaunchForm(container);
        container.querySelector('#terminals-task-search').oninput = (ev) => {
            this._taskQuery = ev.target.value.trim().toLowerCase();
            this._renderTaskList();
        };
        const tracesAll = container.querySelector('#terminals-traces-all');
        if (tracesAll) tracesAll.onclick = (e) => {
            e.preventDefault();
            if (window.AgentRunsPage) AgentRunsPage._pendingTrace = null;
            if (window.Sidebar?.navigate) Sidebar.navigate('agent-runs');
        };
        try {
            const ex = await API.terminalsExecutors();
            if (gen !== this._gen) return;
            this._executors = ex.items || [];
            this._renderExecutorOptions(container);
            this._restoreLaunchDraft(container);
            this._renderGuardBanner();
        } catch (e) {
            console.warn('Terminals: executors unavailable', e);
            this._executors = [];
            this._renderExecutorOptions(container);
            this._renderGuardBanner();
        }
        if (gen !== this._gen) return;
        await this._refreshTasks();
        if (gen !== this._gen) return;
        if (API.terminalsRefused) { this._renderLocalOnly(container); return; }
        this._maybeOpenSettings();
        this._pollTimer = setInterval(() => (window.API && API.asPoll ? API.asPoll(() => this._refreshTasks()) : this._refreshTasks()), 3000);
        this._railTimer = setInterval(() => { this._refreshRail(); this._refreshPaneGov(); this._tickTimes(); }, 4000);
    },

    /** Opened by a network address: Agent Sessions answer only on this
     *  machine, so the page explains that instead of showing the refusal. */
    _localOnlyHtml(host) {
        const h = this._esc(host || '');
        const remoteOn = !!(window.RemoteAccess && RemoteAccess.state && RemoteAccess.state.enabled);
        return `<div class="terminals-page terminals-local-only" role="status">` +
            `<h2 class="terminals-local-title">Agent Sessions run on this machine only</h2>` +
            `<p class="terminals-local-body">This app is opened by its network address${h ? ` (${h})` : ''}. ` +
            `Agent Sessions, approvals and session controls work only when the app is opened on this machine (localhost). ` +
            (remoteOn
                ? `Remote access is on: sign in with the access token to approve, deny and stop sessions from here.</p>` +
                  `<p class="terminals-local-body"><button type="button" class="btn btn-sm remote-sign-in" data-act="remote-sign-in">Sign in for remote access</button></p>`
                : `Remote access to sessions is not enabled.</p>` +
                  `<p class="terminals-local-body">To approve, deny, revoke and stop sessions from here:</p>` +
                  `<ol class="terminals-local-steps">` +
                  `<li>On the machine running the app, open <button type="button" class="terminals-local-link" data-act="open-remote-settings">Settings, Remote access</button> and turn it on. It needs an https address through a reverse proxy; the steps are shown there.</li>` +
                  `<li>Copy the access token it shows once.</li>` +
                  `<li>Open this address again and choose Sign in for remote access.</li>` +
                  `</ol>` +
                  `<p class="terminals-local-body">Full guide, with the reverse proxy step: ` +
                  `<a class="terminals-local-link" href="https://docs.securevector.io/remote-access" target="_blank" rel="noopener noreferrer">Remote access mode</a>.</p>` +
                  `<p class="terminals-local-body">Launching, linking and typing into sessions stay on the machine itself in this release.</p>`) +
            `<p class="terminals-local-body">You can still watch runs, governance and costs in ` +
            `<button type="button" class="terminals-local-link" data-act="open-runs">Observability</button>.</p></div>`;
    },

    _renderLocalOnly(container) {
        if (!container) return;
        this._detach();
        container.innerHTML = this._localOnlyHtml((window.location && window.location.hostname) || '');
        const b = container.querySelector('[data-act="open-runs"]');
        if (b) b.onclick = () => { if (window.Sidebar && Sidebar.navigate) Sidebar.navigate('agent-runs'); };
        const s = container.querySelector('[data-act="remote-sign-in"]');
        if (s) s.onclick = () => RemoteAccess.promptSignIn();
        const r = container.querySelector('[data-act="open-remote-settings"]');
        if (r) r.onclick = () => { if (window.Sidebar && Sidebar.navigate) Sidebar.navigate('settings'); };
    },

    // --- Remote access mode: the session list and Stop --------------------

    /** Signed in by the network address: each session with its status and
     *  a Stop button while it runs, and the phase 1 note. */
    _remoteHtml(items, error) {
        const e = (v) => this._esc(v == null ? '' : String(v));
        const live = new Set(['starting', 'working', 'blocked', 'idle']);
        const rows = (items || []).map(t => {
            const name = t.title || t.executor_id || t.id;
            const stop = live.has(t.status) && t.origin !== 'linked'
                ? `<button type="button" class="btn btn-sm terminals-remote-stop" data-act="remote-stop" data-task="${e(t.id)}">Stop</button>` : '';
            return `<li class="terminals-remote-row"><span class="terminals-remote-name">${e(name)}</span>` +
                `<span class="terminals-remote-meta">${e(t.executor_id || '')}</span>` +
                `<span class="terminals-remote-status">${e(this._statusLabel(t.status))}</span>${stop}</li>`;
        }).join('');
        return `<div class="terminals-page terminals-remote" role="region" aria-label="Agent Sessions">` +
            `<h2 class="terminals-local-title">Agent Sessions</h2>` +
            `<p class="terminals-local-body">${e(RemoteAccess.PHASE1_NOTE)}</p>` +
            (error ? `<p class="terminals-local-body" role="alert">${e(error)}</p>` : '') +
            (rows ? `<ul class="terminals-remote-list">${rows}</ul>` : `<p class="terminals-local-body">No sessions yet.</p>`) +
            `</div>`;
    },

    async _renderRemote(container) {
        if (!container) return;
        this._detach();
        let items = [], error = '';
        try {
            const r = await API.terminalsTasks();
            items = (r && r.items) || [];
        } catch (err) {
            error = (err && err.message) || 'Could not load sessions';
        }
        if (this._container !== container) return;
        container.innerHTML = this._remoteHtml(items, error);
        container.querySelectorAll('[data-act="remote-stop"]').forEach((btn) => {
            btn.onclick = async () => {
                btn.disabled = true;
                try {
                    await API.terminalsStop(btn.dataset.task);
                    if (window.Toast) Toast.success('Session stopped');
                } catch (err) {
                    if (window.Toast) Toast.error((err && err.message) || 'Could not stop the session');
                }
                this._renderRemote(container);
            };
        });
        clearInterval(this._pollTimer);
        this._pollTimer = setInterval(() => { if (this._container === container) (window.API && API.asPoll ? API.asPoll(() => this._renderRemote(container)) : this._renderRemote(container)); }, 10000);
    },

    destroy() {
        this._gen = (this._gen || 0) + 1;
        // Beside the generation bump, not further down: destroy() is called
        // inside a try/catch, and a throw below here would otherwise leave a
        // torn-down page looking live to _claimFocusedPane's guard.
        this._destroyed = true;
        clearInterval(this._pollTimer);
        clearInterval(this._railTimer);
        this._pollTimer = null;
        this._railTimer = null;
        clearTimeout(this._removeConfirmTimer);
        this._removeConfirmTimer = null;
        this._removeConfirmId = null;
        this._cancelGovDrag();
        this._unbindGovLayoutObserver();
        this._detach();
        clearTimeout(this._stopAllTimer);
        this._stopAllTimer = null;
        this._stopAllArmed = false;
        // A drag in flight owns window listeners; navigating away mid drag
        // must take them with it rather than leaving them resizing nothing.
        if (this._drag && this._drag.finish) this._drag.finish(false);
        this._clearDragGhost();
        this._clearDropZone();
        this._drag = null;
        this._clickAfterDrag = false;
        this._unbindPaneKeys();
        this._layoutRestored = false;
        this._tasks = [];
        this._executors = [];
        this._attachedAt = null;
        this._error = null;
        this._pendingApprovalSessions = new Set();
        this._heldBySession = new Map();
        this._taskQuery = '';
        this._tracesCache = null;
        this._guardPending = null;
        this._guardBannerPending = null;
        this._guardBannerSig = null;
        this._container = null;
        this._mode = 'launch';
        this._unlinked = null;
        this._adoptable = null;
        this._adoptAt = 0;
        this._adoptExpanded = false;
        this._governingId = null;
        this._adoptError = null;
        this._linking = false;
        this._sessionReported = null;
    },

    // --- task strip -----------------------------------------------------

    GEAR_SVG: '<svg class="terminals-gear" viewBox="0 0 24 24" width="14" height="14" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M12 15.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4zM19.4 13.5a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V19a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H5a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h0a1.6 1.6 0 0 0 1-1.5V5a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v0a1.6 1.6 0 0 0 1.5 1H19a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/></svg>',

    /** The Agent Sessions settings panel: Delegation and Response rungs, using
     *  the app's modal. Esc and the close button dismiss it. */
    openSettings(focus) {
        if (!window.Modal || typeof document === 'undefined') return;
        const body = document.createElement('div');
        body.className = 'terminals-settings-panel';
        body.setAttribute('data-sessions-settings', '');
        const section = (title, introHtml, attr) => {
            const sec = document.createElement('section');
            sec.className = 'terminals-settings-section';
            const h = document.createElement('h3');
            h.textContent = title;
            sec.appendChild(h);
            const intro = document.createElement('div');
            intro.innerHTML = introHtml;
            sec.appendChild(intro);
            const host = document.createElement('div');
            host.setAttribute(attr, '');
            sec.appendChild(host);
            body.appendChild(sec);
            return host;
        };
        if (window.DelegationUI && API.getDelegationPolicy) {
            const host = section('Delegation', DelegationUI.introHtml(), 'data-delegation-settings');
            DelegationUI.wireIntro(host.previousSibling || host.parentNode);
            DelegationUI.renderCard(host, API);
        }
        if (window.ResponseRungs && API.terminalsRungModes) {
            const host = section('Automatic actions', `<p class="deleg-intro">${this._esc(ResponseRungs.INTRO)}</p>`, 'data-rung-settings');
            ResponseRungs.renderCard(host, API);
        }
        Modal.show({ title: 'Agent Sessions settings', content: body, size: 'large' });
        if (focus === 'rungs' && body.querySelector) {
            const rungs = body.querySelector('[data-rung-settings]');
            const sec = rungs && rungs.parentNode;
            if (sec && sec.scrollIntoView) sec.scrollIntoView({ block: 'start' });
        }
    },

    /** Opens the panel when asked for by the Settings page or a deep link. */
    _maybeOpenSettings() {
        let want = false;
        let focus;
        try {
            if (sessionStorage.getItem('sv-sessions-settings') === '1') { sessionStorage.removeItem('sv-sessions-settings'); want = true; }
            // "rungs": open at the Automatic actions mode control.
            else if (sessionStorage.getItem('sv-sessions-settings') === 'rungs') { sessionStorage.removeItem('sv-sessions-settings'); want = true; focus = 'rungs'; }
        } catch (e) { /* storage unavailable */ }
        try {
            const loc = window.location || {};
            if (/(^|[?&])settings=1(&|$)/.test(String(loc.search || '').replace(/^\?/, '')) || /[?&]settings=1(&|$)/.test(String(loc.hash || ''))) want = true;
        } catch (e) { /* no location */ }
        if (want) setTimeout(() => (focus ? this.openSettings(focus) : this.openSettings()), 0);
    },

    /** Remember the launch form: open or not, harness and typed fields. */
    _saveLaunchDraft(container) {
        const form = container.querySelector('#terminals-launch');
        if (!form) return;
        const val = (id) => { const n = container.querySelector(`#${id}`); return n ? n.value : ''; };
        this._launchDraft = form.hidden ? null : {
            executor: val('terminals-executor'), workspace: val('terminals-workspace'),
            title: val('terminals-title'), session: val('terminals-session-id'),
        };
    },

    /** Put the remembered form back after the page was rebuilt. */
    _restoreLaunchDraft(container) {
        const d = this._launchDraft;
        const form = container.querySelector('#terminals-launch');
        if (!d || !form) return;
        form.hidden = false;
        const set = (id, v) => { const n = container.querySelector(`#${id}`); if (n && v) n.value = v; };
        const sel = container.querySelector('#terminals-executor');
        if (sel && d.executor && Array.from(sel.options || []).some(o => o.value === d.executor && !o.disabled)) {
            sel.value = d.executor;
            this._showExecutorState(container);
        }
        set('terminals-workspace', d.workspace);
        set('terminals-title', d.title);
        set('terminals-session-id', d.session);
    },

    _bindLaunchForm(container) {
        const sBtn = container.querySelector('#terminals-settings-btn');
        if (sBtn) sBtn.onclick = () => this.openSettings();
        const form = container.querySelector('#terminals-launch');
        container.querySelector('#terminals-launch-btn').onclick = () => {
            form.hidden = !form.hidden;
            this._saveLaunchDraft(container);
            if (!form.hidden) {
                container.querySelector('#terminals-workspace').focus();
                this._checkFolderTrust(container);
                this._scheduleWorktreeCheck(container, 0);
            }
        };
        container.querySelector('#terminals-launch-cancel').onclick = () => { form.hidden = true; this._launchDraft = null; };
        const modeLaunch = container.querySelector('#terminals-mode-launch');
        const modeLink = container.querySelector('#terminals-mode-link');
        if (modeLaunch) modeLaunch.onclick = () => this._setLaunchMode(container, 'launch');
        if (modeLink) modeLink.onclick = () => this._setLaunchMode(container, 'link');
        // Redrawn as the form is filled in, so the command always matches the
        // thing the button beside it would do.
        for (const id of ['terminals-executor', 'terminals-workspace', 'terminals-title',
            'terminals-session-id']) {
            const node = container.querySelector(`#${id}`);
            if (!node) continue;
            // `.oninput` / `.onchange`, as everything else in this form does:
            // one handler per node, replaced rather than stacked if the form is
            // ever rebound.
            node.oninput = () => this._renderCliHint(container);
            node.onchange = () => { this._renderCliHint(container); this._checkFolderTrust(container); };
        }
        const wsNode = container.querySelector('#terminals-workspace');
        if (wsNode) {
            const prevInput = wsNode.oninput;
            wsNode.oninput = () => {
                if (prevInput) prevInput();
                // Until the check answers for this folder, the old answer is stale.
                const box = container.querySelector('#terminals-worktree');
                if (box) { box.disabled = true; box.checked = false; }
                this._scheduleWorktreeCheck(container);
            };
            const prevChange = wsNode.onchange;
            wsNode.onchange = () => { if (prevChange) prevChange(); this._scheduleWorktreeCheck(container, 0); };
        }
        const wtBox = container.querySelector('#terminals-worktree');
        if (wtBox) wtBox.onchange = () => this._renderWorktreeHint(container);
        this._renderCliHint(container);
        // Install and Check again are handled by one listener on the container,
        // bound once: the buttons can be re-created by a re-render, and a
        // handler on the node itself would be lost with it.
        if (!container._guardDelegated) {
            container._guardDelegated = true;
            container.addEventListener('click', (ev) => {
                let node = ev.target;
                if (node && node.nodeType === 3) node = node.parentElement;
                const hit = node && node.closest ? node.closest('#terminals-guard-install, #terminals-guard-recheck') : null;
                if (!hit) return;
                ev.preventDefault();
                const sel = container.querySelector('#terminals-executor');
                if (!sel || !sel.value) return;
                if (hit.id === 'terminals-guard-install') this._installGuard(sel.value, container);
                else this._recheckGuard(sel.value, container);
            });
        }
        // The open form and what was typed survive a re-render of the page.
        const keep = () => this._saveLaunchDraft(container);
        form.addEventListener('input', keep);
        form.addEventListener('change', keep);
        form.onsubmit = async (ev) => {
            ev.preventDefault();
            if (this._mode === 'link') { await this._submitLink(container); return; }
            const err = container.querySelector('#terminals-launch-error');
            err.hidden = true;
            const executor = container.querySelector('#terminals-executor').value;
            const chosen = this._executors.find(e => e.id === executor);
            if (!chosen || chosen.installed === false) { err.textContent = (chosen && chosen.hint) || 'This harness is not ready to launch.'; err.hidden = false; return; }
            const workspace = container.querySelector('#terminals-workspace').value.trim();
            const title = container.querySelector('#terminals-title').value.trim();
            if (!workspace) { err.textContent = 'Enter the folder the task should run in.'; err.hidden = false; return; }
            try {
                const wtBox = container.querySelector('#terminals-worktree');
                const wantWorktree = !!(wtBox && wtBox.checked && !wtBox.disabled);
                const task = wantWorktree
                    ? await API.terminalsLaunch(executor, workspace, title, null, { worktree: true })
                    : await API.terminalsLaunch(executor, workspace, title);
                form.hidden = true;
                this._launchDraft = null;
                await this._refreshTasks();
                if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
                await this._attach(task.id);
            } catch (e) {
                err.textContent = e.message || 'Launch failed.';
                err.hidden = false;
            }
        };
    },

    WORKTREE_DEBOUNCE_MS: 400,
    WORKTREE_LOSS_NOTE: 'Uncommitted changes in this folder are not carried over.',

    /** Ask, after a short pause in typing, whether the folder can host a worktree. */
    _scheduleWorktreeCheck(container, delay) {
        clearTimeout(this._worktreeTimer);
        const ms = typeof delay === 'number' ? delay : this.WORKTREE_DEBOUNCE_MS;
        this._worktreeTimer = setTimeout(() => this._checkWorktreeFolder(container), ms);
    },

    async _checkWorktreeFolder(container) {
        const box = container.querySelector('#terminals-worktree');
        const ws = container.querySelector('#terminals-workspace');
        if (!box || !API.terminalsGitRepo) return;
        const folder = ws && ws.value ? ws.value.trim() : '';
        const seq = (this._worktreeSeq = (this._worktreeSeq || 0) + 1);
        let info = null;
        if (folder) {
            try { info = await API.terminalsGitRepo(folder); } catch (e) { info = null; }
        }
        const empty = 'Enter a git folder to use a worktree.';
        if (seq !== this._worktreeSeq) return;
        const ok = !!(info && info.worktree_ok);
        box.disabled = !ok;
        if (!ok) box.checked = false;
        this._worktreeMessage = ok ? '' : (info && info.message ? String(info.message) : empty);
        this._renderWorktreeHint(container);
    },

    _renderWorktreeHint(container) {
        const box = container.querySelector('#terminals-worktree');
        const hint = container.querySelector('#terminals-worktree-hint');
        if (!hint) return;
        const text = box && box.checked ? this.WORKTREE_LOSS_NOTE : (this._worktreeMessage || '');
        hint.textContent = text;
        hint.hidden = !text;
    },

    /** Repo trust before the first prompt: the folder's setup state and its
     *  top three reasons, read from config files only. Amber listing only, no
     *  extra confirm (owner decision): Launch stays as it is. */
    async _checkFolderTrust(container) {
        const host = container && container.querySelector ? container.querySelector('#terminals-trust-verdict') : null;
        if (!host || !window.ConfigTrust || !API.configTrustRepoCheck) return;
        const sel = container.querySelector('#terminals-executor');
        const ws = container.querySelector('#terminals-workspace');
        const harness = sel && sel.value;
        const workspace = ws && ws.value ? ws.value.trim() : '';
        const seq = (this._trustSeq = (this._trustSeq || 0) + 1);
        if (!harness || !workspace || this._mode === 'link') { host.hidden = true; host.innerHTML = ''; return; }
        let v = null;
        let failed = false;
        try { v = await API.configTrustRepoCheck(harness, workspace); } catch (e) { failed = !/Folder not found/.test((e && e.message) || ''); }
        if (seq !== this._trustSeq) return;
        // A check that failed is shown as such, never hidden.
        if (!v && failed) v = ConfigTrust.unparsedVerdict(harness);
        if (!v) { host.hidden = true; host.innerHTML = ''; return; }
        v.workspace = workspace;
        host.innerHTML = ConfigTrust.verdictHtml(v);
        host.hidden = false;
        ConfigTrust.bind(host, () => this._checkFolderTrust(container));
    },

    // --- link a session that runs outside the app -----------------------

    /** Switch the launch form between spawning a task here and linking a
     *  harness session the user started in their own terminal. Only the
     *  fields and the submit verb change: the harness select, the folder and
     *  the title mean the same thing in both modes. */
    /** The same action as the form beside it, spelled for a shell.
     *
     *  Built from what the form currently holds rather than shown as a generic
     *  example, so it can be copied and run as it stands. It sits in a shut
     *  drawer: this is a thing to discover once, not a thing to read on every
     *  launch, and the form is the primary path.
     *
     *  `sv-monitor`, not `sv`: that is the console script setup.py installs,
     *  and printing a command that is not on anyone's PATH would be worse than
     *  printing none.
     */
    CLI_BIN: 'sv-monitor session',

    _cliQuote(value) {
        const v = String(value == null ? '' : value);
        if (!v) return v;
        // A leading dash is quoted even when every character is otherwise a
        // bare word: a folder or title called "--all" would be emitted
        // unquoted here and then parsed as an OPTION by whatever the person
        // pastes it into, which is a different command from the one this line
        // claims to be. Quoting costs two characters and removes the class.
        if (v.startsWith('-')) return `'${v.replace(/'/g, `'\\''`)}'`;
        // Otherwise single quotes unless the value contains one, which a real
        // folder name can. Bare only when there is provably nothing for a
        // shell to do.
        if (/^[A-Za-z0-9_@%+=:,.\/-]+$/.test(v)) return v;
        return `'${v.replace(/'/g, `'\\''`)}'`;
    },

    _renderCliHint(container) {
        const root = container || this._container || document;
        const el = root.querySelector ? root.querySelector('#terminals-cli-cmd') : null;
        if (!el) return;
        const val = (id) => {
            const node = root.querySelector(`#${id}`);
            return node && node.value ? String(node.value).trim() : '';
        };
        const harness = val('terminals-executor') || 'claude-code';
        const title = val('terminals-title');
        const lines = [`${this.CLI_BIN} list`];
        if (this._mode === 'link') {
            const session = val('terminals-session-id') || 'SESSION_ID';
            let cmd = `${this.CLI_BIN} link ${harness} ${this._cliQuote(session)}`;
            const folder = val('terminals-workspace');
            if (folder) cmd += ` --folder ${this._cliQuote(folder)}`;
            if (title) cmd += ` --title ${this._cliQuote(title)}`;
            lines.push(cmd);
        } else {
            const folder = val('terminals-workspace') || '.';
            let cmd = `${this.CLI_BIN} launch ${harness} ${this._cliQuote(folder)}`;
            if (title) cmd += ` --title ${this._cliQuote(title)}`;
            lines.push(cmd);
        }
        el.textContent = lines.join('\n');
    },

    _setLaunchMode(container, mode) {
        this._mode = mode === 'link' ? 'link' : 'launch';
        const link = this._mode === 'link';
        const launchBtn = container.querySelector('#terminals-mode-launch');
        const linkBtn = container.querySelector('#terminals-mode-link');
        const setActive = (btn, on) => {
            if (!btn) return;
            btn.classList[on ? 'add' : 'remove']('is-active');
            btn.setAttribute('aria-pressed', on ? 'true' : 'false');
        };
        setActive(launchBtn, !link);
        setActive(linkBtn, link);
        const field = container.querySelector('#terminals-session-field');
        if (field) field.hidden = !link;
        const list = container.querySelector('#terminals-unlinked');
        if (list) list.hidden = !link;
        const submit = container.querySelector('#terminals-launch-submit');
        if (submit) submit.textContent = link ? 'Link session' : 'Launch task';
        const err = container.querySelector('#terminals-launch-error');
        if (err) err.hidden = true;
        this._showExecutorState(container);
        this._renderCliHint(container);
        if (link) {
            container.querySelector('#terminals-session-id')?.focus();
            this._loadUnlinked();
        }
    },

    async _loadUnlinked() {
        try {
            const r = await API.terminalsUnlinkedSessions();
            this._unlinked = r.items || [];
        } catch (e) {
            this._unlinked = [];
        }
        this._renderUnlinked();
    },

    _renderUnlinked() {
        const el = document.getElementById('terminals-unlinked');
        if (!el) return;
        const rows = this._unlinked || [];
        if (!rows.length) {
            el.innerHTML = '<span class="terminals-empty">No unlinked sessions reported in the last 24 hours.</span>';
            return;
        }
        el.innerHTML = rows.map(r => {
            const short = String(r.session_id || '').slice(0, 8);
            const calls = `${r.calls || 0} call${r.calls === 1 ? '' : 's'}`;
            const folder = r.workspace ? this._shortPath(r.workspace) : '';
            return `
              <div class="terminals-unlinked-row">
                <span class="terminals-unlinked-harness">${this._esc(r.label || r.executor_id)}</span>
                <span class="terminals-unlinked-id" title="${this._esc(r.session_id)}">${this._esc(short)}</span>
                <span class="terminals-unlinked-when">${this._esc(this._ago(r.last_at))}</span>
                <span class="terminals-unlinked-calls">${this._esc(calls)}</span>
                <span class="terminals-unlinked-folder" title="${this._esc(r.workspace || '')}">${this._esc(folder)}</span>
                <button type="button" class="btn btn-sm terminals-unlinked-link" data-session-id="${this._esc(r.session_id)}" data-executor-id="${this._esc(r.executor_id)}" data-workspace="${this._esc(r.workspace || '')}">Link</button>
              </div>`;
        }).join('');
        el.querySelectorAll('.terminals-unlinked-link').forEach(b => {
            b.onclick = async () => {
                const container = this._container || document;
                const sel = container.querySelector('#terminals-executor');
                if (sel) sel.value = b.dataset.executorId;
                const sid = container.querySelector('#terminals-session-id');
                if (sid) sid.value = b.dataset.sessionId;
                const ws = container.querySelector('#terminals-workspace');
                if (ws && b.dataset.workspace) ws.value = b.dataset.workspace;
                await this._submitLink(container);
            };
        });
    },

    async _submitLink(container) {
        // One link at a time. The backend serialises the read-then-insert so
        // a double submit cannot make two rows, but it would still turn the
        // second click into a "already on the board" error the user never
        // asked for, so the form stops accepting one.
        if (this._linking) return;
        const err = container.querySelector('#terminals-launch-error');
        if (err) err.hidden = true;
        const sel = container.querySelector('#terminals-executor');
        const executor = sel ? sel.value : '';
        const chosen = this._executors.find(e => e.id === executor);
        const fail = (msg) => { if (err) { err.textContent = msg; err.hidden = false; } };
        // A linked session needs the harness installed so its label and
        // Guard install path are real, but not governed: linking an
        // ungoverned session is exactly how the user gets it governed.
        if (!chosen || chosen.installed === false) {
            fail((chosen && chosen.hint) || 'This harness is not installed.');
            return;
        }
        const sessionEl = container.querySelector('#terminals-session-id');
        const sessionId = sessionEl ? sessionEl.value.trim() : '';
        if (!sessionId) { fail('Paste the harness session id.'); return; }
        const wsEl = container.querySelector('#terminals-workspace');
        const workspace = wsEl ? wsEl.value.trim() : '';
        const titleEl = container.querySelector('#terminals-title');
        const title = titleEl ? titleEl.value.trim() : '';
        this._linking = true;
        this._setLinkingDisabled(container, true);
        try {
            const task = await API.terminalsLink(executor, sessionId, workspace, title);
            const form = container.querySelector('#terminals-launch');
            if (form) form.hidden = true;
            await this._refreshTasks();
            if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
            await this._attach(task.id);
        } catch (e) {
            fail(e.message || 'Could not link that session.');
        } finally {
            this._linking = false;
            this._setLinkingDisabled(container, false);
        }
    },

    /** Hold the submit and every picker Link button while one link is in
     *  flight, so a second click cannot race the first. */
    _setLinkingDisabled(container, on) {
        const submit = container.querySelector('#terminals-launch-submit');
        if (submit) submit.disabled = on;
        const list = document.getElementById('terminals-unlinked');
        if (list && list.querySelectorAll) {
            list.querySelectorAll('.terminals-unlinked-link').forEach(b => { b.disabled = on; });
        }
    },

    // --- adopt a running session from the board --------------------------
    //
    // The link form above answers "I know a session exists, put it on the
    // board". This answers the question nobody thinks to ask: a session is
    // reporting tool calls into the audit trail right now and the board is
    // silent about it. Same endpoints, one click, no form.

    /** Refresh the adoptable list, at most once per ADOPT_POLL_MS.
     *
     *  Called from the 3 s task cycle, so the throttle is the whole point:
     *  unlinked_sessions() aggregates tool_call_audit, which is the busiest
     *  table the app owns. */
    async _maybeLoadAdoptable() {
        const now = Date.now();
        if (now - (this._adoptAt || 0) < this.ADOPT_POLL_MS) return;
        // Stamped before the await, never after: a request slower than the
        // window would otherwise let the next tick queue a second one behind
        // it, which is exactly the pile-up the throttle exists to prevent.
        this._adoptAt = now;
        const gen = this._gen;
        try {
            const r = await API.terminalsUnlinkedSessions();
            if (gen !== this._gen) return;
            this._adoptable = r.items || [];
        } catch (e) {
            if (gen !== this._gen) return;
            // Swallowed, never rethrown: _refreshTasks awaits this, and an
            // offer the user did not ask for must not take the board down.
            this._adoptable = [];
        }
        this._renderAdoptable();
    },

    /** The dismissed session ids, pruned to the TTL on every read so the key
     *  cannot grow for the life of the install.
     *
     *  Anything that is not v: 1 is dropped rather than migrated, the same
     *  way _restoreGov() drops a foreign shape: a key we cannot vouch for is
     *  not worth guessing at when the cost of guessing wrong is hiding a
     *  session the person wanted to see. */
    _adoptDismissed() {
        const store = this._store();
        if (!store) return {};
        let saved = null;
        try {
            const raw = store.getItem(this.ADOPT_DISMISS_KEY);
            saved = raw ? JSON.parse(raw) : null;
        } catch (e) { return {}; /* unreadable or not ours */ }
        if (!saved || saved.v !== this.ADOPT_DISMISS_V) return {};
        if (!saved.ids || typeof saved.ids !== 'object') return {};
        const cutoff = Date.now() - this.ADOPT_DISMISS_TTL_MS;
        const kept = {};
        for (const id of Object.keys(saved.ids)) {
            const at = saved.ids[id];
            if (typeof at === 'number' && isFinite(at) && at >= cutoff) kept[id] = at;
        }
        return kept;
    },

    /** Dismiss one session, not the panel. A day of Claude Code conversations
     *  is a day of new session ids, so a global "hide this" would silence
     *  tomorrow's sessions too. */
    _adoptDismiss(sessionId) {
        if (!sessionId) return;
        const ids = this._adoptDismissed();
        ids[sessionId] = Date.now();
        const store = this._store();
        if (store) {
            try {
                store.setItem(this.ADOPT_DISMISS_KEY, JSON.stringify({ v: this.ADOPT_DISMISS_V, ids }));
            } catch (e) { /* storage unavailable or full */ }
        }
        this._renderAdoptable();
    },

    /** What the panel would show: dismissed ids removed, most recent first. */
    _adoptRows() {
        const dismissed = this._adoptDismissed();
        return (this._adoptable || [])
            .filter(r => r && r.session_id && !Object.prototype.hasOwnProperty.call(dismissed, r.session_id))
            .slice()
            .sort((a, b) => (Date.parse(b.last_at) || 0) - (Date.parse(a.last_at) || 0));
    },

    /** Forget one row without waiting for the next fetch. Twenty seconds of a
     *  row you just adopted still sitting there reads as a click that did
     *  nothing, so the local list is corrected and the clock reset. */
    _dropAdoptable(sessionId) {
        this._adoptable = (this._adoptable || []).filter(r => r.session_id !== sessionId);
        this._adoptAt = 0;
    },

    _renderAdoptable() {
        const el = document.getElementById('terminals-adopt');
        if (!el) return;
        const rows = this._adoptRows();
        if (!rows.length) {
            // Nothing to offer means no panel at all, not an empty-state box:
            // the board's job is the task list, and this sits above it.
            this._adoptError = null;
            el.hidden = true;
            el.innerHTML = '';
            this._renderBoardSummary(this._lastShown || []);
            return;
        }
        const more = rows.length > this.ADOPT_PREVIEW;
        const shown = this._adoptExpanded ? rows : rows.slice(0, this.ADOPT_PREVIEW);
        const body = shown.map(r => {
            const calls = `${r.calls || 0} call${r.calls === 1 ? '' : 's'}`;
            const known = this._knownWorkspace(r.workspace);
            const folder = known ? this._shortPath(known) : 'folder not reported';
            // The same eight characters the unlinked list shows. Two sessions
            // of one harness in one folder are otherwise identical rows, and a
            // row whose folder was never reported has nothing else naming it
            // at all. It is also what the harness itself calls the session, so
            // it is the handle a person can match against `--resume`.
            const short = String(r.session_id || '').slice(0, 8);
            return `
              <div class="terminals-adopt-row">
                <span class="terminals-adopt-harness">${this._esc(r.label || r.executor_id)}</span>
                <span class="terminals-adopt-folder" title="${this._esc(r.workspace || '')}">${this._esc(folder)}</span>
                <span class="terminals-adopt-sid" title="${this._esc(r.session_id || '')}">${this._esc(short)}</span>
                <span class="terminals-adopt-when">${this._esc(this._ago(r.last_at))}</span>
                <span class="terminals-adopt-calls">${this._esc(calls)}</span>
                <button type="button" class="btn btn-sm btn-primary terminals-adopt-govern" data-session-id="${this._esc(r.session_id)}">Govern</button>
                <button type="button" class="btn btn-sm terminals-adopt-dismiss" data-session-id="${this._esc(r.session_id)}" aria-label="Dismiss this session">Dismiss</button>
              </div>`;
        }).join('');
        const toggle = more
            ? `<button type="button" class="terminals-adopt-more">${this._esc(this._adoptExpanded ? 'Show fewer' : `Show all ${rows.length}`)}</button>`
            : '';
        const error = this._adoptError
            ? `<div class="terminals-adopt-error">${this._esc(this._adoptError)}</div>`
            : '';
        const reviewOpen = !!this._adoptReviewOpen;
        el.hidden = !reviewOpen;
        this._renderBoardSummary(this._lastShown || []);
        el.innerHTML = `
          <div class="terminals-adopt-body" id="terminals-adopt-body"${reviewOpen ? '' : ' hidden'}>
          <div class="terminals-adopt-head">
            <span class="terminals-adopt-title">Running outside SecureVector</span>
            <span class="terminals-adopt-count">${this._esc(rows.length)}</span>
          </div>
          <p class="terminals-adopt-note">These sessions are reporting in but are not on your board yet.</p>
          ${body}${toggle}${error}
          </div>`;
        el.querySelectorAll('.terminals-adopt-govern').forEach(b => {
            b.onclick = () => {
                // Looked up by id rather than carried on the element: the row
                // the click means is the one currently held, not whatever the
                // markup was built from a render ago.
                const row = (this._adoptable || []).find(r => r.session_id === b.dataset.sessionId);
                if (row) this._governSession(row, b);
            };
        });
        el.querySelectorAll('.terminals-adopt-dismiss').forEach(b => {
            b.onclick = () => this._adoptDismiss(b.dataset.sessionId);
        });
        const moreBtn = el.querySelector('.terminals-adopt-more');
        // Expansion is a glance, not a preference: deliberately not persisted,
        // so the panel is back to three rows on the next visit.
        if (moreBtn) moreBtn.onclick = () => { this._adoptExpanded = !this._adoptExpanded; this._renderAdoptable(); };
    },

    /** request() throws a plain Error and does not attach the HTTP status
     *  (api.js identifies its own 401/403 by message for the same reason), so
     *  the 409 is recognised by the detail the backend sends. e.status is
     *  honoured first in case a caller ever starts attaching one. */
    _adoptIsAlreadyLinked(e) {
        if (e && e.status === 409) return true;
        return ((e && e.message) || '') === 'This session is already on the board.';
    },

    /** Put one reported session on the board, with no form in the way.
     *
     *  _submitLink() cannot serve this: it reads the launch form's inputs and
     *  writes its errors into the form's error line, and none of that DOM
     *  exists while the form is closed. This calls the same endpoint through
     *  API.terminalsLink() directly. */
    async _governSession(row, btn) {
        // One adopt at a time, page wide. The backend serialises the
        // read-then-insert so a double click cannot make two rows, but it
        // would still answer the second click with an "already on the board"
        // error the person never asked for.
        if (this._governingId) return;
        if (!row || !row.session_id) return;
        const chosen = this._executors.find(e => e.id === row.executor_id);
        // Installed, because the link needs a real harness label and Guard
        // install path. Deliberately NOT governed: adopting an ungoverned
        // session is precisely how a person gets it governed.
        if (!chosen || chosen.installed === false) {
            this._adoptError = (chosen && chosen.hint) || 'This harness is not installed.';
            this._renderAdoptable();
            return;
        }
        this._governingId = row.session_id;
        this._adoptError = null;
        if (btn) { btn.disabled = true; btn.textContent = 'Adopting…'; }
        try {
            await API.terminalsLink(row.executor_id, row.session_id, row.workspace || '', '');
            this._dropAdoptable(row.session_id);
            await this._refreshTasks();
            if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
        } catch (e) {
            if (this._adoptIsAlreadyLinked(e)) {
                // Someone, or another window, got there first. The row has
                // done its job; an error the person cannot act on is worse
                // than quietly agreeing with what already happened.
                this._dropAdoptable(row.session_id);
                await this._refreshTasks();
                if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
            } else {
                this._adoptError = (e && e.message) || 'Could not govern that session.';
                if (btn) { btn.disabled = false; btn.textContent = 'Govern'; }
            }
        } finally {
            this._governingId = null;
            this._renderAdoptable();
        }
    },

    DR_REFRESH_MS: 15000,
    _drAt: 0,
    _drData: null,

    /** Sessions to review, from the Agent Detection & Response summary. */
    _drToReview() {
        const d = this._drData;
        return Math.max(0, Number(d && d.detect && d.detect.to_review) || 0);
    },

    /** Rides the existing task refresh; the summary itself is fetched at most
     *  every DR_REFRESH_MS. A failed read hides the count and logs nothing. */
    async _refreshDr() {
        const now = Date.now();
        if (this._drAt && now - this._drAt < this.DR_REFRESH_MS) return;
        this._drAt = now;
        const gen = this._gen;
        let data = null;
        try { data = await (API.detectionResponseSummaryQuiet || API.detectionResponseSummary).call(API); } catch (e) { data = null; }
        let modes = null;
        try { modes = API.terminalsRungModes ? await API.terminalsRungModes() : null; } catch (e) { modes = null; }
        if (gen !== this._gen) return;
        this._drData = data && data.detect ? data : null;
        this._rungModes = modes && Array.isArray(modes.modes) ? modes.modes : null;
        this._renderTaskList();
    },

    async _refreshTasks() {
        const gen = this._gen;
        try {
            const r = await API.terminalsTasks();
            this._tasks = r.items || [];
            this._error = null;
        } catch (e) {
            this._error = e.message;
            // Refused (this page is not on localhost): stop polling and say so.
            if (API.terminalsRefused && this._container) {
                clearInterval(this._pollTimer);
                clearInterval(this._railTimer);
                this._pollTimer = null;
                this._railTimer = null;
                if (gen === this._gen) this._renderLocalOnly(this._container);
                return;
            }
        }
        if (gen !== this._gen) return;
        // The JIT inbox is the source of truth for work that needs a human.
        // Keep this separate from a generic `blocked` harness notification:
        // only a task with a pending, session-matched approval gets the
        // actionable row badge.
        try {
            const jit = await API.getJitRequests('pending');
            this._pendingApprovalSessions = new Set(
                (jit.items || []).map(r => r.session_id).filter(Boolean)
            );
            this._pendingApprovalKinds = new Set(
                this._unmatchedApprovals(jit.items || []).map(r => r.runtime_kind).filter(Boolean)
            );
            this._heldBySession = this._heldMap(jit.items || []);
        } catch (e) {
            // A temporary inbox failure must not make task attachment or the
            // task list unavailable. Avoid showing a stale approval badge.
            this._pendingApprovalSessions = new Set();
            this._pendingApprovalKinds = new Set();
            this._heldBySession = new Map();
        }
        if (gen !== this._gen) return;
        this._refreshDr();
        this._renderTaskList();
        this._renderPaneHeads();
        this._checkDragAlive();
        const sig = this._tasks.map(t => t.id + ':' + this._taskState(t).kind).join('|');
        if (sig !== this._railSig) {
            this._railSig = sig;
            if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
        }
        this._renderAttachedHead();
        // Rides the task cycle but on its own much slower clock, and never
        // throws: the board is the page, the adopt panel is an offer.
        await this._maybeLoadAdoptable();
        if (gen !== this._gen) return;
        await this._maybeLoadTaskHealth();
        if (gen !== this._gen) return;
        // A stored layout is rebuilt once per mount, and only now: pruning it
        // needs the task list, and it has to settle before the reconcile below
        // decides whether the stored task id still wants attaching.
        if (!this._layoutRestored) {
            this._layoutRestored = true;
            if (this._wantBoard) {
                // Asked for the board, so the stored panes are not what the
                // user wants back; forget them rather than reopen their sockets.
                this._wantBoard = false;
                this._clearStoredLayout();
            } else {
                // `sv-agent-task-id` carries two meanings on one key: the rail
                // writes it to ASK for a task, and _focusPane writes it to
                // REMEMBER which pane has the focus. The restore focuses a
                // pane, so it would answer the rail's question with the old
                // task and the ask would be lost. Hold the request across the
                // restore and put it back.
                const asked = sessionStorage.getItem('sv-agent-task-id');
                await this._restoreLayout();
                if (gen !== this._gen) return;
                if (asked && sessionStorage.getItem('sv-agent-task-id') !== asked) {
                    try { sessionStorage.setItem('sv-agent-task-id', asked); } catch (e) { /* storage unavailable */ }
                }
            }
        }
        this._pruneLayoutToTasks();
        // This must run before the reconcile block below: _attach() is what
        // writes the stored id, so the reconcile block needs to see that
        // write (or the lack of one) already settled.
        const requested = sessionStorage.getItem('sv-agent-task-id');
        if (requested && requested !== this._attached && this._tasks.some(task => task.id === requested)) {
            this._attach(requested);
        } else if (!this._error && requested && !this._tasks.some(task => task.id === requested)) {
            // The stored id names a task that no longer exists server-side;
            // nothing will ever re-attach it, so drop the stale key.
            try { sessionStorage.removeItem('sv-agent-task-id'); } catch (e) { /* storage unavailable */ }
            if (window.Sidebar?.setActive) Sidebar.setActive('terminals');
        }
        // the rail Agent Tasks row clears the stored id without touching this
        // page's DOM, so a poll tick must notice and detach on its behalf.
        if (this._attached && !sessionStorage.getItem('sv-agent-task-id')) {
            this._detach();
            this._clearStoredLayout();
            const attachedBody = document.getElementById('terminals-attached-body');
            if (attachedBody) attachedBody.innerHTML = this.STAGE_EMPTY_HTML;
            if (window.Sidebar?.setActive) Sidebar.setActive('terminals');
            this._renderAttachedHead();
            this._renderTaskList();
        }
    },

    OTHER_FOLDER: 'Other',
    FOLDERS_KEY: 'sv.terminals.collapsed_folders',

    /** Basename of the task's known workspace, or "Other" when it has none. */
    _folderName(t) {
        const known = this._knownWorkspace(t && t.workspace);
        if (!known) return this.OTHER_FOLDER;
        const parts = String(known).split(/[\\/]/).filter(Boolean);
        return parts.length ? parts[parts.length - 1] : this.OTHER_FOLDER;
    },

    _collapsedFolders() {
        try {
            const store = this._store();
            const raw = store ? store.getItem(this.FOLDERS_KEY) : null;
            const arr = raw ? JSON.parse(raw) : [];
            return new Set(Array.isArray(arr) ? arr.filter(x => typeof x === 'string') : []);
        } catch (e) { return new Set(); }
    },

    _saveCollapsedFolders(set) {
        try {
            const store = this._store();
            if (store) store.setItem(this.FOLDERS_KEY, JSON.stringify([...set]));
        } catch (e) { /* a preference, not state worth failing over */ }
    },

    /** Compact age since the session started: 40s, 12m, 3h, 2d. */
    _compactAge(iso) {
        const start = Date.parse(iso);
        if (!start) return '';
        const sec = Math.max(0, Math.floor((Date.now() - start) / 1000));
        if (sec < 60) return `${sec}s`;
        const m = Math.floor(sec / 60);
        if (m < 60) return `${m}m`;
        const h = Math.floor(m / 60);
        if (h < 24) return `${h}h`;
        return `${Math.floor(h / 24)}d`;
    },

    /** One facts line per row: cost, tool calls, blocked count, age. Parts
     *  with no data are left out. Only a blocked count above zero is coloured. */
    _factsHtml(t) {
        const parts = [];
        // A parent that delegated shows its spend rolled up over its children.
        const rolled = typeof t.spend_total_usd === 'number';
        const cost = this._fmtSpend(rolled ? t.spend_total_usd : t.spend_usd);
        if (cost) parts.push(`<span class="terminals-task-spend" title="${rolled ? 'Including delegated sessions' : this._esc(String(t.spend_requests || 0)) + ' priced request(s) for this session'}">${this._esc(cost)}</span>`);
        const unmonitored = t.origin !== 'linked' && (!!t.guard_warning || t.governed_at_launch === false);
        if (unmonitored) parts.push('<span class="terminals-task-setup is-amber" title="SecureVector did not watch this session">not monitored</span>');
        else if (typeof t.tool_calls === 'number') parts.push(`<span class="terminals-task-calls">${this._esc(t.tool_calls)} ${t.tool_calls === 1 ? 'call' : 'calls'}</span>`);
        if (!unmonitored && typeof t.blocked_calls === 'number') {
            parts.push(`<span class="terminals-task-blocked${t.blocked_calls > 0 ? ' is-danger' : ''}">${this._esc(t.blocked_calls)} blocked</span>`);
        }
        // Unusual activity: neutral when low, amber when worth a look, red
        // when high (the band is a security state). Observe only.
        if (typeof t.drift_score === 'number') {
            const band = t.drift_band === 'high' || t.drift_band === 'watch' ? t.drift_band : 'calm';
            const w = this._band(band);
            parts.push(`<span class="terminals-task-drift is-${band}" title="Unusual activity score ${this._esc(t.drift_score)}">unusual activity ${w}</span>`);
        }
        if (t.worktree_branch) {
            parts.push(`<span class="terminals-task-worktree" title="${this._esc(t.run_dir || '')}">worktree, ${this._esc(t.worktree_branch)}</span>`);
        } else if (t.run_dir) {
            parts.push(`<span class="terminals-task-worktree" title="${this._esc(t.run_dir)}">in parent's worktree</span>`);
        }
        // Agent config: one amber chip, only when it changed.
        const setup = window.ConfigTrust ? ConfigTrust.factsPart(t) : '';
        if (setup) parts.push(setup);
        const age = this._compactAge(t.created_at);
        if (age) parts.push(`<span class="terminals-task-age">${this._esc(age)}</span>`);
        if (!parts.length) return '';
        const plain = parts.map(x => x.replace(/<[^>]*>/g, '')).join(' \u00b7 ');
        return `<span class="terminals-task-facts${setup ? ' is-wrap' : ''}" title="${this._esc(plain)}">${parts.join('<span class="terminals-task-facts-sep" aria-hidden="true"> · </span>')}</span>`;
    },

    // --- worktree isolation: the card's line after the task has ended ------

    _plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; },

    _worktreeChangesText(t) {
        const files = Number(t.worktree_dirty) || 0;
        const commits = Number(t.worktree_commits) || 0;
        const bits = [];
        if (files) bits.push(this._plural(files, 'file changed', 'files changed'));
        if (commits) bits.push(this._plural(commits, 'commit', 'commits'));
        return bits.join(', ');
    },

    _worktreeBlockHtml(t) {
        if (!t || !t.worktree_branch) return '';
        const id = this._esc(t.id);
        const note = this._worktreeNotes && this._worktreeNotes[t.id];
        const noteHtml = note ? `<span class="terminals-worktree-note" role="status">${this._esc(note)}</span>` : '';
        const busy = !!(this._worktreeBusy && this._worktreeBusy.has(t.id));
        const dis = busy ? ' disabled' : '';
        if (t.worktree_state === 'removing') {
            return `<div class="terminals-task-worktreebox"><span>Removing worktree...</span><button type="button" class="terminals-worktree-btn" disabled>Remove worktree</button></div>`;
        }
        if (t.worktree_state !== 'kept' || !this._isNewestOnBranch(t)) {
            return noteHtml ? `<div class="terminals-task-worktreebox">${noteHtml}</div>` : '';
        }
        const ask = this._worktreeAsk && this._worktreeAsk.id === t.id ? this._worktreeAsk : null;
        if (ask) {
            return `<div class="terminals-task-worktreebox"><span class="terminals-worktree-confirm" role="status">${this._esc(ask.message)}</span>
              <button type="button" class="terminals-worktree-btn" data-worktree-confirm="${id}"${dis}>Remove</button>
              <button type="button" class="terminals-worktree-btn" data-worktree-cancel="${id}"${dis}>Cancel</button></div>`;
        }
        const changes = this._worktreeChangesText(t);
        const line = changes || 'No changes in the worktree. Remove it?';
        const open = changes ? `<button type="button" class="terminals-worktree-btn" data-worktree-open="${id}"${dis}>Open folder</button>` : '';
        return `<div class="terminals-task-worktreebox"><span>${this._esc(line)}</span>${noteHtml}${open}
          <button type="button" class="terminals-worktree-btn" data-worktree-remove="${id}"${dis}>Remove worktree</button></div>`;
    },

    /** Rows that reused one worktree: only the newest row may act on it. */
    _isNewestOnBranch(t) {
        const same = (this._tasks || []).filter(x => x.worktree_branch === t.worktree_branch && x.run_dir === t.run_dir);
        if (same.length < 2) return true;
        const key = (x) => String(x.created_at || '');
        let newest = same[0];
        for (const x of same) if (key(x) > key(newest)) newest = x;
        return newest.id === t.id;
    },

    _armWorktreeAsk(ask) {
        this._worktreeAsk = ask;
        this._worktreeFocusId = ask ? ask.id : null;
        clearTimeout(this._worktreeAskTimer);
        this._worktreeAskTimer = null;
        if (!ask) return;
        this._worktreeAskTimer = setTimeout(() => {
            if (this._worktreeAsk === ask) { this._armWorktreeAsk(null); this._renderTaskList(); }
        }, this.WORKTREE_ASK_MS);
    },

    _pruneWorktreeAsk() {
        const a = this._worktreeAsk;
        if (!a) return;
        const t = (this._tasks || []).find(x => x.id === a.id);
        if (!t || t.worktree_state !== 'kept') this._armWorktreeAsk(null);
    },

    _wireWorktree(el) {
        el.querySelectorAll('[data-worktree-remove]').forEach(b => {
            b.onclick = (ev) => { ev.stopPropagation(); this._removeWorktree(b.dataset.worktreeRemove, false); };
        });
        el.querySelectorAll('[data-worktree-confirm]').forEach(b => {
            b.onclick = (ev) => { ev.stopPropagation(); this._removeWorktree(b.dataset.worktreeConfirm, true); };
        });
        el.querySelectorAll('[data-worktree-cancel]').forEach(b => {
            b.onclick = (ev) => { ev.stopPropagation(); this._armWorktreeAsk(null); this._renderTaskList(); };
        });
        el.querySelectorAll('[data-worktree-open]').forEach(b => {
            b.onclick = async (ev) => {
                ev.stopPropagation();
                try { await API.terminalsWorktreeOpen(b.dataset.worktreeOpen); }
                catch (e) { this._noteWorktree(b.dataset.worktreeOpen, (e && e.message) || 'Could not open the folder.'); this._renderTaskList(); }
            };
        });
        el.querySelectorAll('.terminals-task-worktreebox').forEach(n => { n.onclick = (ev) => ev.stopPropagation(); });
        // Focus the Remove button only when the confirm was just armed.
        if (this._worktreeFocusId) {
            const want = this._worktreeFocusId;
            this._worktreeFocusId = null;
            const btn = Array.from(el.querySelectorAll('[data-worktree-confirm]')).find(b => b.dataset.worktreeConfirm === want);
            if (btn && btn.focus) btn.focus();
        }
    },

    WORKTREE_NOTE_MS: 8000,
    WORKTREE_ASK_MS: 6000,

    _noteWorktree(id, text) {
        this._worktreeNotes = this._worktreeNotes || {};
        this._worktreeNotes[id] = text;
        setTimeout(() => { delete this._worktreeNotes[id]; this._renderTaskList(); }, this.WORKTREE_NOTE_MS);
    },

    async _removeWorktree(id, confirm) {
        this._worktreeBusy = this._worktreeBusy || new Set();
        if (this._worktreeBusy.has(id)) return;
        this._worktreeBusy.add(id);
        this._renderTaskList();
        try {
            const seen = confirm && this._worktreeAsk && this._worktreeAsk.id === id ? this._worktreeAsk.dirty : undefined;
            const res = await API.terminalsWorktreeRemove(id, !!confirm, seen);
            this._armWorktreeAsk(null);
            if (res && res.needs_confirm && !res.removed) {
                const n = Number(res.dirty) || 0;
                const fallback = `${this._plural(n, 'uncommitted file', 'uncommitted files')} will be lost. Ignored files such as build output are deleted too.`;
                this._armWorktreeAsk({ id, dirty: n, message: res.message || fallback });
            } else if (res && res.message) {
                this._noteWorktree(id, res.message);
            }
        } catch (e) {
            this._armWorktreeAsk(null);
            this._noteWorktree(id, (e && e.message) || 'Could not remove the worktree.');
        }
        this._worktreeBusy.delete(id);
        try { await this._refreshTasks(); } catch (e) { this._renderTaskList(); }
        this._renderTaskList();
    },

    _boardNoteHtml() {
        return this._boardNote ? `<div class="terminals-worktree-kept-note" role="status">${this._esc(this._boardNote)}</div>` : '';
    },

    _noteBoard(text) {
        this._boardNote = text;
        clearTimeout(this._boardNoteTimer);
        this._boardNoteTimer = setTimeout(() => { this._boardNote = null; this._renderTaskList(); }, this.WORKTREE_NOTE_MS);
    },

    _renderTaskList() {
        const el = document.getElementById('terminals-task-list');
        if (!el) return;
        this._pruneWorktreeAsk();
        if (this._error) { this._renderBoardSummary([]); el.innerHTML = `<div class="terminals-error">${this._esc(this._error)}</div>`; return; }
        if (!this._tasks.length) {
            this._renderBoardSummary([]);
            el.innerHTML = this._boardNoteHtml() + `<div class="terminals-task-empty">
              <strong>Start your first governed task</strong>
              <span>Choose a harness, then SecureVector keeps its calls and decisions together.</span>
              <button class="btn btn-sm btn-primary" id="terminals-empty-launch">Launch a harness</button>
            </div>`;
            const launch = el.querySelector('#terminals-empty-launch');
            if (launch) launch.onclick = () => document.getElementById('terminals-launch-btn')?.click();
            return;
        }
        const query = this._taskQuery;
        const shown = query ? this._tasks.filter(t =>
            [t.title, t.workspace, t.executor_id, t.status].some(value => String(value || '').toLowerCase().includes(query))
        ) : this._tasks;
        if (!shown.length) {
            this._renderBoardSummary([]);
            el.innerHTML = '<div class="terminals-task-empty"><strong>No matching tasks</strong><span>Try a task name, workspace, harness, or state.</span></div>';
            return;
        }
        this._renderBoardSummary(shown);
        // Cards are grouped under collapsible folder headers (name and count).
        // Within a folder they sort newest first; the folder also stays on
        // each card, so a card read on its own still says where it runs.
        const byFolder = [...shown].sort((a, b) => {
            const fa = String(a.workspace || ''), fb = String(b.workspace || '');
            if (fa !== fb) return fa < fb ? -1 : 1;
            return String(b.created_at || '').localeCompare(String(a.created_at || ''));
        });
        // Cards are collected per folder name (basename of the workspace) and
        // wrapped in a collapsible group below. A task with no known folder
        // goes under "Other", which always sorts last.
        const groups = new Map();
        const cardsOf = (t) => {
            const name = this._folderName(t);
            if (!groups.has(name)) groups.set(name, { name, cards: [], held: [], child: [], attached: false });
            return groups.get(name);
        };
        {
            // Delegated children follow their parent, in the parent's folder.
            const nested = window.DelegationUI ? DelegationUI.nest(byFolder) : { list: byFolder, parentOf: new Map(), kidsOf: new Map() };
            const folded = window.DelegationUI ? DelegationUI.collapsed() : new Set();
            const visibleList = window.DelegationUI ? DelegationUI.visible(nested, folded, this._attached) : nested.list;
            for (const t of visibleList) {
                const deleg = nested.parentOf.get(t.id) || null;
                const kidCount = (nested.kidsOf.get(t.id) || []).length;
                const delegPos = deleg ? DelegationUI.position(nested, t) : null;
                const lookup = deleg || (t.parent_task_id ? (this._tasks || []).find(x => x.id === t.parent_task_id) || null : null);
                const active = t.id === this._attached ? ' is-attached' : '';
                const state = this._taskState(t);
                // A linked session that ended can carry the folder placeholder
                // rather than a path, and relaunch spawns into the folder. No
                // real folder, no offer: the alternative is a button whose only
                // outcome is "Workspace folder does not exist".
                const canRelaunch = this._isEnded(t) && !!this._knownWorkspace(t.workspace) && !t.workspace_reported;
                // The launching state lives on the page, not on the button: the
                // 3 s poll rebuilds every card, and a disabled flag set on the
                // old DOM node would be gone by the next tick, leaving a live
                // Relaunch button over an already-running launch.
                const relaunching = this._relaunchingId === t.id;
                const relaunch = canRelaunch
                    ? `<button class="terminals-task-relaunch" data-relaunch-id="${this._esc(t.id)}" aria-label="Relaunch task" title="Relaunch with the same harness and folder"${relaunching ? ' disabled' : ''}>${relaunching ? 'Launching…' : '↻'}</button>` : '';
                // A linked row is always removable. The app owns no process for a
                // session started in someone's own terminal, so there is nothing
                // to stop first, and its status is derived from the audit trail:
                // it sits at working or idle until the harness reports an end,
                // which most never do. Gating it the way a launched task is
                // gated strands an adopted session on the board for good.
                const isLinked = t.origin === 'linked';
                const canRemove = isLinked || !['starting', 'working', 'blocked', 'idle'].includes(t.status);
                const verb = isLinked ? 'Unlink' : 'Remove';
                const ask = isLinked
                    ? 'Stop governing this session? Its audit trace is kept.'
                    : 'Remove from the board? Its audit trace is kept.';
                const hint = isLinked
                    ? 'Stop governing this session; it keeps running in your own terminal and the audit record remains'
                    : 'Remove from board; the audit record remains';
                const removable = canRemove
                    ? (this._removeConfirmId === t.id
                        ? `<span class="terminals-task-confirm">${this._esc(ask)} <button type="button" class="terminals-task-confirm-yes" data-confirm-remove-id="${this._esc(t.id)}">${this._esc(verb)}</button><button type="button" class="terminals-task-confirm-no" data-cancel-remove-id="${this._esc(t.id)}">Keep</button></span>`
                        : `<button class="terminals-task-remove" data-remove-id="${this._esc(t.id)}" title="${this._esc(hint)}">${this._esc(verb)}</button>`)
                    : '';
                const elapsed = this._elapsed(t.created_at, t.ended_at);
                const guard = this._guardState(t);
                // A linked row used to say "linked" three times on one card:
                // as a chip beside the title, as the activity line, and again
                // as the guard chip. The activity line is the one that carries
                // no extra information when it only repeats a label already on
                // the card, so it is the one that goes. Dropping it also gets
                // the card a line shorter, which is the whole point of a board.
                const activity = this._activityLine(t);
                const doing = activity && activity.toLowerCase() !== String(guard.label || '').toLowerCase()
                    ? `<span class="terminals-task-doing" title="${this._esc(activity)}">${this._esc(activity)}</span>`
                    : '';
                // Absent until something has actually been billed: "$0.00" and
                // "nothing priced yet" look identical at a glance and only one
                // is usually true. Neutral, never coloured: colour is security
                // state, and spend is not one.
                // Unverified is not a failure and not a security verdict: the
                // session may be perfectly healthy. What it says is that this
                // row's liveness is standing on a file's mtime rather than on
                // a governed call, so nothing is watching. It must never look
                // the same as "quiet", which is the trap it exists to close.
                const unver = t.verified === false
                    ? `<span class="terminals-task-unverified" title="${this._esc(t.verified_reason || '')}" aria-label="Unverified: ${this._esc(t.verified_reason || '')}">unverified</span>`
                    : '';
                // Run health from the task's newest run: neutral badges, a
                // failing one may be amber. Stuck: working with no activity.
                const health = this._taskHealthHtml(t);
                const stuckMin = this._stuckMinutes(t);
                const stuck = stuckMin != null
                    ? `<span class="terminals-task-stuck" title="Working, with no new tool call or transcript write">no activity for ${this._esc(String(stuckMin))} min</span>`
                    : '';
                const facts = this._factsHtml(t) + this._heldLineHtml(t);
                // Beside the drift and setup facts (which sit inside the card
                // button, so the link lives in the actions row instead).
                const drLink = this._drLinkHtml(t, 'terminals-task-dr');
                const branch = typeof t.branch === 'string' && t.branch
                    ? `<span class="terminals-task-branch" title="${this._esc(t.branch)}">${this._esc(t.branch)}</span>` : '';
                const grp = cardsOf(deleg || t);
                if (t.id === this._attached) grp.attached = true;
                const cross = deleg && DelegationUI.crossAgent(t.executor_id, deleg.executor_id);
                const delegFrom = window.DelegationUI && (deleg || t.parent_task_id)
                    ? DelegationUI.fromHtml(t, lookup, !!deleg).replace('</div>', (cross ? ' ' + DelegationUI.crossHtml() : '') + '</div>') : '';
                const delegLine = window.DelegationUI ? DelegationUI.summaryLineHtml(t, kidCount, folded.has(t.id)) : '';
                const wrapOpen = delegPos ? `<div class="deleg-child is-${delegPos}">` : '';
                const wrapClose = delegPos ? '</div>' : '';
                grp.held.push(this._heldCount(t) > 0);
                grp.child.push(!!deleg);
                grp.cards.push(`${wrapOpen}
                  <article class="terminals-task${active}${deleg ? ' is-delegated' : ''}" data-id="${this._esc(t.id)}">
                    ${delegFrom}
                    <button class="terminals-task-select" data-id="${this._esc(t.id)}" aria-label="Open ${this._esc(t.title || this._label(t.executor_id))}">
                      <span class="terminals-task-title-row">${window.TaskAvatar ? TaskAvatar.html(this._avatarOpts(t, { id: t.id, harness: t.executor_id, state: state.kind, size: 44 })) : ''}<span class="terminals-task-title">${this._esc(t.title || this._label(t.executor_id))}</span>${t.origin === 'linked' ? '<span class="terminals-task-linked">linked</span>' : ''}</span>
                      <span class="terminals-task-sub" title="${this._esc(state.detail)}">${this._esc(this._label(t.executor_id))} · ${this._esc(state.label)}</span>
                      ${doing}
                      <span class="terminals-task-folder" title="${this._esc(t.workspace || 'This session never reported a working folder')}">${this._esc(this._knownWorkspace(t.workspace) ? this._shortPath(this._knownWorkspace(t.workspace)) : 'Folder not reported')}</span>
                      ${this._folderNote(t) ? `<span class="terminals-task-folder-note" style="font-size: 10.5px; color: var(--text-muted, #94a3b8);">${this._esc(this._folderNote(t))}</span>` : ''}
                      <span class="terminals-task-meta">${guard.kind === 'ungoverned' || this._RUNNING_STATUSES.includes(t.status) ? `<span class="terminals-task-guard terminals-guard-${guard.kind}" title="${this._esc(guard.detail)}">${this._esc(guard.label)}</span>` : ''}${unver}${health}${stuck}<span class="terminals-task-elapsed">${this._esc(elapsed)}</span></span>
                      ${facts}
                      ${branch ? `<span class="terminals-task-when">${branch}</span>` : ''}
                    </button>
                    ${delegLine}
                    ${this._worktreeBlockHtml(t)}
                    ${relaunch || removable || drLink ? `<div class="terminals-task-actions">${drLink}${relaunch}${removable}</div>` : ''}
                  </article>${wrapClose}`);
            }
        }
        const collapsed = this._collapsedFolders();
        const ordered = [...groups.values()].sort((a, b) => {
            if (a.name === this.OTHER_FOLDER) return 1;
            if (b.name === this.OTHER_FOLDER) return -1;
            return 0;
        });
        // A session with a blocked step-up call leads its folder; otherwise order stands.
        ordered.forEach(g => { g.cards = this._heldFirst(g.cards, g.held, g.child); });
        let html = '';
        ordered.forEach((g, i) => {
            // The folder holding the open session never hides it.
            const open = g.attached || !collapsed.has(g.name);
            html += `
              <section class="terminals-group" data-folder="${this._esc(g.name)}">
                <h3 class="terminals-group-head">
                  <button type="button" class="terminals-group-toggle" data-folder="${this._esc(g.name)}" aria-expanded="${open ? 'true' : 'false'}" aria-controls="terminals-group-${i}">
                    <span class="terminals-group-caret" aria-hidden="true"></span>
                    <span class="terminals-group-name">${this._esc(g.name)}</span>
                    <span class="terminals-group-count">${this._esc(g.cards.length)}</span>
                  </button>
                </h3>
                <div class="terminals-group-cards" id="terminals-group-${i}"${open ? '' : ' hidden'}>${g.cards.join('')}</div>
              </section>`;
        });
        el.innerHTML = this._boardNoteHtml() + html;
        el.querySelectorAll('.terminals-group-toggle').forEach(b => {
            b.onclick = () => {
                const name = b.dataset.folder;
                const grp = groups.get(name);
                // The open session's folder cannot be folded away.
                if (grp && grp.attached) return;
                const now = this._collapsedFolders();
                if (now.has(name)) now.delete(name); else now.add(name);
                this._saveCollapsedFolders(now);
                this._renderTaskList();
            };
        });
        if (window.DelegationUI) DelegationUI.wireBoard(el, () => this._renderTaskList());
        if (window.ConfigTrust) ConfigTrust.bindChips(el);
        el.querySelectorAll('.terminals-task-select').forEach(b => {
            b.onclick = () => {
                // The click that ends a card drag belongs to the drag, not to
                // the card it happened to finish over.
                if (this.consumeDragClick()) return;
                this._attach(b.dataset.id);
            };
        });
        // Grouping two sessions has to be possible from the board, where no
        // pane is on screen to drop onto, so one card drops onto another.
        el.querySelectorAll('.terminals-task[data-id]').forEach(card => {
            card.onpointerdown = (ev) => this._onCardPointerDown(ev, card.dataset.id);
        });
        el.querySelectorAll('[data-dr-session]').forEach(a => {
            a.onclick = (ev) => { ev.preventDefault(); ev.stopPropagation(); this._openDetectionResponse(a.dataset.drSession); };
        });
        el.querySelectorAll('[data-relaunch-id]').forEach(b => {
            b.onclick = async (ev) => {
                ev.stopPropagation();
                if (this._relaunchingId) return;
                const task = this._tasks.find(t => t.id === b.dataset.relaunchId);
                if (!task) return;
                this._relaunchingId = task.id;
                this._renderTaskList();
                try {
                    await this._relaunchTask(task);
                } catch (e) {
                    this._banner(e.message || 'Could not relaunch task.');
                } finally {
                    this._relaunchingId = null;
                    this._renderTaskList();
                }
            };
        });
        el.querySelectorAll('[data-remove-id]').forEach(b => {
            b.onclick = (ev) => { ev.stopPropagation(); this._askRemove(b); };
        });
        el.querySelectorAll('[data-cancel-remove-id]').forEach(b => {
            b.onclick = (ev) => { ev.stopPropagation(); this._closeRemoveConfirm(); };
        });
        el.querySelectorAll('[data-confirm-remove-id]').forEach(b => {
            b.onclick = async (ev) => {
                ev.stopPropagation();
                const task = this._tasks.find(t => t.id === b.dataset.confirmRemoveId);
                if (!task) return;
                b.disabled = true;
                try {
                    await this._removeFromBoard(task.id);
                } catch (e) {
                    b.disabled = false;
                    this._banner(e.message || 'Could not remove task.');
                }
            };
        });
        el.querySelectorAll('.terminals-task-confirm').forEach(sp => {
            sp.onclick = (ev) => ev.stopPropagation();
        });
        this._wireWorktree(el);
    },

    // Removing a task is reversible in intent (the audit trace is kept) but
    // native confirm() freezes the whole window and cannot be styled or
    // tested. The confirmation lives in the card instead, and times out so a
    // forgotten prompt does not sit armed on the board.
    REMOVE_CONFIRM_MS: 6000,

    _askRemove(btn) {
        const id = btn.dataset.removeId;
        // One card at a time: two armed Remove buttons on the board is two
        // chances to click the wrong one.
        this._removeConfirmId = id;
        clearTimeout(this._removeConfirmTimer);
        this._removeConfirmTimer = setTimeout(() => {
            if (this._removeConfirmId === id) this._closeRemoveConfirm();
        }, this.REMOVE_CONFIRM_MS);
        this._renderTaskList();
    },

    _closeRemoveConfirm() {
        clearTimeout(this._removeConfirmTimer);
        this._removeConfirmTimer = null;
        this._removeConfirmId = null;
        this._renderTaskList();
    },

    _taskState(t) {
        // Geometry intentionally carries meaning too. A task is not a tiny
        // chatbot: its compact marker is an operational state indicator.
        if (this._hasPendingApproval(t)) return { kind: 'approval', label: 'Waiting approval', detail: 'Paused for your decision', mark: '!' };
        if (t.status === 'blocked') return { kind: 'blocked', label: 'Blocked', detail: 'Harness blocked this task', mark: '×' };
        if (t.status === 'done') return { kind: 'completed', label: 'Completed', detail: 'Task completed successfully', mark: '✓' };
        if (t.status === 'interrupted') return { kind: 'interrupted', label: 'Interrupted', detail: 'The app restarted before this task finished', mark: '–' };
        // A Stop the user clicked: the harness ended on the app's own signal,
        // so it is neither a failure nor a crash. Neutral, like interrupted.
        if (t.status === 'stopped') return { kind: 'interrupted', label: 'Stopped', detail: 'Stopped by you', mark: '–' };
        if (t.status === 'failed') return { kind: 'failed', label: 'Failed', detail: t.exit_code == null ? 'Task failed' : `Task ended with exit code ${t.exit_code}`, mark: '!' };
        return { kind: 'active', label: 'Active', detail: 'Harness is running', mark: '•' };
    },

    /** Whether this task is being checked, and on what basis. The board is
     *  the triage surface, so it has to answer "which of these am I actually
     *  watching" without opening any of them. */
    _guardState(t) {
        if (t.origin === 'linked') {
            return { kind: 'linked', label: 'linked', detail: 'A session you linked; the app does not own this process' };
        }
        if (t.governed_at_launch === false) {
            return { kind: 'ungoverned', label: 'not monitored', detail: 'Launched without SecureVector Guard: its calls are not being checked or recorded' };
        }
        if (t.guard_warning) {
            return { kind: 'ungoverned', label: 'Guard not reporting', detail: String(t.guard_warning) };
        }
        return { kind: 'governed', label: 'checked', detail: 'Launched with SecureVector Guard in place: every call is checked and recorded' };
    },

    /** Pending rung approvals (a step-up hold) per session id. */
    _heldMap(items) {
        const m = new Map();
        (items || []).forEach(r => {
            if (!r || r.rule_source !== 'rung' || !r.session_id) return;
            m.set(r.session_id, (m.get(r.session_id) || 0) + 1);
        });
        return m;
    },

    _heldCount(t) {
        return (t && t.session_id && this._heldBySession && this._heldBySession.get(t.session_id)) || 0;
    },

    /** Red when on rung 3 the Guard blocked a step-up call and filed an
     *  approval request; muted in test mode, which only logs it. */
    _heldLineHtml(t) {
        const n = this._heldCount(t);
        const reasons = window.ResponseRungs && ResponseRungs.reasonsText ? ResponseRungs.reasonsText(t.rung_reasons) : '';
        const score = typeof t.drift_score === 'number' ? `score ${t.drift_score}` : '';
        if (n > 0) {
            const parts = [`${n} ${n === 1 ? 'call' : 'calls'} blocked until you decide`, reasons, score].filter(Boolean);
            return `<span class="terminals-task-stepup-blocked" title="Allow or deny in the approval card beside the session">${this._esc(parts.join(' \u00b7 '))}</span>`;
        }
        if (t && t.rung_word === 'step-up' && t.rung_mode !== 'active') {
            const k = Number(t.rung_would_ask) || 0;
            const what = k > 0 ? `${k} risky ${k === 1 ? 'call' : 'calls'}` : 'risky calls';
            return `<span class="terminals-task-wouldblock" title="Test mode: logged only, nothing was blocked">would have blocked: ${this._esc(what)}</span>`;
        }
        return '';
    },

    /** Stable: chunks (a card plus its delegated children) with a blocked
     *  step-up call move to the front, everything else keeps its order. */
    _heldFirst(cards, held, child) {
        const chunks = [];
        cards.forEach((c, i) => {
            if (child[i] && chunks.length) { const last = chunks[chunks.length - 1]; last.cards.push(c); last.held = last.held || held[i]; }
            else chunks.push({ cards: [c], held: !!held[i] });
        });
        return chunks.filter(c => c.held).concat(chunks.filter(c => !c.held)).flatMap(c => c.cards);
    },

    // --- alert row --------------------------------------------------------

    /** What the one-line alert row says, from data already cached. */
    _alertModel() {
        const d = this._drData;
        if (!d) return null;
        const sp = d.spotlight;
        let held = 0;
        (this._heldBySession || new Map()).forEach(n => { held += n; });
        if (sp && sp.to_review !== false && (sp.band === 'watch' || sp.band === 'high')) {
            const DR = window.DetectionResponsePage;
            const sentence = (f) => String((DR && DR._featureSentence ? DR._featureSentence(f) : f.label) || '').replace(/\.$/, '');
            return {
                kind: 'unusual', band: sp.band, taskId: sp.task_id, spotlight: sp,
                head: `${sp.harness_label || 'This agent tool'}${sp.folder ? ` in ${sp.folder}` : ''} stopped behaving like itself`,
                score: `${sp.score} ${this._band(sp.band)}`,
                signals: (sp.features || []).slice(0, 2).map(sentence).filter(Boolean),
                blocked: held,
            };
        }
        const config = Math.max(0, Number(d.harden && d.harden.changes) || 0);
        const toReview = this._drToReview();
        if (config > 0 || held > 0 || toReview > 0) return { kind: 'pending', config, held, toReview };
        const high = sp && Number.isFinite(Number(sp.score)) ? Number(sp.score) : null;
        return { kind: 'calm', high, band: sp ? sp.band : null };
    },

    /** Automatic actions mode across harnesses: on, test or mixed. */
    _alertMode() {
        const modes = this._rungModes;
        if (!modes) return null;
        // No rows yet: every agent tool starts in test mode.
        if (!modes.length) return 'test';
        const kinds = new Set(modes.map(m => (m && m.mode === 'active' ? 'on' : 'test')));
        return kinds.size > 1 ? 'mixed' : [...kinds][0];
    },

    _alertRowHtml(m, mode) {
        const esc = (v) => this._esc(v);
        const dot = ' \u00b7 ';
        let body = '';
        let actions = '';
        let cls = 'is-calm';
        if (m && m.kind === 'unusual') {
            cls = m.band === 'high' ? 'is-high' : 'is-watch';
            const blocked = m.blocked > 0 ? [`${m.blocked} ${m.blocked === 1 ? 'call' : 'calls'} blocked`] : [];
            const tail = [m.score, ...m.signals, ...blocked];
            const text = [m.head, ...tail].join(dot);
            body = `<span class="terminals-alert-text" title="${esc(text)}"><b>${esc(m.head)}</b>${esc(dot + tail.join(dot))}</span>`;
            actions = `<button type="button" class="btn btn-sm" data-alert-open="${esc(m.taskId)}">Open session</button>`
                + `<button type="button" class="btn btn-sm" data-alert-why>See why</button>`;
        } else if (m && m.kind === 'pending') {
            cls = 'is-pending';
            // The same sessions-to-review count as the rail badge and the
            // status row; config changes and blocked calls are a breakdown.
            const parts = [];
            if (m.toReview > 0) parts.push(`<button type="button" class="terminals-alert-link" data-alert-dr>${esc(`${m.toReview} ${m.toReview === 1 ? 'session needs' : 'sessions need'} a look`)}</button>`);
            if (m.config > 0) parts.push(`<button type="button" class="terminals-alert-link"${m.toReview > 0 ? ' data-alert-config' : ' data-alert-dr'}>${esc(`${m.config} config ${m.config === 1 ? 'change' : 'changes'} to approve`)}</button>`);
            if (m.held > 0) parts.push(`<button type="button" class="terminals-alert-link" data-alert-blocked>${esc(`${m.held} ${m.held === 1 ? 'call' : 'calls'} blocked until you decide`)}</button>`);
            body = `<span class="terminals-alert-text">${parts.join(esc(dot))}</span>`;
        } else if (m && m.kind === 'calm') {
            const high = m.high !== null && m.high !== undefined ? `${dot}highest ${m.high}, ${this._band(m.band)}` : '';
            body = `<span class="terminals-alert-text">${esc('All sessions behaved like themselves this week' + high)}</span>`;
        }
        const chip = mode
            ? `<button type="button" class="terminals-alert-mode is-${mode}" data-alert-mode title="${mode === 'on' ? 'On: step-up calls are blocked until you approve them.' : mode === 'mixed' ? 'On for some agent tools, test mode for others.' : 'Test mode: actions are logged only.'} Opens the Automatic actions settings.">Automatic actions: ${mode === 'on' ? 'on' : mode === 'mixed' ? 'mixed' : 'test mode'}</button>`
            : '';
        // Text first (it truncates), then the mode chip, then the buttons.
        return { cls, html: body + chip + actions };
    },

    _renderAlertRow() {
        const el = typeof document !== 'undefined' && document.getElementById ? document.getElementById('terminals-alert-row') : null;
        if (!el) return;
        const m = this._alertModel();
        if (!m || !(this._tasks || []).length) { el.hidden = true; el.innerHTML = ''; return; }
        const out = this._alertRowHtml(m, this._alertMode());
        el.hidden = false;
        el.className = `terminals-alert-row ${out.cls}`;
        el.innerHTML = out.html;
        const q = (sel) => (el.querySelector ? el.querySelector(sel) : null);
        const open = q('[data-alert-open]');
        if (open) open.onclick = () => this._attach(open.dataset.alertOpen);
        const why = q('[data-alert-why]');
        if (why) why.onclick = () => this._openSpotlight(m.spotlight);
        const toDr = () => { if (window.Sidebar && Sidebar.navigate) Sidebar.navigate('detection-response'); };
        const dr = q('[data-alert-dr]');
        if (dr) dr.onclick = toDr;
        const cfg = q('[data-alert-config]');
        if (cfg) cfg.onclick = toDr;
        const held = q('[data-alert-blocked]');
        if (held) held.onclick = () => {
            const t = (this._tasks || []).find(x => this._heldCount(x) > 0);
            if (t) this._attach(t.id);
        };
        const mode = q('[data-alert-mode]');
        if (mode) mode.onclick = () => this.openSettings('rungs');
    },

    /** "See why": the detection page's spotlight, in an overlay. */
    _openSpotlight(sp) {
        const DR = window.DetectionResponsePage;
        if (!sp || !window.Modal || !DR || !DR._spotlightHtml || typeof document === 'undefined') { this._openDetectionResponse(sp && sp.task_id); return; }
        const body = document.createElement('div');
        body.className = 'dr-spot-overlay';
        body.innerHTML = DR._spotlightHtml({ spotlight: sp });
        const acts = body.querySelector('.dr-spot-actions');
        if (acts) acts.remove();
        Modal.show({ title: 'Why this session stood out', content: body, size: 'large' });
    },

    /** "N need a look" brings the alert row into view and focus. */
    _focusAlertRow() {
        const el = typeof document !== 'undefined' && document.getElementById ? document.getElementById('terminals-alert-row') : null;
        if (!el || el.hidden) return false;
        if (el.scrollIntoView) el.scrollIntoView({ block: 'nearest' });
        if (el.focus) el.focus();
        return true;
    },

    /** One line of state over the whole board. Every number here is counted
     *  from the task list already in hand, so it costs no extra request. */
    _renderBoardSummary(shown) {
        const el = document.getElementById('terminals-board-summary');
        if (!el) return;
        shown = shown || [];
        this._lastShown = shown;
        // Not checked: the sessions reporting in from outside SecureVector.
        // Same source as the panel this count opens, so the two always agree.
        const notChecked = this._adoptRows().length;
        const toReview = this._drToReview();
        this._renderAlertRow();
        if (shown.length < 2 && !notChecked && !toReview) { el.hidden = true; el.innerHTML = ''; return; }
        const running = shown.filter(t => this._RUNNING_STATUSES.includes(t.status)).length;
        const waiting = shown.filter(t => this._hasPendingApproval(t)).length;
        // "Stopped by a restart": the app went away while these were running,
        // so the reaper marked them interrupted on the next start. The count
        // is clickable and filters through the existing search box.
        const orphaned = shown.filter(t => t.status === 'interrupted').length;
        const word = (n, w, cls, title) => `<b>${n}</b> ${this._esc(w)}`;
        const cell = (n, w, cls, title) => `<span class="terminals-board-stat${n > 0 ? (cls ? ' ' + cls : '') : ' is-zero'}" title="${this._esc(title)}">${word(n, w)}</span>`;
        const btn = (n, w, cls, title, attr) => n > 0
            ? `<button type="button" class="terminals-board-stat terminals-board-orphans${cls ? ' ' + cls : ''}" ${attr} title="${this._esc(title)}">${word(n, w)}</button>`
            : cell(n, w, cls, title);
        el.hidden = false;
        el.innerHTML = cell(running, 'running', '', 'Tasks whose agent tool is still alive')
            + cell(waiting, 'need you', 'is-amber', 'Tasks waiting for your decision')
            + btn(toReview, 'need a look', 'is-amber', 'Sessions with unusual behaviour or config changes. Shows the alert line below.', 'data-board-dr')
            + btn(notChecked, 'not monitored', 'is-amber', 'Sessions SecureVector did not watch. Open to review.', 'data-board-adopt')
            + btn(orphaned, 'stopped by a restart', '', 'Tasks the app restarted out from under. Click to show only these; clear the search box above to show every task again.', 'data-board-filter="interrupted"');
        const drBtn = el.querySelector('[data-board-dr]');
        if (drBtn) {
            drBtn.onclick = (ev) => {
                if (ev) ev.preventDefault();
                if (this._focusAlertRow()) return;
                if (window.Sidebar && Sidebar.navigate) Sidebar.navigate('detection-response');
            };
        }
        const adoptBtn = el.querySelector('[data-board-adopt]');
        if (adoptBtn) {
            adoptBtn.onclick = () => {
                this._adoptReviewOpen = !this._adoptReviewOpen;
                this._renderAdoptable();
            };
        }
        const orphanBtn = el.querySelector('[data-board-filter]');
        if (orphanBtn) {
            orphanBtn.onclick = () => {
                // Through the existing search, not a parallel filter state:
                // one way to narrow the board means the input always shows
                // what is being filtered on, and clearing it is the way back.
                const box = document.getElementById('terminals-task-search');
                if (box) box.value = 'interrupted';
                this._taskQuery = 'interrupted';
                this._renderTaskList();
            };
        }
    },

    /** Money, at the precision the number deserves.
     *
     *  Sub-cent runs are the common case early in a session, and rendering one
     *  as "$0.00" reads as free rather than as "barely started", so those get a
     *  third decimal. Above a cent, cents are all anyone reads.
     */
    _fmtSpend(usd) {
        // Not Number(usd): Number(null) and Number('') are both 0, so a row
        // with no pricing would render as "$0.00" and read as free. Absence
        // and zero are different answers and must not collapse.
        if (typeof usd !== 'number') return '';
        const n = usd;
        if (!isFinite(n) || n < 0) return '';
        if (n === 0) return '$0.00';
        // Below the smallest figure this format can show (a thousandth of a
        // dollar), toFixed(3) rounds straight back to "$0.000" -- the exact
        // "reads as free" trap this function exists to avoid. A floor label
        // says "priced, and too small to show" instead of lying that it is 0.
        if (n < 0.001) return '<$0.001';
        if (n < 0.01) return '$' + n.toFixed(3);
        return '$' + n.toFixed(2);
    },

    _activityLine(t) {
        const hasCode = t.exit_code !== null && t.exit_code !== undefined;
        if (t.status === 'done') return hasCode ? `Finished with exit code ${t.exit_code}` : 'Finished';
        if (t.status === 'failed') return hasCode ? `Stopped with exit code ${t.exit_code}` : 'Stopped';
        if (t.status === 'interrupted') return 'Interrupted when the app restarted';
        if (t.status === 'stopped') return 'Stopped by you';
        if (t.status === 'starting') return 'Starting';
        return t.activity || t.status;
    },

    _hasPendingApproval(t) {
        return Boolean(t.session_id && this._pendingApprovalSessions.has(t.session_id))
            || Boolean(!this._ownsApproval(t) && this._pendingApprovalKinds && this._pendingApprovalKinds.has(t.executor_id));
    },

    /** A task with its own pending request is not also a candidate for
     *  another session's orphan, so the badge never doubles up. */
    _ownsApproval(t) {
        return Boolean(t.session_id && this._pendingApprovalSessions.has(t.session_id));
    },

    /** Pending requests that belong to no known task: no session id, or one
     *  no task carries. Most recent first. */
    _unmatchedApprovals(items) {
        const known = new Set((this._tasks || []).map(t => t.session_id).filter(Boolean));
        return (items || [])
            .filter(r => !r.session_id || !known.has(r.session_id))
            .sort((a, b) => String(b.requested_at || '').localeCompare(String(a.requested_at || '')));
    },

    /** Requested-at arrives as a bare UTC timestamp from SQLite. */
    _approvalAgo(iso) {
        const v = String(iso || '');
        return this._ago(/(Z|[+-]\d\d:?\d\d)$/.test(v) ? v : v.replace(' ', 'T') + 'Z');
    },

    /** Avatar options for a task: a delegated child gets the junior variant. */
    _avatarOpts(t, base) {
        if (!t || !t.parent_task_id) return base;
        const parent = (this._tasks || []).find(x => x.id === t.parent_task_id) || null;
        return Object.assign({}, base, {
            delegated: true,
            parentTitle: parent ? (parent.title || parent.executor_id) : '',
            cross: !!parent && !!t.executor_id && parent.executor_id !== t.executor_id,
        });
    },

    _approvalIso(iso) {
        const v = String(iso || '');
        return v && !/(Z|[+-]\d\d:?\d\d)$/.test(v) ? v.replace(' ', 'T') + 'Z' : v;
    },

    _approvalHtml(r, other) {
        // A terminal session's request: an empty card the component fills
        // with plain text (see _mountTerminalRequests).
        if (window.TerminalRequest && TerminalRequest.isTerminal(r)) {
            return `<div class="terminals-approval" data-id="${this._esc(r.id)}" data-terminal="1"></div>`;
        }
        if (window.DelegationUI && DelegationUI.isDelegate(r)) {
            const pid = DelegationUI.parseRequest(r).taskId;
            return DelegationUI.inboxHtml(r, (this._tasks || []).find(t => t.id === pid) || null, this._whenHtml(this._approvalIso(r.requested_at)));
        }
        const ago = this._approvalAgo(r.requested_at);
        const noSession = !r.session_id;
        const sid = noSession ? 'no session' : 'session ' + String(r.session_id).slice(0, 8);
        // A blocked egress host: tool_id is `egress:<host>`, function_name the
        // rule that fired. Every scope is this session only.
        const host = String(r.tool_id || '').startsWith('egress:') ? String(r.tool_id).slice(7) : null;
        const label = host ? `Connect to ${host}` : (r.function_name || r.tool_id);
        return `
              <div class="terminals-approval" data-id="${this._esc(r.id)}">
                <div class="terminals-approval-tool"><span class="terminals-approval-label" title="${this._esc(label)}" aria-label="${this._esc(label)}">${this._esc(label)}</span>${this._whenHtml(this._approvalIso(r.requested_at))}</div>
                ${host && r.function_name ? `<div class="terminals-approval-when">Rule <code>${this._esc(r.function_name)}</code> · approval applies to this session only</div>` : ''}
                <div class="terminals-approval-why">${this._esc(r.justification || 'No justification given')}</div>
                ${typeof API !== 'undefined' && API.jitRef ? `<div class="terminals-approval-when">Request ${this._esc(API.jitRef(r.id))}</div>` : ''}
                ${other ? `<div class="terminals-approval-when">${this._esc(sid)}</div>` : ''}
                <div class="terminals-approval-actions">
                  <button class="btn btn-sm btn-primary" data-act="approve" data-dur="15m">15 min</button>
                  <button class="btn btn-sm btn-primary" data-act="approve" data-dur="1h">1 hour</button>
                  <button class="btn btn-sm btn-primary" data-act="approve" data-dur="session"${noSession ? ' disabled title="This request did not include a session id"' : ''}>Rest of session</button>
                  <button class="btn btn-sm" data-act="deny">Deny</button>
                </div>
              </div>`;
    },

    /** Session lifecycle sentinels the Guard plugins emit around a run
     *  (__session_start__ / __session_end__). They are boundaries, not calls,
     *  so listing them as calls overstates what was actually checked. */
    _isBoundaryRow(row) {
        if (window.TraceSteps && window.TraceSteps.isBoundaryRow) return window.TraceSteps.isBoundaryRow(row);
        // Fallback when the shared module is not loaded.
        const sentinel = (name) => {
            const s = String(name || '');
            return s.length >= 4 && s.slice(0, 2) === '__' && s.slice(-2) === '__';
        };
        return sentinel(row && row.function_name) || sentinel(row && row.tool_id);
    },
    _statusLabel(status) {
        return { starting: 'Starting', working: 'Running', blocked: 'Blocked', idle: 'Waiting', done: 'Finished', failed: 'Stopped', interrupted: 'Interrupted', stopped: 'Stopped' }[status] || status;
    },

    // --- attached terminals: the pane layout -----------------------------
    //
    // The workspace is a tree of panes (the model lives in terminals-layout.js).
    // A pane holds a group of tasks as tabs and shows one of them, and it is
    // that one that owns the pane's single xterm and its single WebSocket:
    // switching tab hangs up and reconnects exactly as changing a pane's task
    // always did. `_attached` is
    // the focused pane's task, which is what the tab strip, the status footer,
    // the Guard banner, the governance panel, and the rail all key off, so
    // none of them had to learn what a pane is.

    _layout: null,          // root node of the pane tree, or null
    _panes: new Map(),      // pane id -> { taskId, ws, view, el, ... }
    _focused: null,         // pane id
    _splitEls: new Map(),   // split id -> its element, for ratio updates
    LAYOUT_KEY: 'sv-terminals-layout',
    // One terminal and one socket per pane; past six a restore costs more
    // than the layout is worth.
    MAX_RESTORED_PANES: 6,
    // A pane's tabs are cheap until one is brought forward, and then each is a
    // socket of its own, so the tasks are capped across the whole restore as
    // well as the panes.
    MAX_RESTORED_TASKS: 8,
    // Arrow keys nudge a gutter by this much, which is a visible step without
    // being a jump.
    GUTTER_STEP: 0.05,
    // The gutter between two panes, matching .terminals-gutter in the CSS.
    // The pixels it takes are not available to either side, so the width
    // checks have to subtract it before they halve anything.
    GUTTER_W: 6,

    // --- governance dock -------------------------------------------------
    // Governance is a right column again, which is where the eye expects a
    // trace to sit beside the thing it traces. What it is not is the old
    // fixed column: the width here is dragged, persisted, and genuinely
    // given back when the column collapses to its strip.
    //
    // Stored as v: 2. The v: 1 shape held a height for the bottom dock, and
    // a height is not a width, so it is read as foreign and dropped: the
    // person lands on the default column instead of a 132px sliver.
    GOV_KEY: 'sv-terminals-gov',
    // Every disclosure in the governance column, in the order they are read.
    GOV_SECTION_IDS: [
        'terminals-gov-context', 'terminals-gov-traces', 'terminals-gov-egress',
        'terminals-gov-verdicts', 'terminals-gov-approvals',
    ],
    // The first-run state, and only that: once a section has been opened or
    // shut by hand, the remembered value wins. Tool calls is the one section
    // that starts open, because "every call the harness makes, with its
    // verdict" is what the column is for and five closed headers show none of
    // it. The rest start shut: five open drawers in a 320px column leaves
    // everything half read and nothing legible.
    GOV_SECTION_DEFAULTS: { 'terminals-gov-verdicts': true },
    GOV_STATE_V: 2,
    GOV_MIN_W: 240,       // narrower than this and the section rows wrap badly
    GOV_DEFAULT_W: 320,
    PANE_MIN_W: 420,      // the panes never get dragged below a usable width
    // One pane's own floor, in CSS pixels, and a different number from the one
    // above: that one keeps the whole pane area usable while the governance
    // column is dragged, this one keeps a single pane readable.
    //
    // The terminal runs at 13px in an SF Mono stack, whose advance is 0.6em,
    // so a column costs 7.8px. Forty columns is the narrowest width at which
    // ordinary harness output still reads as sentences rather than as a
    // ladder of one and two letter fragments: 40 x 7.8 = 312px of glyphs,
    // plus the 12px the xterm mount is padded by and the pane's own 2px of
    // border, rounded up for the head's controls.
    PANE_USABLE_W: 340,
    GOV_GUTTER_W: 12,     // edge wrapper between the panes and governance
    GOV_STRIP_W: 34,      // the collapsed strip, matching the CSS
    GOV_STEP: 24,         // px an arrow key moves the column edge
    _govWidth: 0,         // px; 0 until restored or defaulted
    _govCollapsed: true,  // effective state, collapsed until the person expands it
    _govUserSet: false,   // true once the person has clicked the toggle
    _govAutoOpen: false,  // the page opened the column (approval Review); never persisted
    _govSections: null,   // per-section open state, once anything is remembered
    _govApplied: null,    // the last value the page knows about, per section
    _govStacked: false,   // phone viewport: the media query stacks the column
    _govOverlay: false,   // workspace too narrow for panes + column: strip, opens as overlay
    _govOverlayOpen: false, // overlay shown; never persisted
    _govDrag: null,       // one cancellable pointer gesture at a time
    _govResizeObserver: null,
    _govResizeHandler: null,

    /** The layout model, however this page was loaded. */
    _lay() {
        if (typeof TerminalsLayout !== 'undefined' && TerminalsLayout) return TerminalsLayout;
        return (typeof window !== 'undefined' && window.TerminalsLayout) || null;
    },

    // `_attached`, `_ws`, and `_view` read through to the focused pane rather
    // than being state of their own: one attached task was the old model, and
    // every caller that still speaks it means "the pane I am looking at".
    get _attached() {
        const rec = this._focusedPane();
        return rec ? rec.taskId : null;
    },
    set _attached(id) {
        if (id === null || id === undefined) { this._closeAllPanes(); return; }
        const rec = this._focusedPane();
        if (!rec) { this._claimFocusedPane(id); return; }
        rec.taskId = id;
        rec.headSig = null;
        const L = this._lay();
        if (L && this._layout) this._layout = L.replaceTask(this._layout, rec.id, id);
        this._syncPaneGroup(rec);
    },
    get _ws() {
        const rec = this._focusedPane();
        return rec ? rec.ws : null;
    },
    set _ws(sock) {
        const rec = this._focusedPane() || this._claimFocusedPane(null);
        if (rec) rec.ws = sock;
    },
    get _view() {
        const rec = this._focusedPane();
        return rec ? rec.view : null;
    },
    set _view(view) {
        const rec = this._focusedPane() || this._claimFocusedPane(null);
        if (rec) rec.view = view;
    },

    _focusedPane() {
        if (!this._panes || !this._focused) return null;
        return this._panes.get(this._focused) || null;
    },

    /** A task lives in one pane at a time; this is the pane holding it.
     *  The whole group counts, not just the tab on screen: a task behind a tab
     *  is still in that pane, and attaching it has to switch tabs there rather
     *  than open a second copy of it somewhere else. */
    _paneForTask(taskId) {
        if (!taskId || !this._panes) return null;
        for (const [id, rec] of this._panes) if (this._paneTasks(rec).includes(taskId)) return id;
        return null;
    },

    /** One pane's group in tab order. A copy: the record's own array is the
     *  layout's to change, and a caller holding it would see it move. */
    _paneTasks(rec) {
        if (!rec) return [];
        if (Array.isArray(rec.taskIds) && rec.taskIds.length) return rec.taskIds.slice();
        return rec.taskId ? [rec.taskId] : [];
    },

    /** The layout node owns a pane's group; the record carries a copy so the
     *  head can draw its tabs without walking the tree on every poll. */
    _syncPaneGroup(rec, node) {
        if (!rec) return;
        const L = this._lay();
        const n = node || (L && this._layout ? L.find(this._layout, rec.id) : null);
        const ids = n && Array.isArray(n.taskIds) ? n.taskIds : (rec.taskId ? [rec.taskId] : []);
        const was = rec.taskIds || [];
        if (was.length === ids.length && ids.every((x, i) => x === was[i])) return;
        rec.taskIds = ids.slice();
        rec.headSig = null;
    },

    _syncPaneGroups() {
        if (!this._panes) return;
        for (const rec of this._panes.values()) this._syncPaneGroup(rec);
    },

    _blankPane(id, taskId, taskIds) {
        return {
            id, taskId: taskId || null,
            taskIds: Array.isArray(taskIds) ? taskIds.slice() : (taskId ? [taskId] : []),
            ws: null, view: null, mountToken: null,
            gov: null, govSid: null, govAt: 0, govSig: null, guardSig: null, footSig: null,
            el: null, headEl: null, pickerEl: null, stageEl: null, bannerEl: null,
            headSig: null, mounted: false,
            // A pane with no task is normally something the page is about to
            // tidy away. This one is not: the operator split it open a moment
            // ago and is choosing what to put in it. The task poll reads this
            // so it prunes the leftovers and leaves that one alone.
            keepEmpty: false, emptyDir: null, emptySig: null,
        };
    },

    /** Point one named pane at a task, in place. A restart has to come back
     *  in the pane the user was looking at, not in whichever pane happens to
     *  hold the focus at the time. Falls back to the focused pane.
     *  `group` says what becomes of the tasks the pane already holds:
     *  'replace' lets them go, because the pane was claimed for this one task;
     *  'add' keeps them and puts this task beside them as a new tab;
     *  'activate' keeps them and brings a tab already in the group forward;
     *  'swap' puts the new task in the old one's place, which is how a
     *  restarted harness comes back without disbanding the group around it.
     *  `swapFor` names the task being replaced, for a swap of a task the pane
     *  holds but is not showing. */
    _claimPane(taskId, paneId, group = 'replace', swapFor = null) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!rec) return this._claimFocusedPane(taskId);
        const L = this._lay();
        // A restart says which task it replaces. Reading it off the record
        // instead would swap whichever tab the pane happens to be showing,
        // and a task can be restarted from a tab that is not the one on top.
        const was = (swapFor && this._paneTasks(rec).includes(swapFor)) ? swapFor : rec.taskId;
        this._closePaneSocket(rec);
        rec.taskId = taskId || null;
        // The pane has a task now, so it is no longer the transient blank the
        // poll has to be told to spare.
        if (rec.taskId) { rec.keepEmpty = false; rec.emptyDir = null; rec.emptySig = null; }
        rec.headSig = null;
        rec.guardSig = null;
        rec.footSig = null;
        rec.gov = null;
        rec.govSid = null;
        rec.govSig = null;
        if (L && this._layout) {
            if (group === 'add') this._layout = L.addTask(this._layout, rec.id, rec.taskId);
            else if (group === 'activate') this._layout = L.setActive(this._layout, rec.id, rec.taskId);
            else if (group === 'swap' && was && rec.taskId) {
                this._layout = L.swapTask(this._layout, was, rec.taskId);
                // The pane is about to mount the fresh session, so that is the
                // tab it shows, whether or not the task it replaced was.
                this._layout = L.setActive(this._layout, rec.id, rec.taskId);
            }
            else this._layout = L.replaceTask(this._layout, rec.id, rec.taskId);
        }
        this._syncPaneGroup(rec);
        return rec;
    },

    /** Point the focused pane at a task, or open the first pane. */
    _claimFocusedPane(taskId) {
        const L = this._lay();
        if (!this._panes) this._panes = new Map();
        const rec = this._focusedPane();
        if (rec) {
            this._closePaneSocket(rec);
            rec.taskId = taskId || null;
            if (rec.taskId) { rec.keepEmpty = false; rec.emptyDir = null; rec.emptySig = null; }
            rec.headSig = null;
            if (L && this._layout) this._layout = L.replaceTask(this._layout, rec.id, rec.taskId);
            this._syncPaneGroup(rec);
            return rec;
        }
        // The first attach of a visit legitimately opens the first pane from
        // nothing. A torn down page must not: every await in this file can
        // come back to one, and a pane built then is a socket nobody owns.
        if (!L || this._destroyed) return null;
        const node = L.create(taskId);
        this._layout = node;
        const made = this._blankPane(node.id, taskId);
        this._panes.set(node.id, made);
        this._focused = node.id;
        return made;
    },

    _closePaneSocket(rec) {
        if (!rec) return;
        if (rec.ws) {
            const ws = rec.ws;
            // Null the handlers before closing so frames from the old task
            // queued on this socket cannot land in a newly attached terminal.
            ws.onmessage = ws.onclose = ws.onopen = ws.onerror = null;
            try { ws.close(); } catch (e) { /* closing */ }
        }
        if (rec.view) { try { rec.view.dispose(); } catch (e) { /* already gone */ } }
        rec.ws = null;
        rec.view = null;
        rec.mounted = false;
    },

    /** Open a task in the focused pane, or focus the pane already showing it.
     *  `paneId` names a pane to open it in instead of the focused one, and
     *  `group` what becomes of the tasks that pane holds, and `swapFor` the
     *  task a swap replaces (see _claimPane). */
    async _attach(id, paneId, group = 'replace', swapFor = null) {
        const L = this._lay();
        if (!L || !id) return;
        if (!this._panes) this._panes = new Map();
        const holder = this._paneForTask(id);
        const held = holder ? this._panes.get(holder) : null;
        // The task is in that pane's group but is not the tab on screen, so
        // this is a tab switch: the pane keeps its group and changes socket.
        const activate = !!held && held.taskId !== id;
        if (holder && !activate) {
            if (holder !== this._focused) {
                this._focusPane(holder);
                this._refreshRail();
                return;
            }
            if (held.ws && held.ws.readyState <= WebSocket.OPEN) return;
        }
        // A group is something the user assembled deliberately: adding to it
        // is recoverable by closing a tab, replacing it is not. So an attach
        // that names no pane joins a focused pane that holds a group, and
        // replaces only when that pane holds one task or none, which leaves
        // clicking through the task list feeling exactly as it did.
        const focused = !activate && !paneId && this._focused ? this._panes.get(this._focused) : null;
        const joins = !!focused && this._paneTasks(focused).length > 1;
        if (joins && this._paneTasks(focused).length >= (L.MAX_GROUP || 8)) {
            this._banner('This pane is full. Close a tab first.', this._focused);
            return;
        }
        const rec = activate
            ? this._claimPane(id, holder, 'activate')
            : this._claimPane(id, joins ? this._focused : paneId, joins ? 'add' : group, swapFor);
        if (!rec) return;
        this._attachedAt = Date.now();
        this._focusPane(rec.id, { force: true });
        this._renderLayout();
        this._renderTaskList();
        this._renderAttachedHead();
        await this._mountPane(rec.id);
        // A mount waits on the board when it cannot describe the task, and a
        // destroy() inside that wait nulls the layout. Persisting then would
        // remove the stored layout the next visit is meant to bring back.
        if (!this._layout) return;
        this._persistLayout();
        // A task is attached now, so the column earns its body width unless the
        // person has said otherwise.
        this._syncGovDock();
    },

    /** Split the focused pane and open a task in the half that appeared. */
    async _openInNewPane(taskId, dir) {
        const L = this._lay();
        if (!L || !taskId) return;
        const holder = this._paneForTask(taskId);
        if (holder) {
            // The task already has a pane, so this is a focus or, when it is
            // behind one of that pane's tabs, a tab switch. Never a copy.
            const held = this._panes.get(holder);
            if (held && held.taskId !== taskId) { await this._attach(taskId, holder); return; }
            this._focusPane(holder);
            this._refreshRail();
            return;
        }
        if (!this._layout || !this._focused) { await this._attach(taskId); return; }
        // Same floor as a pointer split: an unreadable pane is not a place to
        // put a task, so the task stays where it is and the operator is told.
        if (this._splitWouldCrush(this._focused, dir)) { this._refuseSplit(this._focused); return; }
        const before = new Set(L.panes(this._layout).map(p => p.id));
        const next = L.split(this._layout, this._focused, dir, taskId);
        if (next === this._layout) return;
        if (dir === 'row' && !this._canUseLayout(next, this._focused)) return;
        this._layout = next;
        const added = L.panes(next).find(p => !before.has(p.id));
        this._panes.set(added.id, this._blankPane(added.id, taskId));
        this._focusPane(added.id, { force: true });
        this._renderLayout();
        this._renderTaskList();
        this._renderAttachedHead();
        await this._mountPane(added.id);
        if (!this._layout) return;
        this._persistLayout();
        this._fitAll();
    },

    /** Bring one of a pane's tabs forward. The pane keeps its group; only its
     *  socket and its terminal change, which is the same claim any other
     *  change of a pane's task makes. */
    _activatePaneTask(paneId, taskId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!rec || !taskId || rec.taskId === taskId) return Promise.resolve();
        if (!this._paneTasks(rec).includes(taskId)) return Promise.resolve();
        return this._attach(taskId, paneId);
    },

    /** Close one tab. The task keeps running; only the view of it goes. */
    _closePaneTask(paneId, taskId) {
        const L = this._lay();
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!L || !rec || !taskId) return Promise.resolve();
        const group = this._paneTasks(rec);
        if (!group.includes(taskId)) return Promise.resolve();
        // The last tab going takes the pane with it, which is the same event
        // as closing the pane outright: same tidy up, empty workspace and all.
        if (group.length <= 1) { this._closePane(paneId); return Promise.resolve(); }
        const next = L.removeTask(this._layout, taskId);
        if (next === this._layout) return Promise.resolve();
        this._layout = next;
        this._syncPaneGroups();
        if (rec.taskId !== taskId) {
            this._renderLayout();
            this._persistLayout();
            this._refreshRail();
            return Promise.resolve();
        }
        // The tab on screen went, so the neighbour the model picked takes over.
        return this._settlePaneAfterLeave(paneId, taskId);
    },

    /** Close one pane. The task keeps running; only the view of it goes. */
    _closePane(paneId) {
        const L = this._lay();
        if (!L || !this._panes || !this._panes.has(paneId)) return;
        this._closePaneSocket(this._panes.get(paneId));
        const next = L.close(this._layout, paneId);
        this._layout = next;
        this._reapPanes();
        if (!next) {
            this._detach();
            this._clearStoredLayout();
            try { sessionStorage.removeItem('sv-agent-task-id'); } catch (e) { /* storage unavailable */ }
            const body = document.getElementById('terminals-attached-body');
            if (body) body.innerHTML = this.STAGE_EMPTY_HTML;
            if (window.Sidebar?.setActive) Sidebar.setActive('terminals');
            this._renderAttachedHead();
            this._renderTaskList();
            return;
        }
        if (this._focused === paneId || !this._panes.has(this._focused)) {
            this._focused = null;
            this._focusPane(L.panes(next)[0].id, { force: true });
        }
        this._renderLayout();
        this._persistLayout();
        this._refreshRail();
        this._fitAll();
    },

    /** A task that left the board takes its own pane with it, and nothing
     *  else: one task vanishing must never tear down the whole workspace. */
    _pruneLayoutToTasks() {
        const L = this._lay();
        if (!L || !this._layout) return;
        // The panes the operator has just split open and not yet filled are
        // spared. Only this caller passes them: a restore prunes without the
        // set, so a blank pane that reached storage still collapses.
        const next = L.prune(this._layout, new Set(this._tasks.map(t => t.id)), this._transientEmptyPanes());
        if (next === this._layout) return;
        this._layout = next;
        this._reapPanes();
        if (!next) {
            // Every pane's task is gone, so the workspace goes back to the board.
            this._detach();
            this._clearStoredLayout();
            try { sessionStorage.removeItem('sv-agent-task-id'); } catch (e) { /* storage unavailable */ }
            const body = document.getElementById('terminals-attached-body');
            if (body) body.innerHTML = this.STAGE_EMPTY_HTML;
            this._renderAttachedHead();
            return;
        }
        if (!this._panes.has(this._focused)) {
            this._focused = null;
            this._focusPane(L.panes(next)[0].id, { force: true });
        }
        this._renderLayout();
        this._persistLayout();
        // A pane that lost a neighbour is wider than the terminal inside it
        // still believes it is. Without this the survivor keeps drawing at
        // the old column count and the space it gained stays a dark band.
        this._fitAll();
    },

    /** The panes that are empty on purpose right now: split open by hand and
     *  still waiting for a task. Everything else with no task is a leftover. */
    _transientEmptyPanes() {
        const out = new Set();
        if (!this._panes) return out;
        for (const [id, rec] of this._panes) if (rec && rec.keepEmpty && !rec.taskId) out.add(id);
        return out;
    },

    /** Dispose the runtime of every pane the tree no longer contains. */
    _reapPanes() {
        const L = this._lay();
        const live = new Set(L ? L.panes(this._layout).map(p => p.id) : []);
        for (const [id, rec] of Array.from(this._panes)) {
            if (live.has(id)) continue;
            this._closePaneSocket(rec);
            this._panes.delete(id);
        }
        // A pane that went while the pointer was down leaves the drag holding
        // or aiming at nothing.
        this._checkDragAlive();
    },

    _closeAllPanes() {
        if (this._panes) for (const rec of this._panes.values()) this._closePaneSocket(rec);
        this._panes = new Map();
        this._splitEls = new Map();
        this._layout = null;
        this._focused = null;
    },

    /** Move the focus. Everything the governance panels cached belongs to the
     *  pane that had it, so a move clears them exactly as attaching did. */
    _focusPane(paneId, { force = false } = {}) {
        const rec = this._panes ? this._panes.get(paneId) : null;
        if (!rec) return;
        const changed = force || this._focused !== paneId;
        const prev = this._focused;
        this._focused = paneId;
        if (!changed) return;
        const before = prev ? this._panes.get(prev) : null;
        if (before) before.headSig = null;
        rec.headSig = null;
        this._resetSessionPanels();
        this._sessionReported = null;
        this._govCounts = { governed: 0, blocked: 0 };
        this._govHas = {};
        this._headSig = null;
        this._footSig = null;
        this._guardBannerSig = null;
        if (rec.taskId) {
            try { sessionStorage.setItem('sv-agent-task-id', rec.taskId); } catch (e) { /* storage unavailable */ }
        }
        if (window.Sidebar?.setActive) Sidebar.setActive('terminals');
        document.querySelector('.terminals-page')?.classList.add('is-focused');
        this._applyFocusClasses();
        this._renderPaneHead(prev);
        this._renderPaneHead(paneId);
        this._renderTaskList();
        this._renderAttachedHead();
        this._persistLayout();
        // Clicking a different pane used to change only its visual focus.
        // The workspace-level Governance Activity panel still held the prior
        // session's cached data until the next poll. Refresh immediately so
        // its verdicts, traces, egress and context always belong to the pane
        // the operator just selected.
        this._refreshRail();
        this._refreshPaneGov();
        if (rec.view) { try { rec.view.focus(); } catch (e) { /* not mounted yet */ } }
    },

    _applyFocusClasses() {
        if (!this._panes) return;
        for (const [id, rec] of this._panes) {
            if (!rec.el || !rec.el.classList) continue;
            if (id === this._focused) rec.el.classList.add('is-focused');
            else rec.el.classList.remove('is-focused');
        }
    },

    // --- pane DOM -------------------------------------------------------

    /** Rebuild the layout DOM. Pane elements are reused and moved rather than
     *  recreated, because recreating one would restart its terminal. */
    _renderLayout() {
        const body = document.getElementById('terminals-attached-body');
        if (!body) return;
        if (body.classList) {
            if (this._layout) body.classList.add('is-layout');
            else body.classList.remove('is-layout');
        }
        this._splitEls = new Map();
        const root = this._buildNode(this._layout);
        if (body.replaceChildren) body.replaceChildren(...(root ? [root] : []));
        this._applyFocusClasses();
        this._renderEmptyPaneChoices();
        this._syncGovLayoutMode();
    },

    _buildNode(node) {
        if (!node) return null;
        if (node.type === 'pane') return this._paneEl(node);
        const el = document.createElement('div');
        el.className = 'terminals-split terminals-split-' + node.dir;
        if (el.dataset) el.dataset.splitId = node.id;
        if (el.style && el.style.setProperty) el.style.setProperty('--ratio', String(node.ratio));
        this._splitEls.set(node.id, el);
        const a = this._buildNode(node.a);
        const gutter = this._gutterEl(node);
        const b = this._buildNode(node.b);
        if (el.appendChild) {
            if (a) el.appendChild(a);
            if (gutter) el.appendChild(gutter);
            if (b) el.appendChild(b);
        }
        return el;
    },

    _gutterEl(node) {
        const g = document.createElement('div');
        if (!g) return null;
        g.className = 'terminals-gutter';
        if (g.setAttribute) {
            g.setAttribute('role', 'separator');
            g.setAttribute('aria-orientation', node.dir === 'row' ? 'vertical' : 'horizontal');
            g.setAttribute('aria-label', node.dir === 'row' ? 'Resize panes left and right' : 'Resize panes up and down');
        }
        g.tabIndex = 0;
        if (g.dataset) g.dataset.splitId = node.id;
        g.onpointerdown = (ev) => this._startGutterDrag(ev, node.id);
        g.ondblclick = () => this._setSplitRatio(node.id, 0.5);
        g.onkeydown = (ev) => this._onGutterKey(ev, node.id);
        return g;
    },

    /** The pane shell is built once and kept: its head, picker, stage, and
     *  banner are addressed directly afterwards so nothing ever rewrites the
     *  element the terminal is drawing into. */
    _paneEl(node) {
        if (!this._panes) this._panes = new Map();
        let rec = this._panes.get(node.id);
        if (!rec) { rec = this._blankPane(node.id, node.taskId, node.taskIds); this._panes.set(node.id, rec); }
        this._syncPaneGroup(rec, node);
        if (!rec.el) {
            const el = document.createElement('section');
            el.className = 'terminals-pane';
            if (el.dataset) el.dataset.paneId = node.id;
            el.tabIndex = -1;
            el.onmousedown = () => { this._focusPane(node.id); };
            rec.headEl = document.createElement('div');
            rec.headEl.className = 'terminals-pane-head';
            // The handle is the head, not the pane: a drag that started over
            // the terminal would swallow a text selection.
            rec.headEl.draggable = false;
            rec.headEl.onpointerdown = (ev) => this._onHeadPointerDown(ev, node.id);
            rec.govEl = document.createElement('div');
            rec.govEl.className = 'terminals-pane-gov';
            rec.govEl.hidden = true;
            rec.guardEl = document.createElement('div');
            rec.guardEl.className = 'terminals-guard-banner';
            rec.guardEl.hidden = true;
            rec.guardEl.innerHTML = `
              <span class="terminals-guard-banner-text"></span>
              <span class="terminals-guard-banner-actions">
                <button type="button" class="btn btn-sm btn-primary" data-guard="install">Install SecureVector Guard</button>
                <button type="button" class="btn btn-sm" data-guard="recheck" hidden>Check again</button>
                <button type="button" class="btn btn-sm btn-primary" data-guard="restart" hidden>Restart harness</button>
              </span>`;
            rec.guardCmdEl = document.createElement('pre');
            rec.guardCmdEl.className = 'terminals-guard-commands';
            rec.guardCmdEl.hidden = true;
            rec.footEl = document.createElement('div');
            rec.footEl.className = 'terminals-pane-foot';
            rec.footEl.hidden = true;
            rec.pickerEl = document.createElement('div');
            rec.pickerEl.className = 'terminals-pane-picker';
            rec.pickerEl.hidden = true;
            rec.stageEl = document.createElement('div');
            rec.stageEl.className = 'terminals-pane-stage';
            rec.bannerEl = document.createElement('div');
            rec.bannerEl.className = 'terminals-banner';
            rec.bannerEl.hidden = true;
            if (el.appendChild) {
                el.appendChild(rec.headEl);
                el.appendChild(rec.guardEl);
                el.appendChild(rec.guardCmdEl);
                el.appendChild(rec.pickerEl);
                el.appendChild(rec.stageEl);
                el.appendChild(rec.bannerEl);
                el.appendChild(rec.footEl);
            }
            rec.el = el;
            rec.headSig = null;
        }
        this._renderPaneHead(node.id);
        this._renderPaneGov(node.id);
        this._renderGuardBanner(node.id);
        this._renderPaneFoot(node.id);
        return rec.el;
    },

    /** Each pane head carries its own task's state, so the poll has to reach
     *  all of them. Every head keeps its own signature, so this is cheap. */
    _renderPaneHeads() {
        if (!this._panes) return;
        for (const id of this._panes.keys()) this._renderPaneHead(id);
        this._renderEmptyPaneChoices();
    },

    /** Split and close controls. The same three buttons serve a pane head and,
     *  when a single pane hides its head, the page head above it. */
    _paneActButtons(chords) {
        const box = 'viewBox="0 0 12 12" width="11" height="11" aria-hidden="true" focusable="false"';
        const frame = '<rect x=".5" y=".5" width="11" height="11" rx="1.5" fill="none" stroke="currentColor"/>';
        return `<button type="button" class="terminals-pane-act" data-act="row" aria-label="Split right" title="Split right (${this._esc(chords.splitRight.label)})"><svg ${box}>${frame}<line x1="6" y1=".5" x2="6" y2="11.5" stroke="currentColor"/></svg></button>`
            + `<button type="button" class="terminals-pane-act" data-act="col" aria-label="Split down" title="Split down (${this._esc(chords.splitDown.label)})"><svg ${box}>${frame}<line x1=".5" y1="6" x2="11.5" y2="6" stroke="currentColor"/></svg></button>`
            + `<button type="button" class="terminals-pane-act" data-act="close" aria-label="Close pane" title="Close pane (${this._esc(chords.close.label)}); the task keeps running"><svg ${box}><line x1="2.5" y1="2.5" x2="9.5" y2="9.5" stroke="currentColor"/><line x1="9.5" y1="2.5" x2="2.5" y2="9.5" stroke="currentColor"/></svg></button>`;
    },

    /** Wire a set of split/close buttons to one pane, wherever they were drawn. */
    _bindPaneActs(root, paneId) {
        const acts = root && root.querySelectorAll ? root.querySelectorAll('.terminals-pane-act') : [];
        acts.forEach((b) => {
            b.onclick = (ev) => {
                if (ev && ev.stopPropagation) ev.stopPropagation();
                const act = b.dataset ? b.dataset.act : null;
                if (act === 'close') this._closePane(paneId);
                else if (act === 'row' || act === 'col') this._splitIntoEmptyPane(paneId, act);
            };
        });
    },

    /** A single pane hides its own head, so its governance chip is re-homed in
     *  the page head. The chip element is the pane's either way, so whichever
     *  head renders last simply re-parents the same node. */
    _placeSoloGov(paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        const slot = document.getElementById('terminals-head-pane-gov');
        if (!rec || !rec.govEl || !slot || !slot.appendChild) return;
        if (rec.govEl.parentNode !== slot) { slot.appendChild(rec.govEl); rec.govSig = null; }
        this._renderPaneGov(paneId);
    },

    /** One tab per task the pane holds, in the order the group is in. */
    _paneTabsHtml(rec) {
        return this._paneTasks(rec).map((id) => {
            const t = this._tasks.find(x => x.id === id);
            const state = t ? this._taskState(t) : null;
            const name = t ? (t.title || this._label(t.executor_id)) : 'No task';
            const on = id === rec.taskId;
            const avatar = t && window.TaskAvatar
                ? TaskAvatar.html(this._avatarOpts(t, { id: t.id, harness: t.executor_id, state: state.kind, size: 16 }))
                : '';
            const live = state && state.kind === 'active' ? '<i class="terminals-pane-live" aria-hidden="true"></i>' : '';
            // The tab is the wrapper, not the button inside it: a tablist
            // whose children are anything but tabs is a broken tablist, and
            // the close control has to sit inside the tab it belongs to.
            return `<span class="terminals-pane-session${on ? ' is-active' : ''}" role="tab" aria-selected="${on ? 'true' : 'false'}">`
                + `<button type="button" class="terminals-pane-session-open" data-tab-id="${this._esc(id)}" title="${this._esc(name)}">${avatar}<span class="terminals-pane-session-title">${this._esc(name)}</span>${live}</button>`
                + `<button type="button" class="terminals-pane-session-close" data-tab-close-id="${this._esc(id)}" aria-label="Close ${this._esc(name)}" title="Close ${this._esc(name)}; the task keeps running"><svg viewBox="0 0 12 12" width="9" height="9" aria-hidden="true" focusable="false"><line x1="3" y1="3" x2="9" y2="9" stroke="currentColor"/><line x1="9" y1="3" x2="3" y2="9" stroke="currentColor"/></svg></button>`
                + '</span>';
        }).join('');
    },

    _renderPaneHead(paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.headEl) return;
        const group = this._paneTasks(rec);
        // One pane needs no head of its own: the tab strip above already names
        // the task, and a second bar repeating it reads as a duplicate header.
        // A pane holding a group keeps its head whatever else is on screen,
        // because that head is where the group's tabs live.
        const solo = this._panes.size === 1 && group.length <= 1;
        const t = this._tasks.find(x => x.id === rec.taskId);
        const state = t ? this._taskState(t) : null;
        const name = t ? (t.title || this._label(t.executor_id)) : 'No task';
        const harness = t ? this._label(t.executor_id) : '';
        const focused = this._focused === paneId;
        const chords = this._chords();
        // The group is part of the signature, so the 3 s poll still skips the
        // rebuild when neither the tabs nor their states have moved.
        const groupSig = group.map((id) => {
            const g = this._tasks.find(x => x.id === id);
            return [id, g ? this._taskState(g).kind : '', g ? (g.title || this._label(g.executor_id)) : ''].join(':');
        }).join(',');
        const sig = [rec.taskId || '', state ? state.kind : '', name, harness, focused ? 'on' : 'off', chords.close.label, chords.move.label, solo ? 'solo' : 'split', groupSig].join('|');
        if (sig === rec.headSig) return;
        rec.headSig = sig;
        if (solo) {
            rec.headEl.hidden = true;
            rec.headEl.innerHTML = '';
            this._placeSoloGov(paneId);
            return;
        }
        rec.headEl.hidden = false;
        const avatar = t && window.TaskAvatar
            ? TaskAvatar.html(this._avatarOpts(t, { id: t.id, harness: t.executor_id, state: state.kind, size: 16 }))
            : '';
        const live = state && state.kind === 'active' ? '<i class="terminals-pane-live" aria-hidden="true"></i>' : '';
        const named = group.length > 1
            ? `<span class="terminals-pane-sessions" role="tablist" aria-label="Tasks in this pane">${this._paneTabsHtml(rec)}</span>`
            : `${avatar}
          <span class="terminals-pane-name" title="${this._esc(name)}; drag to move, or ${this._esc(chords.move.label)}">${this._esc(name)}</span>
          ${harness ? `<span class="terminals-pane-harness">${this._esc(harness)}</span>` : ''}
          ${live}`;
        rec.headEl.innerHTML = `
          ${named}
          <span class="terminals-head-spacer"></span>
          <span class="terminals-pane-gov-slot"></span>
          ${this._paneActButtons(chords)}`;
        const slot = rec.headEl.querySelector ? rec.headEl.querySelector('.terminals-pane-gov-slot') : null;
        if (slot && slot.appendChild && rec.govEl) { slot.appendChild(rec.govEl); rec.govSig = null; this._renderPaneGov(paneId); }
        this._bindPaneActs(rec.headEl, paneId);
        if (group.length > 1) this._bindPaneTabs(rec.headEl, paneId);
    },

    /** Wire one pane's tabs: the tab itself brings its task forward, the small
     *  control beside it closes that tab only. */
    _bindPaneTabs(root, paneId) {
        const all = (sel) => (root && root.querySelectorAll ? root.querySelectorAll(sel) : []);
        // Nothing awaits a click, so a failure has to land on the pane's own
        // banner rather than in an unhandled rejection nobody ever sees.
        const owned = (work) => work.catch((e) => {
            this._banner((e && e.message) || 'Could not switch task.', paneId);
        });
        all('[data-tab-id]').forEach((b) => {
            // The same chip as the strip above the workspace: it names a task,
            // so it picks that task up. The close control beside it is a
            // sibling button and never starts a drag.
            b.onpointerdown = (ev) => this._onTabPointerDown(ev, b.dataset.tabId);
            b.onclick = (ev) => {
                if (ev && ev.stopPropagation) ev.stopPropagation();
                if (this.consumeDragClick()) return;
                return owned(this._activatePaneTask(paneId, b.dataset.tabId));
            };
        });
        all('[data-tab-close-id]').forEach((b) => {
            b.onclick = (ev) => {
                if (ev && ev.stopPropagation) ev.stopPropagation();
                return owned(this._closePaneTask(paneId, b.dataset.tabCloseId));
            };
        });
    },

    /** Splitting needs a task for the new half, so the pane head offers the
     *  running tasks that are not already in a pane. */
    _splitCandidates() {
        const live = ['starting', 'working', 'blocked', 'idle'];
        // Every task in every group, not just the tabs on screen: a task in a
        // group already has a pane, and offering it would open a second one.
        const taken = new Set();
        for (const rec of this._panes.values()) for (const id of this._paneTasks(rec)) taken.add(id);
        return this._tasks.filter(t => live.includes(t.status) && !taken.has(t.id));
    },

    _openSplitPicker(paneId, dir) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.pickerEl) return;
        this._focusPane(paneId);
        const options = this._splitCandidates();
        const label = dir === 'row' ? 'Open to the right' : 'Open below';
        rec.pickerEl.hidden = false;
        rec.pickerEl.innerHTML = `
          <span class="terminals-pane-picker-label">${label}</span>
          ${options.length
            ? options.map(t => `<button type="button" class="terminals-pane-picker-opt" data-pick-id="${this._esc(t.id)}">${this._esc(t.title || this._label(t.executor_id))}</button>`).join('')
            : '<span class="terminals-empty">No other running task. Launch one first.</span>'}
          <span class="terminals-head-spacer"></span>
          <button type="button" class="terminals-pane-picker-cancel" aria-label="Cancel the split">Cancel</button>`;
        const opts = rec.pickerEl.querySelectorAll ? rec.pickerEl.querySelectorAll('[data-pick-id]') : [];
        opts.forEach((b) => {
            b.onclick = () => {
                this._closeSplitPicker(paneId);
                this._openInNewPane(b.dataset.pickId, dir);
            };
        });
        const cancel = rec.pickerEl.querySelector ? rec.pickerEl.querySelector('.terminals-pane-picker-cancel') : null;
        if (cancel) cancel.onclick = () => this._closeSplitPicker(paneId);
    },

    /** A pointer split changes the workspace first. The new half then asks
     * for a task in its own space, instead of making the operator choose in a
     * transient bar before they can see whether they asked for right or down. */
    _splitIntoEmptyPane(paneId, dir) {
        const L = this._lay();
        if (!L || !this._layout || !this._panes || !this._panes.has(paneId)) return;
        // Two unreadable panes are worse than one usable one, so a split that
        // cannot leave both halves wide enough is declined out loud.
        if (this._splitWouldCrush(paneId, dir)) { this._refuseSplit(paneId); return; }
        const before = new Set(L.panes(this._layout).map(p => p.id));
        const next = L.split(this._layout, paneId, dir, null);
        if (next === this._layout) return;
        if (dir === 'row' && !this._canUseLayout(next, paneId)) return;
        this._layout = next;
        const added = L.panes(next).find(p => !before.has(p.id));
        if (!added) return;
        const blank = this._blankPane(added.id, null);
        // Deliberately empty: the task poll leaves it standing until the
        // operator has chosen what goes in it, or closed it.
        blank.keepEmpty = true;
        blank.emptyDir = dir;
        this._panes.set(added.id, blank);
        this._focusPane(added.id, { force: true });
        this._renderLayout();
        this._renderTaskList();
        this._renderAttachedHead();
        this._renderEmptyPaneChoice(added.id, dir);
        this._persistLayout();
        this._fitAll();
    },

    /** Every pane that is waiting for a task keeps its chooser on screen. The
     *  chooser is the only thing in such a pane, so losing it leaves a dark
     *  rectangle with no way out of it; this runs on every render and on
     *  every poll so it comes back whatever cleared it, and it tracks the
     *  task list, which moves under it. */
    _renderEmptyPaneChoices() {
        if (!this._panes) return;
        for (const [id, rec] of this._panes) {
            if (!rec || rec.taskId) continue;
            this._renderEmptyPaneChoice(id);
        }
    },

    _renderEmptyPaneChoice(paneId, dir) {
        const rec = this._panes && this._panes.get(paneId);
        if (!rec || rec.taskId || !rec.stageEl) return;
        if (dir === 'row' || dir === 'col') rec.emptyDir = dir;
        const options = this._splitCandidates();
        const placement = rec.emptyDir === 'col' ? 'lower' : (rec.emptyDir === 'row' ? 'right-hand' : 'empty');
        // Cheap enough to run on the poll: the markup is only rewritten when
        // the offered tasks or the placement have actually moved, and the
        // stage having been emptied by anything else counts as a move.
        const sig = [placement, options.map(t => t.id).join(',')].join('|');
        if (sig === rec.emptySig && rec.stageEl.innerHTML
            && String(rec.stageEl.innerHTML).indexOf('terminals-empty-pane') >= 0) return;
        rec.emptySig = sig;
        rec.stageEl.innerHTML = `<div class="terminals-empty-pane">
          <span class="terminals-empty-pane-kicker">${placement === 'empty' ? 'Empty pane' : 'New ' + placement + ' pane'}</span>
          <h3>Choose a running task</h3>
          <p>This layout is ready. Select a task to view it here.</p>
          <div class="terminals-empty-pane-options">${options.length
            ? options.map(t => `<button type="button" data-empty-pane-task="${this._esc(t.id)}">${this._esc(t.title || this._label(t.executor_id))}<span>${this._esc(this._label(t.executor_id))}</span></button>`).join('')
            : '<span class="terminals-empty">No other running task. Launch one, then select it here.</span>'}</div>
          <button type="button" class="btn btn-sm" data-empty-pane-close="1">Close this pane</button>
        </div>`;
        const buttons = rec.stageEl.querySelectorAll ? rec.stageEl.querySelectorAll('[data-empty-pane-task]') : [];
        buttons.forEach((button) => {
            button.onclick = () => this._attach(button.dataset.emptyPaneTask, paneId)
                .catch((e) => this._banner((e && e.message) || 'Could not open task.', paneId));
        });
        // With no task to offer, the chooser would otherwise be a dead end.
        // The way out is always on screen, beside the choices when there are
        // any and on its own when there are not.
        const shut = rec.stageEl.querySelectorAll ? rec.stageEl.querySelectorAll('[data-empty-pane-close]') : [];
        shut.forEach((button) => { button.onclick = () => this._closePane(paneId); });
    },

    _closeSplitPicker(paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.pickerEl) return;
        rec.pickerEl.hidden = true;
        rec.pickerEl.innerHTML = '';
    },

    // --- one pane's terminal --------------------------------------------

    /** Give a pane its task: the linked stage, or an xterm on its own socket. */
    async _mountPane(paneId) {
        const rec = this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.taskId) return;
        const id = rec.taskId;
        // Two mounts of the same pane can overlap across the refetch below.
        // The later one owns the pane; the earlier one stops rather than
        // opening a second socket nothing will ever close.
        const token = {};
        rec.mountToken = token;
        this._closePaneSocket(rec);
        let task = this._tasks.find(x => x.id === id);
        if (!task) {
            // Opening a socket for a task the board cannot describe would
            // attach blind: no harness, no folder, no idea whether it even
            // has a PTY. The board may just be stale (something launched or
            // linked in another window), so re-read it once before refusing.
            try {
                const r = await API.terminalsTasks();
                this._tasks = r.items || [];
            } catch (e) { /* keep whatever the board last had */ }
            const still = this._panes.get(paneId);
            if (!still || still.taskId !== id || still.mountToken !== token) return;
            task = this._tasks.find(x => x.id === id);
        }
        rec.headSig = null;
        this._renderPaneHead(paneId);
        if (!task) {
            rec.mounted = true;
            if (rec.stageEl) rec.stageEl.innerHTML = '';
            this._banner('Task not found.', paneId);
            this._renderTaskList();
            this._renderAttachedHead();
            return;
        }
        if (rec.bannerEl) { rec.bannerEl.hidden = true; rec.bannerEl.textContent = ''; }
        if (task.origin === 'linked') {
            // No PTY, so no socket: the governance panel keys off the
            // session id and works exactly as it does for a launched task.
            rec.mounted = true;
            if (rec.stageEl) rec.stageEl.innerHTML = this._linkedStageHtml(task);
            this._bindLinkedStage(paneId, task);
            this._refreshRail();
            return;
        }
        if (rec.stageEl) rec.stageEl.innerHTML = '<div class="terminals-xterm"></div>';
        const mount = rec.stageEl && rec.stageEl.querySelector
            ? (rec.stageEl.querySelector('.terminals-xterm') || rec.stageEl)
            : rec.stageEl;
        const ws = new WebSocket(API.terminalsSocketUrl(id));
        rec.ws = ws;
        rec.mounted = true;
        // A task the host still holds replays its scrollback; one it has
        // forgotten replays an empty string. The difference decides whether
        // the exit frame leaves the terminal alone or explains itself.
        rec.sawOutput = false;
        const view = new TerminalView(mount, {
            onInput: (b64) => { if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'input', data: b64 })); },
            onResize: (rows, cols) => { if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'resize', rows, cols })); },
        });
        rec.view = view;
        ws.onopen = () => {
            const { rows, cols } = view.size;
            ws.send(JSON.stringify({ t: 'resize', rows, cols }));
            if (this._focused === paneId) view.focus();
        };
        ws.onmessage = (ev) => {
            let f;
            try { f = JSON.parse(ev.data); } catch (e) { return; }
            if (f.t === 'replay' || f.t === 'out') { if (f.data) rec.sawOutput = true; view.write(f.data); }
            else if (f.t === 'ping') ws.send(JSON.stringify({ t: 'pong' }));
            else if (f.t === 'dropped') this._banner(`Output fell behind, ${f.n} chunks skipped. Reattach to replay.`, paneId);
            else if (f.t === 'exit') {
                // Output that did arrive is the session's record and worth
                // keeping on screen. With none, the pane is a black rectangle
                // that names nothing, so replace it with something that says
                // which session this was and offers to start it again here.
                // That panel carries the exit line itself, so the banner is
                // left out rather than saying the same thing twice.
                if (!rec.sawOutput) this._showEndedStage(paneId, task, f.code);
                else this._banner(this._exitText(f.code), paneId);
            }
        };
        ws.onclose = (ev) => {
            if (ev.code === 4001) this._banner('Not authorised to attach from this origin.', paneId);
            else if (ev.code === 4004) this._banner('Task no longer exists.', paneId);
            else if (ev.code === 4008) this._banner('Connection timed out. Click the task to reattach.', paneId);
        };
        this._refreshRail();
    },

    /** The stage for a session the app does not own. Beyond saying why there
     *  is no terminal, it offers a governed one in the same folder with the
     *  same harness, but only when the outside session looks quiet.
     *
     *  The gate is the hazard `_relaunchTask` already refuses to create: two
     *  harnesses in one working folder editing the same files is worse than
     *  the ungoverned session the offer was meant to replace. A task that is
     *  still reporting gets no button at all.
     */
    /** Take one task off the board, from its card or from its own pane.
     *
     *  For a linked row this is the unlink: nothing is stopped, because the
     *  app owns no process for a session started in someone's own terminal.
     *  The audit trail is kept either way, and archiving frees the session id
     *  so the adopt panel can offer it again.
     */
    async _removeFromBoard(taskId) {
        const res = await API.terminalsArchive(taskId);
        if (res && res.worktree_kept) {
            this._noteBoard(`The worktree was kept at ${res.run_dir || 'its folder'}.`);
        }
        this._removeConfirmId = null;
        // The pane holding it is closed by the prune in _refreshTasks(); the
        // rest of the workspace stays up.
        if (sessionStorage.getItem('sv-agent-task-id') === taskId) sessionStorage.removeItem('sv-agent-task-id');
        await this._refreshTasks();
        if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
        this._renderAttachedHead();
        this._refreshRail();
    },

    /** Whether this harness can reopen THIS session by its id.
     *
     *  A live PTY cannot be handed from one process to another, so the only
     *  route from a session in someone's own terminal to one this app governs
     *  is for the harness to reopen it: they close it there, and it comes back
     *  here on a PTY the app owns, with the conversation intact.
     *
     *  The answer comes off the executors payload rather than a list of
     *  harness ids kept here: whether a harness can reopen a named session is
     *  the host's fact, and OpenCode is excluded there because its --continue
     *  takes the most recent session rather than a named one.
     */
    _harnessResumes(task) {
        if (!task || !task.session_id) return false;
        const ex = this._executors.find(e => e.id === task.executor_id);
        return !!(ex && ex.supports_resume);
    },

    /** Whether starting a harness in this session's folder needs an explicit
     *  acknowledgement first.
     *
     *  Only an actual reported end clears it. An idle row means no call has
     *  arrived for a while, which is silence rather than proof: the agent may
     *  be sitting at a prompt in the person's own terminal with the folder
     *  still open. The app owns no process for a linked session, so it cannot
     *  close that terminal or even ask it to stop. The person is the only one
     *  who can, and the confirm says exactly that instead of spawning a second
     *  harness into the same working folder on their behalf.
     */
    _linkedNeedsConfirm(task) {
        return !this._isEnded(task);
    },

    _linkedConfirmHtml(task, action) {
        // Continuing forks as well as collides: `--resume` reopens the
        // transcript without touching the harness that is still holding it, so
        // two conversations then grow from the same history. Worth naming,
        // because it is the part that is not obvious from the folder warning.
        const forks = action === 'continue'
            ? ' Continuing also forks the conversation: the other terminal keeps its own copy.'
            : '';
        // Evidence beats a question. When the harness wrote its transcript
        // seconds ago, the app already knows the answer it was about to ask
        // for, and asking anyway invites a click that is simply wrong. Say
        // what was observed, and change the button from a claim the person
        // makes into a choice they own.
        const fresh = this._transcriptFresh(task);
        const go = fresh !== null
            ? (action === 'continue' ? 'Continue anyway' : 'Start anyway')
            : (action === 'continue' ? 'It is closed, continue' : 'It is closed, start');
        const lead = fresh !== null
            ? `<p class="terminals-linked-observed">${this._esc(this._label(task.executor_id))} wrote to this session ${this._esc(this._forAgo(fresh))}, so it looks like that terminal is still open.</p>`
            : '';
        return '<div class="terminals-linked-confirm">'
            + lead
            + '<p>Close this session in your own terminal first. SecureVector cannot close it, because that process is not ours, and two agents in one folder can overwrite each other\'s edits.'
            + forks + '</p>'
            + `<button type="button" class="terminals-task-confirm-yes" data-linked-go="${this._esc(task.id)}">${go}</button>`
            + `<button type="button" class="terminals-task-confirm-no" data-linked-cancel="${this._esc(task.id)}">Cancel</button>`
            + '</div>';
    },

    _linkedStageHtml(task) {
        // The backend derives a linked task's status from its audit trail:
        // `working` while calls arrive, `idle` after a long silence, and an
        // ended status only when a session end was actually reported.
        const ended = this._isEnded(task);
        const quiet = task.status === 'idle';
        const resumes = this._harnessResumes(task);
        // Which of the two spawning buttons, if either, is waiting on the
        // person to confirm the outside terminal is closed. Read here as well
        // as at the actions, because the standing caveat says the same thing
        // the confirm does and steps aside once the confirm is up.
        const pending = this._linkedConfirm && this._linkedConfirm.id === task.id
            ? this._linkedConfirm.action
            : null;
        let note;
        if (ended) {
            // The Guard reported an end, so nothing is left running to collide
            // with. This is the only strong evidence of the three.
            note = '<p class="terminals-linked-note">This session has ended.</p>';
        } else if (quiet) {
            // Silence is not proof. No end was reported, so the agent may still
            // be sitting at a prompt in the person's own terminal. Say what is
            // actually known and let them decide, rather than implying safety.
            // `_ago` gives '' for a row with no timestamp, which would leave the
            // sentence dangling, so name the gap loosely instead of not at all.
            const seen = this._transcriptFresh(task);
            if (seen !== null) {
                // The row aged into idle because the Guard stopped reporting,
                // not because the session stopped. Saying "no activity" here
                // would be the app repeating a gap in its own telemetry back
                // to the person as a fact about their terminal.
                note = `<p class="terminals-linked-note">No governed calls for a while, but ${this._esc(this._label(task.executor_id))} wrote to this session ${this._esc(this._forAgo(seen))}.</p>`;
            } else {
                const when = this._ago(task.last_activity_at) || 'a while';
                note = `<p class="terminals-linked-note">No activity reported for ${this._esc(when)}.</p>`;
            }
            // Two amber boxes saying one thing reads as noise, and the confirm
            // is the stronger of the two: it is the caveat at the moment it has
            // to be answered.
            if (!pending) {
                note += '<p class="terminals-linked-warn">Opening a terminal here starts a separate session in this folder. Close the other one first if it is still open.</p>';
            }
        } else {
            // Live. This used to be offered nothing at all, on the grounds that
            // starting a harness while calls arrive puts a second one on the
            // same folder, and resuming puts two on one conversation. Both
            // hazards are real, but the block made the offer unreachable for
            // the session a person is sitting in, which is the one they ask
            // about, and an absent button reads as "this cannot be done"
            // rather than "this needs care". The acknowledgement is the right
            // instrument: it states the hazard, names what the transcript
            // actually shows, and leaves the call to them.
            //
            // Resume capability no longer changes the sentence. It decides
            // which buttons appear, which the buttons themselves already say.
            note = '<p class="terminals-linked-note">This session is active right now.</p>';
            if (task.verified === false) {
                note += `<p class="terminals-linked-note terminals-linked-unverified">Liveness here is read from the harness transcript, not from a governed call: ${this._esc(task.verified_reason || 'the Guard has not reported')}.</p>`;
            }
            if (!pending) {
                note += '<p class="terminals-linked-warn">Its terminal is almost certainly still open. Opening one here puts a second agent in the same folder, so close that one first.</p>';
            }
        }
        // "Here" has to mean somewhere. A session whose cwd was never reported
        // carries the placeholder, and spawning into that fails at the host, so
        // point at the launch form where a folder can be chosen instead.
        // A folder only the agent reported is never launched into: it may be
        // a tool argument rather than where the session runs.
        const folder = task.workspace_reported ? null : this._knownWorkspace(task.workspace);
        let action = '';
        // Every state that names a folder gets the offer now, live included.
        // What differs by state is the acknowledgement in front of it, not
        // whether the button exists: a hidden control cannot be reasoned
        // about, and people were reading its absence as "this cannot be done".
        if (folder) {
            if (pending) {
                action = this._linkedConfirmHtml(task, pending);
            } else {
                if (resumes) {
                    // Both buttons end in a governed terminal in this folder,
                    // which is why they read as the same offer. Say the one
                    // thing that differs before either is pressed, rather than
                    // leaving it to be discovered afterwards.
                    action = '<p class="terminals-linked-note">Both open a terminal in this pane. Continuing brings the conversation with it; a new session starts empty in the same folder.</p>'
                        + `<button type="button" class="btn btn-sm btn-primary" data-linked-continue="${this._esc(task.id)}">Continue this session here</button>`;
                }
                // Still offered either way. Someone may want a clean session in
                // the same folder rather than the one that was running.
                const openClass = resumes ? 'btn btn-sm' : 'btn btn-sm btn-primary';
                // Not "governed": a linked session is already governed through
                // its hooks, so naming governance here would offer something the
                // person already has and imply the other button lacks it. What
                // changes is only whether the conversation comes along, so that
                // is the whole of the difference between the two labels.
                action += `<button type="button" class="${openClass}" data-linked-open="${this._esc(task.id)}">Start a new session here</button>`;
            }
        } else {
            // Say which offer the missing folder costs them. Dropping the
            // button with no sentence reads as the app having decided the
            // session cannot be continued at all.
            const lost = resumes ? 'continue it' : 'start one';
            action = task.workspace_reported
                ? `<p class="terminals-linked-note">This folder was reported by the agent, not confirmed. To ${lost} here, unlink this session and link it again with its folder: sv-monitor session link ${this._esc(task.executor_id)} &lt;session&gt; --folder &lt;path&gt;</p>`
                : `<p class="terminals-linked-note">This session never reported its folder, so there is nowhere to ${lost}. Use + Launch to start one in a folder you pick.</p>`;
        }
        // Unlinking belongs here as much as on the card: this pane is where a
        // person lands when they open the session, and the card may be scrolled
        // far away behind it.
        const unlink = this._removeConfirmId === task.id
            ? '<span class="terminals-linked-unlink terminals-task-confirm">Stop governing this session? Its audit trace is kept.'
                + ` <button type="button" class="terminals-task-confirm-yes" data-linked-unlink-yes="${this._esc(task.id)}">Unlink</button>`
                + `<button type="button" class="terminals-task-confirm-no" data-linked-unlink-no="${this._esc(task.id)}">Keep</button></span>`
            : `<button type="button" class="terminals-linked-unlink btn btn-sm" data-linked-unlink="${this._esc(task.id)}" title="Stop governing this session; it keeps running in your own terminal and the audit record remains">Unlink this session</button>`;
        return `
              <div class="terminals-linked-stage">
                <div class="terminals-linked-bot">${window.TaskAvatar ? TaskAvatar.html(this._avatarOpts(task, { id: task.id, harness: task.executor_id, state: this._taskState(task).kind, size: 56 })) : ''}</div>
                <h3>Runs outside SecureVector</h3>
                <p>This session was started in your own terminal. There is no terminal here; governance is live.</p>
                ${note}
                <div class="terminals-linked-actions${pending ? ' is-confirming' : ''}">${action}${unlink}</div>
              </div>`;
    },

    /** Wire the linked stage's offer of a governed terminal. Launching is the
     *  same shape as a relaunch, so it ends the same way: the fresh session
     *  swaps into this pane's tab in place of the linked task rather than
     *  growing the tab group by one every time the button is pressed.
     */
    _bindLinkedStage(paneId, task) {
        const rec = this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.stageEl || !rec.stageEl.querySelectorAll) return;
        // The stage is rebuilt from _linkedStageHtml on each of these, which is
        // what swaps the button for the confirm and back again.
        const restage = () => {
            rec.stageEl.innerHTML = this._linkedStageHtml(task);
            this._bindLinkedStage(paneId, task);
        };
        rec.stageEl.querySelectorAll('[data-linked-unlink]').forEach(b => {
            b.onclick = () => { this._removeConfirmId = task.id; restage(); };
        });
        rec.stageEl.querySelectorAll('[data-linked-unlink-no]').forEach(b => {
            b.onclick = () => { this._removeConfirmId = null; restage(); };
        });
        rec.stageEl.querySelectorAll('[data-linked-unlink-yes]').forEach(b => {
            b.onclick = async () => {
                b.disabled = true;
                try {
                    // The pane goes with it: _refreshTasks prunes the layout
                    // once the row is archived, so nothing is left to restage.
                    await this._removeFromBoard(task.id);
                } catch (e) {
                    b.disabled = false;
                    this._banner(e.message || 'Could not unlink the session.', paneId);
                }
            };
        });
        // Both spawning buttons pass through one gate, so the acknowledgement
        // is in a single place rather than two copies that can drift apart.
        // `confirmed` is what the confirm's own button spends: without it the
        // gate would raise itself again on the way through and the spawn would
        // never be reached.
        const run = async (action, b, label, confirmed) => {
            if (!confirmed && this._linkedNeedsConfirm(task)) {
                this._linkedConfirm = { id: task.id, action };
                restage();
                return;
            }
            // The same flag for both, deliberately: continuing and opening each
            // put a harness in this one folder, so the second must not start
            // while the first is in flight either.
            if (this._openingHereId) return;
            this._openingHereId = task.id;
            b.disabled = true;
            b.textContent = action === 'continue' ? 'Continuing…' : 'Opening…';
            try {
                // Same harness, same folder, same pane either way. The session
                // id is the only difference: with it the harness reopens the
                // conversation instead of starting an empty one, and the
                // reopened session sits on a PTY the app owns, so it is
                // governed like any other launch.
                await this._relaunchTask(task, {
                    pane: paneId,
                    resumeSessionId: action === 'continue' ? task.session_id : null,
                });
                this._linkedConfirm = null;
            } catch (e) {
                this._banner(e.message || (action === 'continue'
                    ? 'Could not continue the session here.'
                    : 'Could not start a session here.'), paneId);
                b.disabled = false;
                b.textContent = label;
            } finally {
                this._openingHereId = null;
            }
        };
        rec.stageEl.querySelectorAll('[data-linked-cancel]').forEach(b => {
            b.onclick = () => { this._linkedConfirm = null; restage(); };
        });
        rec.stageEl.querySelectorAll('[data-linked-go]').forEach(b => {
            const pending = this._linkedConfirm && this._linkedConfirm.action;
            // Returns the promise rather than dropping it: the stage's own
            // tests await the click, and a floating promise here would also
            // lose a launch failure instead of banners it.
            b.onclick = () => (pending ? run(pending, b, b.textContent, true) : Promise.resolve());
        });
        rec.stageEl.querySelectorAll('[data-linked-continue]').forEach(b => {
            b.onclick = () => run('continue', b, 'Continue this session here', false);
        });
        rec.stageEl.querySelectorAll('[data-linked-open]').forEach(b => {
            b.onclick = () => run('open', b, 'Start a new session here', false);
        });
    },

    /** Stand in for a terminal whose output the app no longer holds. The
     *  banner alone said only that something ended; this says which session
     *  ended, how, and puts the restart in the pane the person is looking at
     *  rather than sending them back to the board to find the card.
     */
    _showEndedStage(paneId, task, exitCode) {
        const rec = this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.stageEl || !task) return;
        const code = typeof exitCode === 'number' ? exitCode
            : (typeof task.exit_code === 'number' ? task.exit_code : null);
        // A blank title would leave the identity line saying nothing, and the
        // harness name is the one thing every row is guaranteed to carry.
        const name = task.title || this._label(task.executor_id);
        const exitLine = code === null
            ? 'Task ended before it reported an exit code.'
            : `Exit code ${code}`;
        if (rec.bannerEl) rec.bannerEl.hidden = true;
        rec.stageEl.innerHTML = `
          <div class="terminals-ended-stage">
            <div class="terminals-ended-bot">${window.TaskAvatar ? TaskAvatar.html(this._avatarOpts(task, { id: task.id, harness: task.executor_id, state: this._taskState(task).kind, size: 56 })) : ''}</div>
            <h3>This session has ended</h3>
            <p class="terminals-ended-who">${this._esc(name)} · ${this._esc(this._label(task.executor_id))} · ${this._esc(this._folderName(task))}</p>
            <p class="terminals-ended-exit">${this._esc(exitLine)}</p>
            <div class="terminals-summary-host" data-ended-summary><span class="terminals-empty">Loading summary…</span></div>
            <p>The terminal output is no longer held by the app, so there is nothing to replay.</p>
            <button type="button" class="btn btn-sm btn-primary" data-ended-restart="${this._esc(paneId)}">Restart in this pane</button>
          </div>`;
        rec.summaryOpen = false; rec.summaryEl = null;
        this._summaryFill(rec.stageEl.querySelector ? rec.stageEl.querySelector('[data-ended-summary]') : null, task);
        const buttons = rec.stageEl.querySelectorAll ? rec.stageEl.querySelectorAll('[data-ended-restart]') : [];
        buttons.forEach(b => {
            b.onclick = async () => {
                // Same guard the board card uses: one launch at a time, or a
                // double click puts two harnesses in one working folder.
                if (this._relaunchingId) return;
                this._relaunchingId = task.id;
                b.disabled = true;
                b.textContent = 'Restarting…';
                try {
                    await this._relaunchTask(task, { pane: paneId });
                } catch (e) {
                    this._banner(e.message || 'Could not restart the task.', paneId);
                    b.disabled = false;
                    b.textContent = 'Restart in this pane';
                } finally {
                    this._relaunchingId = null;
                }
            };
        });
    },

    // --- session summary --------------------------------------------------
    //
    // What one task did, from data the page already reads: the task row, its
    // verdicts, the session's egress hosts, the newest run's health findings
    // and the approval inbox. A row with nothing to say is left out, and an
    // unknown cost is never shown as $0. The pure parts (_summaryBuild,
    // _summaryHtml, _summaryExport) take plain data so tests can drive them.
    SUMMARY_HOSTS_MAX: 5,
    SUMMARY_FINDINGS_MAX: 3,

    /** A call whose tool ran and failed: the Guard marks the audit row's
     *  reason with a "tool error" prefix, for every harness alike. */
    _isToolError(i) {
        return /^tool error\b/.test(String((i && i.reason) || ''));
    },

    /** Whether a pending request still holds the task. The request stays
     *  listed and approvable either way; the task is shown as paused only
     *  when the harness says it is blocked, or has had no hook activity since
     *  the request was filed. */
    _approvalPausesTask(task, r) {
        if (!task) return true;
        if (task.status === 'blocked') return true;
        const utc = (v) => { const x = String(v || ''); return Date.parse(/(Z|[+-]\d\d:?\d\d)$/.test(x) ? x : x.replace(' ', 'T') + 'Z'); };
        const asked = utc(r && r.requested_at), last = utc(task.last_activity_at);
        return !(Number.isFinite(asked) && Number.isFinite(last) && last > asked);
    },

    /** The reason text without the leading "tool error" marker. */
    _verdictReason(i) {
        const r = String((i && i.reason) || '');
        return this._isToolError(i) ? r.replace(/^tool error;?\s*/, '') : r;
    },

    /** A small link to Agent Detection & Response for one session, shown
     *  when the session has a drift score or a setup state. '' otherwise. */
    _drLinkHtml(t, cls) {
        if (!t || !t.id || (typeof t.drift_score !== 'number' && !t.setup_state)) return '';
        return ` <a href="/detection-response" class="${cls}" data-dr-session="${this._esc(t.id)}" title="Open this session in Agent Detection &amp; Response" aria-label="Review in Agent Detection &amp; Response">Review</a>`;
    },

    _openDetectionResponse(taskId) {
        if (window.DetectionResponsePage && DetectionResponsePage.openFor) DetectionResponsePage.openFor(taskId);
        else if (window.Sidebar && Sidebar.navigate) Sidebar.navigate('detection-response');
    },

    _summaryBuild(task, d) {
        d = d || {};
        const rows = ((d.verdicts && d.verdicts.items) || []).filter(i => !this._isBoundaryRow(i));
        const calls = { allowed: 0, flagged: 0, blocked: 0, failed: 0 };
        rows.forEach(i => {
            if (i.action === 'block') calls.blocked++;
            else if (i.status === 'failed' || i.status === 'error' || i.success === false || this._isToolError(i)) calls.failed++;
            else if (i.risk === 'amber') calls.flagged++;
            else calls.allowed++;
        });
        const dests = ((d.egress && d.egress.destinations) || []).filter(r => r && r.host);
        const top = dests.slice().sort((a, b) =>
            ((b.blocked || 0) > 0) - ((a.blocked || 0) > 0)
            || (b.calls || 0) - (a.calls || 0)
            || String(a.host).localeCompare(String(b.host)))
            .slice(0, this.SUMMARY_HOSTS_MAX)
            .map(r => ({ host: r.host === 'web-search' ? 'Codex web search' : r.host, blocked: r.blocked || 0 }));
        const all = (d.health && Array.isArray(d.health.findings)) ? d.health.findings : [];
        const findings = all.slice(0, this.SUMMARY_FINDINGS_MAX)
            .map(f => ({ category: String(f.category || ''), title: String(f.title || '') }))
            .filter(f => f.title);
        const jit = ((d.jit && d.jit.items) || []).filter(r => !task.session_id || r.session_id === task.session_id);
        const approvals = {
            approved: jit.filter(r => r.status === 'approved').length,
            denied: jit.filter(r => r.status === 'denied').length,
        };
        const dr = d.drift && typeof d.drift === 'object' ? d.drift : null;
        const drift = dr && dr.status && dr.status !== 'no_session' ? {
            score: typeof dr.score === 'number' ? dr.score : null,
            band: ['calm', 'watch', 'high'].includes(dr.band) ? dr.band : null,
            status: String(dr.status),
            top: (Array.isArray(dr.top) ? dr.top : []).slice(0, 3)
                .map(f => ({ id: String(f.id || ''), label: String(f.label || ''), detail: String(f.detail || ''), counts: f.counts && typeof f.counts === 'object' ? f.counts : {} })).filter(f => f.label),
            sessions: (dr.baseline && dr.baseline.sessions) || 0,
            needed: (dr.baseline && dr.baseline.needed_sessions) || 5,
            confidence: dr.baseline && Number.isFinite(Number(dr.baseline.confidence)) ? Number(dr.baseline.confidence) : null,
            feedback: dr.feedback === 'normal' ? 'normal' : null,
            // "Looks normal" is offered only once the session has ended.
            ended: dr.ended === true || (dr.ended === undefined && !!task.ended_at),
        } : null;
        const start = Date.parse(task.created_at);
        const end = task.ended_at ? Date.parse(task.ended_at) : Date.now();
        const folder = String(task.workspace || '').split(/[\\/]/).filter(Boolean).pop() || '';
        return {
            id: String(task.id || '').slice(0, 8),
            status: String(task.status || ''),
            task_id: String(task.id || ''),
            harness: this._label(task.executor_id),
            folder,
            model: d.model || '',
            cost_usd: typeof task.spend_usd === 'number' && isFinite(task.spend_usd) && task.spend_usd >= 0 ? task.spend_usd : null,
            started_at: task.created_at || null,
            ended_at: task.ended_at || null,
            duration_seconds: Number.isFinite(start) && Number.isFinite(end) && end >= start ? Math.round((end - start) / 1000) : null,
            exit_code: typeof task.exit_code === 'number' ? task.exit_code : null,
            tool_calls: calls,
            header_calls: typeof task.tool_calls === 'number' ? task.tool_calls : null,
            hosts: { count: dests.length, top },
            findings,
            findings_total: all.length,
            approvals,
            drift,
            rung: window.ResponseRungs ? ResponseRungs.summaryData(d.rung) : null,
            deleg: window.DelegationUI ? DelegationUI.summaryData(d.deleg) : null,
            setup: d.setup && typeof d.setup === 'object' && d.setup.state && d.setup.state !== 'unchecked' ? d.setup : null,
        };
    },

    _band(b) { return b === 'high' ? 'High' : b === 'watch' ? 'Watch' : 'Low'; },

    /** Plain one-liners for what is worth a look, most severe first. */
    _worthALook(s) {
        const items = [];
        const c = s.tool_calls;
        if (c.blocked > 0) items.push({ sev: 0, text: `${c.blocked} ${c.blocked === 1 ? 'call was' : 'calls were'} blocked.` });
        if (s.drift && (s.drift.band === 'high' || s.drift.band === 'watch')) {
            const sev = s.drift.band === 'high' ? 1 : 3;
            const tops = s.drift.top.length ? s.drift.top : [{ label: 'Unusual activity', detail: '' }];
            tops.forEach(f => items.push({ sev, text: this._driftSentence(f) }));
        }
        if (s.setup && s.setup.state === 'changed') {
            const ch = (s.setup.changes || []).filter(x => x && x.text);
            const mods = ch.filter(x => /^(Mod .+ changed|New mod )/.test(x.text)).length;
            const other = Math.max(0, ch.length - mods);
            const parts = [];
            if (mods) parts.push(`${mods} ${mods === 1 ? 'plugin' : 'plugins'}`);
            if (other) parts.push(`${other} ${other === 1 ? 'settings file' : 'settings files'}`);
            items.push({ sev: 2, text: parts.length ? `Config changed: ${parts.join(' and ')}.` : 'Agent config changed.' });
        }
        const unmon = (s.deleg || []).filter(d => this._unmonitored(d)).length;
        if (unmon) items.push({ sev: 2, text: `${unmon} ${unmon === 1 ? 'sub-agent ran' : 'sub-agents ran'} without monitoring.` });
        s.findings.forEach(f => { const t = this._toolWords(f.title); items.push({ sev: 4, text: /[.!?]$/.test(t) ? t : t + '.' }); });
        return items.sort((a, b) => a.sev - b.sev);
    },

    /** The same plain sentence the Detection & Response WHY card uses. */
    _driftSentence(f) {
        const P = window.DetectionResponsePage;
        if (P && P._featureSentence && f.id && f.counts && Object.keys(f.counts).length) return P._featureSentence(f);
        return `${f.label}${f.detail ? ` (${f.detail})` : ''}.`;
    },

    _shortResult(text) {
        const md = String(text || '').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[*_`]+/g, '');
        const first = md.trim().split(/(?<=[.!?])\s|\n/)[0] || '';
        const plain = first.replace(/(?:[A-Za-z]:)?[\w.~-]*(?:[\\/][\w.~ -]+)+[\\/]([^\\/\s]+)/g, '$1').replace(/[.!?]+$/, '');
        return plain.length > 80 ? plain.slice(0, 79) + '\u2026' : plain;
    },

    _unmonitored(d) {
        return (d.state === 'failed' || d.state === 'refused' || d.state === 'waiting_for_user')
            && (['guard_silent', 'guard_missing', 'guard_not_running'].includes(d.code)
                || (!d.code && /SecureVector Guard (did not report|is not (installed|running))/.test(d.reason || '')));
    },

    _delegWord(d) {
        const child = d.child ? (this._tasks || []).find(x => x.id === d.child) : null;
        if (child && child.status === 'stopped') return 'stopped by you';
        if (this._unmonitored(d)) return 'ran without monitoring';
        return String((window.DelegationUI && DelegationUI.STATE_WORDS[d.state]) || d.state).toLowerCase();
    },

    _toolWords(text) {
        return String(text || '')
            .replace(/mcp__([a-z0-9-]+)__([a-z0-9_]+)/gi, (_m, srv, tool) => `${srv.charAt(0).toUpperCase() + srv.slice(1)} ${tool}`)
            .replace(/^loop[:\s-]+/i, '');
    },

    _delegLinesHtml(items) {
        if (!items || !items.length || !window.DelegationUI) return '';
        const lis = items.map(d => {
            const word = this._delegWord(d);
            const short = d.state === 'done' && d.result ? this._shortResult(d.result) : '';
            const line = [DelegationUI.harnessLabel(d.harness), d.state === 'held' ? 'held for review' : word, short].filter(Boolean).join(' \u00b7 ');
            const full = d.state === 'done' && d.result ? DelegationUI.resultHtml(d.result)
                : d.reason ? `<div class="terminals-deleg-reason">${this._esc(d.reason)}</div>` : '';
            return full
                ? `<li class="terminals-deleg-line"><details><summary>${this._esc(line)}</summary>${full}</details></li>`
                : `<li class="terminals-deleg-line">${this._esc(line)}</li>`;
        }).join('');
        return `<ul class="terminals-deleg-lines">${lis}</ul>`;
    },

    _summaryHeadline(s, n) {
        const dur = s.duration_seconds !== null ? this._elapsed(s.started_at, s.ended_at) : '';
        const tail = n === 0 ? 'Nothing unusual' : `${n} to review`;
        if (this._RUNNING_STATUSES.includes(s.status) && !s.ended_at) return `Running${dur ? ' for ' + dur : ''}. ${n === 0 ? 'Nothing unusual so far' : tail}.`;
        const lead = s.status === 'failed' ? 'Stopped' : s.status === 'interrupted' ? 'Interrupted' : 'Finished';
        return `${lead}${dur ? (lead === 'Finished' ? ' in ' : ' after ') + dur : ''}. ${tail}.`;
    },

    /** The top of the summary: the same label-left, value-right rows as Details. */
    _summaryTopRows(s, worth) {
        const row = (label, body) => `<div class="terminals-summary-row"><dt>${label}</dt><dd>${body}</dd></div>`;
        const c = s.tool_calls;
        const sum = c.allowed + c.flagged + c.failed + c.blocked;
        // The pane header counts every call; name whatever the verdict list does not.
        const total = Math.max(sum, s.header_calls || 0);
        const other = total - c.allowed - c.blocked;
        const out = [row('Status', this._esc(this._summaryHeadline(s, worth.length)))];
        out.push(row('Tool calls', this._esc(total ? `${total} calls \u00b7 ${c.allowed} allowed \u00b7 ${c.blocked} blocked${other ? ` \u00b7 ${other} other` : ''}` : 'none yet')));
        if (s.drift) {
            if (s.drift.score === null || s.drift.status === 'building_baseline') {
                out.push(row('Unusual activity', this._esc('no score yet, a score appears after the first tool calls')));
            } else {
                const band = s.drift.band || 'calm';
                out.push(row('Unusual activity', `<span title="Drift Score ${this._esc(s.drift.score)} of 100. Compared with this agent's own recent sessions in this folder."><span class="terminals-drift-band is-${band}">${this._band(band)}</span> (${this._esc(s.drift.score)} of 100)</span>`));
            }
        }
        if (s.setup) out.push(row('Config', s.setup.state === 'changed' ? '<span class="terminals-task-setup is-amber">changed</span>' : 'unchanged'));
        if (s.deleg && s.deleg.length) out.push(row('Sub-agents', this._delegLinesHtml(s.deleg)));
        if (worth.length) {
            const shown = worth.slice(0, 3);
            const more = worth.length - shown.length;
            out.push(row('To review', `<ul class="terminals-summary-list">${shown.map(w => `<li>${this._esc(w.text)}</li>`).join('')}</ul>${more > 0 ? `<a href="#" class="terminals-summary-all" data-summary-more>and ${more} more</a> ` : ''}<button type="button" class="btn btn-sm" data-summary-export aria-label="Export evidence as JSON">Export evidence</button>`));
        }
        return out.join('');
    },

    _summaryHtml(s) {
        const row = (label, body) => `<div class="terminals-summary-row"><dt>${label}</dt><dd>${body}</dd></div>`;
        const out = [];
        if (s.duration_seconds !== null) out.push(row('Duration', this._esc(this._elapsed(s.started_at, s.ended_at))));
        out.push(row('Harness', this._esc(s.harness)));
        if (s.model) out.push(row('Model', this._esc(s.model)));
        if (s.cost_usd !== null) out.push(row('Cost', this._esc(this._fmtSpend(s.cost_usd))));
        const c = s.tool_calls;
        const chip = (n, word, cls) => n > 0
            ? `<span class="terminals-summary-chip ${cls}"><span class="terminals-verdict-action">${n} ${word}</span></span>` : '';
        const chips = chip(c.allowed, 'allowed', 'terminals-verdict-allow')
            + chip(c.flagged, 'flagged', 'terminals-verdict-amber')
            + chip(c.blocked, 'blocked', 'terminals-verdict-block')
            + chip(c.failed, 'failed', 'terminals-summary-chip-neutral');
        if (chips) out.push(row('Tool calls', chips));
        if (s.hosts.count > 0) {
            const list = s.hosts.top.map(h => `<li class="${h.blocked > 0 ? 'is-blocked' : ''}">${this._esc(h.host)}${h.blocked > 0 ? ' (blocked)' : ''}</li>`).join('');
            const more = s.hosts.count - s.hosts.top.length;
            out.push(row('Hosts reached', `${s.hosts.count}<ul class="terminals-summary-list">${list}</ul>${more > 0 ? `<span class="terminals-summary-more">+${more} more</span>` : ''}`));
        }
        if (s.findings.length) {
            const list = s.findings.map(f => `<li>${f.category ? `<span class="terminals-summary-cat">${this._esc(f.category)}</span> ` : ''}${this._esc(this._toolWords(f.title))}</li>`).join('');
            out.push(row('Agent Health', `<ul class="terminals-summary-list">${list}</ul><a href="#" class="terminals-summary-all" data-summary-findings aria-label="All findings in Observability">All findings</a>`));
        }
        const dr = this._drLinkHtml({ id: s.task_id, drift_score: 0 }, 'terminals-summary-dr');
        if (s.drift) out.push(row('Unusual activity', this._driftHtml(s.drift) + (typeof s.drift.score === 'number' ? dr : '')));
        if (s.deleg && window.DelegationUI) out.push(row('Delegations', `<span data-deleg-cell>${DelegationUI.summaryHtml(s.deleg)}</span>`));
        if (s.rung && window.ResponseRungs) out.push(row('Automatic actions', `<span data-rung-cell>${ResponseRungs.summaryHtml(s.rung, !!s.ended_at)}</span>`));
        if (s.setup && window.ConfigTrust) out.push(row('Agent config', ConfigTrust.summaryHtml(s.setup) + dr));
        if (s.approvals.approved + s.approvals.denied > 0) {
            out.push(row('Approvals', `${s.approvals.approved} approved, ${s.approvals.denied} denied`));
        }
        const worth = this._worthALook(s);
        const held = !!(s.deleg && s.deleg.some(d => d.state === 'held'));
        return `<section class="terminals-summary" aria-label="Session summary"><dl class="terminals-summary-main">${this._summaryTopRows(s, worth)}</dl>`
            + `<button type="button" class="terminals-summary-toggle" data-summary-toggle aria-expanded="${held ? 'true' : 'false'}" aria-controls="terminals-summary-details-${this._esc(s.id)}"><span class="terminals-summary-chev" aria-hidden="true"></span><span data-summary-toggle-label>${held ? 'Hide details' : 'Show details'}</span></button>`
            + `<div class="terminals-summary-details" data-summary-details id="terminals-summary-details-${this._esc(s.id)}"${held ? '' : ' hidden'}><dl>${out.join('')}</dl>`
            + '<button type="button" class="btn btn-sm" data-summary-export aria-label="Export session summary as JSON">Export</button></div></section>';
    },

    /** The Drift row: number, band word and the top three features in plain
     *  words, or the baseline still building. Only the number and band carry
     *  colour; "Looks normal" is the one action, and it changes no verdict. */
    _driftHtml(d) {
        if (d.score === null || d.status === 'building_baseline') {
            return 'no score yet, a score appears after the first tool calls';
        }
        const band = d.band || 'calm';
        const top = d.top.map(f => `${this._esc(f.label)}${f.detail ? ` (${this._esc(f.detail)})` : ''}`).join(', ');
        const n = Number(d.sessions) || 0;
        const settling = n > 0 && d.confidence !== null && d.confidence !== undefined && d.confidence < 1;
        const cmp = (n > 0 ? `Compared with ${n} earlier session${n === 1 ? '' : 's'}` : 'First session here, nothing to compare with yet')
            + (settling ? ', comparison still settling' : '');
        const partial = ` <span class="terminals-summary-more">(${this._esc(cmp)})</span>`;
        const action = d.feedback === 'normal'
            ? ' <span class="terminals-summary-more" data-drift-marked>Marked normal</span>'
            : d.ended
                ? ' <button type="button" class="btn btn-sm btn-secondary" data-drift-normal aria-label="Mark this session as looking normal">Looks normal</button>'
                : '';
        return `<span class="terminals-drift-band is-${band}">${this._esc(d.score)}, ${this._band(band)}</span>${top ? `: ${top}` : ''}${partial}${action}`;
    },

    /** The summary fields only: no prompts, no output, and the working folder
     *  as its last segment so no path on this machine leaves the app. */
    _summaryExport(s) {
        return JSON.stringify({
            session: s.id, harness: s.harness, folder: s.folder, model: s.model || null,
            cost_usd: s.cost_usd, started_at: s.started_at, ended_at: s.ended_at,
            duration_seconds: s.duration_seconds, exit_code: s.exit_code,
            tool_calls: s.tool_calls, hosts: s.hosts, findings: s.findings.map(f => ({ category: f.category })), findings_total: s.findings_total, approvals: s.approvals,
        }, null, 2);
    },

    async _summaryLoad(task) {
        const sid = task.session_id;
        const soft = (f) => { try { return Promise.resolve(f()).catch(() => null); } catch (e) { return Promise.resolve(null); } };
        const [verdicts, egress, jit, drift, setup, rung, deleg] = await Promise.all([
            soft(() => API.terminalsVerdicts(task.id)),
            sid && API.getEgressSessionDestinations ? soft(() => API.getEgressSessionDestinations(sid)) : null,
            sid && API.getJitRequests ? soft(() => API.getJitRequests()) : null,
            sid && API.terminalsDrift ? soft(() => API.terminalsDrift(task.id)) : null,
            API.configTrustSession ? soft(() => API.configTrustSession(task.id)) : null,
            sid && API.terminalsRung ? soft(() => API.terminalsRung(task.id)) : null,
            API.terminalsDelegations && !task.parent_task_id ? soft(() => API.terminalsDelegations(task.id)) : null,
        ]);
        let health = null;
        if (sid && API.getTraceHealth) {
            let runs = (this._allRunsCache && this._allRunsCache.runs) || [];
            let run = runs.find(r => r.session_id === sid);
            if (!run) {
                const tr = await soft(() => this._fetchTraceRuns({ window_days: 7, limit: 200 }));
                run = ((tr && tr.runs) || []).find(r => r.session_id === sid);
            }
            if (run && run.trace_id) health = await soft(() => API.getTraceHealth(run.trace_id));
        }
        const live = sid ? ((this._optLive && this._optLive.sessions) || []).find(x => x.session_id === sid) : null;
        return this._summaryBuild(task, { verdicts, egress, health, jit, drift, setup, rung, deleg, model: live && live.model });
    },

    /** Fill `host` with the task's summary and wire its Export and findings link. */
    async _summaryFill(host, task) {
        if (!host) return;
        let s;
        try { s = await this._summaryLoad(task); } catch (e) {
            if (host.isConnected !== false) host.innerHTML = '<span class="terminals-empty">Summary unavailable</span>';
            return;
        }
        if (!host.isConnected && host.isConnected !== undefined) return;
        host.innerHTML = this._summaryHtml(s);
        const exAll = host.querySelectorAll ? Array.from(host.querySelectorAll('[data-summary-export]')) : [];
        exAll.forEach(ex => { ex.onclick = () => {
            const url = URL.createObjectURL(new Blob([this._summaryExport(s)], { type: 'application/json' }));
            const a = document.createElement('a');
            a.href = url; a.download = `sv-session-${s.id}.json`;
            document.body.appendChild(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 0);
        }; });
        const moreLink = host.querySelector ? host.querySelector('[data-summary-more]') : null;
        const det = host.querySelector ? host.querySelector('[data-summary-details]') : null;
        const tog = host.querySelector ? host.querySelector('[data-summary-toggle]') : null;
        const setOpen = (open) => {
            if (det) det.hidden = !open;
            if (tog) {
                tog.setAttribute('aria-expanded', open ? 'true' : 'false');
                const lbl = tog.querySelector ? tog.querySelector('[data-summary-toggle-label]') : null;
                if (lbl) lbl.textContent = open ? 'Hide details' : 'Show details';
            }
        };
        if (tog) tog.onclick = () => setOpen(!!(det && det.hidden));
        if (moreLink) moreLink.onclick = (ev) => { if (ev && ev.preventDefault) ev.preventDefault(); setOpen(true); };
        const all = host.querySelector ? host.querySelector('[data-summary-findings]') : null;
        if (all) all.onclick = (ev) => { ev.preventDefault(); if (window.Sidebar?.navigate) Sidebar.navigate('agent-runs'); };
        if (s.deleg && window.DelegationUI) {
            DelegationUI.wire(host, API, () => this._summaryFill(host, task));
        }
        if (s.rung && window.ResponseRungs) {
            ResponseRungs.wire(host, task, s.rung, API, async (tk) => {
                await (API.terminalsStopFromRung || API.terminalsStop).call(API, tk.id);
                this._summaryFill(host, tk);
            });
        }
        if (host.querySelectorAll) host.querySelectorAll('[data-dr-session]').forEach(a => {
            a.onclick = (ev) => { ev.preventDefault(); this._openDetectionResponse(a.dataset.drSession); };
        });
        const normal = host.querySelector ? host.querySelector('[data-drift-normal]') : null;
        if (normal) normal.onclick = async (ev) => {
            ev.preventDefault();
            try {
                await API.terminalsDriftFeedback(task.id);
                if (s.drift) s.drift.feedback = 'normal';
                normal.outerHTML = '<span class="terminals-summary-more" data-drift-marked>Marked normal</span>';
            } catch (e) {
                normal.textContent = 'Could not save, try again';
            }
        };
    },

    /** The status line's Summary toggle: a panel laid over the pane's stage. */
    _toggleSummary(paneId) {
        const rec = this._panes ? this._panes.get(paneId) : null;
        const task = rec && (this._tasks || []).find(x => x.id === rec.taskId);
        if (!rec || !rec.stageEl || !task) return;
        rec.summaryOpen = !rec.summaryOpen;
        if (rec.summaryEl && rec.summaryEl.remove) rec.summaryEl.remove();
        rec.summaryEl = null;
        if (rec.summaryOpen) {
            const el = document.createElement('div');
            el.className = 'terminals-summary-overlay';
            el.innerHTML = '<span class="terminals-empty">Loading summary…</span>';
            rec.stageEl.appendChild(el);
            rec.summaryEl = el;
            rec.summaryTaskId = task.id;
            this._summaryFill(el, task);
        }
        rec.govSig = null;
        this._renderPaneGov(paneId);
    },

    // --- per-pane governance strip ----------------------------------------
    //
    // Every pane answers "what has governance done here" without the person
    // having to focus it first. One batched read per pane, throttled, cached
    // against the session id so a pane that changed task starts clean.

    PANE_GOV_TTL_MS: 10000,
    // Below this a pane cannot hold the words; below PANE_GOV_HIDE_PX it
    // cannot hold the counts either, and a truncated number is worse than none.
    PANE_GOV_COMPACT_PX: 720,
    PANE_GOV_HIDE_PX: 420,

    async _refreshPaneGov() {
        if (!this._panes || !this._panes.size) return;
        const now = Date.now();
        // The tab on screen, deliberately: the strip sits under one terminal
        // and answers for the task that terminal is showing.
        for (const [paneId, rec] of Array.from(this._panes)) {
            const t = this._tasks.find(x => x.id === rec.taskId);
            const sid = t && t.session_id;
            if (!sid) {
                if (rec.gov || rec.govSid) { rec.gov = null; rec.govSid = null; this._renderPaneGov(paneId); }
                continue;
            }
            if (rec.govSid === sid && now - (rec.govAt || 0) < this.PANE_GOV_TTL_MS) continue;
            // A pane that changed task must not show the previous one's counts
            // for a tick: they would read as evidence about the wrong agent.
            if (rec.govSid !== sid) { rec.gov = null; rec.govSig = null; }
            rec.govSid = sid;
            rec.govAt = now;
            const taskId = rec.taskId;
            let verdicts = null;
            let egress = null;
            try {
                [verdicts, egress] = await Promise.all([
                    API.terminalsVerdicts(taskId).catch(() => null),
                    API.getEgressSessionDestinations
                        ? API.getEgressSessionDestinations(sid).catch(() => null)
                        : Promise.resolve(null),
                ]);
            } catch (e) { /* a failed tick keeps the last good counts */ }
            const still = this._panes.get(paneId);
            if (!still || still.taskId !== taskId) continue;
            if (verdicts || egress) {
                const items = (verdicts && verdicts.items) || [];
                const dests = (egress && egress.destinations) || [];
                still.gov = {
                    calls: items.length,
                    // Egress denies are recorded apart from the tool-call
                    // verdicts, so they are added from the destinations here.
                    blocked: items.filter(x => x.action === 'block').length + this._egressBlockedOf(egress),
                    hosts: dests.length,
                };
            }
            this._renderPaneGov(paneId);
        }
    },

    _renderPaneGov(paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!rec || !rec.govEl) return;
        const g = rec.gov;
        const width = rec.el && rec.el.getBoundingClientRect
            ? (rec.el.getBoundingClientRect().width || 0) : 0;
        const hidden = !g || (width > 0 && width < this.PANE_GOV_HIDE_PX);
        const compact = width > 0 && width < this.PANE_GOV_COMPACT_PX;
        if (rec.summaryOpen && rec.summaryTaskId !== rec.taskId) {
            rec.summaryOpen = false;
            if (rec.summaryEl && rec.summaryEl.remove) rec.summaryEl.remove();
            rec.summaryEl = null;
        }
        const sig = [hidden ? 'off' : 'on', compact ? 'icon' : 'full', rec.summaryOpen ? 'sum' : '',
            g ? `${g.calls}:${g.blocked}:${g.hosts}` : ''].join('|');
        if (sig === rec.govSig) return;
        rec.govSig = sig;
        rec.govEl.hidden = hidden;
        if (rec.govEl.classList) rec.govEl.classList[compact ? 'add' : 'remove']('is-compact');
        if (hidden) { rec.govEl.innerHTML = ''; return; }
        const dot = '<span class="terminals-pane-gov-sep" aria-hidden="true">·</span>';
        const cell = (n, word, cls) => compact
            ? `<span class="terminals-pane-gov-item${cls}" title="${n} ${word}"><span class="terminals-pane-gov-n">${n}</span><span class="terminals-pane-gov-w">${word}</span></span>`
            : `<span class="terminals-pane-gov-item${cls}">${n} ${word}</span>`;
        rec.govEl.innerHTML = cell(g.calls, 'calls', '')
            + dot + cell(g.blocked, 'blocked', g.blocked > 0 ? ' is-blocked' : '')
            + dot + cell(g.hosts, 'hosts', '')
            + dot + `<button type="button" class="terminals-pane-gov-summary${rec.summaryOpen ? ' is-open' : ''}" data-pane-summary aria-pressed="${rec.summaryOpen ? 'true' : 'false'}" aria-label="Session summary">Summary</button>`;
        const tg = rec.govEl.querySelector ? rec.govEl.querySelector('[data-pane-summary]') : null;
        if (tg) tg.onclick = () => this._toggleSummary(paneId);
    },

    // --- stopping every task in the layout --------------------------------

    _stoppablePanes() {
        if (!this._panes) return [];
        const seen = new Set();
        const out = [];
        // The whole group, not just the tab on screen: a task behind a tab is
        // still running, and Stop all that left it running would be a lie.
        for (const rec of this._panes.values()) {
            for (const taskId of this._paneTasks(rec)) {
                const t = this._tasks.find(x => x.id === taskId);
                if (!t || seen.has(t.id)) continue;
                if (!this._RUNNING_STATUSES.includes(t.status) || t.origin === 'linked') continue;
                seen.add(t.id);
                out.push(t);
            }
        }
        return out;
    },

    _askStopAll() {
        this._stopAllArmed = true;
        clearTimeout(this._stopAllTimer);
        this._stopAllTimer = setTimeout(() => {
            this._stopAllArmed = false;
            this._headSig = null;
            this._renderAttachedHead();
        }, this.REMOVE_CONFIRM_MS);
        this._headSig = null;
        this._renderAttachedHead();
    },

    _cancelStopAll() {
        clearTimeout(this._stopAllTimer);
        this._stopAllTimer = null;
        this._stopAllArmed = false;
        this._headSig = null;
        this._renderAttachedHead();
    },

    /** Stop every running task that has a pane. The panes stay: the terminals
     *  keep their scrollback, and the audit trail is untouched. */
    async _stopAllPanes() {
        const targets = this._stoppablePanes();
        this._cancelStopAll();
        for (const t of targets) {
            try {
                await API.terminalsStop(t.id);
            } catch (e) {
                this._banner(e.message || 'Could not stop that task.', this._paneForTask(t.id));
            }
        }
        await this._refreshTasks();
    },

    // --- dragging a pane, or a task, onto a pane --------------------------
    //
    // Pointer events rather than HTML5 drag and drop: a dragstart on the head
    // would also reach the terminal underneath, and the native drag image
    // cannot be styled to match the drop zone it belongs to.
    //
    // One lifecycle serves every drag, because the part that has to be right
    // is the teardown: a ghost, a drop zone, window listeners and a pointer
    // capture that outlive their gesture are the bugs worth preventing, and
    // they are the same bugs whatever was being dragged. What differs is
    // where the drop is looked for and what the drop does, so those are the
    // hooks each source hands in.

    // Far enough that a click on the head or on a card is never read as a drag.
    DRAG_THRESHOLD_PX: 6,
    // How much of a pane's width or height counts as its edge. Inside the
    // band the pane splits; the middle joins the group, and the zone drawn
    // before the release says which.
    DROP_EDGE_FRACTION: 0.28,

    _beginDrag(spec, ev, hooks) {
        if (this._drag || !ev) return false;
        // Whatever the last gesture left behind is spent: this pointerdown is
        // a fresh one, and a flag held over from an earlier drag would eat the
        // click that ends this one.
        this._clickAfterDrag = false;
        const capture = hooks.capture || null;
        const pointerId = ev.pointerId;
        const start = { x: ev.clientX, y: ev.clientY };
        const drag = Object.assign({ started: false, hit: null, finish: null }, spec);
        this._drag = drag;

        const move = (e) => {
            if (!drag.started) {
                // At the threshold it is still a click: a drag has to travel
                // further than the hand wobbles on the way to a button.
                if (Math.abs(e.clientX - start.x) <= this.DRAG_THRESHOLD_PX
                    && Math.abs(e.clientY - start.y) <= this.DRAG_THRESHOLD_PX) return;
                drag.started = true;
                if (hooks.onStart) hooks.onStart();
                // One class on body, not one per source: the grabbing cursor
                // has to hold everywhere the pointer travels, including past
                // the edge of whatever started the drag, and every draggable
                // surface goes through this same helper.
                if (document.body && document.body.classList) document.body.classList.add('terminals-dragging');
                if (capture && capture.setPointerCapture && pointerId !== undefined) {
                    try { capture.setPointerCapture(pointerId); } catch (err) { /* no capture available */ }
                }
                this._showDragGhost(hooks.label);
            }
            this._moveDragGhost(e);
            const hit = hooks.hit(e.clientX, e.clientY);
            drag.hit = hit;
            hooks.paint(hit);
        };
        const finish = (commit) => {
            window.removeEventListener('pointermove', move);
            window.removeEventListener('pointerup', up);
            window.removeEventListener('pointercancel', cancel);
            window.removeEventListener('keydown', onEscape, true);
            if (capture && capture.releasePointerCapture && pointerId !== undefined) {
                try { capture.releasePointerCapture(pointerId); } catch (err) { /* never captured */ }
            }
            if (hooks.onStop) hooks.onStop();
            if (document.body && document.body.classList) document.body.classList.remove('terminals-dragging');
            this._clearDragGhost();
            hooks.paint(null);
            const hit = commit && drag.started ? drag.hit : null;
            // A release is followed by a click on the element the pointer was
            // captured by, and after a drag that click is the tail of the
            // gesture rather than a request to open anything. Only the sources
            // whose element opens something on click need it swallowed, and
            // only when the gesture actually ended in a release: a cancelled
            // drag, an Escape, or a teardown is followed by no click at all,
            // and a flag left standing would eat an unrelated one later.
            if (commit && drag.started && hooks.suppressClick) this._clickAfterDrag = true;
            this._drag = null;
            if (hit) hooks.drop(hit);
        };
        drag.finish = finish;
        const up = () => finish(true);
        const cancel = () => finish(false);
        const onEscape = (e) => {
            if (!e || e.key !== 'Escape') return;
            if (e.preventDefault) e.preventDefault();
            finish(false);
        };
        window.addEventListener('pointermove', move);
        window.addEventListener('pointerup', up);
        window.addEventListener('pointercancel', cancel);
        window.addEventListener('keydown', onEscape, true);
        return true;
    },

    /** True once, straight after a drag that actually moved. The rail and the
     *  board ask before treating a click as a request to open a task. */
    consumeDragClick() {
        const was = !!this._clickAfterDrag;
        this._clickAfterDrag = false;
        return was;
    },

    /** A drag must not outlive what it is dragging. The 3 s poll can end the
     *  task under the pointer, and a pane can go with it, which would leave
     *  the drop committing against something that is no longer there. */
    _checkDragAlive() {
        const d = this._drag;
        if (!d || !d.finish) return;
        if (d.kind === 'task' && !this._tasks.some(t => t.id === d.taskId)) { d.finish(false); return; }
        if (d.kind === 'pane' && !(this._panes && this._panes.has(d.paneId))) { d.finish(false); return; }
        const hitPane = d.hit && d.hit.paneId;
        if (hitPane && this._panes && !this._panes.has(hitPane)) d.finish(false);
    },

    _onHeadPointerDown(ev, paneId) {
        if (!ev) return;
        if (ev.button !== undefined && ev.button !== 0) return;
        const target = ev.target;
        if (target && target.closest && target.closest('.terminals-pane-act, .terminals-pane-picker, button')) return;
        const rec = this._panes ? this._panes.get(paneId) : null;
        if (!rec) return;
        this._focusPane(paneId);
        const L = this._lay();
        if (!L || !this._layout || L.panes(this._layout).length < 2) return;
        this._beginDrag({ kind: 'pane', paneId }, ev, {
            capture: rec.headEl,
            label: this._dragLabel(rec.taskId) || 'Pane',
            onStart: () => { if (rec.el && rec.el.classList) rec.el.classList.add('is-dragging'); },
            onStop: () => { if (rec.el && rec.el.classList) rec.el.classList.remove('is-dragging'); },
            hit: (x, y) => this._paneDropAt(x, y, paneId),
            paint: (hit) => this._showDropZone(hit),
            drop: (hit) => {
                if (hit.edge === 'centre') this._mergePanes(paneId, hit.paneId);
                else this._movePane(paneId, hit.paneId, hit.edge);
            },
        });
    },

    /** Pick a task up from the rail and drop it into a pane. The rail offers
     *  every task it lists and does not know whether there is anywhere to put
     *  one, so the refusal lives here. */
    beginTaskDrag(taskId, ev) {
        // Before the refusals, not after: a source that declines to drag must
        // still not leave a click owed from some earlier drag.
        this._clickAfterDrag = false;
        if (!ev || !taskId) return false;
        if (ev.button !== undefined && ev.button !== 0) return false;
        // No panes means no workspace on screen, which is also what a page
        // that has been torn down looks like.
        if (!this._layout || !this._panes || !this._panes.size) return false;
        if (!document.getElementById('terminals-attached-body')) return false;
        if (!this._tasks.some(t => t.id === taskId)) return false;
        return this._beginDrag({ kind: 'task', taskId }, ev, {
            capture: ev.currentTarget || null,
            label: this._dragLabel(taskId),
            // The row opens its task on click, and the release lands on it.
            suppressClick: true,
            hit: (x, y) => this._taskDropAt(x, y, taskId),
            paint: (hit) => this._showDropZone(hit),
            drop: (hit) => { this._dropTaskOnPane(taskId, hit.paneId, hit.edge); },
        });
    },

    /** Where a pane may be dropped: an edge of another pane, or its centre,
     *  which joins that pane's group. Null when there is nothing under the
     *  pointer to drop onto. */
    _paneDropAt(x, y, paneId) {
        const hit = this._dropTargetAt(x, y, paneId);
        return hit.paneId && hit.edge ? hit : null;
    },

    /** The same, for a task. A task dropped on the centre of the pane that
     *  already holds it changes nothing, so that is not offered as a target:
     *  a drop zone has to promise something real. */
    _taskDropAt(x, y, taskId) {
        const hit = this._dropTargetAt(x, y, null);
        if (!hit.paneId || !hit.edge) return null;
        if (hit.edge === 'centre' && this._paneForTask(taskId) === hit.paneId) return null;
        return hit;
    },

    _dragLabel(taskId) {
        const t = taskId ? this._tasks.find(x => x.id === taskId) : null;
        return t ? (t.title || this._label(t.executor_id)) : '';
    },

    /** Which pane is under the pointer, and which of its edges the pointer is
     *  close enough to count as a drop. The centre is a drop of its own: it
     *  is what joins a group rather than splitting the pane. */
    _dropTargetAt(x, y, sourceId) {
        const none = { paneId: null, edge: null, el: null };
        if (!document.elementFromPoint) return none;
        let el = document.elementFromPoint(x, y);
        while (el && !(el.classList && el.classList.contains && el.classList.contains('terminals-pane'))) {
            el = el.parentNode;
        }
        if (!el || !el.dataset || !el.getBoundingClientRect) return none;
        const paneId = el.dataset.paneId;
        if (!paneId || paneId === sourceId || !this._panes.has(paneId)) return none;
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height) return none;
        const fx = (x - r.left) / r.width;
        const fy = (y - r.top) / r.height;
        const f = this.DROP_EDGE_FRACTION;
        const bands = [
            { edge: 'left', d: fx },
            { edge: 'right', d: 1 - fx },
            { edge: 'top', d: fy },
            { edge: 'bottom', d: 1 - fy },
        ].filter(b => b.d < f).sort((a, b) => a.d - b.d);
        if (!bands.length) return { paneId, edge: 'centre', el };
        return { paneId, edge: bands[0].edge, el };
    },

    // What each drop actually does, said plainly before the release commits
    // to it. The centre reads as joining the target's tab group, since that
    // is easy to mistake for the source pane disappearing; an edge reads as
    // the split it produces.
    DROP_ZONE_LABELS: {
        centre: 'Add as tab',
        left: 'Split left',
        right: 'Split right',
        top: 'Split top',
        bottom: 'Split bottom',
    },

    _showDropZone(hit) {
        if (!hit || !hit.edge || !hit.paneId) { this._clearDropZone(); return; }
        const rec = this._panes.get(hit.paneId);
        if (!rec || !rec.el || !rec.el.appendChild) return;
        if (!this._dropEl) {
            this._dropEl = document.createElement('div');
            this._dropEl.className = 'terminals-drop-zone';
            if (this._dropEl.setAttribute) this._dropEl.setAttribute('aria-hidden', 'true');
        }
        const z = this._dropEl;
        const s = z.style;
        if (s) {
            // The shape is decided before the release, so the zone covers
            // exactly what the drop would claim: half the pane for an edge,
            // the whole of it for the centre, which takes the pane as it is.
            const centre = hit.edge === 'centre';
            const sideways = hit.edge === 'left' || hit.edge === 'right';
            s.left = hit.edge === 'right' ? '50%' : '0';
            s.top = hit.edge === 'bottom' ? '50%' : '0';
            s.width = centre || !sideways ? '100%' : '50%';
            s.height = centre || sideways ? '100%' : '50%';
        }
        if (z.dataset) z.dataset.edge = hit.edge;
        // The zone itself is aria-hidden and pointer-events: none, so the
        // label is decoration, not content: it cannot be announced or hit,
        // it can only be seen.
        if (!this._dropLabelEl) {
            this._dropLabelEl = document.createElement('span');
            this._dropLabelEl.className = 'terminals-drop-zone-label';
            z.appendChild(this._dropLabelEl);
        }
        this._dropLabelEl.textContent = this.DROP_ZONE_LABELS[hit.edge] || '';
        if (z.parentNode !== rec.el) rec.el.appendChild(z);
    },

    _clearDropZone() {
        const z = this._dropEl;
        if (z && z.parentNode && z.parentNode.removeChild) {
            try { z.parentNode.removeChild(z); } catch (e) { /* already detached */ }
        }
    },

    _showDragGhost(label) {
        if (!this._ghostEl) {
            this._ghostEl = document.createElement('div');
            this._ghostEl.className = 'terminals-drag-ghost';
            if (this._ghostEl.setAttribute) this._ghostEl.setAttribute('aria-hidden', 'true');
        }
        // textContent, not innerHTML: a task title is the user's text.
        this._ghostEl.textContent = label || 'Task';
        const host = document.body;
        if (host && host.appendChild && this._ghostEl.parentNode !== host) host.appendChild(this._ghostEl);
    },

    _moveDragGhost(ev) {
        const g = this._ghostEl;
        if (!g || !g.style || !ev) return;
        g.style.left = (ev.clientX + 12) + 'px';
        g.style.top = (ev.clientY + 12) + 'px';
    },

    _clearDragGhost() {
        const g = this._ghostEl;
        if (g && g.parentNode && g.parentNode.removeChild) {
            try { g.parentNode.removeChild(g); } catch (e) { /* already detached */ }
        }
    },

    /** Drop a pane on another pane's centre: everything it holds joins that
     *  pane's group as tabs, and the pane itself goes. */
    _mergePanes(paneId, targetPaneId) {
        const L = this._lay();
        if (!L || !this._layout || !this._panes) return;
        if (!this._panes.has(targetPaneId) || !this._panes.has(paneId)) return;
        const next = L.mergePane(this._layout, paneId, targetPaneId);
        // The model decides whether the two groups fit, so it is the only
        // place that rule lives. A drop names two panes that exist and differ,
        // so the one way it can refuse is that they would not fit.
        if (next === this._layout) {
            this._banner('This pane is full. Close a tab first.', targetPaneId);
            return;
        }
        this._layout = next;
        // The source pane left the tree, so _reapPanes hangs up its socket and
        // disposes its terminal; the task it was showing is a tab now.
        this._reapPanes();
        this._syncPaneGroups();
        if (!this._panes.has(this._focused)) {
            this._focused = null;
            this._focusPane(targetPaneId, { force: true });
        }
        this._renderLayout();
        this._renderTaskList();
        this._renderAttachedHead();
        this._persistLayout();
        this._refreshRail();
        this._fitAll();
    },

    /** A task left a pane. If it was the tab that pane was showing, the pane
     *  picks up the neighbour the model chose, with the socket swap any other
     *  tab switch makes. */
    _settlePaneAfterLeave(paneId, taskId) {
        const L = this._lay();
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        if (!L || !rec || rec.taskId !== taskId) return Promise.resolve();
        const node = this._layout ? L.find(this._layout, paneId) : null;
        if (!node || !node.taskId) return Promise.resolve();
        return this._attach(node.taskId, paneId);
    },

    /** Drop a task on a pane. The centre joins that pane's group and shows it;
     *  an edge opens it in a half of its own. Either way the task leaves the
     *  pane that held it first, because a task lives in exactly one pane. */
    async _dropTaskOnPane(taskId, targetPaneId, edge) {
        const L = this._lay();
        if (!L || !this._layout || !taskId || !edge) return;
        if (!this._panes || !this._panes.has(targetPaneId)) return;
        const from = this._paneForTask(taskId);
        if (edge === 'centre') {
            if (from === targetPaneId) return;
            const next = L.addTask(this._layout, targetPaneId, taskId);
            if (next === this._layout) {
                this._banner('This pane is full. Close a tab first.', targetPaneId);
                return;
            }
            this._layout = next;
            this._reapPanes();
            this._syncPaneGroups();
            await this._settlePaneAfterLeave(from, taskId);
            // A mount inside that wait can re-read the board, and a destroy()
            // inside it leaves no layout to put anything in. Attaching anyway
            // would build a fresh pane and a socket on a page that is gone.
            if (!this._layout) return;
            await this._attach(taskId, targetPaneId);
            if (!this._layout) return;
            this._fitAll();
            return;
        }
        const dir = L.EDGE_DIRS[edge];
        if (!dir) return;
        let tree = from ? L.removeTask(this._layout, taskId) : this._layout;
        // The task was the only one in the only pane, so there is nothing for
        // the half it would open in to sit beside.
        if (!tree || !L.find(tree, targetPaneId)) return;
        const before = new Set(L.panes(tree).map(p => p.id));
        tree = L.split(tree, targetPaneId, dir, taskId);
        const added = L.panes(tree).find(p => !before.has(p.id));
        if (!added) return;
        // split() always puts the new pane second; these two edges want it
        // first, and move() is what knows how to put a pane on a given side.
        if (edge === 'left' || edge === 'top') tree = L.move(tree, added.id, targetPaneId, edge);
        if (dir === 'row' && !this._canUseLayout(tree, targetPaneId)) return;
        this._layout = tree;
        this._panes.set(added.id, this._blankPane(added.id, taskId));
        this._reapPanes();
        this._syncPaneGroups();
        await this._settlePaneAfterLeave(from, taskId);
        if (!this._layout || !this._panes.has(added.id)) return;
        this._focusPane(added.id, { force: true });
        this._renderLayout();
        this._renderTaskList();
        this._renderAttachedHead();
        await this._mountPane(added.id);
        if (!this._layout) return;
        this._persistLayout();
        this._fitAll();
    },

    /** Two cards on the board become one pane holding both: the card that was
     *  dropped on opens first, and the card that was dragged joins it as the
     *  tab on screen. This is how sessions are grouped without first opening
     *  one of them, which is the only way to do it while the board is up. */
    async _openTasksTogether(targetTaskId, draggedTaskId) {
        if (!targetTaskId || !draggedTaskId || targetTaskId === draggedTaskId) return;
        if (!this._tasks.some(t => t.id === targetTaskId)) return;
        if (!this._tasks.some(t => t.id === draggedTaskId)) return;
        await this._attach(targetTaskId);
        const pane = this._paneForTask(targetTaskId);
        if (!pane) return;
        await this._dropTaskOnPane(draggedTaskId, pane, 'centre');
    },

    /** A tab chip is a drag source too, and the one the owner reaches for
     *  first: the chip is the task on screen, so dragging it onto a pane edge
     *  is the obvious way to give that task a half of its own. Both strips
     *  hand their chips here (the tab row above the workspace, and the tabs
     *  inside a grouped pane's head) because both name a task and both open
     *  that task on click. The click that ends a drag is swallowed by
     *  consumeDragClick() in the chip's own click handler, the same bargain
     *  the rail rows and the board cards already keep. */
    _onTabPointerDown(ev, taskId) {
        if (!ev || !taskId) return;
        if (ev.button !== undefined && ev.button !== 0) return;
        const target = ev.target;
        // A control that lives in or beside a chip is a button in its own
        // right: closing a tab, launching a task or opening the overflow is
        // never the opening move of a drag.
        if (target && target.closest && target.closest(
            '.terminals-pane-session-close, [data-tab-close-id], .terminals-pane-tab-new, .terminals-pane-tab-more')) return;
        this.beginTaskDrag(taskId, ev);
    },

    /** A card on the board is a drag source too. There are no panes to drop
     *  onto while the board is showing, so the target is another card. */
    _onCardPointerDown(ev, taskId) {
        // Before the refusals, for the same reason beginTaskDrag clears here.
        this._clickAfterDrag = false;
        if (!ev || !taskId) return;
        if (ev.button !== undefined && ev.button !== 0) return;
        const target = ev.target;
        if (target && target.closest && target.closest('.terminals-task-remove, .terminals-task-relaunch, .terminals-task-confirm')) return;
        this._beginDrag({ kind: 'task', taskId }, ev, {
            capture: ev.currentTarget || null,
            label: this._dragLabel(taskId),
            // A card opens its task on click, the same as a rail row.
            suppressClick: true,
            hit: (x, y) => this._cardDropAt(x, y, taskId),
            paint: (hit) => this._paintCardTarget(hit),
            drop: (hit) => { this._openTasksTogether(hit.taskId, taskId); },
        });
    },

    /** The card under the pointer, when it is a different one from the card
     *  being dragged. Empty space and the card itself are no drop. */
    _cardDropAt(x, y, sourceTaskId) {
        if (!document.elementFromPoint) return null;
        let el = document.elementFromPoint(x, y);
        while (el && !(el.classList && el.classList.contains && el.classList.contains('terminals-task'))) {
            el = el.parentNode;
        }
        if (!el || !el.dataset) return null;
        const taskId = el.dataset.id;
        if (!taskId || taskId === sourceTaskId) return null;
        if (!this._tasks.some(t => t.id === taskId)) return null;
        return { taskId, el };
    },

    /** Hold the task id rather than the card element: the 3 s poll rebuilds
     *  the board mid drag, and the node that was highlighted is detached by
     *  the time the highlight comes off. */
    _paintCardTarget(hit) {
        const next = hit ? hit.taskId : null;
        if (this._cardTargetId && this._cardTargetId !== next) {
            const was = this._cardElFor(this._cardTargetId);
            if (was && was.classList) was.classList.remove('is-drop-target');
        }
        this._cardTargetId = next;
        const el = next ? this._cardElFor(next) : null;
        if (el && el.classList) el.classList.add('is-drop-target');
    },

    _cardElFor(taskId) {
        const list = document.getElementById('terminals-task-list');
        const cards = list && list.querySelectorAll ? list.querySelectorAll('.terminals-task[data-id]') : [];
        // Matched on the dataset rather than built into a selector: a task id
        // is opaque and has no business being spliced into one.
        return Array.from(cards).find(c => c.dataset && c.dataset.id === taskId) || null;
    },

    /** Commit a move: the pane keeps its id, so _renderLayout() moves its
     *  element rather than building a new one and its terminal survives. */
    _movePane(paneId, targetPaneId, edge) {
        const L = this._lay();
        if (!L || !this._layout) return;
        const next = L.move(this._layout, paneId, targetPaneId, edge);
        if (next === this._layout) return;
        if (L.EDGE_DIRS[edge] === 'row' && !this._canUseLayout(next, targetPaneId)) return;
        this._layout = next;
        this._renderLayout();
        this._focusPane(paneId);
        this._persistLayout();
        this._fitAll();
    },

    /** The keyboard equivalent: move the focused pane against that edge of
     *  the nearest pane lying that way in the tree. */
    _moveFocusedPane(edge) {
        const L = this._lay();
        if (!L || !this._focused || !this._layout) return;
        const dir = L.EDGE_DIRS[edge];
        if (!dir) return;
        const wantA = edge === 'left' || edge === 'top';
        let id = this._focused;
        let holder = L.parent(this._layout, id);
        while (holder) {
            const onB = holder.b.id === id;
            if (holder.dir === dir && (wantA ? onB : !onB)) {
                const neighbour = L.panes(wantA ? holder.a : holder.b)[0];
                if (neighbour && neighbour.id !== this._focused) {
                    this._movePane(this._focused, neighbour.id, edge);
                }
                return;
            }
            id = holder.id;
            holder = L.parent(this._layout, id);
        }
    },

    // --- usable width ----------------------------------------------------
    //
    // Every measurement here is taken off the element that is actually on
    // screen, never off the window: the panes live inside the centre column,
    // so an expanded governance column has already been subtracted by the
    // time a pane or a split reports its width. The fallback below does the
    // same subtraction by hand for the moment before anything has been laid
    // out.

    /** The width the panes have between them right now, in CSS pixels, or 0
     *  when nothing is measurable yet. */
    _availablePaneWidth() {
        const ws = this._workspaceEl();
        const r = ws && ws.getBoundingClientRect ? ws.getBoundingClientRect() : null;
        if (!r || !(r.width > 0)) return 0;
        if (this._govStacked) return r.width;
        // Overlay mode: the panes always sit beside the 34px strip, open or not.
        if (this._govOverlay) return Math.max(0, r.width - this.GOV_STRIP_W - this.GOV_GUTTER_W);
        const gov = this._govCollapsed ? this.GOV_STRIP_W : (this._govWidth || this.GOV_DEFAULT_W);
        return Math.max(0, r.width - gov - this.GOV_GUTTER_W);
    },

    /** Leaf widths compose through the pane tree: side-by-side children add,
     *  while vertically stacked children share the same horizontal space. */
    _treeMinWidth(node) {
        if (!node) return 0;
        if (node.type === 'pane') return this.PANE_USABLE_W;
        if (node.type !== 'split') return 0;
        const a = this._treeMinWidth(node.a);
        const b = this._treeMinWidth(node.b);
        return node.dir === 'row' ? a + this.GUTTER_W + b : Math.max(a, b);
    },

    _paneAreaMinWidth(tree) {
        return Math.max(this.PANE_MIN_W, this._treeMinWidth(tree || this._layout));
    },

    /** Test the real ratios as well as the aggregate minimum: a nested child
     *  can be too narrow even when the root has enough total pixels. */
    _layoutFitsWidth(node, width) {
        if (!node || !(width > 0)) return true;
        if (node.type === 'pane') return width >= this.PANE_USABLE_W;
        if (node.type !== 'split') return true;
        if (node.dir === 'col') {
            return this._layoutFitsWidth(node.a, width)
                && this._layoutFitsWidth(node.b, width);
        }
        const span = width - this.GUTTER_W;
        if (!(span >= 0)) return false;
        const ratio = typeof node.ratio === 'number' && isFinite(node.ratio) ? node.ratio : 0.5;
        return this._layoutFitsWidth(node.a, span * ratio)
            && this._layoutFitsWidth(node.b, span * (1 - ratio));
    },

    /** A prospective horizontal operation is committed only after its final
     *  tree fits. The caller has already removed any source pane, so reclaimed
     *  width participates in this same check. */
    _canUseLayout(tree, paneId) {
        const width = this._availablePaneWidth();
        if (!(width > 0) || this._layoutFitsWidth(tree, width)) return true;
        this._refuseSplit(paneId);
        return false;
    },

    /** One pane's width on screen, falling back to the whole pane area. */
    _paneWidth(paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        const el = rec && rec.el;
        const r = el && el.getBoundingClientRect ? el.getBoundingClientRect() : null;
        if (r && r.width > 0) return r.width;
        return this._availablePaneWidth();
    },

    /** Would splitting this pane that way leave a half too narrow to read?
     *  Only a side-by-side split changes a pane's width, so a split downwards
     *  is never refused on width. Unmeasurable geometry answers no: refusing
     *  a split because the page has not been laid out yet would be a worse
     *  failure than the one this guards against. */
    _splitWouldCrush(paneId, dir) {
        if (dir !== 'row') return false;
        const width = this._paneWidth(paneId);
        if (!(width > 0)) return false;
        const half = (width - this.GUTTER_W) / 2;
        // An already-too-narrow pane is not made worse by the check refusing;
        // it is made worse by the split, which is exactly what is refused.
        return half < this.PANE_USABLE_W;
    },

    /** Say no, in the pane the operator asked in, and say why. */
    _refuseSplit(paneId) {
        this._banner('Not enough width to split. The panes need at least '
            + this.PANE_USABLE_W + 'px each; even out or close a pane first.', paneId);
    },

    /** Null means unmeasurable/vertical. An infeasible measured row is an
     *  explicit result so ratio changes can be rejected rather than escaping
     *  the clamp. Child subtree minima make nested layouts safe too. */
    _ratioBounds(splitId) {
        const L = this._lay();
        const node = L ? L.find(this._layout, splitId) : null;
        if (!node || node.type !== 'split' || node.dir !== 'row') return null;
        const el = this._splitEls ? this._splitEls.get(splitId) : null;
        const r = el && el.getBoundingClientRect ? el.getBoundingClientRect() : null;
        const span = r && r.width > 0 ? r.width - this.GUTTER_W : 0;
        if (!(span > 0)) return null;
        const lo = this._treeMinWidth(node.a) / span;
        const hi = 1 - (this._treeMinWidth(node.b) / span);
        return { lo, hi, infeasible: lo > hi };
    },

    // --- gutters ---------------------------------------------------------

    _setSplitRatio(splitId, ratio) {
        const L = this._lay();
        if (!L) return false;
        const bounds = this._ratioBounds(splitId);
        if (bounds && bounds.infeasible) return false;
        let want = ratio;
        if (bounds && typeof want === 'number' && isFinite(want)) {
            want = Math.min(bounds.hi, Math.max(bounds.lo, want));
        }
        const next = L.setRatio(this._layout, splitId, want);
        if (next === this._layout) return false;
        this._layout = next;
        this._applyRatios();
        return true;
    },

    /** Put every split back to an even share. Ratios only: nothing detaches,
     *  nothing closes, every terminal keeps its socket and is simply refitted
     *  into the width it ends up with. */
    _rebalancePanes() {
        const L = this._lay();
        if (!L || !this._layout || !L.rebalance) return false;
        const next = L.rebalance(this._layout);
        if (next === this._layout) return false;
        this._layout = next;
        this._applyRatios();
        this._persistLayout();
        this._fitAll();
        return true;
    },

    /** Write the ratios onto the split elements without rebuilding the tree:
     *  a rebuild during a drag would move the terminals on every frame. */
    _applyRatios() {
        const L = this._lay();
        if (!L || !this._layout) return;
        const walk = (n) => {
            if (!n || n.type !== 'split') return;
            const el = this._splitEls.get(n.id);
            if (el && el.style && el.style.setProperty) el.style.setProperty('--ratio', String(n.ratio));
            walk(n.a);
            walk(n.b);
        };
        walk(this._layout);
    },

    _startGutterDrag(ev, splitId) {
        const L = this._lay();
        const node = L ? L.find(this._layout, splitId) : null;
        if (!node || node.type !== 'split') return;
        const gutter = ev && ev.currentTarget;
        if (!gutter) return;
        const dir = node.dir;
        const pointerId = ev.pointerId;
        // The split element is looked up per frame rather than captured: a
        // re-render mid drag replaces it, and measuring the detached one would
        // read a zero rect and snap the ratio to its clamp.
        const hostOf = () => {
            const el = this._splitEls.get(splitId);
            return el && el.getBoundingClientRect ? el : null;
        };
        if (!hostOf()) return;
        if (ev.preventDefault) ev.preventDefault();
        if (gutter.setPointerCapture && pointerId !== undefined) {
            try { gutter.setPointerCapture(pointerId); } catch (e) { /* no capture available */ }
        }
        const move = (e) => {
            const host = hostOf();
            if (!host) return;
            const r = host.getBoundingClientRect();
            const span = dir === 'row' ? r.width : r.height;
            if (!span) return;
            const ratio = dir === 'row' ? (e.clientX - r.left) / span : (e.clientY - r.top) / span;
            this._setSplitRatio(splitId, ratio);
        };
        // A cancelled pointer (a gesture taken over by the browser, a lost
        // device) ends the drag exactly like a release: leaving the move
        // listener behind would resize the panes on every later mouse move.
        const up = () => {
            window.removeEventListener('pointermove', move);
            window.removeEventListener('pointerup', up);
            window.removeEventListener('pointercancel', up);
            if (gutter.releasePointerCapture && pointerId !== undefined) {
                try { gutter.releasePointerCapture(pointerId); } catch (e) { /* never captured */ }
            }
            this._persistLayout();
            this._fitAll();
        };
        window.addEventListener('pointermove', move);
        window.addEventListener('pointerup', up);
        window.addEventListener('pointercancel', up);
    },

    _onGutterKey(ev, splitId) {
        const L = this._lay();
        const node = L ? L.find(this._layout, splitId) : null;
        if (!node || node.type !== 'split') return;
        const back = node.dir === 'row' ? 'ArrowLeft' : 'ArrowUp';
        const fwd = node.dir === 'row' ? 'ArrowRight' : 'ArrowDown';
        let step = 0;
        if (ev.key === back) step = -this.GUTTER_STEP;
        else if (ev.key === fwd) step = this.GUTTER_STEP;
        else return;
        if (ev.preventDefault) ev.preventDefault();
        if (this._setSplitRatio(splitId, node.ratio + step)) {
            this._persistLayout();
            this._fitAll();
        }
    },

    // --- governance dock -------------------------------------------------
    //
    // The dock is the pane gutter's sibling in spirit: same pointer drag, same
    // arrow-key nudge, same "persist on release, then refit" ending. It moves
    // one CSS variable (--gov-w) rather than a ratio because the pane area,
    // not the column, is what should absorb a window resize.

    /** The flex row the column lives in. Looked up rather than held: the page
     *  rebuilds its markup on every render. */
    _workspaceEl() {
        if (typeof document === 'undefined' || !document || !document.querySelector) return null;
        return document.querySelector('.terminals-workspace');
    },

    _govEls() {
        return {
            dock: document.getElementById('terminals-governance'),
            edge: document.getElementById('terminals-gov-edge'),
            gutter: document.getElementById('terminals-gov-gutter'),
            toggle: document.getElementById('terminals-governance-toggle'),
            body: document.getElementById('terminals-governance-body'),
        };
    },

    _bindGovDock() {
        const { dock, gutter, toggle } = this._govEls();
        if (toggle) toggle.onclick = () => this._toggleGovDock();
        // The overlay strip itself opens it too.
        if (dock) dock.onclick = () => { if (this._govOverlay && !this._govOverlayOpen) this._setGovOverlayOpen(true); };
        if (gutter) {
            gutter.onpointerdown = (ev) => this._startGovDrag(ev);
            gutter.ondblclick = () => { this._setGovWidth(this.GOV_DEFAULT_W); this._persistGov(); this._fitAll(); };
            gutter.onkeydown = (ev) => this._onGovKey(ev);
        }
        this._govOverlayOpen = false;
        this._unbindGovOverlayListeners();
        this._restoreGov();
        this._syncGovDock();
        this._bindGovLayoutObserver();
    },

    /** Pick overlay mode from the space this workspace actually owns, not the
     *  viewport. Too narrow for panes + column: the column becomes the 34px
     *  strip and opens over the panes. Phones keep the media-query stack. */
    _syncGovLayoutMode() {
        const ws = this._workspaceEl();
        const rect = ws && ws.getBoundingClientRect ? ws.getBoundingClientRect() : null;
        const width = rect && rect.width > 0 ? rect.width : 0;
        let phone = false;
        try {
            phone = typeof window !== 'undefined' && !!window && typeof window.matchMedia === 'function'
                && !!window.matchMedia('(max-width: 760px)').matches;
        } catch (e) { phone = false; }
        this._govStacked = phone;
        const overlay = !phone && width > 0
            && width < this._paneAreaMinWidth() + this.GOV_GUTTER_W + this.GOV_MIN_W;
        const changed = overlay !== !!this._govOverlay;
        if (changed) {
            this._cancelGovDrag();
            // Entering or leaving overlay mode always starts closed.
            this._govOverlayOpen = false;
            this._unbindGovOverlayListeners();
        }
        this._govOverlay = overlay;
        if (ws && ws.classList) {
            ws.classList[overlay ? 'add' : 'remove']('is-gov-overlay');
            ws.classList[overlay && this._govOverlayOpen ? 'add' : 'remove']('is-gov-overlay-open');
        }
        return changed;
    },

    _bindGovLayoutObserver() {
        this._unbindGovLayoutObserver();
        const ws = this._workspaceEl();
        if (!ws) return;
        const update = () => {
            if (this._destroyed) return;
            const changed = this._syncGovLayoutMode();
            if (changed) this._syncGovDock();
            else if (!this._govCollapsed && !this._govOverlay && !this._govStacked) this._setGovWidth(this._govWidth || this.GOV_DEFAULT_W);
            if (changed) this._fitAll();
        };
        this._govResizeHandler = update;
        if (typeof ResizeObserver !== 'undefined') {
            try {
                this._govResizeObserver = new ResizeObserver(update);
                this._govResizeObserver.observe(ws);
                return;
            } catch (e) { this._govResizeObserver = null; }
        }
        if (typeof window !== 'undefined' && window.addEventListener) {
            window.addEventListener('resize', update);
        }
    },

    _unbindGovLayoutObserver() {
        this._unbindGovOverlayListeners();
        if (this._govResizeObserver && this._govResizeObserver.disconnect) {
            try { this._govResizeObserver.disconnect(); } catch (e) { /* already detached */ }
        }
        if (this._govResizeHandler && typeof window !== 'undefined' && window.removeEventListener) {
            window.removeEventListener('resize', this._govResizeHandler);
        }
        this._govResizeObserver = null;
        this._govResizeHandler = null;
    },

    /** Clamp a column width against the space the workspace actually has, so
     *  neither the panes nor the column can be dragged to nothing. */
    _clampGovWidth(px) {
        let w = Number(px);
        if (!isFinite(w)) w = this.GOV_DEFAULT_W;
        const ws = this._workspaceEl();
        const rect = ws && ws.getBoundingClientRect ? ws.getBoundingClientRect() : null;
        let max = this.GOV_DEFAULT_W * 3;
        if (rect && rect.width > 0) {
            max = Math.max(0, rect.width - this._paneAreaMinWidth() - this.GOV_GUTTER_W);
        }
        // A transient infeasible row must not invent pixels. The measured
        // layout-mode check will stack it; until then its honest max may be
        // below the normal governance minimum.
        if (max < this.GOV_MIN_W) return Math.max(0, Math.min(max, w));
        return Math.max(this.GOV_MIN_W, Math.min(max, w));
    },

    _setGovWidth(px) {
        if (this._govStacked) return;
        if (this._govOverlay) {
            // No clamp against the panes here: the overlay is capped by CSS and
            // the persisted width is left alone.
            const { dock } = this._govEls();
            if (dock && dock.style && dock.style.setProperty) {
                const w = Math.max(this.GOV_MIN_W, this._govWidth || this.GOV_DEFAULT_W) + 'px';
                dock.style.setProperty('--gov-w', w);
                // The edge toggle is a sibling, so it reads the width from the workspace.
                const ws = this._workspaceEl();
                if (ws && ws.style && ws.style.setProperty) ws.style.setProperty('--gov-w', w);
            }
            return;
        }
        this._govWidth = this._clampGovWidth(px);
        const { dock } = this._govEls();
        if (dock && dock.style && dock.style.setProperty) {
            dock.style.setProperty('--gov-w', this._govWidth + 'px');
        }
    },

    /** The one place that decides collapsed or expanded.
     *
     *  Governance starts collapsed to keep the page quiet. Once the person
     *  clicks the toggle their choice wins in both directions, attached or not. */
    _syncGovDock() {
        this._syncGovLayoutMode();
        const { dock, edge, gutter, toggle, body } = this._govEls();
        const collapsed = this._govUserSet ? !!this._govCollapsed : !this._govAutoOpen;
        this._govCollapsed = collapsed;
        if (!this._govWidth) this._govWidth = this.GOV_DEFAULT_W;
        // What is on screen: in overlay mode that is the strip unless the
        // overlay is open; the persisted preference is untouched.
        const shut = this._govOverlay ? !this._govOverlayOpen : collapsed;
        if (dock) {
            if (dock.classList) dock.classList[shut ? 'add' : 'remove']('is-collapsed');
        }
        if (edge && edge.classList) edge.classList[shut ? 'add' : 'remove']('is-collapsed');
        if (dock && (!shut || this._govOverlay)) this._setGovWidth(this._govWidth);
        // Hidden rather than merely unstyled: a collapsed column has no edge
        // to drag, and a focusable separator that resizes nothing is a trap.
        // The separate edge toggle stays reachable while the static strip
        // keeps the panel named.
        if (gutter) gutter.hidden = shut || this._govOverlay || this._govStacked;
        if (body) body.hidden = shut;
        if (toggle && toggle.setAttribute) {
            toggle.setAttribute('aria-expanded', shut ? 'false' : 'true');
            toggle.setAttribute('aria-label', shut ? 'Expand governance activity' : 'Collapse governance activity');
        }
    },

    /** Open or close the overlay. Focus goes into it on open and back to the
     *  toggle on close; Esc (from inside it) or a click on the panes closes. */
    _setGovOverlayOpen(open, opts) {
        open = !!open && !!this._govOverlay;
        if (open === !!this._govOverlayOpen) return;
        this._govOverlayOpen = open;
        this._unbindGovOverlayListeners();
        this._syncGovDock();
        const { toggle, body } = this._govEls();
        if (open) {
            if (typeof document !== 'undefined' && document.addEventListener) {
                this._govOverlayKey = (ev) => {
                    if (!ev || ev.key !== 'Escape') return;
                    const { dock: d, toggle: t } = this._govEls();
                    const a = document.activeElement;
                    if (a && !(d && d.contains && d.contains(a)) && a !== t) return;
                    this._setGovOverlayOpen(false, { restoreFocus: true });
                };
                document.addEventListener('keydown', this._govOverlayKey);
                const { dock: dk, toggle: tg } = this._govEls();
                if (dk && dk.addEventListener) {
                    this._govOverlayFocusEl = dk;
                    this._govOverlayFocusOut = (ev) => {
                        const next = ev && ev.relatedTarget;
                        if (!next) return;   // window blur or no target: keep it open
                        const { dock: d, toggle: t } = this._govEls();
                        if ((d && d.contains && d.contains(next)) || next === t) return;
                        this._setGovOverlayOpen(false);
                    };
                    dk.addEventListener('focusout', this._govOverlayFocusOut);
                }
                const centre = document.querySelector ? document.querySelector('.terminals-centre') : null;
                if (centre && centre.addEventListener) {
                    this._govOverlayAway = () => this._setGovOverlayOpen(false);
                    this._govOverlayAwayEl = centre;
                    centre.addEventListener('pointerdown', this._govOverlayAway, true);
                }
            }
            if (body) {
                if (body.setAttribute) body.setAttribute('tabindex', '-1');
                if (body.focus) body.focus();
            }
        } else if (opts && opts.restoreFocus && toggle && toggle.focus) {
            toggle.focus();
        }
    },

    _unbindGovOverlayListeners() {
        if (this._govOverlayKey && typeof document !== 'undefined' && document.removeEventListener) {
            document.removeEventListener('keydown', this._govOverlayKey);
        }
        if (this._govOverlayAway && this._govOverlayAwayEl && this._govOverlayAwayEl.removeEventListener) {
            this._govOverlayAwayEl.removeEventListener('pointerdown', this._govOverlayAway, true);
        }
        if (this._govOverlayFocusOut && this._govOverlayFocusEl && this._govOverlayFocusEl.removeEventListener) {
            this._govOverlayFocusEl.removeEventListener('focusout', this._govOverlayFocusOut);
        }
        this._govOverlayFocusOut = null;
        this._govOverlayFocusEl = null;
        this._govOverlayKey = null;
        this._govOverlayAway = null;
        this._govOverlayAwayEl = null;
    },

    _toggleGovDock() {
        if (this._govOverlay) {
            // A transient peek: no preference recorded, panes never refit.
            this._setGovOverlayOpen(!this._govOverlayOpen, { restoreFocus: true });
            return;
        }
        this._govUserSet = true;
        this._govCollapsed = !this._govCollapsed;
        this._syncGovDock();
        this._persistGov();
        this._fitAll();
    },

    /** Open the column without recording a preference: the approval Review
     *  button needs the inbox on screen, which is not the same as the person
     *  choosing to keep it open. */
    _expandGovDock() {
        if (this._govOverlay) { this._setGovOverlayOpen(true); return; }
        if (!this._govCollapsed) return;
        this._govCollapsed = false;
        this._govAutoOpen = true;
        if (this._govUserSet) this._govUserSet = false;
        this._syncGovDock();
        this._fitAll();
    },

    _startGovDrag(ev) {
        if (!ev || (ev.button !== undefined && ev.button !== 0)) return;
        if (this._govCollapsed || this._govStacked || this._govOverlay) return;
        this._cancelGovDrag();
        const gutter = ev.currentTarget;
        if (!gutter) return;
        const pointerId = ev.pointerId;
        if (ev.preventDefault) ev.preventDefault();
        if (gutter.setPointerCapture && pointerId !== undefined) {
            try { gutter.setPointerCapture(pointerId); } catch (e) { /* no capture available */ }
        }
        // Measured per frame, like the pane gutter: a re-render mid drag would
        // otherwise leave us reading a detached rect and snapping to a clamp.
        // The column is dragged by its left edge, so the width is whatever is
        // left between the pointer and the workspace's right edge.
        const startWidth = this._govWidth || this.GOV_DEFAULT_W;
        let done = false;
        const move = (e) => {
            const ws = this._workspaceEl();
            const r = ws && ws.getBoundingClientRect ? ws.getBoundingClientRect() : null;
            if (!r || !r.width) return;
            this._setGovWidth(r.right - e.clientX);
        };
        const finish = (commit) => {
            if (done) return;
            done = true;
            window.removeEventListener('pointermove', move);
            window.removeEventListener('pointerup', onUp);
            window.removeEventListener('pointercancel', onCancel);
            if (gutter.removeEventListener) gutter.removeEventListener('lostpointercapture', onLost);
            if (gutter.releasePointerCapture && pointerId !== undefined) {
                try { gutter.releasePointerCapture(pointerId); } catch (e) { /* never captured */ }
            }
            if (this._govDrag && this._govDrag.finish === finish) this._govDrag = null;
            if (!commit) {
                this._govWidth = startWidth;
                const { dock } = this._govEls();
                if (dock && dock.style && dock.style.setProperty) {
                    dock.style.setProperty('--gov-w', startWidth + 'px');
                }
                return;
            }
            if (!this._destroyed && !this._govStacked) {
                this._persistGov();
                this._fitAll();
            }
        };
        const onUp = () => finish(true);
        const onCancel = () => finish(false);
        const onLost = () => finish(false);
        this._govDrag = { finish };
        window.addEventListener('pointermove', move);
        window.addEventListener('pointerup', onUp);
        window.addEventListener('pointercancel', onCancel);
        if (gutter.addEventListener) gutter.addEventListener('lostpointercapture', onLost);
    },

    _cancelGovDrag() {
        if (this._govDrag && this._govDrag.finish) this._govDrag.finish(false);
        this._govDrag = null;
    },

    _onGovKey(ev) {
        if (!ev || this._govStacked || this._govOverlay) return;
        // Left widens because the edge being moved is the column's left one:
        // pushing it left gives governance more room.
        let step = 0;
        if (ev.key === 'ArrowLeft') step = this.GOV_STEP;
        else if (ev.key === 'ArrowRight') step = -this.GOV_STEP;
        else return;
        if (ev.preventDefault) ev.preventDefault();
        this._setGovWidth((this._govWidth || this.GOV_DEFAULT_W) + step);
        this._persistGov();
        this._fitAll();
    },

    _persistGov() {
        const store = this._store();
        if (!store) return;
        try {
            store.setItem(this.GOV_KEY, JSON.stringify({
                v: this.GOV_STATE_V, w: Math.round(this._govWidth || this.GOV_DEFAULT_W),
                collapsed: !!this._govCollapsed, userSet: !!this._govUserSet,
                sections: this._govSections || {},
            }));
        } catch (e) { /* storage unavailable or full */ }
    },

    _govSectionOpen(id) {
        const saved = this._govSections;
        if (saved && typeof saved[id] === 'boolean') return saved[id];
        return !!this.GOV_SECTION_DEFAULTS[id];
    },

    /** Put every section where the person last left it, or at its first-run
     *  default if they never touched it. */
    _applyGovSections() {
        this._govApplied = this._govApplied || {};
        for (const id of this.GOV_SECTION_IDS) {
            const el = document.getElementById(id);
            if (!el) continue;
            const want = this._govSectionOpen(id);
            el.open = want;
            this._govApplied[id] = want;
        }
    },

    _bindGovSections() {
        for (const id of this.GOV_SECTION_IDS) {
            const el = document.getElementById(id);
            if (!el || el._svGovBound) continue;
            el._svGovBound = true;
            el.addEventListener('toggle', () => {
                // `toggle` fires for a programmatic open too, so the restore
                // and the attention overrides would otherwise write themselves
                // back as if the person had chosen them. A flag set around the
                // assignment does NOT work here: the HTML spec queues the
                // details notification task, so the event lands after any
                // synchronous window has closed. Compare against the last
                // value the page itself set instead, which holds whenever the
                // event arrives.
                const applied = this._govApplied || (this._govApplied = {});
                if (applied[id] === !!el.open) return;
                applied[id] = !!el.open;
                this._govSections = Object.assign({}, this._govSections);
                this._govSections[id] = !!el.open;
                this._persistGov();
            });
        }
    },

    /** Attention beats the remembered state, and only attention: a session
     *  paused on an approval and a call that was refused are not preferences.
     *  Never written back, so one deny does not quietly rewrite a section the
     *  person had chosen to keep shut.
     */
    _forceGovSection(id) {
        const el = document.getElementById(id);
        if (!el || el.open) return;
        el.open = true;
        // Claimed as the page's own move before the queued toggle arrives, so
        // the handler recognises it and leaves the stored preference alone.
        (this._govApplied || (this._govApplied = {}))[id] = true;
    },

    _restoreGov() {
        const store = this._store();
        this._govWidth = this.GOV_DEFAULT_W;
        this._govUserSet = false;
        this._govAutoOpen = false;
        this._govCollapsed = true;
        if (!store) return;
        try {
            const raw = store.getItem(this.GOV_KEY);
            const saved = raw ? JSON.parse(raw) : null;
            // Anything that is not v: 2 is dropped, which includes the bottom
            // dock's saved height: restoring it as a width would hand someone
            // a column too narrow to read.
            if (!saved || saved.v !== this.GOV_STATE_V) return;
            if (typeof saved.w === 'number' && isFinite(saved.w)) this._govWidth = saved.w;
            this._govUserSet = !!saved.userSet;
            this._govCollapsed = !!saved.collapsed;
            // Only booleans, and only for sections that still exist: a stale
            // key from an older build must not resurrect a section that has
            // since been removed, or be handed to `el.open` as a string.
            if (saved.sections && typeof saved.sections === 'object') {
                const kept = {};
                for (const id of this.GOV_SECTION_IDS) {
                    if (typeof saved.sections[id] === 'boolean') kept[id] = saved.sections[id];
                }
                this._govSections = Object.keys(kept).length ? kept : null;
            }
        } catch (e) { /* unreadable or not ours */ }
    },

    /** Refit every terminal to the space it now has, which also sends each
     *  pane's PTY its new size. */
    _fitAll() {
        if (!this._panes) return;
        for (const rec of this._panes.values()) {
            if (rec.view && rec.view.fitNow) { try { rec.view.fitNow(); } catch (e) { /* not laid out yet */ } }
        }
    },

    // --- keyboard --------------------------------------------------------

    // Ctrl is load-bearing inside a terminal: Ctrl+W kills a word, Ctrl+\
    // sends SIGQUIT, Ctrl+digits belong to the harness. Only Cmd is free, so
    // the pane chords use it on macOS and take Shift as well everywhere else,
    // leaving the bare Ctrl keys to reach the PTY untouched. One table, read
    // both by the key handler and by the pane head tooltips.
    PANE_CHORDS: {
        mac: {
            splitRight: { mod: true, shift: false, key: '\\', code: 'Backslash', label: 'Cmd+\\' },
            splitDown: { mod: true, shift: true, key: '\\', code: 'Backslash', label: 'Cmd+Shift+\\' },
            close: { mod: true, shift: false, key: 'w', code: 'KeyW', label: 'Cmd+W' },
            focus: { mod: true, shift: false, label: 'Cmd+1 to Cmd+9' },
            move: { mod: true, shift: true, alt: false, label: 'Cmd+Shift+Arrow' },
        },
        other: {
            splitRight: { mod: true, shift: true, key: '\\', code: 'Backslash', label: 'Ctrl+Shift+\\' },
            splitDown: { mod: true, shift: true, key: '-', code: 'Minus', label: 'Ctrl+Shift+-' },
            close: { mod: true, shift: true, key: 'w', code: 'KeyW', label: 'Ctrl+Shift+W' },
            focus: { mod: true, shift: true, label: 'Ctrl+Shift+1 to Ctrl+Shift+9' },
            move: { mod: true, shift: true, alt: true, label: 'Ctrl+Shift+Alt+Arrow' },
        },
    },

    /** Read the platform once. userAgentData is the modern answer and says
     *  "macOS"; navigator.platform is the old one and says "MacIntel". */
    _onMac() {
        if (typeof this._mac !== 'boolean') {
            let p = '';
            try {
                const nav = (typeof navigator !== 'undefined' && navigator) ? navigator : null;
                p = (nav && nav.userAgentData && nav.userAgentData.platform)
                    || (nav && nav.platform) || '';
            } catch (e) { p = ''; }
            this._mac = /mac/i.test(String(p));
        }
        return this._mac;
    },

    _chords() {
        return this._onMac() ? this.PANE_CHORDS.mac : this.PANE_CHORDS.other;
    },

    /** The modifier the platform's chords use, and only it: Cmd+Ctrl+W on a
     *  Mac is not Cmd+W, and Ctrl+Meta+Shift+W elsewhere is not Ctrl+Shift+W.
     *  Either would steal a combo the harness or the window manager owns. */
    _modKey(ev) {
        return this._onMac()
            ? (!!ev.metaKey && !ev.ctrlKey)
            : (!!ev.ctrlKey && !ev.metaKey);
    },

    /** Shift rewrites the character a key produces, so a shifted chord is
     *  matched on the physical key first and only falls back to the glyph. */
    _chordHit(ev, spec) {
        if (!spec || !spec.key) return false;
        if (this._modKey(ev) !== !!spec.mod) return false;
        if (!!ev.shiftKey !== !!spec.shift) return false;
        if (!!ev.altKey !== !!spec.alt) return false;
        if (ev.code && spec.code) return ev.code === spec.code;
        return String(ev.key || '').toLowerCase() === spec.key;
    },

    /** Which pane a focus chord names, or 0 when it names none. */
    _chordDigit(ev, spec) {
        if (!spec) return 0;
        if (this._modKey(ev) !== !!spec.mod) return 0;
        if (!!ev.shiftKey !== !!spec.shift) return 0;
        if (!!ev.altKey !== !!spec.alt) return 0;
        const byCode = /^Digit([1-9])$/.exec(ev.code || '');
        if (byCode) return Number(byCode[1]);
        return /^[1-9]$/.test(ev.key) ? Number(ev.key) : 0;
    },

    /** Which edge an arrow chord names, or null when it is not one. */
    _chordArrow(ev, spec) {
        if (!spec) return null;
        if (this._modKey(ev) !== !!spec.mod) return null;
        if (!!ev.shiftKey !== !!spec.shift) return null;
        if (!!ev.altKey !== !!spec.alt) return null;
        return { ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'top', ArrowDown: 'bottom' }[ev.key] || null;
    },

    _bindPaneKeys() {
        if (this._keyHandler || !document.addEventListener) return;
        this._keyHandler = (ev) => this._onPaneKey(ev);
        document.addEventListener('keydown', this._keyHandler, true);
    },

    _unbindPaneKeys() {
        if (this._keyHandler && document.removeEventListener) {
            document.removeEventListener('keydown', this._keyHandler, true);
        }
        this._keyHandler = null;
    },

    _onPaneKey(ev) {
        if (!ev) return;
        const L = this._lay();
        if (!L) return;
        const chords = this._chords();
        const edge = this._chordArrow(ev, chords.move);
        if (edge) {
            if (!this._focused) return;
            if (ev.preventDefault) ev.preventDefault();
            this._moveFocusedPane(edge);
            return;
        }
        const dir = this._chordHit(ev, chords.splitDown) ? 'col'
            : (this._chordHit(ev, chords.splitRight) ? 'row' : null);
        if (dir) {
            if (!this._focused) return;
            if (ev.preventDefault) ev.preventDefault();
            this._openSplitPicker(this._focused, dir);
            return;
        }
        if (this._chordHit(ev, chords.close)) {
            if (!this._focused) return;
            if (ev.preventDefault) ev.preventDefault();
            this._closePane(this._focused);
            return;
        }
        const nth = this._chordDigit(ev, chords.focus);
        if (!nth) return;
        const target = L.panes(this._layout)[nth - 1];
        if (!target) return;
        if (ev.preventDefault) ev.preventDefault();
        this._focusPane(target.id);
        this._refreshRail();
    },

    // --- persistence -----------------------------------------------------

    _store() {
        try {
            return (typeof localStorage !== 'undefined' && localStorage) ? localStorage : null;
        } catch (e) { return null; }
    },

    _persistLayout() {
        const L = this._lay();
        const store = this._store();
        if (!L || !store) return;
        try {
            if (!this._layout) { store.removeItem(this.LAYOUT_KEY); return; }
            store.setItem(this.LAYOUT_KEY, JSON.stringify({
                v: 2, root: L.serialize(this._layout), focused: this._focused,
            }));
        } catch (e) { /* storage unavailable or full */ }
    },

    _clearStoredLayout() {
        const store = this._store();
        if (!store) return;
        try { store.removeItem(this.LAYOUT_KEY); } catch (e) { /* storage unavailable */ }
    },

    /** Rebuild the panes a previous visit left behind. Panes whose task is
     *  gone are pruned first: a restored layout must never open a socket for
     *  a task the server has forgotten. */
    async _restoreLayout() {
        const L = this._lay();
        const store = this._store();
        if (!L || !store || this._layout) return;
        let stored = null;
        let root = null;
        try {
            const raw = store.getItem(this.LAYOUT_KEY);
            stored = raw ? JSON.parse(raw) : null;
            // v1 stored one task per pane; parse() reads it back as a group of
            // one, so a layout written before panes held groups still restores.
            if (!stored || (stored.v !== 1 && stored.v !== 2)) return;
            // Reading the tree back is part of the same untrusted read, so it
            // belongs inside the same try: a stored shape that makes the
            // parser give up must leave the page on the board, not throw out
            // of the render before it has set its timers up.
            //
            // The board holds every task that still exists, archived ones
            // having already been dropped from it, so this keeps running,
            // finished, and interrupted panes and forgets only what the
            // server no longer has.
            root = L.prune(L.parse(stored.root), new Set(this._tasks.map(t => t.id)));
        } catch (e) { root = null; }
        if (!root) { this._clearStoredLayout(); return; }
        // Every pane costs a terminal and a socket. Past six the restore is a
        // memory bill nobody asked for, so the extras are dropped from the end
        // and the last pane kept says so.
        let trimmed = false;
        for (let list = L.panes(root); list.length > this.MAX_RESTORED_PANES; list = L.panes(root)) {
            root = L.close(root, list[list.length - 1].id);
            trimmed = true;
        }
        // Panes are the memory bill only until a tab is brought forward, and
        // then every task is a socket of its own, so the tasks are capped too,
        // dropped from the end exactly as the panes are.
        let trimmedTasks = false;
        // Through the model, not the field: prune hands a node straight back
        // when it drops nothing, so a pane can still be in the older shape.
        const held = (tree) => L.panes(tree).reduce((n, p) => n + L._ids(p).length, 0);
        while (held(root) > this.MAX_RESTORED_TASKS) {
            const list = L.panes(root);
            const last = list[list.length - 1];
            const ids = last.taskIds || [];
            const drop = ids[ids.length - 1];
            const shorter = drop ? L.removeTask(root, drop) : null;
            if (!shorter || shorter === root) break;
            root = shorter;
            trimmedTasks = true;
        }
        this._layout = root;
        this._panes = new Map();
        const nodes = L.panes(root);
        for (const node of nodes) this._panes.set(node.id, this._blankPane(node.id, node.taskId, node.taskIds));
        this._focused = null;
        this._focusPane(this._panes.has(stored.focused) ? stored.focused : nodes[0].id, { force: true });
        this._renderLayout();
        this._renderTaskList();
        this._renderAttachedHead();
        for (const node of nodes) {
            // destroy() clears the layout; a mount that resumes after it must
            // not reopen a socket, and must not write the layout back out.
            if (!this._layout) return;
            await this._mountPane(node.id);
        }
        if (!this._layout) return;
        if (trimmed) this._banner('Layout trimmed to six panes.', nodes[nodes.length - 1].id);
        else if (trimmedTasks) this._banner('Layout trimmed to eight tasks.', nodes[nodes.length - 1].id);
        this._persistLayout();
        this._fitAll();
        this._refreshPaneGov();
    },

    /** Drop everything the governance panels cached for one session. */
    _resetSessionPanels() {
        this._optLive = null;
        this._optLiveAt = 0;
        this._contextSig = null;
        this._compactUntil = 0;
        this._egress = null;
        this._egressAt = 0;
        this._egressSid = null;
        this._egressSig = null;
        const ctx = document.getElementById('terminals-context');
        if (ctx) ctx.innerHTML = '<span class="terminals-empty">No context data yet. The Guard reports context use once the harness starts working.</span>';
        const stage = document.getElementById('terminals-context-stage');
        if (stage) { stage.textContent = ''; stage.className = 'terminals-gov-stage'; }
        const eg = document.getElementById('terminals-egress');
        if (eg) eg.innerHTML = '<span class="terminals-empty">No egress recorded yet.</span>';
        const egCount = document.getElementById('terminals-egress-count');
        if (egCount) { egCount.textContent = ''; egCount.className = 'terminals-gov-count'; }
        if (this._govHas) { this._govHas.context = false; this._govHas.egress = false; }
        this._preflightAt = 0;
        this._preflightTask = null;
        const pf = document.getElementById('terminals-preflight');
        if (pf) { pf.hidden = true; pf.innerHTML = ''; }
    },

    /** Close every pane. The tasks keep running; only the workspace goes. */
    _detach() {
        this._closeAllPanes();
        // Counts belong to one task; a stale pair on the footer would read as
        // governance evidence for a task it never came from.
        this._govCounts = { governed: 0, blocked: 0 };
        this._govHas = {};
        this._sessionReported = null;
        this._resetSessionPanels();
        this._renderGovHero();
        this._headSig = null;
        this._footSig = null;
        this._guardBannerSig = null;
        const body = document.getElementById('terminals-attached-body');
        if (body && body.classList) body.classList.remove('is-layout');
        document.querySelector('.terminals-page')?.classList.remove('is-focused');
        // Nothing attached, so the column goes back to its vertical strip and
        // reserves no body width.
        this._syncGovDock();
    },

    /** Banner copy for an exit frame. The code is null when the process
     *  ended before reporting one, which must never read "exit code null". */
    _exitText(code) {
        if (code === 0) return 'Task finished.';
        if (typeof code !== 'number') return 'Task ended before it reported an exit code.';
        return `Task ended with exit code ${code}.`;
    },

    _banner(text, paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : this._focusedPane();
        const b = rec && rec.bannerEl;
        if (!b) return;
        b.textContent = text;
        b.hidden = false;
    },

    // Tabs are the tasks a person could switch to right now, plus whatever is
    // attached even after it finishes, so the pane never loses its own tab.
    _tabTasks() {
        const live = ['starting', 'working', 'blocked', 'idle'];
        const all = this._tasks.filter(t => live.includes(t.status) || t.id === this._attached);
        let shown = all.slice(0, this.TAB_LIMIT);
        if (this._attached && !shown.some(t => t.id === this._attached)) {
            // The attached task owns the pane, so it is the one tab that can
            // never fall off the end into the overflow count.
            const attached = all.find(t => t.id === this._attached);
            if (attached) shown = [attached, ...all.slice(0, this.TAB_LIMIT - 1)];
        }
        return { shown, overflow: Math.max(0, all.length - shown.length) };
    },

    /** Leave the attached task and show the board. The rail's Agent Tasks row
     *  calls this too, so it cannot live inside the head renderer. */
    showAllTasks() {
        try { sessionStorage.removeItem('sv-agent-task-id'); } catch (e) { /* storage unavailable */ }
        this._detach();
        this._clearStoredLayout();
        const body = document.getElementById('terminals-attached-body');
        if (body) body.innerHTML = this.STAGE_EMPTY_HTML;
        if (window.Sidebar?.setActive) Sidebar.setActive('terminals');
        this._renderAttachedHead();
        this._renderTaskList();
    },

    _renderAttachedHead() {
        const head = document.getElementById('terminals-attached-head');
        if (!head) return;
        const t = this._tasks.find(x => x.id === this._attached) || null;
        // A focused pane with no task in it yet is still a workspace, and a
        // workspace keeps its controls. Dropping them here is how someone
        // ends up in front of a blank pane with no way to even the layout
        // out or get back to the board, so the strip only stands down when
        // there are no panes at all.
        if (!t && !(this._panes && this._panes.size)) {
            if (this._headSig !== 'empty') {
                this._headSig = 'empty';
                head.innerHTML = '<span class="terminals-empty">Pick a task to attach, or launch one.</span>';
            }
            this._renderPaneFoot();
            this._renderGuardBanner();
            return;
        }
        // A linked session has no process the app owns, so there is nothing
        // here to stop; the Stop button would be a lie.
        const running = !!t && ['starting', 'working', 'blocked', 'idle'].includes(t.status)
            && t.origin !== 'linked';
        const { shown, overflow } = this._tabTasks();
        const stoppable = this._stoppablePanes();
        // With one pane holding one task the pane head is hidden, so its
        // controls belong here. A pane holding a group keeps its own head, and
        // keeps its controls with it.
        const onlyId = this._panes && this._panes.size === 1
            ? (this._focused && this._panes.has(this._focused) ? this._focused : this._panes.keys().next().value)
            : null;
        const soloId = onlyId && this._paneTasks(this._panes.get(onlyId)).length <= 1 ? onlyId : null;
        // Exactly one place names the open sessions. A pane head that carries
        // tabs of its own, or several panes each naming their task, already
        // does it, and a second row of the same names above them reads as a
        // duplicate header. The one layout with nothing to say for itself is
        // the lone pane holding a lone task, and that is this strip's row.
        const tabbed = !!soloId;
        // Several panes bring the even-out control with them, so the count
        // has to be in the signature or the strip would not redraw when a
        // split appears or a pane closes.
        const panes = this._panes ? this._panes.size : 0;
        const headSig = [this._attached || '', running ? 'run' : 'idle', tabbed ? overflow : 'untabbed',
            stoppable.length, this._stopAllArmed ? 'armed' : '', soloId || '', panes]
            .concat(tabbed ? shown.map(x => [x.id, this._taskState(x).kind, x.title || this._label(x.executor_id)].join(':')) : [])
            .join('|');
        if (headSig === this._headSig) { this._renderPaneFoot(); this._renderGuardBanner(); return; }
        this._headSig = headSig;
        const tabs = !tabbed ? '' : shown.map(x => {
            const st = this._taskState(x);
            const name = x.title || this._label(x.executor_id);
            const isActive = x.id === this._attached;
            return `<button type="button" class="terminals-pane-tab${isActive ? ' is-active' : ''}" role="tab" data-id="${this._esc(x.id)}" aria-selected="${isActive ? 'true' : 'false'}" title="${this._esc(name + ' · ' + this._label(x.executor_id))}">${window.TaskAvatar ? TaskAvatar.html(this._avatarOpts(x, { id: x.id, harness: x.executor_id, state: st.kind, size: 18 })) : ''}<span class="terminals-pane-tab-title">${this._esc(name)}</span>${st.kind === 'active' ? '<i class="terminals-pane-live" aria-hidden="true"></i>' : ''}</button>`;
        }).join('');
        head.innerHTML = `
          ${tabbed ? `<div class="terminals-pane-tabs" role="tablist" aria-label="Running tasks">${tabs}</div>` : ''}
          <div class="terminals-pane-tab-actions">${tabbed && overflow ? `<button type="button" class="terminals-pane-tab terminals-pane-tab-more" title="Show all tasks">+${overflow}</button>` : ''}<button type="button" class="terminals-pane-tab terminals-pane-tab-new" title="Launch a task" aria-label="Launch a task">+</button></div>
          <span class="terminals-head-spacer"></span>
          ${soloId ? `<span class="terminals-head-pane-gov" id="terminals-head-pane-gov"></span><span class="terminals-head-pane-acts" id="terminals-head-pane-acts">${this._paneActButtons(this._chords())}</span>` : ''}
          <button class="btn btn-sm terminals-settings-btn" id="terminals-pane-settings-btn" type="button" aria-haspopup="dialog">${this.GEAR_SVG}<span>Settings</span></button>
          <button class="btn btn-sm" id="terminals-all-tasks-btn">All tasks</button>
          ${panes > 1 ? '<button class="btn btn-sm" id="terminals-even-panes-btn" title="Give every pane an equal share; no task is closed or detached">Even panes</button>' : ''}
          ${stoppable.length > 1
            ? (this._stopAllArmed
                ? `<span class="terminals-stop-all-confirm">Stop ${stoppable.length} running tasks? <button type="button" class="btn btn-sm" id="terminals-stop-all-keep">Keep</button><button type="button" class="btn btn-sm" id="terminals-stop-all-yes">Stop all</button></span>`
                : '<button class="btn btn-sm" id="terminals-stop-all-btn">Stop all</button>')
            : ''}
          ${running ? '<button class="btn btn-sm" id="terminals-stop-btn">Stop</button>' : ''}`;
        if (soloId) {
            this._bindPaneActs(head.querySelector('#terminals-head-pane-acts'), soloId);
            this._placeSoloGov(soloId);
        }
        // The tabs are newest first in a strip that scrolls sideways with no
        // scrollbar, so in single-pane view the visible name was the newest
        // launch, not the attached task. Bring the attached tab into view.
        this._revealActiveTab(head);
        const showAllTasks = () => this.showAllTasks();
        const paneSettings = head.querySelector('#terminals-pane-settings-btn');
        if (paneSettings) paneSettings.onclick = () => this.openSettings();
        const allTasksBtn = head.querySelector('#terminals-all-tasks-btn');
        if (allTasksBtn) allTasksBtn.onclick = showAllTasks;
        // The way back from slivers: a layout dragged or split into unusable
        // strips is recoverable without giving up a single running task.
        const evenBtn = head.querySelector('#terminals-even-panes-btn');
        if (evenBtn) evenBtn.onclick = () => { if (!this._rebalancePanes()) this._banner('The panes are already even.'); };
        // Only the chips carrying a task id are drag sources: the `+` new-task
        // button and the `+N` overflow button share the class but have no
        // data-id, so the selector leaves them out of both handlers.
        head.querySelectorAll('.terminals-pane-tab[data-id]').forEach(b => {
            b.onpointerdown = (ev) => this._onTabPointerDown(ev, b.dataset.id);
            b.onclick = () => {
                // The release at the end of a drag lands here as a click, and
                // that click is the tail of the gesture, not a request to
                // bring the chip's task forward.
                if (this.consumeDragClick()) return;
                if (b.dataset.id !== this._attached) this._attach(b.dataset.id);
            };
        });
        const moreTab = head.querySelector('.terminals-pane-tab-more');
        if (moreTab) moreTab.onclick = showAllTasks;
        const newTab = head.querySelector('.terminals-pane-tab-new');
        if (newTab) newTab.onclick = () => {
            showAllTasks();
            const form = document.getElementById('terminals-launch');
            if (form) form.hidden = false;
            document.getElementById('terminals-workspace')?.focus();
        };
        const stopAllBtn = head.querySelector('#terminals-stop-all-btn');
        if (stopAllBtn) stopAllBtn.onclick = () => this._askStopAll();
        const stopAllKeep = head.querySelector('#terminals-stop-all-keep');
        if (stopAllKeep) stopAllKeep.onclick = () => this._cancelStopAll();
        const stopAllYes = head.querySelector('#terminals-stop-all-yes');
        if (stopAllYes) stopAllYes.onclick = () => this._stopAllPanes();
        const stop = head.querySelector('#terminals-stop-btn');
        if (stop) stop.onclick = async () => {
            try {
                await API.terminalsStop(t.id);
                await this._refreshTasks();
            } catch (e) { this._banner(e.message); }
        };
        this._renderPaneFoot();
        this._renderGuardBanner();
    },

    // The status line answers "where am I and what has governance done here"
    // without costing a row of the terminal itself.
    _renderPaneFoot(paneId) {
        if (paneId === undefined && this._panes && this._panes.size) {
            for (const id of this._panes.keys()) this._renderPaneFoot(id);
            return;
        }
        const rec = paneId && this._panes ? this._panes.get(paneId) : this._focusedPane();
        const own = rec && rec.footEl ? rec : null;
        const foot = own ? own.footEl : document.getElementById('terminals-pane-foot');
        if (!foot) return;
        // A pane carries its own footer once its shell is built. The page
        // level element is the fallback for the moment before that, so it has
        // to go dark here or the workspace ends up showing the line twice.
        if (own) {
            const pageFoot = document.getElementById('terminals-pane-foot');
            if (pageFoot && !pageFoot.hidden) {
                pageFoot.hidden = true;
                pageFoot.innerHTML = '';
                this._footSig = null;
            }
        }
        const setSig = (v) => { if (own) own.footSig = v; else this._footSig = v; };
        const taskId = own ? own.taskId : this._attached;
        const t = this._tasks.find(x => x.id === taskId);
        if (!t) { foot.hidden = true; foot.innerHTML = ''; setSig(null); return; }
        foot.hidden = false;
        const state = this._taskState(t);
        const elapsed = this._elapsed(t.created_at, t.ended_at);
        // A pane's counts are its own; the page level pair belongs to the
        // focused pane, which is what the fallback element shows.
        const railCounts = this._govCounts || { governed: 0, blocked: 0 };
        const counts0 = own
            ? (own.gov ? { governed: own.gov.calls, blocked: own.gov.blocked } : { governed: 0, blocked: 0 })
            : {
                governed: railCounts.governed,
                // Plus the session's egress denies, from the destinations the
                // rail already reads (recorded apart from the verdicts).
                blocked: railCounts.blocked + (this._egressSid && this._egressSid === t.session_id ? this._egressBlockedOf(this._egress) : 0),
            };
        const footSig = [t.id, t.workspace, t.branch || '', t.executor_id, state.kind, counts0.governed, counts0.blocked].join('|');
        if (footSig === (own ? own.footSig : this._footSig)) {
            // Only the clock moved. Patching one text node keeps the rest of
            // the line, including its title attributes, exactly as it was.
            const clock = (foot.querySelector && foot.querySelector('.terminals-foot-elapsed'))
                || document.getElementById('terminals-foot-elapsed');
            if (clock) clock.textContent = elapsed;
            return;
        }
        setSig(footSig);
        const dot = '<span class="terminals-foot-dot" aria-hidden="true">\u00b7</span>';
        const branch = typeof t.branch === 'string' && t.branch
            ? `<span class="terminals-foot-sep" aria-hidden="true">\u203a</span><span class="terminals-foot-item terminals-foot-branch">${this._esc(t.branch)}</span>`
            : '';
        const counts = counts0;
        foot.innerHTML = `
          <span class="terminals-foot-item terminals-foot-path" title="${this._esc(t.workspace)}">${this._esc(this._shortPath(t.workspace))}</span>
          ${branch}
          ${dot}<span class="terminals-foot-item">${this._esc(this._label(t.executor_id))}</span>
          ${dot}<span class="terminals-foot-item terminals-foot-state terminals-foot-state-${state.kind}">${this._esc(state.label.toLowerCase())}</span>
          ${dot}<span class="terminals-foot-item terminals-foot-elapsed" id="terminals-foot-elapsed">${this._esc(elapsed)}</span>
          <span class="terminals-head-spacer"></span>
          <span class="terminals-foot-item terminals-foot-gov">${counts.governed} ${counts.governed === 1 ? 'call' : 'calls'} \u00b7 ${counts.blocked} blocked</span>`;
    },

    // Statuses in which the PTY is still alive. A restart has to wait for the
    // task to leave this set before launching, or the new harness races the
    // old one for the same working folder.
    _RUNNING_STATUSES: ['starting', 'working', 'blocked', 'idle'],

    // The other side of the same coin. Stopping a task yourself leaves it
    // `interrupted` and a crash leaves it `failed`, so gating a restart on
    // `done` alone hid the button on exactly the tasks worth restarting.
    // Mirrors UNKNOWN_WORKSPACE in app/terminals/manager.py. No hook forwards
    // a cwd today, so a linked session's folder is scraped from whatever an
    // audit preview happens to spell out, and is this placeholder far more
    // often than not. It is a label, never a path: anything that spawns into
    // it gets "Workspace folder does not exist" back from the host.
    UNKNOWN_WORKSPACE: '(unknown folder)',
    // Matches CWD_MAX_CHARS in app/terminals/store.py.
    WORKSPACE_MAX_CHARS: 1024,

    /** The row's folder when it is a real one, else null.
     *
     *  Belt and braces with the host's own check. The folder is scraped out of
     *  free text, so a row written before that check tightened can still hold
     *  something that is not a path at all: one held eight kilobytes of Python,
     *  because "cwd=" matched inside a tool's own arguments. A folder is one
     *  line and not enormous, and anything else is treated as not reported
     *  rather than printed onto the board.
     */
    _knownWorkspace(w) {
        const v = typeof w === 'string' ? w.trim() : '';
        if (!v || v === this.UNKNOWN_WORKSPACE) return null;
        if (v.length > this.WORKSPACE_MAX_CHARS || /[\r\n]/.test(v)) return null;
        // Shape, not just size. The row that prompted this was exactly at the
        // cap with no real newlines in it, because the blob's line breaks were
        // literal backslash-n pairs, so length and newlines both let it
        // through. A working folder starts at a filesystem root; matches
        // _CWD_LIKE in app/terminals/store.py.
        if (!/^(?:\/|~\/|~$|[A-Za-z]:[\\/])/.test(v)) return null;
        return v;
    },

    /** A plain note under the folder when the folder shown is not simply
     *  where the agent works: OpenClaw's agent works in its Gateway's
     *  workspace, and a linked folder may be the agent's own report rather
     *  than one a person named. Label only; nothing acts on it here. */
    _folderNote(t) {
        if (!t) return '';
        if (t.executor_id === 'openclaw') return "works in the OpenClaw Gateway's workspace";
        if (t.workspace_reported) return 'folder reported by the agent';
        return '';
    },

    _ENDED_STATUSES: ['done', 'failed', 'interrupted', 'stopped'],

    /** Ended means the session is over for good: no more output is
     *  coming, and the harness and folder on the row are all that is
     *  needed to start a fresh one in its place. */
    _isEnded(t) { return !!t && this._ENDED_STATUSES.includes(t.status); },

    // Counted attempts rather than a wall-clock deadline: the same ten seconds
    // in practice, but the wait cannot be shortened or stretched by a slow
    // event loop, and it is drivable in a test without ten seconds of sleeping.
    STOP_POLL_MS: 500,
    STOP_POLL_ATTEMPTS: 20,

    /** Launch a fresh task with the same harness, folder, and title, and
     *  attach to it. A relaunch deliberately creates a new task/session: the
     *  old audit trail remains immutable and still attachable.
     *  `stopFirst` is for restarting a task that is still running, where the
     *  old process has to be gone before the new one starts. `pane` keeps the
     *  fresh session in the pane the restart came from.
     *  `resumeSessionId` is the one case where the harness does NOT start
     *  fresh: it reopens that conversation, which is how a session adopted
     *  from someone's own terminal ends up on a PTY this app owns.
     */
    async _relaunchTask(task, { stopFirst = false, pane = null, resumeSessionId = null } = {}) {
        // The task list's Relaunch names no pane, so the pane the task is
        // already in stands in for one. Without it the fresh session would
        // join the focused pane's group as one more tab beside the dead task
        // it was meant to replace, and every relaunch would grow that group.
        const holder = pane || this._paneForTask(task.id);
        if (resumeSessionId && task.worktree_branch && task.worktree_state === 'removed') {
            throw new Error('The worktree was removed. Relaunch to start in a new one.');
        }
        if (stopFirst) {
            await API.terminalsStop(task.id);
            let stopped = false;
            for (let i = 0; i < this.STOP_POLL_ATTEMPTS && !stopped; i += 1) {
                await new Promise(r => setTimeout(r, this.STOP_POLL_MS));
                let list;
                try { list = await API.terminalsTasks(); } catch (e) { list = null; }
                const cur = (list && list.items || []).find(x => x.id === task.id);
                if (!cur || !this._RUNNING_STATUSES.includes(cur.status)) stopped = true;
            }
            // Launching anyway would leave two harnesses in one working folder
            // editing the same files, which is worse than the ungoverned
            // session the restart was meant to end. Say so and stop.
            if (!stopped) throw new Error('The task did not stop; try again.');
        }
        // Two calls rather than one with a trailing undefined: the default
        // path keeps sending exactly the three arguments it always has.
        const fresh = resumeSessionId
            ? await API.terminalsLaunch(task.executor_id, task.workspace, task.title || '', resumeSessionId)
            : task.worktree_branch
                ? await API.terminalsLaunch(task.executor_id, task.workspace, task.title || '', null, { worktree: true, from_task_id: task.id })
                : await API.terminalsLaunch(task.executor_id, task.workspace, task.title || '');
        if (!resumeSessionId && task.worktree_branch && task.worktree_state === 'removed' && fresh && fresh.id) {
            this._noteWorktree(fresh.id, 'Started in a new worktree');
        }
        await this._refreshTasks();
        if (window.Sidebar?.refreshAgentTaskViews) Sidebar.refreshAgentTaskViews();
        // A restart is the same tab with a new session behind it, so the new
        // task takes the old one's place rather than disbanding the group.
        await this._attach(fresh.id, holder, 'swap', task.id);
        return fresh;
    },

    /** Restart the attached task from the Guard banner's pending state.
     *  A harness only loads a newly installed plugin at startup, so for the
     *  harnesses without a reload command this is the only way out of the
     *  ungoverned window without leaving the app.
     */
    async _restartHarnessFromBanner(paneId) {
        const els = this._guardEls(paneId);
        const btn = els.restart;
        const text = els.text;
        // The banner belongs to a pane, so the task it restarts is that pane's,
        // whether or not the pane happens to be the focused one.
        const rec = paneId && this._panes ? this._panes.get(paneId) : null;
        const taskId = rec ? rec.taskId : this._attached;
        const t = this._tasks.find(x => x.id === taskId);
        if (!t) return;
        if (btn) { btn.disabled = true; btn.textContent = 'Restarting…'; }
        try {
            // Same pane, same place on screen: the restarted harness comes
            // back where the banner was, not in whichever pane had the focus.
            await this._relaunchTask(t, { stopFirst: true, pane: paneId });
        } catch (e) {
            if (text) text.textContent = e.message || 'Could not restart the harness.';
            if (btn) { btn.disabled = false; btn.textContent = 'Restart harness'; }
        }
    },

    // A task may launch before its Guard plugin is in place. Nothing is
    // silently ungoverned: the session carries this strip until the Guard
    // reports in (the first hook event gives the task a session_id).
    /** The banner's elements for one pane, falling back to the page level
     *  pair while no pane has been built yet. */
    _guardEls(paneId) {
        const rec = paneId && this._panes ? this._panes.get(paneId) : this._focusedPane();
        const own = rec && rec.guardEl;
        const q = (sel, id) => {
            const el = own && rec.guardEl.querySelector ? rec.guardEl.querySelector(sel) : null;
            return el || document.getElementById(id);
        };
        return {
            rec: own ? rec : null,
            banner: own ? rec.guardEl : document.getElementById('terminals-guard-banner'),
            text: q('.terminals-guard-banner-text', 'terminals-guard-banner-text'),
            install: q('[data-guard="install"]', 'terminals-guard-banner-install'),
            recheck: q('[data-guard="recheck"]', 'terminals-guard-banner-recheck'),
            restart: q('[data-guard="restart"]', 'terminals-guard-banner-restart'),
            commands: (own && rec.guardCmdEl) || document.getElementById('terminals-guard-banner-commands'),
        };
    },

    /** Put the Install button away in its resting state. A finished install
     *  leaves the label reading "Installing..." and the button disabled, and
     *  the banner that comes back for the next task must not inherit that. */
    _resetInstallButton(install) {
        install.hidden = true;
        install.disabled = false;
        install.textContent = 'Install SecureVector Guard';
    },

    _renderGuardBanner(paneId) {
        if (paneId === undefined && this._panes && this._panes.size) {
            // The page-level notice only exists while no terminal pane has
            // been mounted. Hide it before rendering the pane-local notices:
            // otherwise a refresh can leave two identical Guard messages on
            // screen (the fallback plus the selected pane's message).
            const pageBanner = document.getElementById('terminals-guard-banner');
            const pageCmds = document.getElementById('terminals-guard-banner-commands');
            if (pageBanner) pageBanner.hidden = true;
            if (pageCmds) pageCmds.hidden = true;
            this._guardBannerSig = null;
            for (const id of this._panes.keys()) this._renderGuardBanner(id);
            return;
        }
        const els = this._guardEls(paneId);
        const banner = els.banner;
        if (!banner) return;
        // The page level banner is the fallback for the moment before a pane
        // has built its own. Once the pane has one, the page level element has
        // to go dark or the same Guard notice shows twice, stacked.
        if (els.rec) {
            const pageBanner = document.getElementById('terminals-guard-banner');
            if (pageBanner && !pageBanner.hidden) {
                pageBanner.hidden = true;
                this._guardBannerSig = null;
            }
            const pageCmds = document.getElementById('terminals-guard-banner-commands');
            if (pageCmds && pageCmds !== els.commands) pageCmds.hidden = true;
        }
        const text = els.text;
        const install = els.install;
        const recheck = els.recheck;
        const restart = els.restart;
        const commands = els.commands;
        const own = els.rec;
        const setSig = (v) => { if (own) own.guardSig = v; else this._guardBannerSig = v; };
        const getSig = () => (own ? own.guardSig : this._guardBannerSig);
        const hide = () => {
            banner.hidden = true;
            if (commands) commands.hidden = true;
            setSig(null);
        };
        const taskId = own ? own.taskId : this._attached;
        const t = this._tasks.find(x => x.id === taskId);
        if (!t) { hide(); return; }
        if (!['starting', 'working', 'blocked', 'idle'].includes(t.status)) { hide(); return; }
        if (this._guardReportedIn(t)) { hide(); return; }
        const ex = this._executors.find(e => e.id === t.executor_id);
        if (!ex) { hide(); return; }
        if (ex.governed && this._guardBannerPending) this._guardBannerPending = null;
        const pending = this._guardBannerPending && this._guardBannerPending.executorId === ex.id
            ? this._guardBannerPending
            : null;
        // The 3 s poll calls this; only rewrite when the state actually moved,
        // so focus on Install or Check again survives a tick.
        const linked = t.origin === 'linked';
        const sig = [t.id, ex.governed ? 'gov' : 'ungov', pending ? 'pending' : '', linked ? 'linked' : ''].join('|');
        if (sig === getSig()) return;
        setSig(sig);
        banner.hidden = false;
        const pane = own ? own.id : undefined;
        if (install) install.onclick = () => this._installGuardFromBanner(ex.id, pane);
        if (recheck) recheck.onclick = () => this._recheckGuardFromBanner(pane);
        if (restart) restart.onclick = () => this._restartHarnessFromBanner(pane);
        if (!ex.governed) {
            banner.classList.remove('is-pending');
            if (pending) {
                if (text) text.textContent = pending.text;
                if (commands) { commands.textContent = pending.commands.join('\n'); commands.hidden = false; }
                if (install) this._resetInstallButton(install);
                if (recheck) { recheck.hidden = false; recheck.disabled = false; recheck.textContent = 'Check again'; }
                if (restart) restart.hidden = true;
                return;
            }
            if (text) text.textContent = `This task is running without SecureVector Guard for ${ex.label}. Nothing is being checked, recorded, or held for approval.`;
            if (commands) commands.hidden = true;
            if (install) { install.hidden = false; install.disabled = false; install.textContent = 'Install SecureVector Guard'; }
            if (recheck) recheck.hidden = true;
            if (restart) restart.hidden = true;
            return;
        }
        // Installed, but this session was started before it: the harness has
        // to load the plugin before any hook reaches the app.
        banner.classList.add('is-pending');
        // Only Claude Code can reload plugins in place; every other harness has
        // to come back up, so the button is the whole answer there.
        // A linked session belongs to the user's own terminal: the app cannot
        // restart it, and a reloaded harness may mint a new session id, so the
        // instruction names that instead of offering a button that cannot work.
        if (text) text.textContent = linked
            ? 'SecureVector Guard installed. Run /reload-plugins in that terminal (Claude Code) or restart the harness in your terminal, then link the new session id if it changed.'
            : (t.executor_id === 'claude-code'
                ? 'SecureVector Guard installed. This session started before it, so run /reload-plugins in the terminal, or restart the harness.'
                : 'SecureVector Guard installed. This session started before it, so restart the harness to load it.');
        if (commands) commands.hidden = true;
        if (install) this._resetInstallButton(install);
        if (recheck) { recheck.hidden = false; recheck.disabled = false; recheck.textContent = 'Check again'; }
        if (restart) {
            restart.hidden = linked;
            if (!linked) { restart.disabled = false; restart.textContent = 'Restart harness'; }
        }
    },

    /** Has the Guard reported anything for this task's session yet?
     *  A launched task gets a session id the moment its first hook arrives,
     *  so the id itself is the answer. A linked task carries the id the user
     *  pasted from the start, so only the audit trail can answer it. */
    _guardReportedIn(t) {
        if (!t) return false;
        if (t.origin === 'linked') return this._sessionReported !== false;
        // A task spawned while the Guard was already in place is governed from
        // its first call. The gap before that call is not an ungoverned
        // window, so a banner telling the user to restart the harness in it
        // would be telling them to throw away a session that is already fine.
        if (t.governed_at_launch) return true;
        return Boolean(t.session_id);
    },

    async _installGuardFromBanner(executorId, paneId) {
        const els0 = this._guardEls(paneId);
        const banner = els0.banner;
        const text = els0.text;
        const install = els0.install;
        const recheck = els0.recheck;
        if (install) { install.disabled = true; install.textContent = 'Installing…'; }
        try {
            const res = await API.installGuard(executorId);
            const ex = await API.terminalsExecutors();
            this._executors = ex.items || [];
            const cur = this._executors.find(e => e.id === executorId);
            const label = cur ? cur.label : this._label(executorId);
            if (cur && cur.governed) {
                this._guardBannerPending = null;
            } else if (res.commands && res.commands.length) {
                let msg = `Finish in ${label}: run the commands below, then click Check again.`;
                if (res.next_step) msg += ` ${res.next_step}`;
                this._guardBannerPending = { executorId, text: msg, commands: res.commands };
            } else {
                this._guardBannerPending = null;
            }
            if (this._container) {
                this._renderExecutorOptions(this._container);
                this._showExecutorState(this._container);
            }
            this._forgetGuardSigs();
            this._renderGuardBanner();
            if (!cur || (!cur.governed && !(res.commands && res.commands.length))) {
                if (banner) banner.hidden = false;
                if (text) text.textContent = res.next_step || `Guard install did not finish for ${label}. Try again.`;
                if (install) { install.hidden = false; install.disabled = false; install.textContent = 'Install SecureVector Guard'; }
                if (recheck) recheck.hidden = true;
            }
        } catch (e) {
            if (banner) banner.hidden = false;
            if (text) text.textContent = e.message || 'Guard install failed.';
            if (install) { install.hidden = false; install.disabled = false; install.textContent = 'Install SecureVector Guard'; }
            if (recheck) recheck.hidden = true;
            this._forgetGuardSigs();
        }
    },

    /** Drop every banner signature so the next render rewrites them all. */
    _forgetGuardSigs() {
        this._guardBannerSig = null;
        if (this._panes) for (const rec of this._panes.values()) rec.guardSig = null;
    },

    async _recheckGuardFromBanner(paneId) {
        const recheck = this._guardEls(paneId).recheck;
        if (recheck) { recheck.disabled = true; recheck.textContent = 'Checking…'; }
        try {
            const ex = await API.terminalsExecutors();
            this._executors = ex.items || [];
            if (this._container) {
                this._renderExecutorOptions(this._container);
                this._showExecutorState(this._container);
            }
            await this._refreshTasks();
            this._forgetGuardSigs();
            this._renderGuardBanner();
            // The check is about this session, not about the install. Saying
            // what it found is the difference between a button that works and
            // a button that looks dead, because an installed Guard that this
            // session has not loaded leaves the banner exactly as it was.
            const after = this._guardEls(paneId);
            if (after.banner && !after.banner.hidden && after.text
                && after.banner.classList && after.banner.classList.contains('is-pending')) {
                after.text.textContent += ' Checked just now: no call from this session yet.';
            }
        } catch (e) {
            const text = this._guardEls(paneId).text;
            if (text) text.textContent = e.message || 'Could not check the Guard.';
        } finally {
            const btn = this._guardEls(paneId).recheck;
            if (btn && !btn.hidden) { btn.disabled = false; btn.textContent = 'Check again'; }
        }
    },

    // --- governance drawer ---------------------------------------------

    async _refreshRail() {
        const id = this._attached;
        const vEl = document.getElementById('terminals-verdicts');
        const aEl = document.getElementById('terminals-approvals');
        const tEl = document.getElementById('terminals-traces');
        const attention = document.getElementById('terminals-attention');
        const summary = document.getElementById('terminals-governance-summary');
        // Cheap and idempotent, and it costs no extra request: whatever ended
        // the last attachment (a closed pane, a task the poll dropped), the
        // dock settles back to the right state here.
        this._syncGovDock();
        if (!vEl || !aEl) return;
        // Section counts live in the summaries; the traces test stubs
        // getElementById with a fixed id map, so guard every lookup.
        const setCount = (id, n) => { const el = document.getElementById(id); if (el) el.textContent = n > 0 ? String(n) : ''; };
        if (!this._govHas) this._govHas = {};
        this._renderContextCost();
        this._renderPreflight();
        this._renderEgress();
        if (!id) {
            vEl.innerHTML = '<span class="terminals-empty">No task attached.</span>';
            aEl.innerHTML = '<span class="terminals-empty">Nothing waiting.</span>';
            if (tEl) tEl.innerHTML = '<span class="terminals-empty">No task attached.</span>';
            this._tracesCache = null;
            this._tracesPaint = null;
            this._traceRender = null;
            this._stepsOpen = null;
            this._railApprovals = [];
            this._traceOwner = null;
            setCount('terminals-verdicts-count', 0);
            setCount('terminals-traces-count', 0);
            setCount('terminals-approvals-count', 0);
            this._govCounts = { governed: 0, blocked: 0 };
            this._govHas = {};
            this._sessionReported = null;
            this._renderPaneFoot();
            this._renderGovHero();
            if (attention) attention.hidden = true;
            if (summary) summary.textContent = 'Attach a task to inspect its trace';
            return;
        }
        try {
            const v = await API.terminalsVerdicts(id);
            if (this._attached !== id) return;
            const rows = v.items || [];
            // A session start row is not a tool call, but it IS proof the
            // Guard reported in, which is what the banner and the hero need.
            this._sessionReported = rows.length > 0;
            const items = rows.filter(i => !this._isBoundaryRow(i));
            // Calls the egress check refused, read from the egress audit (never
            // copied into the tool-call audit). Listed here with the tool
            // calls, but kept out of _govCounts: the footer already adds the
            // session's egress denies from the destinations read.
            const egressRows = Array.isArray(v.egress_blocks) ? v.egress_blocks : [];
            const listed = egressRows.length
                ? items.concat(egressRows).sort((a, b) => this._epochMs(b.called_at) - this._epochMs(a.called_at))
                : items;
            vEl.innerHTML = listed.length ? listed.map(i => {
                const kind = i.action === 'block' ? 'block' : (i.risk === 'amber' ? 'amber' : 'allow');
                const dot = kind === 'block' ? 'red' : (kind === 'amber' ? 'amber' : 'green');
                return `
              <div class="terminals-verdict terminals-verdict-${kind}">
                <span class="terminals-dot sv-status-${dot}"></span>
                <span class="terminals-verdict-main">
                  <span class="terminals-verdict-top"><span class="terminals-verdict-tool" title="${this._esc(i.function_name || i.tool_id)}" aria-label="${this._esc(i.function_name || i.tool_id)}">${this._esc(i.function_name || i.tool_id)}</span><span class="terminals-verdict-action">${this._esc(i.action)}${i.source === 'egress' ? ' · egress' : ''}${this._isToolError(i) && i.action !== 'block' ? ' · tool error' : ''}</span></span>
                  ${this._verdictReason(i) ? `<span class="terminals-verdict-reason">${this._esc(this._verdictReason(i))}</span>` : ''}
                </span>
                ${this._whenHtml(i.called_at)}
              </div>`;
            }).join('') : '<span class="terminals-empty">No tool calls yet.</span>';
            setCount('terminals-verdicts-count', listed.length);
            this._govHas.verdicts = listed.length > 0;
            this._govCounts = { governed: items.length, blocked: items.filter(i => i.action === 'block').length };
            // A refused call is a security state, and the rule is that a
            // security state is never the thing hidden behind a closed drawer.
            if (this._govCounts.blocked) this._forceGovSection('terminals-gov-verdicts');
            if (egressRows.length) this._forceGovSection('terminals-gov-verdicts');
            this._renderPaneFoot();
            const sessionId = v.session_id;
            let traceRuns = [];
            let fetchFailed = false;
            // A tick that lands while another tick's fetch is in flight has
            // nothing new: it neither prunes nor repaints the list.
            let pendingHit = false;
            // A different task or session is a different list: nothing open,
            // painted or cached for the last one carries over.
            const owner = this._traceOwner;
            if (!owner || owner.taskId !== id || owner.sessionId !== sessionId) {
                this._traceOwner = { taskId: id, sessionId };
                this._traceRender = null;
                this._tracesPaint = null;
                this._stepsOpen = null;
                this._stepsCache = {};
                this._stepsDetail = {};
            }
            if (tEl) {
                if (!sessionId) {
                    tEl.innerHTML = '<span class="terminals-empty">Traces appear after the first governed call.</span>';
                    this._tracesCache = null;
                    this._tracesPaint = null;
                    this._traceRender = null;
                } else {
                    const cache = this._tracesCache;
                    if (cache && cache.taskId === id && cache.sessionId === sessionId
                        && (cache.pending ? Date.now() - cache.at < 20000 : Date.now() - cache.at < 12000)) {
                        traceRuns = cache.runs;
                        pendingHit = !!cache.pending;
                    } else {
                        // Stamp the cache before awaiting so a concurrent caller (the 4s
                        // rail timer racing the attach path) sees a pending entry instead
                        // of also missing the cache and firing a duplicate fetch.
                        // Same task and session: keep the runs already shown,
                        // so an overlapping tick paints them rather than an
                        // empty list.
                        const prevRuns = cache && cache.taskId === id && cache.sessionId === sessionId ? (cache.runs || []) : [];
                        this._tracesCache = { taskId: id, sessionId, at: Date.now(), runs: prevRuns, pending: true };
                        let tr = null;
                        let requestFailed = false;
                        try {
                            tr = await this._fetchTraceRuns({ window_days: 7, limit: 200 });
                            // Kept whole so the task cards' health badges
                            // come from this read, not a second fetch.
                            this._allRunsCache = { at: Date.now(), runs: (tr && tr.runs) || [] };
                        } catch (e) {
                            requestFailed = true;
                        }
                        if (this._attached !== id) {
                            // We're no longer attached to the task this fetch was for.
                            // Discard the pending stamp (rather than leaving it in
                            // place) so a later re-attach to this same task/session
                            // triggers a fresh fetch instead of reusing, or being
                            // stuck on, this now-irrelevant in-flight result.
                            if (this._tracesCache && this._tracesCache.pending
                                && this._tracesCache.taskId === id && this._tracesCache.sessionId === sessionId) {
                                this._tracesCache = null;
                            }
                            return;
                        }
                        if (requestFailed) {
                            // Don't cache a failed fetch as "no traces" for 12s; drop
                            // the cache so the next tick retries instead of hiding it.
                            this._tracesCache = null;
                            fetchFailed = true;
                        } else {
                            // A task re-linked after /clear keeps its earlier
                            // sessions' runs: they are still this task's.
                            const ownSids = new Set([sessionId].concat(Array.isArray(v.session_history) ? v.session_history : []));
                            traceRuns = (tr.runs || [])
                                .filter(r => ownSids.has(r.session_id))
                                .sort((a, b) => String(b.started_at || '').localeCompare(String(a.started_at || '')))
                                .slice(0, 6);
                            this._tracesCache = { taskId: id, sessionId, at: Date.now(), runs: traceRuns };
                        }
                    }
                    // The list is painted by _renderTraceList so an expanded
                    // run's steps can repaint on their own (a fetch landing, a
                    // chip clicked) without waiting for the next rail tick.
                    if (!pendingHit) {
                        this._traceRender = { taskId: id, sessionId, runs: fetchFailed ? [] : traceRuns, failed: fetchFailed };
                        if (!fetchFailed) this._pruneTraceSteps(traceRuns);
                        this._renderTraceList(tEl);
                        setCount('terminals-traces-count', fetchFailed ? 0 : traceRuns.length);
                        // A transient fetch failure is not "no traces". Flipping
                        // this to false would let the hero pop over live sections
                        // mid-poll and then vanish again on the next tick.
                        if (!fetchFailed) this._govHas.traces = traceRuns.length > 0;
                    }
                    // The newest run is the one still growing, so while it is
                    // expanded its steps refresh on the traces cadence (12s).
                    if (!fetchFailed && this._stepsOpen && traceRuns[0] && traceRuns[0].trace_id === this._stepsOpen) {
                        this._loadTraceSteps(this._stepsOpen, true);
                    }
                }
            }
            const jit = await API.getJitRequests('pending');
            if (this._attached !== id) return;
            const mineSids = new Set([sessionId].concat(Array.isArray(v.session_history) ? v.session_history : []));
            const mine = (jit.items || []).filter(r => !sessionId || mineSids.has(r.session_id));
            const attachedTask = (this._tasks || []).find(t => t.id === id);
            const otherSessions = sessionId && attachedTask
                ? this._unmatchedApprovals(jit.items || []).filter(r => r.runtime_kind === attachedTask.executor_id && !mineSids.has(r.session_id)).slice(0, 5)
                : [];
            const waiting = mine.concat(otherSessions);
            const paused = mine.filter(r => this._approvalPausesTask(attachedTask, r)).length + otherSessions.length;
            // An expanded run offers Approve only for a call that is really
            // waiting, so it repaints once the inbox is known.
            this._railApprovals = mine;
            if (this._stepsOpen && tEl) this._renderTraceList(tEl);
            // Stuck: the attached task is working but nothing has happened
            // for STUCK_SECONDS or more. Said here as well as on its card.
            const stuckMin = this._stuckMinutes((this._tasks || []).find(t => t.id === id));
            const summaryParts = [
                stuckMin != null ? `no activity for ${stuckMin} min` : null,
                `${listed.length} call${listed.length === 1 ? '' : 's'} checked`,
                fetchFailed ? null : `${traceRuns.length} trace${traceRuns.length === 1 ? '' : 's'}`,
                waiting.length ? `${waiting.length} approval waiting` : 'no approvals waiting',
            ].filter(Boolean);
            if (summary) summary.textContent = summaryParts.join(' · ');
            if (attention) {
                attention.hidden = !paused;
                // The session is paused until this is answered, so the inbox
                // opens itself rather than waiting to be found.
                if (waiting.length) this._forceGovSection('terminals-gov-approvals');
                attention.innerHTML = paused
                    ? `<span><strong>Approval needed</strong> · This task is paused until you decide.</span><button class="btn btn-sm btn-primary" id="terminals-review-approval">Review</button>`
                    : '';
                const review = attention.querySelector('#terminals-review-approval');
                if (review) review.onclick = () => {
                    this._expandGovDock();
                    const sec = aEl.closest('details');
                    if (sec) sec.open = true;
                    aEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
                };
            }
            aEl.innerHTML = waiting.length
                ? mine.map(r => this._approvalHtml(r)).join('')
                    + (otherSessions.length ? `<div class="terminals-approval-other">Other sessions</div>` + otherSessions.map(r => this._approvalHtml(r, true)).join('') : '')
                : '<span class="terminals-empty">Nothing waiting.</span>';
            setCount('terminals-approvals-count', waiting.length);
            this._govHas.approvals = waiting.length > 0;
            this._renderGovHero();
            if (window.TerminalRequest) {
                aEl.querySelectorAll('.terminals-approval[data-terminal]').forEach(card => {
                    const req = waiting.find(x => x.id === card.dataset.id);
                    if (req) card.appendChild(TerminalRequest.build(req, { items: waiting }));
                });
            }
            aEl.querySelectorAll('button[data-act]').forEach(b => {
                if (b.dataset.act === 'show-all') return;
                b.onclick = async () => {
                    const card = b.closest('.terminals-approval');
                    const reqId = card.dataset.id;
                    const act = b.dataset.act;
                    const btns = Array.from(card.querySelectorAll('button'));
                    btns.forEach(x => { x.disabled = true; });
                    try {
                        if (act === 'deny-all') {
                            const one = waiting.find(x => x.id === reqId);
                            for (const id of (one && window.TerminalRequest ? TerminalRequest.sessionPendingIds(one, waiting) : [reqId])) {
                                await API.denyJitRequest(id, 'Denied from Terminals');
                            }
                        } else if (act === 'approve') await API.approveJitRequest(reqId, b.dataset.dur || '15m');
                        else await API.denyJitRequest(reqId, 'Denied from Terminals');
                    } catch (e) {
                        btns.forEach(x => { x.disabled = false; });
                        this._banner(e.message);
                    }
                    this._refreshRail();
                };
            });
        } catch (e) {
            if (this._attached !== id) return;
            aEl.innerHTML = `<div class="terminals-error">${this._esc(e.message)}</div>`;
            setCount('terminals-verdicts-count', 0);
            setCount('terminals-traces-count', 0);
            setCount('terminals-approvals-count', 0);
            this._govCounts = { governed: 0, blocked: 0 };
            this._renderPaneFoot();
            this._renderGovHero();
        }
    },

    /** One empty state instead of five.
     *  A fresh session has nothing in any governance section, and five rows
     *  of "No X yet" reads as a broken panel rather than a waiting one. The
     *  hero says what will land where, and the sections come back the moment
     *  anything actually arrives.
     */
    /** One line at the top of the governance column: what the attached session
     *  is doing right now.
     *
     *  The board card already carries this line and people read it there, but
     *  the governance column is where a live session is actually watched, and
     *  it was the one surface that never said what the current call was. It
     *  renders hidden whenever there is nothing live to report, so a quiet
     *  column costs no height at all.
     */
    /** Open a task from outside the page: the rail's agent rows.
     *
     *  Navigating would reload the page, which tears down every pane and its
     *  socket only to restore them a moment later, and the restore then
     *  answers the rail's request with whichever pane it focused. Attaching
     *  here instead keeps the panes that are already open and puts the asked
     *  for task in front, which is what the click meant.
     */
    async openTask(taskId) {
        if (!taskId) return;
        try { sessionStorage.setItem('sv-agent-task-id', taskId); } catch (e) { /* storage unavailable */ }
        // A task the board has not caught up with yet is left to the poll
        // tick, which attaches whatever the stored id names once it arrives.
        if (!this._tasks.some(t => t.id === taskId)) return;
        await this._attach(taskId);
    },

    _renderGovDoing() {
        const el = document.getElementById('terminals-gov-doing');
        if (!el) return;
        const t = this._tasks.find(x => x.id === this._attached);
        // `activity` only, never the status word: "working" is not a command,
        // and a session with no reported call has nothing to show. An ended
        // session is excluded too, or its last call would sit pinned at the
        // top of the column reading as though it were still running.
        const line = t && !this._isEnded(t) ? (t.activity || '') : '';
        el.hidden = !line;
        if (!line) { el.textContent = ''; return; }
        el.innerHTML = '<span class="terminals-pane-live" aria-hidden="true"></span>'
            + `<span class="terminals-gov-doing-text">${this._esc(line)}</span>`;
        el.title = line;
    },

    _renderGovHero() {
        this._renderGovDoing();
        const hero = document.getElementById('terminals-gov-hero');
        const body = document.getElementById('terminals-governance-body');
        const bot = document.getElementById('terminals-gov-hero-bot');
        const title = document.getElementById('terminals-gov-hero-title');
        const text = document.getElementById('terminals-gov-hero-text');
        const summary = document.getElementById('terminals-governance-summary');
        if (!hero) return;
        const has = this._govHas || {};
        const t = this._tasks.find(x => x.id === this._attached);
        const empty = !(has.verdicts || has.traces || has.egress || has.context || has.approvals);
        const show = (on) => {
            hero.hidden = !on;
            if (body) body.classList[on ? 'add' : 'remove']('is-empty');
        };
        if (!t) {
            show(true);
            if (bot) bot.innerHTML = '';
            if (title) title.textContent = 'Pick a task';
            if (text) text.textContent = 'Its verdicts, traces, egress, and context show here.';
            return;
        }
        if (!empty) { show(false); return; }
        show(true);
        if (bot) bot.innerHTML = window.TaskAvatar
            ? TaskAvatar.html(this._avatarOpts(t, { id: t.id, harness: t.executor_id, state: 'active', size: 56 }))
            : '';
        const ex = this._executors.find(e => e.id === t.executor_id);
        // Ungoverned is a different empty: nothing is coming until the Guard
        // is in place, so saying "listening" there would be a lie.
        const ungoverned = !!(ex && !ex.governed) && !this._guardReportedIn(t);
        // So is a task that has already ended: nothing more is coming at all,
        // and a listening ring over a finished session is a false promise.
        const ended = this._isEnded(t);
        if (bot && bot.classList) bot.classList[ended && !ungoverned ? 'add' : 'remove']('is-quiet');
        if (ended && !ungoverned) {
            if (title) title.textContent = 'No governed activity recorded';
            if (text) text.textContent = 'This task ended without a governed call.';
            if (summary) summary.textContent = 'nothing recorded';
            return;
        }
        if (title) title.textContent = ungoverned
            ? 'Running without SecureVector Guard'
            : 'Governed session, listening';
        if (text) text.textContent = ungoverned
            ? 'Install it from the banner above; governance starts the moment the Guard reports in.'
            : 'The first tool call lands here with its verdict. Traces, egress, and context follow.';
        if (summary) summary.textContent = 'listening';
    },

    // --- context & cost -------------------------------------------------

    // Harnesses that take /compact as a slash command. Copilot CLI has no
    // equivalent the app can type, so it gets a note instead of a button that
    // would send a line the harness treats as a prompt.
    _COMPACT_HARNESSES: ['claude-code', 'codex', 'opencode'],

    _fmtTok(n) {
        if (n == null) return '?';
        if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
        if (n >= 1e3) return Math.round(n / 1e3) + 'K';
        return String(Math.round(n));
    },

    // The Cost & Tokens page owns this wording. Borrow it when that page is
    // loaded so the two surfaces never describe the same waste differently,
    // and keep a short equivalent for when it is not.
    _advText(a) {
        const shared = window.CostsPage && window.CostsPage._optLiveAdvText;
        if (shared) { try { return shared.call(window.CostsPage, a); } catch (e) { /* fall through */ } }
        const tok = (n) => this._fmtTok(n || 0);
        if (a.type === 'tool_result_carry') return `A ${tok(a.tokens)} token result from ${a.tool || 'a tool'} is in this context. Every later turn re-bills it.`;
        if (a.type === 'resend_growth') return `Context re-sent per turn grew from ${tok(a.from_tokens)} to ${tok(a.to_tokens)} tokens.`;
        if (a.type === 'duplicate_calls') return `The same ${a.tool || 'tool'} call ran ${a.count} times in a row.`;
        if (a.type === 'failure_loop') return `${a.streak} tool calls failed back to back: this session is paying to fail repeatedly.`;
        if (a.type === 'long_session') return 'Long session: its whole history is re-billed on every turn.';
        return '';
    },

    _stageBadge(stage) {
        if (stage === 'heads_up') return { text: 'heads up', cls: 'is-amber' };
        if (stage === 'act_now') return { text: 'compact soon', cls: 'is-amber' };
        if (stage === 'last_call') return { text: 'compact now', cls: 'is-red' };
        return { text: '', cls: '' };
    },

    /** Read-only context gauge for the attached task, plus the one action
     *  worth having here. Everything it shows comes from the Cost Optimizer's
     *  live advisor, so the terminal and the Cost & Tokens page agree.
     */
    /** Pre-flight checks under Context & cost: what the agent asked
     *  check_policy before acting. Counts, match rate and the last ten checks
     *  (kind, decision, age). Colour only on deny and attempted after deny. */
    async _renderPreflight() {
        const el = document.getElementById('terminals-preflight');
        if (!el || !API.terminalsPreflight) return;
        const t = (this._tasks || []).find(x => x.id === this._attached);
        if (!t) { el.hidden = true; el.innerHTML = ''; return; }
        const now = Date.now();
        if (this._preflightTask === t.id && now - (this._preflightAt || 0) < 10000) return;
        this._preflightTask = t.id;
        this._preflightAt = now;
        let d = null;
        try { d = await API.terminalsPreflight(t.id); } catch (e) { d = null; }
        if (this._attached !== t.id) return;
        if (!d || !d.checked) { el.hidden = true; el.innerHTML = ''; return; }
        const n = (v) => this._esc(String(Number(v) || 0));
        const age = (s) => {
            const v = Number(s) || 0;
            if (v < 60) return `${v}s`;
            if (v < 3600) return `${Math.floor(v / 60)}m`;
            return `${Math.floor(v / 3600)}h`;
        };
        const kinds = { shell: 'Shell', file_read: 'File read', file_write: 'File write', network: 'Network', mcp: 'MCP', other: 'Other' };
        const words = { allow: 'allow', deny: 'deny', needs_approval: 'needs approval', indeterminate: 'indeterminate' };
        const rate = typeof d.match_rate === 'number' ? `${Math.round(d.match_rate * 100)}%` : 'n/a';
        const attempted = Number(d.attempted_after_deny) || 0;
        const rows = (d.recent || []).map(r => {
            const cls = r.decision === 'deny' ? ' is-deny' : '';
            return `<li><span>${this._esc(kinds[r.kind] || 'Other')}</span><span class="terminals-preflight-decision${cls}">${this._esc(words[r.decision] || 'indeterminate')}</span><span class="terminals-preflight-age">${this._esc(age(r.age_s))}</span></li>`;
        }).join('');
        el.innerHTML = `<h4 class="terminals-preflight-title">Pre-flight checks</h4>
            <dl class="terminals-preflight-stats">
              <div><dt>Checked</dt><dd>${n(d.checked)}</dd></div>
              <div><dt>Avoided denials</dt><dd>${n(d.avoided_denials)}</dd></div>
              <div><dt>Attempted after deny</dt><dd class="${attempted > 0 ? 'is-deny' : ''}">${n(attempted)}</dd></div>
              <div><dt>Match rate</dt><dd>${this._esc(rate)}</dd></div>
              <div><dt>Stale</dt><dd>${n(d.stale)}</dd></div>
            </dl>
            <ul class="terminals-preflight-recent" aria-label="Last ten pre-flight checks">${rows}</ul>`;
        el.hidden = false;
    },

    async _renderContextCost() {
        const el = document.getElementById('terminals-context');
        const badge = document.getElementById('terminals-context-stage');
        const setBadge = (b) => {
            if (!badge) return;
            badge.textContent = b.text;
            badge.className = 'terminals-gov-stage' + (b.cls ? ' ' + b.cls : '');
        };
        if (!el) return;
        if (!this._govHas) this._govHas = {};
        const t = this._tasks.find(x => x.id === this._attached);
        if (!t) {
            el.innerHTML = '<span class="terminals-empty">No task attached.</span>';
            this._contextSig = null;
            this._govHas.context = false;
            setBadge({ text: '', cls: '' });
            this._renderGovHero();
            return;
        }
        // The advisor tails transcripts on disk; polling it faster than this
        // would read the same file over and over for the same answer.
        const now = Date.now();
        if (!this._optLive || now - (this._optLiveAt || 0) > 10000) {
            this._optLiveAt = now;
            try { this._optLive = await API.getOptimizerLive(); } catch (e) { this._optLive = this._optLive || null; }
        }
        if (this._attached !== t.id) return;
        const s = t.session_id
            ? ((this._optLive && this._optLive.sessions) || []).find(x => x.session_id === t.session_id)
            : null;
        if (!s) {
            el.innerHTML = '<span class="terminals-empty">No context data yet. The Guard reports context use once the harness starts working.</span>';
            this._contextSig = null;
            this._govHas.context = false;
            setBadge({ text: '', cls: '' });
            this._renderGovHero();
            return;
        }
        this._govHas.context = true;
        this._renderGovHero();
        const stage = s.compact_stage || 'quiet';
        const badgeSpec = this._stageBadge(stage);
        setBadge(badgeSpec);
        const pct = Math.max(0, Math.min(100, Math.round(s.fill_pct || 0)));
        const advisories = (s.advisories || []).slice(0, 4)
            .map(a => this._advText(a)).filter(Boolean);
        const canCompact = this._COMPACT_HARNESSES.includes(t.executor_id);
        // The cooldown is a deadline on the page, not a flag on a DOM node the
        // next poll throws away; it goes into the signature so a re-render
        // inside the window repaints a button that is still disabled.
        const cooling = Date.now() < (this._compactUntil || 0);
        // Cost so far belongs beside the context meter, not in its own box:
        // both answer "how expensive has this session got", and the release plan asks for
        // it here as well as on the card. Read off the task row the board
        // already decorated, so the rail and the card cannot disagree.
        const spend = typeof t.spend_usd === 'number' ? this._fmtSpend(t.spend_usd) : '';
        const sig = [t.id, pct, stage, s.model || '', advisories.join('|'), canCompact, cooling, spend].join('~');
        if (sig === this._contextSig) return;
        this._contextSig = sig;
        const meta = `${pct}% of ${this._fmtTok(s.context_window || 200000)} context · ${this._fmtTok(s.context_tokens_now || 0)} tokens`
            + (s.model ? ' · ' + s.model : '')
            + (spend ? ' · ' + spend : '');
        const list = advisories.length
            ? `<ul class="terminals-context-advice">${advisories.map(x => `<li>${this._esc(x)}</li>`).join('')}</ul>`
            : '';
        el.innerHTML = `
          <div class="terminals-context-fill"><div class="terminals-context-bar"><i class="${badgeSpec.cls}" style="width:${pct}%"></i></div><span>${this._esc(meta)}</span></div>
          ${list}
          <div class="terminals-context-actions">
            ${canCompact ? `<button type="button" class="btn btn-sm btn-primary" id="terminals-compact-btn"${cooling ? ' disabled' : ''}>Compact now</button>` : ''}
            <button type="button" class="btn btn-sm" id="terminals-optimizer-btn">Open Cost Optimizer</button>
          </div>
          <p class="terminals-context-note" id="terminals-context-note">${canCompact ? '' : 'Compact from inside the Copilot CLI session; SecureVector cannot send it for this harness.'}</p>`;
        const optBtn = document.getElementById('terminals-optimizer-btn');
        if (optBtn) optBtn.onclick = () => { if (window.Sidebar?.navigate) Sidebar.navigate('costs'); };
        const btn = document.getElementById('terminals-compact-btn');
        if (btn) btn.onclick = () => this._sendCompact();
    },

    /** Type /compact into the attached terminal.
     *  Deliberately a keystroke: it travels the same audited input path the
     *  keyboard uses, so it is recorded like any typed line and cannot slip
     *  past a Guard decision. There is no second way to write to the PTY.
     */
    COMPACT_COOLDOWN_MS: 15000,

    /** The live socket for the task the governance column is describing.
     *
     *  `this._ws` was the page's single terminal before panes existed. It is
     *  no longer assigned anywhere, so reading it meant the compact button
     *  could only ever report that nothing was attached, whatever was on
     *  screen. Each pane owns its socket now, so ask the pane holding the
     *  attached task.
     */
    _attachedSocket() {
        if (!this._panes || !this._attached) return null;
        const holder = this._paneForTask(this._attached);
        const rec = holder ? this._panes.get(holder) : null;
        const ws = rec && rec.ws;
        return ws && ws.readyState === WebSocket.OPEN ? ws : null;
    },

    _sendCompact() {
        const note = document.getElementById('terminals-context-note');
        const btn = document.getElementById('terminals-compact-btn');
        const ws = this._attachedSocket();
        if (!ws) {
            // A linked session has no terminal here at all, which is a
            // different thing from not having attached one yet.
            const task = this._tasks.find(t => t.id === this._attached);
            if (note) {
                note.textContent = task && task.origin === 'linked'
                    ? 'This session runs in your own terminal, so compact has to be typed there.'
                    : 'Attach the task first.';
            }
            return;
        }
        if (Date.now() < (this._compactUntil || 0)) return;
        ws.send(JSON.stringify({ t: 'input', data: btoa('/compact\r') }));
        this._compactUntil = Date.now() + this.COMPACT_COOLDOWN_MS;
        if (note) note.textContent = 'Sent /compact to the terminal. The audit trail records it as a typed line.';
        if (btn) btn.disabled = true;
        // Force the next render past the signature check so the button comes
        // back on its own rather than waiting for the gauge to move.
        setTimeout(() => {
            this._contextSig = null;
            this._renderContextCost();
        }, this.COMPACT_COOLDOWN_MS);
    },

    // --- egress ---------------------------------------------------------

    /** Where the attached task reached, blocked hosts first. The count badge
     *  is the distinct-host number, which stays meaningful when the policy is
     *  working and nothing is being blocked.
     */
    async _renderEgress() {
        const el = document.getElementById('terminals-egress');
        const badge = document.getElementById('terminals-egress-count');
        const setBadge = (n, warn) => {
            if (!badge) return;
            badge.textContent = n > 0 ? String(n) : '';
            badge.className = 'terminals-gov-count' + (warn ? ' is-warn' : '');
        };
        if (!el) return;
        if (!this._govHas) this._govHas = {};
        const t = this._tasks.find(x => x.id === this._attached);
        if (!t) {
            el.innerHTML = '<span class="terminals-empty">No task attached.</span>';
            this._egressSig = null;
            this._govHas.egress = false;
            setBadge(0, false);
            this._renderGovHero();
            return;
        }
        if (!t.session_id) {
            el.innerHTML = '<span class="terminals-empty">No egress recorded yet.</span>';
            this._egressSig = null;
            this._govHas.egress = false;
            setBadge(0, false);
            this._renderGovHero();
            return;
        }
        const now = Date.now();
        // A failed fetch is not "this task reached nothing". Caching the
        // failure as an empty result would state, for the next ten seconds and
        // in the same words, something the app does not know. The last good
        // rows stay on screen and the line below says the reading is stale;
        // the timestamp is deliberately left alone so the next poll retries.
        let failed = false;
        if (this._egressSid !== t.session_id || now - (this._egressAt || 0) > 10000) {
            if (this._egressSid !== t.session_id) { this._egress = null; this._egressSig = null; }
            this._egressSid = t.session_id;
            try {
                this._egress = await API.getEgressSessionDestinations(t.session_id);
                this._egressAt = now;
            } catch (e) {
                failed = true;
            }
        }
        if (this._attached !== t.id) return;
        const rows = (this._egress && this._egress.destinations) || [];
        const blocked = rows.filter(r => (r.blocked || 0) > 0).length;
        setBadge(rows.length, blocked > 0);
        this._govHas.egress = rows.length > 0;
        this._renderGovHero();
        this._renderPaneFoot(); // the footer's blocked count includes egress denies
        // Codex's own web tool never reaches a hook, so its destinations are
        // read back from the local transcript afterwards. That reading is the
        // same consent the Cost Optimizer asks for once; without it the list
        // is not "nothing happened", so the note says which of the two it is.
        const isCodex = (t.executor_id || '') === 'codex';
        const consent = !this._egress || this._egress.transcript_consent !== false;
        const note = !isCodex ? '' : (consent
            ? '<div class="terminals-egress-note">Codex\'s built-in web search is not hookable; its activity is listed here after the fact from the local transcript.</div>'
            : '<div class="terminals-egress-note">Turn on transcript reading in Cost &amp; Tokens to list Codex web activity.</div>');
        const sig = [t.session_id, rows.length, blocked, failed, isCodex, consent,
            rows.slice(0, 12).map(r => `${r.host}:${r.calls}:${r.blocked}:${r.writes}:${r.observed}:${r.rule_id || ''}:${r.grant ? r.grant.id : ''}`).join('|')].join('~');
        if (sig === this._egressSig) return;
        this._egressSig = sig;
        const stale = failed
            ? '<span class="terminals-empty">Egress unavailable right now.</span>' : '';
        if (!rows.length) {
            el.innerHTML = (failed
                ? stale : '<span class="terminals-empty">No egress recorded yet.</span>') + note;
            return;
        }
        const shown = rows.slice(0, 12);
        const more = rows.length - shown.length;
        el.innerHTML = shown.map(r => {
            const isBlocked = (r.blocked || 0) > 0;
            const observed = r.observed || 0;
            // Observed only: nothing here was evaluated, so the row carries no
            // status colour at all. A green dot would read as "allowed", which
            // is a verdict no policy gave.
            const isObserved = observed > 0 && observed >= (r.calls || 0);
            const host = r.host === 'web-search' ? 'Codex web search' : r.host;
            const meta = `${r.calls} call${r.calls === 1 ? '' : 's'}`
                + (r.writes ? ` · ${r.writes} write${r.writes === 1 ? '' : 's'}` : '')
                + (isBlocked ? ` · ${r.blocked} blocked` : '')
                + (isObserved ? ' · observed, not monitored' : '');
            const cls = isBlocked ? 'blocked' : (isObserved ? 'observed' : 'allowed');
            const dot = isObserved ? '' : ` sv-status-${isBlocked ? 'red' : 'green'}`;
            const grant = r.grant;
            const grantLine = grant
                ? (grant.duration === 'session'
                    ? 'Approved for the rest of this session'
                    : `Approved for this session until ${this._esc(this._grantUntil(grant.expires_at))}`)
                : '';
            // The rule that fired, named on the row; its id, the reason and the
            // approval scopes sit behind Details (progressive disclosure).
            const details = !isBlocked || !r.rule_id ? '' : `
                <details class="terminals-egress-details">
                  <summary>Details</summary>
                  <div class="terminals-egress-detail-line">Rule <code>${this._esc(r.rule_id)}</code></div>
                  ${r.reason ? `<div class="terminals-egress-detail-line">${this._esc(r.reason)}</div>` : ''}
                  ${grant ? `<div class="terminals-egress-detail-line">${grantLine}. Other sessions stay blocked.</div>`
                    : (t.origin === 'linked'
                        ? '<div class="terminals-egress-detail-line">A linked session cannot be approved from here. Allow the host on the Agent Egress page if it is right for every session.</div>'
                    : (r.promotable
                        ? `<div class="terminals-egress-detail-line">Approve for this session only; other sessions stay blocked.</div>
                  <div class="terminals-approval-actions" data-egress-host="${this._esc(r.host)}">
                    <button type="button" class="btn btn-sm" data-egress-dur="15m">15 min</button>
                    <button type="button" class="btn btn-sm" data-egress-dur="1h">1 hour</button>
                    <button type="button" class="btn btn-sm" data-egress-dur="session">Rest of session</button>
                  </div>`
                        : '<div class="terminals-egress-detail-line">This rule cannot be approved from a session; it needs a policy edit.</div>'))}
                </details>`;
            return `
              <div class="terminals-egress-row terminals-egress-${cls}" data-egress-row="${this._esc(r.host)}">
                <span class="terminals-dot${dot}"></span>
                <button type="button" class="terminals-egress-host terminals-egress-open" data-egress-open="${this._esc(r.host)}" title="${this._esc(r.host)}: open in Agent Egress" aria-label="Open ${this._esc(host)} in Agent Egress">${this._esc(host)}</button>
                <span class="terminals-egress-meta">${this._esc(meta)}</span>
                ${this._whenHtml(r.last_seen)}
                ${isBlocked && (r.rule_title || r.rule_id) ? `<span class="terminals-egress-rule">${this._esc(r.rule_title || r.rule_id)}${grant ? ` · ${this._esc(grantLine.toLowerCase())}` : ''}</span>` : ''}
                ${details}
              </div>`;
        }).join('') + stale + note + (more > 0
            ? `<button type="button" class="terminals-egress-more" id="terminals-egress-more">+${more} more</button>`
            : '');
        if (el.querySelectorAll) {
            const open = (hostName) => this._openEgress(t.session_id, hostName);
            el.querySelectorAll('[data-egress-open]').forEach(b => {
                b.onclick = (ev) => { if (ev && ev.stopPropagation) ev.stopPropagation(); open(b.getAttribute('data-egress-open')); };
            });
            el.querySelectorAll('[data-egress-row]').forEach(row => {
                row.onclick = (ev) => {
                    // Only a click on the row itself; the Details drawer and its buttons keep their own.
                    const tag = ev && ev.target && ev.target.closest ? ev.target.closest('details, button, a') : null;
                    if (!tag) open(row.getAttribute('data-egress-row'));
                };
            });
        }
        const moreBtn = document.getElementById('terminals-egress-more');
        if (moreBtn) moreBtn.onclick = () => { if (window.Sidebar?.navigate) Sidebar.navigate('egress'); };
        if (el.querySelectorAll) el.querySelectorAll('[data-egress-dur]').forEach(b => {
            b.onclick = async () => {
                const box = b.closest('[data-egress-host]');
                const hostName = box ? box.dataset.egressHost : '';
                const sid = t.session_id;
                const btns = box ? Array.from(box.querySelectorAll('button')) : [b];
                btns.forEach(x => { x.disabled = true; });
                try {
                    await API.grantEgressHost(hostName, sid, b.dataset.egressDur);
                } catch (e) {
                    btns.forEach(x => { x.disabled = false; });
                    this._banner(e.message);
                    return;
                }
                // Read the session again so the row shows the grant now.
                this._egressAt = 0;
                this._egressSig = null;
                this._renderEgress();
                this._refreshRail();
            };
        });
    },

    /** Open Agent Egress filtered to this session and host. The page reads the
     *  hand-off from storage, or from ?session=&host= on a reload. */
    _openEgress(sessionId, host) {
        try { sessionStorage.setItem('sv-egress-focus', JSON.stringify({ session: sessionId || '', host: host || '' })); } catch (e) { /* storage unavailable */ }
        if (window.Sidebar && window.Sidebar.navigate) window.Sidebar.navigate('egress');
    },

    /** A timestamp as epoch ms: ISO with a zone, or SQLite's bare UTC
     *  'YYYY-MM-DD HH:MM:SS'. Unparseable sorts last (0). */
    _epochMs(v) {
        const s = String(v || '');
        if (!s) return 0;
        const iso = /(Z|[+-]\d\d:?\d\d)$/.test(s) ? s : s.replace(' ', 'T') + 'Z';
        const t = Date.parse(iso);
        return Number.isFinite(t) ? t : 0;
    },

    /** The one relative-time formatter for the governance column: now,
     *  N min ago, N h ago, N days ago. `now` is injectable for tests. */
    _relTime(iso, now) {
        const ms = this._epochMs(iso);
        if (!ms) return '';
        const s = Math.floor(((now == null ? Date.now() : now) - ms) / 1000);
        if (s < 60) return 'now';
        const m = Math.floor(s / 60);
        if (m < 60) return `${m} min ago`;
        const h = Math.floor(m / 60);
        if (h < 24) return `${h} h ago`;
        const d = Math.floor(h / 24);
        return `${d} ${d === 1 ? 'day' : 'days'} ago`;
    },
    /** Local clock time for a hover title, e.g. "13:41:07, Fri 9 Oct". */
    _absTime(iso) {
        const ms = this._epochMs(iso);
        if (!ms) return '';
        const d = new Date(ms);
        const p = (n) => String(n).padStart(2, '0');
        const day = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][d.getDay()];
        const mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()];
        return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}, ${day} ${d.getDate()} ${mon}`;
    },
    /** A small muted time cell for the right edge of a row. */
    _whenHtml(iso) {
        const rel = this._relTime(iso);
        if (!rel) return '';
        return `<time class="terminals-when" data-ts="${this._esc(iso)}" title="${this._esc(this._absTime(iso))}">${this._esc(rel)}</time>`;
    },
    /** Rewrite every time cell in place on the existing rail tick. */
    _tickTimes() {
        if (typeof document === 'undefined' || !document.querySelectorAll) return;
        document.querySelectorAll('time.terminals-when[data-ts]').forEach(el => {
            const rel = this._relTime(el.getAttribute('data-ts'));
            if (rel && el.textContent !== rel) el.textContent = rel;
        });
    },

    /** Scroll the strip (never the page) so the attached task's tab shows. */
    _revealActiveTab(head) {
        const strip = head && head.querySelector ? head.querySelector('.terminals-pane-tabs') : null;
        const tab = strip && strip.querySelector ? strip.querySelector('.terminals-pane-tab.is-active') : null;
        if (!tab || !strip.getBoundingClientRect || !tab.getBoundingClientRect) return;
        const s = strip.getBoundingClientRect();
        const r = tab.getBoundingClientRect();
        if (r.left < s.left) strip.scrollLeft -= (s.left - r.left);
        else if (r.right > s.right) strip.scrollLeft += (r.right - s.right);
    },

    /** A grant's expiry (bare UTC from SQLite) as a local clock time. */
    _grantUntil(iso) {
        const v = String(iso || '');
        const d = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(v) ? v : v.replace(' ', 'T') + 'Z');
        return isNaN(d.getTime()) ? 'it expires' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    },

    // --- helpers --------------------------------------------------------

    // API.getTraces() swallows its own errors and returns { runs: [] } on
    // failure, which is indistinguishable from "no traces". Call the same
    // endpoint directly so a real failure rejects and the rail can tell the
    // two apart instead of caching an error as "No traces yet." for 12s.
    async _fetchTraceRuns(params = {}) {
        const q = new URLSearchParams();
        if (params.window_days) q.set('window_days', params.window_days);
        if (params.limit) q.set('limit', params.limit);
        const qs = q.toString();
        return API.request(`/api/traces${qs ? '?' + qs : ''}`);
    },

    // --- Traces: the run list and a run's steps ---------------------------
    //
    // A run in the Traces section expands in place into its steps: one row
    // per model turn, a two part time bar (model time, then the tool time
    // that followed it), and the tool calls that turn made. The pure parts
    // (_buildTraceSteps, _stepBarWidths, _fmtStepDur, _stepChipState,
    // _traceStepsHtml) take plain data so the tests can drive them directly.
    STEPS_MAX: 6,             // rows shown before "+ N more steps"
    STEPS_CHIPS_MAX: 8,       // chips per step before "+N more"
    _stepsOpen: null,         // trace id of the one expanded run
    _stepsCache: null,        // trace id -> { data, at } | { error } | { pending }
    _stepsDetail: null,       // trace id -> open chip key ('' when shut by hand)
    _railApprovals: [],       // the rail's last pending approvals, this session
    _healthOpen: null,        // trace id whose findings strip is expanded
    _stepsFocus: null,        // { traceId, step } a "Jump to step N" asked for
    _healthBySession: {},     // session id -> newest run's health counts, for the task cards
    _healthAt: 0,             // when the cards' health was last read
    _allRunsCache: null,      // { at, runs } the last whole runs list, shared by the rail and the cards
    HEALTH_POLL_MS: 12000,    // the traces cadence
    STUCK_SECONDS: 120,       // working with no activity this long reads as stuck
    _traceRender: null,       // { sessionId, runs, failed } last painted
    _tracesPaint: null,       // { el, html } so an unchanged list keeps focus

    // The step maths and markup live in js/components/trace-steps.js
    // (window.TraceSteps), shared with the Traces page and its exports.
    // These thin wrappers keep the names this page and its tests use.
    _traceSteps() { return window.TraceSteps; },
    _buildTraceSteps(spans) { return this._traceSteps().build(spans); },
    _stepBarWidths(step, maxTotal) { return this._traceSteps().barWidths(step, maxTotal); },
    _stepsMaxTotal(steps) { return this._traceSteps().maxTotal(steps); },
    _fmtStepDur(ms) { return this._traceSteps().fmtDur(ms); },
    _stepDurText(step) { return this._traceSteps().durText(step); },
    _stepChipState(span) { return this._traceSteps().chipState(span); },
    _stepApprovalFor(span, approvals, traceId) { return this._traceSteps().approvalFor(span, approvals, traceId); },
    _stepChipKeys(steps) { return this._traceSteps().chipKeys(steps); },

    /** The expanded run's body. `opts.detailKey`: the open chip ('step:call'),
     *  '' for none, undefined for the default (first blocked call shown). */
    _traceStepsHtml(traceId, detail, opts = {}) {
        const rt = detail && detail.runtime_kind;
        return this._traceSteps().html(traceId, detail, Object.assign({
            prefix: 'terminals-steps', stepsMax: this.STEPS_MAX, chipsMax: this.STEPS_CHIPS_MAX,
            // Same wording as the Traces page: only Claude Code's model is Claude.
            modelLabel: rt && rt !== 'claude-code' ? 'Model thinking' : 'Claude thinking',
        }, opts));
    },

    /** Loading / error / steps for the expanded run. */
    _stepsPanelHtml(traceId) {
        const e = (this._stepsCache || {})[traceId];
        if (e && e.data) {
            return this._traceStepsHtml(traceId, e.data, {
                detailKey: (this._stepsDetail || {})[traceId],
                approvals: this._railApprovals,
                health: e.health || null,
                findingsOpen: this._healthOpen === traceId,
                focusStep: this._stepsFocus && this._stepsFocus.traceId === traceId ? this._stepsFocus.step : undefined,
            });
        }
        if (e && e.error) return '<span class="terminals-error">Steps unavailable.</span>';
        return '<span class="terminals-empty">Loading steps…</span>';
    },

    /** Fetch a run's spans once and reuse them; `refresh` refetches only when
     *  the copy is older than the traces cadence. Errors are not cached, and
     *  a fetch still pending after 20s is given up so opening again retries. */
    _loadTraceSteps(traceId, refresh = false) {
        const cache = this._stepsCache || (this._stepsCache = {});
        const e = cache[traceId];
        if (e && e.pending && Date.now() - e.pendingAt < 20000) return;
        if (e && e.data && !e.pending && (!refresh || Date.now() - e.at < 12000)) return;
        // Whose run this is: a late answer for a task or session the rail
        // has since left must not repaint the new one.
        const st = this._traceRender || {};
        const owner = { taskId: st.taskId, sessionId: st.sessionId };
        const token = {};
        const had = e && e.data ? { data: e.data, health: e.health || null, at: e.at } : null;
        cache[traceId] = Object.assign({}, had || {}, { pending: true, pendingAt: Date.now(), token });
        const current = () => cache[traceId] && cache[traceId].token === token;
        // Run health rides the same fetch and the same 12 s cadence. A failed
        // health read keeps the copy already had and never hides the steps.
        const hadHealth = e && e.health ? e.health : null;
        Promise.resolve()
            .then(() => Promise.all([
                API.request(`/api/traces/${encodeURIComponent(traceId)}`),
                Promise.resolve().then(() => API.request(`/api/traces/${encodeURIComponent(traceId)}/health`)).catch(() => hadHealth),
            ]))
            .then(([data, health]) => { if (current()) cache[traceId] = { data: data || {}, health: health || null, at: Date.now() }; })
            .catch(() => {
                // Keep a copy we already had; with none, say so until the
                // run is closed and opened again, which retries.
                if (current()) cache[traceId] = had || { error: true };
            })
            .then(() => {
                const now = this._traceRender || {};
                if (this._stepsOpen !== traceId || now.taskId !== owner.taskId || now.sessionId !== owner.sessionId) return;
                this._renderTraceList();
            });
    },

    /** Drop cached steps for runs that left the list. */
    _pruneTraceSteps(runs) {
        const keep = new Set((runs || []).map(r => r.trace_id));
        for (const k of Object.keys(this._stepsCache || {})) if (!keep.has(k)) delete this._stepsCache[k];
        for (const k of Object.keys(this._stepsDetail || {})) if (!keep.has(k)) delete this._stepsDetail[k];
        if (this._stepsOpen && !keep.has(this._stepsOpen)) this._stepsOpen = null;
    },

    /** Paint the Traces list from _traceRender. An unchanged list is left
     *  alone so the 4s rail tick does not steal focus from a chip. */
    _renderTraceList(tEl) {
        tEl = tEl || document.getElementById('terminals-traces');
        const st = this._traceRender;
        if (!tEl || !st) return;
        const { sessionId } = st;
        const traceRuns = st.runs || [];
        const html = st.failed
            ? '<span class="terminals-error">Traces unavailable.</span>'
            : (traceRuns.length ? `<div class="terminals-trace-session">
                          <div class="terminals-trace-session-head"><span>Session</span><code>${this._esc(String(sessionId).slice(0, 12))}</code><span class="terminals-trace-session-path">› traces › spans</span></div>${traceRuns.map((r) => {
                        const risk = (r.blocked > 0 || r.risk === 'red') ? 'red' : (r.risk === 'amber' ? 'amber' : 'green');
                        const riskLabel = risk === 'red' ? 'blocked' : (risk === 'amber' ? 'flagged' : 'clean');
                        const shortId = String(r.trace_id || '').slice(0, 12);
                        const spans = Number(r.spans) || 0;
                        const blocked = Number(r.blocked) || 0;
                        const detections = Number(r.detections) || 0;
                        const state = blocked > 0 ? `${blocked} blocked`
                            : (detections > 0 ? `${detections} flagged` : (risk === 'amber' ? '1 flagged' : 'clean'));
                        const metaParts = [
                            state,
                            `${spans} span${spans === 1 ? '' : 's'}`,
                        ].filter(Boolean);
                        const open = this._stepsOpen === r.trace_id;
                        return `
                      <div class="terminals-trace" data-trace-id="${this._esc(r.trace_id)}">
                        <span class="terminals-dot sv-status-${risk}" role="img" aria-label="${this._esc(riskLabel)}"></span>
                        <span class="terminals-trace-main">
                          <span class="terminals-trace-top"><button type="button" class="terminals-trace-id" data-trace-id="${this._esc(r.trace_id)}" title="Open trace and nested spans">Run ${this._esc(shortId)}</button><span class="terminals-trace-risk terminals-trace-risk-${risk}">${this._esc(riskLabel)}</span>${this._whenHtml(r.started_at)}</span>
                          <span class="terminals-trace-foot">
                            <span class="terminals-trace-meta">${this._esc(metaParts.join(' · '))}</span>
                            <button type="button" class="terminals-trace-open terminals-steps-toggle" data-trace-id="${this._esc(r.trace_id)}" data-fk="t:${this._esc(r.trace_id)}" aria-expanded="${open ? 'true' : 'false'}"${open ? ` aria-controls="terminals-steps-${this._esc(r.trace_id)}"` : ''}>${open ? 'Hide steps ▴' : 'Show steps ▾'}</button>
                          </span>
                        </span>
                      </div>${open ? `<div class="terminals-steps" id="terminals-steps-${this._esc(r.trace_id)}">${this._stepsPanelHtml(r.trace_id)}</div>` : ''}`;
                    }).join('')}</div>` : '<span class="terminals-empty">No traces yet.</span>');
        const last = this._tracesPaint;
        if (last && last.el === tEl && last.html === html) return;
        const active = typeof document !== 'undefined' ? document.activeElement : null;
        const focusKey = active && active.getAttribute && tEl.contains && tEl.contains(active) ? active.getAttribute('data-fk') : null;
        tEl.innerHTML = html;
        this._tracesPaint = { el: tEl, html };
        if (st.failed) return;
        // The run id and See full run both open the run in Agent Runs.
        tEl.querySelectorAll('button.terminals-trace-id, button.terminals-steps-full, button.terminals-steps-more').forEach(b => {
            b.onclick = () => {
                const traceId = b.dataset.traceId;
                if (window.AgentRunsPage) AgentRunsPage._pendingTrace = traceId;
                if (window.Sidebar?.navigate) Sidebar.navigate('agent-runs');
            };
        });
        tEl.querySelectorAll('button.terminals-steps-toggle').forEach(b => {
            b.onclick = () => {
                const traceId = b.dataset.traceId;
                if (this._stepsOpen === traceId) {
                    this._stepsOpen = null;
                } else {
                    this._stepsOpen = traceId;
                    const e = (this._stepsCache || {})[traceId];
                    if (e && e.error) delete this._stepsCache[traceId];
                    this._loadTraceSteps(traceId);
                }
                this._renderTraceList(tEl);
            };
        });
        tEl.querySelectorAll('button.terminals-steps-chip:not(.terminals-steps-more)').forEach(b => {
            b.onclick = () => {
                const traceId = b.dataset.traceId;
                const k = b.dataset.stepKey;
                const detail = this._stepsDetail || (this._stepsDetail = {});
                detail[traceId] = b.getAttribute && b.getAttribute('aria-pressed') === 'true' ? '' : k;
                this._renderTraceList(tEl);
            };
        });
        tEl.querySelectorAll('button.terminals-steps-findings-toggle').forEach(b => {
            b.onclick = () => {
                const traceId = b.dataset.traceId;
                this._healthOpen = this._healthOpen === traceId ? null : traceId;
                this._renderTraceList(tEl);
            };
        });
        tEl.querySelectorAll('button.terminals-steps-finding-jump').forEach(b => {
            b.onclick = () => {
                const traceId = b.dataset.traceId;
                const step = Number(b.dataset.step);
                this._stepsFocus = { traceId, step };
                this._renderTraceList(tEl);
                // One run is expanded at a time, so the step number is unique here.
                const row = tEl.querySelector(`.terminals-steps-row[data-step="${step}"]`);
                if (row && row.scrollIntoView) row.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            };
        });
        tEl.querySelectorAll('button.terminals-steps-finding-copy').forEach(b => {
            b.onclick = () => {
                const e = (this._stepsCache || {})[b.dataset.traceId];
                const f = window.TraceSteps && e ? window.TraceSteps.findingById(e.health, b.dataset.findingId) : null;
                if (!f || !f.nudge) return;
                const done = () => { b.textContent = 'Copied'; };
                try {
                    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(String(f.nudge)).then(done, () => {});
                } catch (err) { /* nothing to copy into */ }
            };
        });
        tEl.querySelectorAll('button.terminals-steps-approve').forEach(b => {
            b.onclick = () => {
                this._forceGovSection('terminals-gov-approvals');
                const sec = document.getElementById('terminals-gov-approvals');
                if (sec && sec.scrollIntoView) sec.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            };
        });
        if (focusKey) {
            const again = Array.from(tEl.querySelectorAll('[data-fk]')).find(x => x.getAttribute('data-fk') === focusKey);
            if (again && again.focus) again.focus();
        }
    },

    _label(executorId) {
        const e = this._executors.find(x => x.id === executorId);
        return e ? e.label : executorId;
    },
    _launchable(e) {
        return e.installed !== false && e.governed !== false;
    },
    _renderExecutorOptions(container) {
        const sel = container.querySelector('#terminals-executor');
        if (!sel) return;
        const prior = sel.value;
        sel.innerHTML = this._executors.map(e => {
            const ok = this._launchable(e);
            // Installed-but-ungoverned stays selectable so the user can pick
            // it and install its Guard plugin in place; only "not installed"
            // is a hard stop.
            const selectable = e.installed !== false;
            const suffix = ok ? '' : (e.installed === false ? ' (not installed)' : (e.guard_relay === false ? ' (ungoverned)' : ' (Guard not enabled)'));
            return `<option value="${this._esc(e.id)}"${selectable ? '' : ' disabled'}>${this._esc(e.label + suffix)}</option>`;
        }).join('');
        // Prefer a fully governed executor by default; fall back to any
        // installed one so the form still opens on something the user can
        // launch (ungoverned) rather than nothing.
        const first = this._executors.find(e => this._launchable(e)) || this._executors.find(e => e.installed !== false);
        // A refetch keeps what the person already picked, if it is still offered.
        const picked = this._executors.find(e => e.id === prior && e.installed !== false);
        if (picked) sel.value = picked.id;
        else if (first) sel.value = first.id;
        sel.onchange = () => this._showExecutorState(container);
        this._showExecutorState(container);
    },
    // Renders the hint / guard row / submit state for whichever executor is
    // currently selected. Shared by _renderExecutorOptions (on change and on
    // every executors refetch) and by the install/recheck flow, which
    // reselects an executor programmatically and must re-run the same logic.
    _showExecutorState(container) {
        // A pending "ready" auto-hide must not hide the row for a different harness.
        if (this._guardReadyTimer) { clearTimeout(this._guardReadyTimer); this._guardReadyTimer = null; }
        const sel = container.querySelector('#terminals-executor');
        const hint = container.querySelector('#terminals-executor-hint');
        const submit = container.querySelector('#terminals-launch button[type="submit"]');
        const guardRow = container.querySelector('#terminals-guard-row');
        const guardText = container.querySelector('#terminals-guard-text');
        const guardInstall = container.querySelector('#terminals-guard-install');
        const guardRecheck = container.querySelector('#terminals-guard-recheck');
        const guardCommands = container.querySelector('#terminals-guard-commands');
        if (!sel) return;
        const cur = this._executors.find(e => e.id === sel.value);
        // A task can launch on an installed-but-ungoverned harness (it just
        // runs without verdicts, traces, or approvals until the Guard is
        // installed); only a harness that is not installed at all blocks
        // submit.
        if (submit) submit.disabled = !cur || cur.installed === false;
        if (this._mode === 'link') {
            // Linking says nothing about how a task would launch, so the
            // launch-time Guard copy would be wrong here. The in-session
            // banner is where a linked session's Guard gets installed.
            if (hint) hint.hidden = true;
            if (guardRow) guardRow.hidden = true;
            if (guardCommands) guardCommands.hidden = true;
            if (cur && cur.installed === false && hint) {
                hint.textContent = cur.hint || '';
                hint.hidden = !cur.hint;
            }
            return;
        }
        if (!cur) {
            const fallback = this._executors.some(e => e.installed !== false)
                ? ''
                : 'No harness is ready to launch. Install one and enable its Guard plugin in Integrations.';
            if (hint) { hint.textContent = fallback; hint.hidden = !fallback; }
            if (guardRow) guardRow.hidden = true;
            return;
        }
        if (cur.installed === false) {
            if (hint) { hint.textContent = cur.hint || ''; hint.hidden = !cur.hint; }
            if (guardRow) guardRow.hidden = true;
            return;
        }
        if (hint) hint.hidden = true;
        if (!cur.governed && cur.guard_relay === false) {
            // No Guard can report to a task launched here (GovRun, Hermes,
            // OpenClaw): say so instead of offering an install.
            if (hint) { hint.textContent = cur.hint || ''; hint.hidden = !cur.hint; }
            if (guardRow) guardRow.hidden = true;
        } else if (!cur.governed) {
            if (guardRow) guardRow.hidden = false;
            if (this._guardPending && this._guardPending.executorId === cur.id) {
                if (guardText) guardText.textContent = this._guardPending.text;
                if (guardCommands) { guardCommands.textContent = this._guardPending.commands.join('\n'); guardCommands.hidden = false; }
                if (guardInstall) guardInstall.hidden = true;
                if (guardRecheck) { guardRecheck.hidden = false; guardRecheck.disabled = false; guardRecheck.textContent = 'Check again'; }
            } else {
                if (guardText) guardText.textContent = `SecureVector Guard is not installed for ${cur.label}. Install it now?`;
                if (guardCommands) guardCommands.hidden = true;
                if (guardInstall) { guardInstall.hidden = false; guardInstall.disabled = false; guardInstall.textContent = 'Install'; }
                if (guardRecheck) guardRecheck.hidden = true;
            }
        } else {
            if (this._guardPending && this._guardPending.executorId === cur.id) this._guardPending = null;
            if (guardRow) guardRow.hidden = true;
        }
    },
    _renderGuardReady(container, label, autoHide) {
        const guardRow = container.querySelector('#terminals-guard-row');
        const guardText = container.querySelector('#terminals-guard-text');
        const guardInstall = container.querySelector('#terminals-guard-install');
        const guardRecheck = container.querySelector('#terminals-guard-recheck');
        const guardCommands = container.querySelector('#terminals-guard-commands');
        if (guardRow) guardRow.hidden = false;
        if (guardText) guardText.textContent = `SecureVector Guard enabled. ${label} is ready to launch.`;
        if (guardInstall) guardInstall.hidden = true;
        if (guardRecheck) guardRecheck.hidden = true;
        if (guardCommands) guardCommands.hidden = true;
        if (autoHide) {
            // One timer at a time: switching harness clears it (see _showExecutorState).
            if (this._guardReadyTimer) clearTimeout(this._guardReadyTimer);
            this._guardReadyTimer = setTimeout(() => { this._guardReadyTimer = null; if (guardRow && !guardRow.hidden) guardRow.hidden = true; }, 4000);
        }
    },
    async _installGuard(executorId, container) {
        const guardRow = container.querySelector('#terminals-guard-row');
        const guardText = container.querySelector('#terminals-guard-text');
        const guardInstall = container.querySelector('#terminals-guard-install');
        const guardRecheck = container.querySelector('#terminals-guard-recheck');
        if (guardInstall) { guardInstall.disabled = true; guardInstall.textContent = 'Installing…'; }
        try {
            const res = await API.installGuard(executorId);
            const ex = await API.terminalsExecutors();
            this._executors = ex.items || [];
            this._renderExecutorOptions(container);
            const sel = container.querySelector('#terminals-executor');
            if (sel) sel.value = executorId;
            const cur = this._executors.find(e => e.id === executorId);
            const label = cur ? cur.label : this._label(executorId);
            if (cur && cur.governed) {
                this._guardPending = null;
                this._showExecutorState(container);
                this._renderGuardReady(container, label, true);
            } else if (res.commands && res.commands.length) {
                let text = `Finish in ${label}: run the commands below, then click Check again.`;
                if (res.next_step) text += ` ${res.next_step}`;
                this._guardPending = { executorId, text, commands: res.commands };
                this._showExecutorState(container);
            } else {
                this._guardPending = null;
                if (guardText) guardText.textContent = res.next_step || `Guard install did not finish for ${label}. Try again.`;
                if (guardRow) guardRow.hidden = false;
                if (guardInstall) { guardInstall.hidden = false; guardInstall.disabled = false; guardInstall.textContent = 'Install'; }
                if (guardRecheck) guardRecheck.hidden = true;
            }
        } catch (e) {
            if (guardRow) guardRow.hidden = false;
            if (guardText) guardText.textContent = e.message || 'Guard install failed.';
            if (guardInstall) { guardInstall.hidden = false; guardInstall.disabled = false; guardInstall.textContent = 'Install'; }
            if (guardRecheck) guardRecheck.hidden = true;
        }
    },
    async _recheckGuard(executorId, container) {
        const guardRecheck = container.querySelector('#terminals-guard-recheck');
        if (guardRecheck) { guardRecheck.disabled = true; guardRecheck.textContent = 'Checking…'; }
        try {
            const ex = await API.terminalsExecutors();
            this._executors = ex.items || [];
            const cur = this._executors.find(e => e.id === executorId);
            if (cur && cur.governed) this._guardPending = null;
            this._renderExecutorOptions(container);
            const sel = container.querySelector('#terminals-executor');
            if (sel) sel.value = executorId;
            this._showExecutorState(container);
            if (cur && cur.governed) this._renderGuardReady(container, cur.label, true);
        } catch (e) {
            const guardText = container.querySelector('#terminals-guard-text');
            if (guardText) guardText.textContent = e.message || 'Could not check the Guard.';
        } finally {
            const recheckBtn = container.querySelector('#terminals-guard-recheck');
            if (recheckBtn && !recheckBtn.hidden) { recheckBtn.disabled = false; recheckBtn.textContent = 'Check again'; }
        }
    },
    _shortPath(p) {
        const parts = (p || '').split('/').filter(Boolean);
        return parts.length > 2 ? '…/' + parts.slice(-2).join('/') : p;
    },
    _elapsed(start, end) {
        const s = Date.parse(start);
        if (!s) return '';
        const ms = (end ? Date.parse(end) : Date.now()) - s;
        const m = Math.floor(ms / 60000), sec = Math.floor((ms % 60000) / 1000);
        if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
        return m ? `${m}m ${sec}s` : `${sec}s`;
    },
    // How recently the harness itself wrote this session's transcript. The
    // board's own status comes from the audit trail, which only moves while a
    // Guard is relaying; this moves whenever the session does, so it is the
    // signal that can contradict a person who says the other terminal is
    // closed. Null means no transcript to read, which is no evidence at all,
    // not evidence of closure.
    LIVE_TRANSCRIPT_SECONDS: 120,
    _transcriptFresh(task) {
        const age = task && task.transcript_age_seconds;
        if (typeof age !== 'number' || !isFinite(age) || age < 0) return null;
        return age <= this.LIVE_TRANSCRIPT_SECONDS ? age : null;
    },
    /** A duration in seconds as words. Separate from `_ago`, which starts
     *  from a timestamp and rounds everything under a minute to "just now":
     *  seconds are the whole point here, because "4 seconds ago" is what makes
     *  a person look back at the other window. */
    _forAgo(seconds) {
        const n = Math.max(0, Math.round(seconds));
        if (n < 2) return 'a moment ago';
        if (n < 60) return `${n} seconds ago`;
        const m = Math.round(n / 60);
        return m === 1 ? 'a minute ago' : `${m} minutes ago`;
    },
    /** Minutes a working task has gone with no new tool call or transcript
     *  write, once that reaches STUCK_SECONDS; null otherwise. Reads the
     *  task's own last_activity_at (and transcript age when known). */
    _stuckMinutes(t, now = Date.now()) {
        if (!t || t.status !== 'working') return null;
        const last = window.TraceSteps ? window.TraceSteps.time(t.last_activity_at) : Date.parse(t.last_activity_at);
        if (last == null || !Number.isFinite(last)) return null;
        let idle = (now - last) / 1000;
        const tr = t.transcript_age_seconds;
        if (typeof tr === 'number' && Number.isFinite(tr) && tr >= 0) idle = Math.min(idle, tr);
        return idle >= this.STUCK_SECONDS ? Math.floor(idle / 60) : null;
    },
    /** Loop / failing badge for a task, from its newest run: every card
     *  whose run has findings, live ("looping", "failing") or finished
     *  ("looped", "failed repeatedly"). */
    _taskHealthHtml(t) {
        if (!t || !t.session_id) return '';
        const h = (this._healthBySession || {})[t.session_id];
        if (!h || !window.TraceSteps) return '';
        const ended = this._isEnded(t);
        const words = ended ? { loop: 'looped', failing: 'failed repeatedly' } : { loop: 'looping', failing: 'failing' };
        return window.TraceSteps.badgesHtml({ loop: h.loop, failing: h.failing }, { words });
    },
    /** Health counts per session from the runs list (one cheap read, on the
     *  traces cadence). Never throws: the board is the page. */
    async _maybeLoadTaskHealth() {
        const now = Date.now();
        if (now - (this._healthAt || 0) < this.HEALTH_POLL_MS) return;
        this._healthAt = now;
        // Finished cards carry their run's findings too.
        if (!(this._tasks || []).some(t => t.session_id)) return;
        try {
            // The rail's runs read (same cadence) when it is fresh; else one
            // read of our own, which the rail can then reuse too.
            const shared = this._allRunsCache;
            let r;
            if (shared && Date.now() - shared.at < this.HEALTH_POLL_MS) {
                r = { runs: shared.runs };
            } else {
                r = await this._fetchTraceRuns({ window_days: 7, limit: 200 });
                this._allRunsCache = { at: Date.now(), runs: (r && r.runs) || [] };
            }
            const by = {};
            const newest = {};
            (r.runs || []).forEach(run => {
                const sid = run.session_id;
                if (!sid) return;
                const t = String(run.ended_at || '');
                if (newest[sid] == null || t > newest[sid]) { newest[sid] = t; by[sid] = run.health || {}; }
            });
            this._healthBySession = by;
        } catch (e) {
            /* keep the last answer */
        }
    },
    _ago(iso) {
        const s = Date.parse(iso);
        if (!s) return '';
        const ms = Date.now() - s;
        if (ms < 60000) return 'just now';
        const m = Math.floor(ms / 60000);
        if (m < 60) return `${m}m ago`;
        const h = Math.floor(m / 60);
        if (h < 24) return `${h}h ago`;
        const d = Math.floor(h / 24);
        return `${d}d ago`;
    },
    /** Refused egress calls in a session-destinations answer: the server's
     *  `blocked_calls`, one per call however many hosts it named (request_id,
     *  else second and tool, as the traces list counts them). The per-host
     *  `destinations[].blocked` totals cannot be deduped here (they carry no
     *  request_id or timestamp), so an answer without `blocked_calls` adds 0
     *  rather than a guess. */
    _egressBlockedOf(egress) {
        const n = egress ? Number(egress.blocked_calls) : NaN;
        return Number.isFinite(n) && n > 0 ? n : 0;
    },
    _esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    },
};
window.TerminalsPage = TerminalsPage;

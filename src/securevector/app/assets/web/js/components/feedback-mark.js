/**
 * "Was this right?" marks on a detection, block or hold.
 *
 * Two small neutral controls, Right and Wrong. Clicking one sets the mark;
 * clicking the selected one clears it. Marks stay on this computer and
 * never change a decision. The per-rule count reads "N wrong of M marked"
 * and shows only when something is marked.
 */
const FeedbackMark = {
    _LABELS: { right: 'Right', wrong: 'Wrong' },

    _esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
            ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    },

    /** The two controls for one item, as HTML. */
    html(kind, id, verdict) {
        this._injectStyle();
        const btn = (v) => `<button type="button" class="fbm-btn${verdict === v ? ' on' : ''}" ` +
            `data-v="${v}" aria-pressed="${verdict === v ? 'true' : 'false'}">${this._LABELS[v]}</button>`;
        return `<span class="fbm" role="group" aria-label="Was this right?" title="Was this right?" ` +
            `data-kind="${this._esc(kind)}" data-id="${this._esc(id)}" data-verdict="${this._esc(verdict || '')}">` +
            btn('right') + btn('wrong') + '</span>';
    },

    /** Set, replace or clear a mark. Returns the mark now in force. */
    async toggle(kind, id, current, clicked) {
        const next = current === clicked ? null : clicked;
        let res;
        try {
            res = next
                ? await fetch('/api/feedback/marks', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ item_kind: kind, item_id: String(id), verdict: next }),
                })
                : await fetch(`/api/feedback/marks/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`,
                    { method: 'DELETE' });
        } catch (e) {
            return current || null;
        }
        return res && res.ok ? next : (current || null);
    },

    /** Handle clicks on any controls inside `root` (event delegation). */
    bind(root, onChange) {
        if (!root || root._fbmBound) return;
        root._fbmBound = true;
        root.addEventListener('click', async (e) => {
            const btn = e.target && e.target.closest ? e.target.closest('.fbm-btn') : null;
            if (!btn) return;
            e.preventDefault();
            e.stopPropagation();
            const group = btn.closest('.fbm');
            const now = await this.toggle(group.dataset.kind, group.dataset.id,
                group.dataset.verdict || null, btn.dataset.v);
            group.dataset.verdict = now || '';
            group.querySelectorAll('.fbm-btn').forEach((b) => {
                const on = b.dataset.v === now;
                b.classList.toggle('on', on);
                b.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
            if (typeof onChange === 'function') onChange(group.dataset.kind, group.dataset.id, now);
        });
    },

    /** {item_id: verdict} for the named items. */
    async loadMarks(kind, ids) {
        if (!ids || !ids.length) return {};
        try {
            const res = await fetch(`/api/feedback/marks?item_kind=${encodeURIComponent(kind)}` +
                `&ids=${encodeURIComponent(ids.slice(0, 500).join(','))}`);
            return res.ok ? ((await res.json()).marks || {}) : {};
        } catch (e) { return {}; }
    },

    /** Per-rule counts keyed by rule id. */
    async loadCounts() {
        try {
            const res = await fetch('/api/feedback/rules');
            return res.ok ? this.indexCounts((await res.json()).rules) : {};
        } catch (e) { return {}; }
    },

    indexCounts(rules) {
        const out = {};
        (rules || []).forEach((r) => { if (r && r.rule_id) out[r.rule_id] = r; });
        return out;
    },

    // Sequence rules are audited by name (services/call_rules.RULE_NAMES).
    SEQUENCE_RULES: {
        cred_then_net: 'Credential, then network',
        outside_then_reach: 'Outside content, then credential or network',
    },

    /** The title of a sequence rule named by its id (bare, or as the last
     *  part of "tool:id"), else null. */
    sequenceTitle(id) {
        const key = String(id == null ? '' : id).split(':').pop();
        return Object.prototype.hasOwnProperty.call(this.SEQUENCE_RULES, key) ? this.SEQUENCE_RULES[key] : null;
    },

    /** The rule id of a Blocked Actions reason group, or null. */
    ruleForReason(r) {
        if (!r) return null;
        if (r.rule_id) return r.rule_id;
        const reason = String(r.reason || '');
        for (const [id, name] of Object.entries(this.SEQUENCE_RULES)) {
            if (reason.startsWith(name + ':')) return id;
        }
        return null;
    },

    countText(c) {
        if (!c || !c.total) return '';
        return `${Number(c.wrong) || 0} wrong of ${Number(c.total)} marked`;
    },

    countHtml(counts, ruleId) {
        const text = this.countText(counts && ruleId != null ? counts[ruleId] : null);
        return text ? `<span class="fbm-count">${this._esc(text)}</span>` : '';
    },

    _injectStyle() {
        if (typeof document === 'undefined' || document.getElementById('fbm-style')) return;
        const s = document.createElement('style');
        s.id = 'fbm-style';
        s.textContent =
            '.fbm{display:inline-flex;gap:4px;align-items:center}' +
            '.fbm-btn{font:inherit;font-size:11px;line-height:1;padding:3px 8px;border-radius:4px;cursor:pointer;' +
            'background:transparent;color:var(--text-muted,#7d8590);border:1px solid var(--border-color,#30363d)}' +
            '.fbm-btn:hover{color:var(--text-primary,#e6edf3)}' +
            '.fbm-btn.on{color:var(--text-primary,#e6edf3);border-color:var(--text-muted,#7d8590);' +
            'background:var(--bg-tertiary,rgba(127,127,127,.15));font-weight:600}' +
            '.fbm-count{font-size:11px;color:var(--text-muted,#7d8590);white-space:nowrap}';
        document.head.appendChild(s);
    },
};

window.FeedbackMark = FeedbackMark;

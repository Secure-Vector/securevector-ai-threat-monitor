/**
 * A request from a session started in a normal terminal (origin "terminal").
 *
 * Shared by the Approvals page, the Agent Sessions inbox and the run trace:
 * - Two choices only: Deny (default focus) and Allow once.
 * - Every piece of request text is set with textContent.
 * - "Deny all from this session" when the session has more than one
 *   pending request.
 * - "Similar to an earlier request." when the command is fewer than 12
 *   characters away from an earlier request in the same session.
 */
(function (root) {
    'use strict';

    const SIMILAR_CHARS = 12;

    function isTerminal(r) {
        return !!(r && r.origin === 'terminal');
    }

    /** Edit distance, stopping once it reaches `max`. */
    function distance(a, b, max) {
        a = String(a || '');
        b = String(b || '');
        if (Math.abs(a.length - b.length) >= max) return max;
        let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
        for (let i = 1; i <= a.length; i++) {
            const cur = [i];
            let low = i;
            for (let j = 1; j <= b.length; j++) {
                const v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
                cur.push(v);
                if (v < low) low = v;
            }
            if (low >= max) return max;
            prev = cur;
        }
        return prev[b.length];
    }

    /** The command text of a request: the in-memory text when pending,
     *  else the stored preview. */
    function commandOf(r) {
        const t = r && r.terminal;
        if (t && typeof t.command === 'string') return t.command;
        const raw = r && r.call_preview;
        if (!raw) return '';
        try {
            const v = JSON.parse(raw);
            if (v && typeof v === 'object') return String(v.command || v.cmd || v.file_path || v.path || raw);
        } catch (e) { /* a cut preview is not JSON */ }
        return String(raw);
    }

    function similar(r, items) {
        if (!isTerminal(r)) return false;
        // The server compares against pending and recently decided
        // requests of the session; its answer wins when it gave one.
        const flag = r.terminal && r.terminal.similar;
        if (flag === true || flag === false) return flag;
        const mine = commandOf(r);
        if (!mine) return false;
        const at = String(r.requested_at || '');
        return (items || []).some((o) => o && o.id !== r.id && isTerminal(o) && o.session_id === r.session_id
            && String(o.requested_at || '') <= at && commandOf(o)
            && distance(mine, commandOf(o), SIMILAR_CHARS) < SIMILAR_CHARS);
    }

    function sessionPendingIds(r, items) {
        return (items || []).filter((o) => o && isTerminal(o) && o.session_id === r.session_id
            && (o.status || 'pending') === 'pending').map((o) => o.id);
    }

    function line(doc, cls, text) {
        const d = doc.createElement('div');
        d.className = cls;
        d.textContent = text;
        return d;
    }

    function button(doc, label, act, extra) {
        const b = doc.createElement('button');
        b.type = 'button';
        b.className = 'btn btn-sm' + (extra || '');
        b.textContent = label;
        b.dataset.act = act;
        return b;
    }

    /** The card body for one terminal request. `opts.items`: the other
     *  requests on the surface; `opts.onDecide(id, act, dur)` and
     *  `opts.onDenyAll(sessionId, ids)`: optional handlers (pages that bind
     *  `button[data-act]` themselves leave them out). */
    function build(r, opts) {
        const doc = (opts && opts.document) || root.document || (typeof document !== 'undefined' ? document : null);
        const items = (opts && opts.items) || [];
        const t = (r && r.terminal) || {};
        const card = doc.createElement('div');
        card.className = 'tr-card';
        card.dataset.terminal = '1';
        if (similar(r, items)) card.appendChild(line(doc, 'tr-similar', 'Similar to an earlier request.'));
        card.appendChild(line(doc, 'tr-label', t.label || 'Terminal session'));
        if (t.agent || t.tool) card.appendChild(line(doc, 'tr-tool', [t.agent, t.tool].filter(Boolean).join(': ')));
        if (t.rule) {
            const rule = doc.createElement('div');
            rule.className = 'tr-rule';
            const title = doc.createElement('strong');
            title.className = 'tr-rule-title';
            title.textContent = t.rule;
            rule.appendChild(title);
            if (t.reason) {
                const why = doc.createElement('span');
                why.className = 'tr-rule-reason';
                why.textContent = ' ' + t.reason;
                rule.appendChild(why);
            }
            card.appendChild(rule);
        }
        if (typeof t.command === 'string') {
            const pre = doc.createElement('pre');
            pre.className = 'tr-cmd';
            pre.textContent = t.command;
            card.appendChild(pre);
            if (t.more) {
                const more = line(doc, 'tr-more', `(+${t.more} more characters)`);
                card.appendChild(more);
                if (typeof t.full === 'string' && t.full.length > t.command.length) {
                    const all = button(doc, 'Show all', 'show-all', ' btn-secondary tr-show-all');
                    all.addEventListener('click', () => {
                        pre.textContent = t.full;
                        more.textContent = '';
                        all.disabled = true;
                    });
                    card.appendChild(all);
                }
            }
        } else {
            card.appendChild(line(doc, 'tr-note', 'The request text is not available. Deny it and ask again.'));
        }
        // Every other input field. A cut value has its marker and Show all.
        (t.details || []).forEach((d) => {
            const entry = (d && typeof d === 'object') ? d : { text: String(d), more: 0, full: null };
            const row = line(doc, 'tr-detail', entry.text);
            card.appendChild(row);
            if (entry.more && typeof entry.full === 'string') {
                const more = line(doc, 'tr-more', `(+${entry.more} more characters)`);
                card.appendChild(more);
                const all = button(doc, 'Show all', 'show-all', ' btn-secondary tr-show-all');
                all.addEventListener('click', () => {
                    row.textContent = entry.full;
                    more.textContent = '';
                    all.disabled = true;
                });
                card.appendChild(all);
            }
        });
        if (t.folder) card.appendChild(line(doc, 'tr-folder', `Folder: ${t.folder}`));
        (t.notes || []).forEach((n) => card.appendChild(line(doc, 'tr-note', n)));
        const ref = t.ref || (root.API && root.API.jitRef ? root.API.jitRef(r.id) : '');
        if (ref) card.appendChild(line(doc, 'tr-ref', `Request ${ref}`));

        const actions = doc.createElement('div');
        actions.className = 'tr-actions';
        actions.setAttribute('role', 'group');
        actions.setAttribute('aria-label', 'Decide this request');
        const deny = button(doc, 'Deny', 'deny', ' btn-primary');
        deny.setAttribute('autofocus', 'true');
        const once = button(doc, 'Allow once', 'approve', ' btn-secondary');
        once.dataset.dur = 'once';
        actions.appendChild(deny);
        actions.appendChild(once);
        const ids = sessionPendingIds(r, items);
        let all = null;
        if (ids.length > 1) {
            all = button(doc, 'Deny all from this session', 'deny-all', ' btn-secondary');
            all.dataset.session = String(r.session_id || '');
            actions.appendChild(all);
        }
        card.appendChild(actions);
        const onDecide = opts && opts.onDecide;
        if (onDecide) {
            deny.addEventListener('click', () => onDecide(r.id, 'deny', undefined));
            once.addEventListener('click', () => onDecide(r.id, 'approve', 'once'));
        }
        if (all && opts && opts.onDenyAll) all.addEventListener('click', () => opts.onDenyAll(r.session_id, ids));
        return card;
    }

    root.TerminalRequest = { SIMILAR_CHARS, isTerminal, distance, similar, sessionPendingIds, commandOf, build };
})(typeof window !== 'undefined' ? window : globalThis);

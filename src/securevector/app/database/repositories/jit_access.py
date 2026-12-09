"""
Repository for JIT (just-in-time) tool access requests and grants.

An agent that hits a *requestable* deny files a request; a human approves or
denies it in the local web UI. Approval creates a time-boxed grant that the
/synced-overrides merge emits as a high-priority allow row.

Security boundaries (fixed by the idea page's legal/UX pre-review):
- Requests against non-requestable (hard) denies are rejected at creation —
  this repository never sees them.
- Grants are always bounded: '15m' / '1h' carry an expires_at; 'session'
  grants are scoped to the requesting session_id and die with it. There is
  deliberately no unbounded duration.
- Rows are the audit trail: requests are never deleted, only
  status-transitioned; grants are never deleted, only revoked/expired.
"""

import logging
import uuid
from typing import Optional

from securevector.app.database.connection import DatabaseConnection

# A rung hold with no answer lapses after this many seconds.
HOLD_LIMIT_S = 300

logger = logging.getLogger(__name__)

# A runaway agent must not be able to flood the human's approval queue.
MAX_PENDING_REQUESTS = 25
# Data minimization: keep just enough justification to make a decision.
MAX_JUSTIFICATION_CHARS = 500

_DURATION_MINUTES = {"15m": 15, "1h": 60}

# "Allow once": the grant lifts one exact call (its fingerprint) in the
# requesting session, is spent on first use, and lapses if the call is not
# retried within this window. Stored as duration 'session' (the column's
# fixed vocabulary) with call_fingerprint set; reads report it as 'once'.
ONCE = "once"
ONCE_MINUTES = 10

# A request from a session the app did not launch. Its only grant is
# "Allow once"; it has its own pending limits (services.terminal_holds) and
# never counts against the app-launched sessions' queue.
ORIGIN_TERMINAL = "terminal"
ONCE_ONLY_ERROR = "Only Allow once is available for a terminal session request."


def _shape(row) -> Optional[dict]:
    """A grant row as the API reports it: a call-bound grant reads 'once'."""
    if not row:
        return None
    out = dict(row)
    if out.get("call_fingerprint"):
        out["duration"] = ONCE
    # A spent call-bound grant reads "used", not "revoked".
    if out.get("used_at"):
        out["state"] = "used"
    elif out.get("revoked_at"):
        out["state"] = "revoked"
    return out

# A delegation request carries its whole prompt (capped at 4000 characters
# by the delegate route) plus a summary line.
MAX_DELEGATE_JUSTIFICATION_CHARS = 5000

# tool_id prefix of a host approval for a blocked egress destination.
EGRESS_TOOL_PREFIX = "egress:"
# Host requests have their own caps, separate from the tool-request queue
# (whose cap ignores host rows), with a per-session limit.
MAX_PENDING_HOST_REQUESTS_PER_SESSION = 10
MAX_PENDING_HOST_REQUESTS = 50


class JitAccessRepository:
    """Repository for JIT access request/grant lifecycle rows."""

    def __init__(self, db: DatabaseConnection):
        self.db = db

    # ------------------------------------------------------------- requests

    async def create_request(
        self,
        tool_id: str,
        rule_source: str,
        function_name: Optional[str] = None,
        runtime_kind: Optional[str] = None,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        justification: Optional[str] = None,
        call_fingerprint: Optional[str] = None,
        call_preview: Optional[str] = None,
        held_by: Optional[str] = None,
        per_call: bool = False,
        origin: Optional[str] = None,
    ) -> Optional[dict]:
        """File a new pending request.

        Returns the created row, the existing pending duplicate (idempotent
        per tool+runtime+session, or per tool+runtime+session+call with
        ``per_call``), or None when the pending queue is full.
        """
        if not trace_id and session_id:
            # Hooks file a hold with the runtime session id only. Derive the
            # same per-run trace id the audit rows get, so the hold sits in
            # its run locally and in Fleet (which joins approvals by trace).
            from securevector.app.utils.trace_id import derive_trace_id
            trace_id = derive_trace_id(runtime_kind, session_id)
        if per_call and call_fingerprint:
            dup = await self.db.fetch_one(
                "SELECT * FROM jit_access_requests WHERE status = 'pending' "
                "AND tool_id = ? AND COALESCE(runtime_kind,'') = COALESCE(?,'') "
                "AND COALESCE(session_id,'') = COALESCE(?,'') AND call_fingerprint = ?",
                (tool_id, runtime_kind, session_id, call_fingerprint),
            )
        else:
            dup = await self.db.fetch_one(
                "SELECT * FROM jit_access_requests WHERE status = 'pending' "
                "AND tool_id = ? AND COALESCE(runtime_kind,'') = COALESCE(?,'') "
                "AND COALESCE(session_id,'') = COALESCE(?,'')",
                (tool_id, runtime_kind, session_id),
            )
        if dup:
            return dict(dup)

        # Terminal requests have their own limits, checked before filing.
        row = None if origin == ORIGIN_TERMINAL else await self.db.fetch_one(
            "SELECT COUNT(*) AS n FROM jit_access_requests WHERE status = 'pending' "
            "AND tool_id NOT LIKE ? AND COALESCE(origin,'') != ?",
            (f"{EGRESS_TOOL_PREFIX}%", ORIGIN_TERMINAL),
        )
        if row and row["n"] >= MAX_PENDING_REQUESTS:
            logger.warning("JIT request rejected: pending queue full (%s)", row["n"])
            return None

        rid = f"jitreq_{uuid.uuid4().hex[:20]}"
        just = (justification or "").strip()[:MAX_JUSTIFICATION_CHARS] or None
        await self.db.execute(
            "INSERT INTO jit_access_requests "
            "(id, tool_id, function_name, runtime_kind, session_id, trace_id, "
            " justification, rule_source, call_fingerprint, call_preview, held_by, origin) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (rid, tool_id, function_name, runtime_kind, session_id, trace_id,
             just, rule_source, call_fingerprint, call_preview, held_by, origin),
        )
        return await self.get_request(rid)

    async def get_request(self, request_id: str) -> Optional[dict]:
        row = await self.db.fetch_one(
            "SELECT * FROM jit_access_requests WHERE id = ?", (request_id,)
        )
        return dict(row) if row else None

    @staticmethod
    def _lapsed_sql(older_than_hours: int = 24) -> str:
        """A pending request past its limit: a day for a plain request, the
        hold limit for a rung hold. Reads use it so a list is right even
        when the expiry pass could not run."""
        hold = f" OR (rule_source = 'rung' AND requested_at <= datetime('now', '-{int(HOLD_LIMIT_S)} seconds'))"
        return f"COALESCE((requested_at < datetime('now', '-{int(older_than_hours)} hours'){hold}), 0)"

    async def is_lapsed(self, request_id: str) -> bool:
        """True when the request expired or is pending past its limit."""
        row = await self.db.fetch_one(
            f"SELECT (status = 'expired' OR (status = 'pending' AND {self._lapsed_sql()})) AS gone "
            "FROM jit_access_requests WHERE id = ?",
            (request_id,),
        )
        return bool(row and row["gone"])

    async def list_requests(
        self, status: Optional[str] = None, limit: int = 100
    ) -> list[dict]:
        lapsed = self._lapsed_sql()
        if status == "pending":
            rows = await self.db.fetch_all(
                "SELECT * FROM jit_access_requests WHERE status = 'pending' "
                f"AND NOT {lapsed} ORDER BY requested_at DESC LIMIT ?",
                (limit,),
            )
        elif status:
            rows = await self.db.fetch_all(
                "SELECT * FROM jit_access_requests WHERE status = ? "
                "ORDER BY requested_at DESC LIMIT ?",
                (status, limit),
            )
        else:
            rows = await self.db.fetch_all(
                f"SELECT *, (status = 'pending' AND {lapsed}) AS _lapsed "
                "FROM jit_access_requests ORDER BY requested_at DESC LIMIT ?",
                (limit,),
            )
        out = []
        for r in rows or []:
            d = dict(r)
            # A lapsed request reads as what the expiry pass makes of it.
            if d.pop("_lapsed", 0):
                d["status"] = "denied" if d.get("rule_source") == "rung" else "expired"
            out.append(d)
        return out

    async def pending_count(self) -> int:
        row = await self.db.fetch_one(
            "SELECT COUNT(*) AS n FROM jit_access_requests WHERE status = 'pending' "
            f"AND NOT {self._lapsed_sql()}"
        )
        return int(row["n"]) if row else 0

    # ------------------------------------------------------------ decisions

    async def _latest_grant(self, request_id: str) -> Optional[dict]:
        """The most recent grant still IN FORCE for a request, if any.

        Used to make approval idempotent: a caller that lost the approval race
        (or is retrying an already-approved request) gets the real grant back
        instead of a second one.

        Matches active_grants()' definition of "in force" (not revoked, not
        expired) on purpose. Returning the newest grant regardless of state
        would hand a revoked or expired grant back to a retrying client as
        though access were live — enforcement reads active_grants() so no
        access is actually conferred, but the API would be reporting a grant
        that does not exist. None here is the honest answer: the request was
        approved, and the grant it produced is gone.
        """
        row = await self.db.fetch_one(
            "SELECT * FROM jit_access_grants WHERE request_id = ? "
            "AND revoked_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > datetime('now')) "
            "ORDER BY granted_at DESC, rowid DESC LIMIT 1",
            (request_id,),
        )
        return _shape(row)

    async def approve_request(self, request_id: str, duration: str, with_change: bool = False,
                              *, decided_by: str = "local-user",
                              decision_source: Optional[str] = None,
                              max_age_s: Optional[int] = None):
        """Approve a pending request and mint its grant. Returns the grant.

        Idempotent: approving an already-approved request returns the grant
        that was already minted rather than a second one (or a 404). A double
        click on Approve, or the UI retrying a slow request, must not hand out
        two live grants — see the rowcount gate below for the racing case.
        """
        if with_change:
            # (grant, True only when this call moved the request out of pending)
            self._approve_changed = False
            grant = await self.approve_request(request_id, duration, decided_by=decided_by,
                                               decision_source=decision_source, max_age_s=max_age_s)
            return grant, self._approve_changed
        req = await self.get_request(request_id)
        if not req:
            return None
        # A delegation request is decided by decide_delegate_request, which
        # launches the task; it never mints a grant.
        if req.get("rule_source") == "delegate":
            raise ValueError("this request cannot be granted")
        if req["status"] != "pending":
            if req["status"] == "approved":
                return await self._latest_grant(request_id)
            return None  # denied / expired — nothing to grant
        if duration not in ("15m", "1h", "session", ONCE):
            raise ValueError(f"invalid duration: {duration}")
        # Every decision path (the page, the Agent Sessions inbox, remote
        # approval and cloud decisions) reaches this rule.
        if req.get("origin") == ORIGIN_TERMINAL and duration != ONCE:
            raise ValueError(ONCE_ONLY_ERROR)
        if req.get("origin") == ORIGIN_TERMINAL:
            # Only where a person can be asked on screen (no caller path can
            # approve one on an install without that).
            from securevector.app.services import confirmations
            from securevector.app.services.terminal_holds import NO_PERSON_CHANNEL

            if not confirmations.has_person_channel():
                raise ValueError(NO_PERSON_CHANNEL)
        # "Allow once" binds to one exact call, so it is only offered where
        # the server held that call with its arguments and recorded their
        # fingerprint. A request filed from a tool name alone cannot be
        # bound to a call.
        fingerprint = req.get("call_fingerprint") if duration == ONCE else None
        if duration == ONCE and not fingerprint:
            raise ValueError("allow once is not available for this request: "
                             "the held call's arguments are not known")
        # A response rung's approval lasts the rest of that session only.
        if req.get("rule_source") == "rung" and duration != ONCE:
            duration = "session"
            tid = str(req.get("tool_id") or "")
            if not tid or "*" in tid or tid.lower().startswith(EGRESS_TOOL_PREFIX):
                raise ValueError("this request cannot be granted")
        # A session grant needs a session to scope to — without one it would
        # degrade into an unbounded runtime-wide allow, which is exactly the
        # "until I revoke" shape the review ruled out.
        if duration in ("session", ONCE) and not req.get("session_id"):
            raise ValueError("session-scoped grant requires a session_id on the request")

        # The `status = 'pending'` predicate makes this UPDATE the concurrency
        # gate: exactly one caller can flip a given request out of pending.
        # We MUST check rowcount before minting — the get_request() read above
        # is not part of this statement, so two racing approvals (a double
        # click, or the UI retrying a slow request) both see 'pending' there.
        # Without this guard both would fall through and INSERT a grant,
        # handing out two live grants for one approval. A losing caller
        # returns the grant the winner already minted, so the UI shows the
        # real grant instead of a spurious 404.
        if decision_source is None:
            cur = await self.db.execute(
                "UPDATE jit_access_requests SET status = 'approved', "
                "decided_at = CURRENT_TIMESTAMP, decided_by = 'local-user' "
                f"WHERE id = ? AND status = 'pending' AND NOT {self._lapsed_sql()}",
                (request_id,),
            )
        else:
            # A decision applied from SecureVector Cloud: the same gate, and
            # who decided and where. decision_source exists from the cloud
            # approvals storage step (migrations.ensure_cloud_approval_storage).
            # `max_age_s` makes expiry part of the same gate: a request past
            # its answer window cannot flip, whatever was read before.
            cur = await self.db.execute(
                "UPDATE jit_access_requests SET status = 'approved', "
                "decided_at = CURRENT_TIMESTAMP, decided_by = ?, decision_source = ? "
                "WHERE id = ? AND status = 'pending' "
                "AND (? IS NULL OR requested_at > datetime('now', '-' || ? || ' seconds'))",
                (decided_by, decision_source, request_id, max_age_s, max_age_s),
            )
        if getattr(cur, "rowcount", 1) == 0:
            return await self._latest_grant(request_id)
        self._approve_changed = True
        gid = f"jitgrant_{uuid.uuid4().hex[:20]}"
        if duration in _DURATION_MINUTES:
            await self.db.execute(
                "INSERT INTO jit_access_grants "
                "(id, request_id, tool_id, runtime_kind, session_id, duration, expires_at) "
                f"VALUES (?, ?, ?, ?, ?, ?, datetime('now', '+{_DURATION_MINUTES[duration]} minutes'))",
                (gid, request_id, req["tool_id"], req.get("runtime_kind"),
                 req.get("session_id"), duration),
            )
        elif duration == ONCE:  # one call, this session, spent on first use
            await self.db.execute(
                "INSERT INTO jit_access_grants "
                "(id, request_id, tool_id, runtime_kind, session_id, duration, expires_at, "
                " call_fingerprint) "
                f"VALUES (?, ?, ?, ?, ?, 'session', datetime('now', '+{ONCE_MINUTES} minutes'), ?)",
                (gid, request_id, req["tool_id"], req.get("runtime_kind"),
                 req.get("session_id"), fingerprint),
            )
        else:  # session-scoped: bounded by the session, belt-and-braces 24h cap
            await self.db.execute(
                "INSERT INTO jit_access_grants "
                "(id, request_id, tool_id, runtime_kind, session_id, duration, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, datetime('now', '+24 hours'))",
                (gid, request_id, req["tool_id"], req.get("runtime_kind"),
                 req.get("session_id"), duration),
            )
        row = await self.db.fetch_one(
            "SELECT * FROM jit_access_grants WHERE id = ?", (gid,)
        )
        return _shape(row)

    async def deny_request(
        self, request_id: str, reason: Optional[str] = None,
        *, decided_by: str = "local-user", decision_source: Optional[str] = None,
        max_age_s: Optional[int] = None,
    ) -> bool:
        req = await self.get_request(request_id)
        if not req or req["status"] != "pending":
            return False
        if decision_source is not None:
            cur = await self.db.execute(
                "UPDATE jit_access_requests SET status = 'denied', "
                "decided_at = CURRENT_TIMESTAMP, decided_by = ?, decision_source = ?, "
                "deny_reason = ? WHERE id = ? AND status = 'pending' "
                "AND (? IS NULL OR requested_at > datetime('now', '-' || ? || ' seconds'))",
                (decided_by, decision_source, (reason or "").strip()[:200] or None, request_id,
                 max_age_s, max_age_s),
            )
            return getattr(cur, "rowcount", 0) > 0
        cur = await self.db.execute(
            "UPDATE jit_access_requests SET status = 'denied', "
            "decided_at = CURRENT_TIMESTAMP, decided_by = 'local-user', "
            f"deny_reason = ? WHERE id = ? AND status = 'pending' AND NOT {self._lapsed_sql()}",
            ((reason or "").strip()[:200] or None, request_id),
        )
        # True only when this call moved the request out of pending.
        return getattr(cur, "rowcount", 0) > 0

    async def expire_stale_requests(self, older_than_hours: int = 24) -> int:
        """Pending requests nobody decided within a day auto-expire — a stale
        queue must not become a standing invitation to approve blindly."""
        sql = (
            "UPDATE jit_access_requests SET status = 'expired', "
            "decided_at = CURRENT_TIMESTAMP, decided_by = 'auto-expiry' "
            f"WHERE status = 'pending' AND requested_at < datetime('now', '-{int(older_than_hours)} hours')"
        )
        # The write lock is taken up front (BEGIN IMMEDIATE), so a competing
        # writer is waited for instead of failing the statement at once.
        tx = getattr(self.db, "transaction", None)
        if tx is not None:
            async with tx() as conn:
                cur = await conn.execute(sql)
        else:
            cur = await self.db.execute(sql)
        return cur.rowcount if cur else 0

    # --------------------------------------------------------------- grants

    async def active_grants(self, runtime_kind: Optional[str] = None) -> list[dict]:
        """Grants currently in force (not revoked, not past expires_at)."""
        sql = (
            "SELECT * FROM jit_access_grants WHERE revoked_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > datetime('now'))"
        )
        params: tuple = ()
        if runtime_kind:
            sql += " AND (runtime_kind IS NULL OR runtime_kind = ?)"
            params = (runtime_kind,)
        rows = await self.db.fetch_all(sql + " ORDER BY granted_at DESC", params)
        return [_shape(r) for r in rows] if rows else []

    async def list_grants(self, limit: int = 100) -> list[dict]:
        rows = await self.db.fetch_all(
            "SELECT g.*, r.justification, r.function_name "
            "FROM jit_access_grants g "
            "LEFT JOIN jit_access_requests r ON r.id = g.request_id "
            "ORDER BY g.granted_at DESC LIMIT ?",
            (limit,),
        )
        return [_shape(r) for r in rows] if rows else []

    async def revoke_grant(self, grant_id: str) -> bool:
        cur = await self.db.execute(
            "UPDATE jit_access_grants SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE id = ? AND revoked_at IS NULL",
            (grant_id,),
        )
        return bool(cur and cur.rowcount)

    async def once_grant(
        self,
        session_id: Optional[str],
        runtime_kind: Optional[str],
        tool_id: str,
        call_fingerprint: Optional[str],
    ) -> Optional[dict]:
        """The unspent "Allow once" grant for exactly this call in this
        session (same tool, same argument fingerprint, same runtime), with
        the hold kinds that filed its request (`held_by`), or None. No
        session or no fingerprint, no grant."""
        if not session_id or not call_fingerprint or not tool_id:
            return None
        row = await self.db.fetch_one(
            "SELECT g.id, g.request_id, r.held_by, r.origin FROM jit_access_grants g "
            "JOIN jit_access_requests r ON r.id = g.request_id "
            "WHERE g.call_fingerprint = ? "
            "AND g.session_id = ? AND lower(g.tool_id) = lower(?) "
            "AND COALESCE(g.runtime_kind,'') = COALESCE(?,'') "
            "AND g.revoked_at IS NULL "
            "AND (g.expires_at IS NULL OR g.expires_at > datetime('now')) "
            "ORDER BY g.granted_at, g.rowid LIMIT 1",
            (call_fingerprint, session_id, tool_id, runtime_kind),
        )
        return dict(row) if row else None

    async def spend_once_grant(self, grant_id: str) -> bool:
        """Spend a call-bound grant. True only for the one caller whose
        update moved it from unspent to revoked, so two racing retries of
        the same call cannot both pass on one approval."""
        cur = await self.db.execute(
            "UPDATE jit_access_grants SET revoked_at = CURRENT_TIMESTAMP, used_at = CURRENT_TIMESTAMP "
            "WHERE id = ? AND call_fingerprint IS NOT NULL AND revoked_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > datetime('now'))",
            (grant_id,),
        )
        return bool(cur and cur.rowcount)

    # ---------------------------------------------------------- host grants
    #
    # A blocked egress host reuses the request/grant lifecycle above rather
    # than a parallel table: the row is a JIT request whose tool_id is
    # ``egress:<host>`` (function_name carries the rule that fired, the
    # justification its reason). Two things differ from a tool grant, both on
    # the side of less reach:
    #
    # - Every host grant is scoped to one session, whatever its duration. A
    #   15m or 1h host grant is time-boxed *inside* that session, never
    #   device-wide; the egress evaluator matches host + harness + session.
    # - /synced-overrides never emits these rows as tool allows (the prefix is
    #   skipped there); only the egress evaluator reads them.

    async def create_host_request(
        self,
        host: str,
        rule_id: Optional[str],
        reason: Optional[str],
        runtime_kind: Optional[str],
        session_id: Optional[str],
        rule_source: str = "local",
    ) -> Optional[dict]:
        """File (or return the pending duplicate of) a host approval request.

        Returns None when there is no session to scope to, or the pending
        queue is full. Callers decide promotability before calling: a
        non-promotable rule must never reach this method.
        """
        if not host or not session_id:
            return None
        tool_id = f"{EGRESS_TOOL_PREFIX}{host}"
        # One pending request per (session, host, rule), whatever the harness.
        dup = await self.db.fetch_one(
            "SELECT * FROM jit_access_requests WHERE status = 'pending' "
            "AND tool_id = ? AND session_id = ? "
            "AND COALESCE(function_name,'') = COALESCE(?,'')",
            (tool_id, session_id, rule_id),
        )
        if dup:
            return dict(dup)
        mine = await self.db.fetch_one(
            "SELECT COUNT(*) AS n FROM jit_access_requests WHERE status = 'pending' "
            "AND tool_id LIKE ? AND session_id = ?",
            (f"{EGRESS_TOOL_PREFIX}%", session_id),
        )
        if mine and mine["n"] >= MAX_PENDING_HOST_REQUESTS_PER_SESSION:
            logger.warning("Host request rejected: session queue full (%s)", mine["n"])
            return None
        total = await self.db.fetch_one(
            "SELECT COUNT(*) AS n FROM jit_access_requests WHERE status = 'pending' "
            "AND tool_id LIKE ?",
            (f"{EGRESS_TOOL_PREFIX}%",),
        )
        if total and total["n"] >= MAX_PENDING_HOST_REQUESTS:
            logger.warning("Host request rejected: host queue full (%s)", total["n"])
            return None
        rid = f"jitreq_{uuid.uuid4().hex[:20]}"
        just = (reason or "").strip()[:MAX_JUSTIFICATION_CHARS] or None
        await self.db.execute(
            "INSERT INTO jit_access_requests "
            "(id, tool_id, function_name, runtime_kind, session_id, trace_id, "
            " justification, rule_source) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
            (rid, tool_id, rule_id, runtime_kind, session_id, just, rule_source),
        )
        return await self.get_request(rid)

    async def revoke_session_host_grants(self, session_ids) -> int:
        """Revoke the host grants of sessions whose task ended or was archived.
        "Rest of this session" ends with the task; the 24h cap stays as the
        backstop for a session the app never saw end."""
        ids = [str(s) for s in dict.fromkeys(session_ids or []) if s][:500]
        if not ids:
            return 0
        marks = ",".join("?" for _ in ids)
        cur = await self.db.execute(
            "UPDATE jit_access_grants SET revoked_at = CURRENT_TIMESTAMP "
            f"WHERE revoked_at IS NULL AND tool_id LIKE ? AND session_id IN ({marks})",
            (f"{EGRESS_TOOL_PREFIX}%", *ids),
        )
        return cur.rowcount if cur else 0

    async def grant_host(
        self,
        host: str,
        rule_id: Optional[str],
        reason: Optional[str],
        runtime_kind: Optional[str],
        session_id: str,
        duration: str,
        rule_source: str = "local",
    ) -> Optional[dict]:
        """Approve a blocked host for one session straight from the pane.

        A pending inbox request for the same host and session is approved
        (so the inbox clears with it); otherwise a request row is written and
        approved in the same way, keeping one audit trail for both surfaces.
        The pending-queue cap is not applied: this is the human acting, not an
        agent asking.
        """
        if not host or not session_id:
            raise ValueError("a host grant requires a host and a session_id")
        if duration not in ("15m", "1h", "session"):
            raise ValueError(f"invalid duration: {duration}")
        tool_id = f"{EGRESS_TOOL_PREFIX}{host}"
        row = await self.db.fetch_one(
            "SELECT id FROM jit_access_requests WHERE status = 'pending' "
            "AND tool_id = ? AND COALESCE(runtime_kind,'') = COALESCE(?,'') "
            "AND session_id = ?",
            (tool_id, runtime_kind, session_id),
        )
        if row:
            return await self.approve_request(row["id"], duration)
        rid = f"jitreq_{uuid.uuid4().hex[:20]}"
        just = (reason or "").strip()[:MAX_JUSTIFICATION_CHARS] or None
        await self.db.execute(
            "INSERT INTO jit_access_requests "
            "(id, tool_id, function_name, runtime_kind, session_id, trace_id, "
            " justification, rule_source) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
            (rid, tool_id, rule_id, runtime_kind, session_id, just, rule_source),
        )
        return await self.approve_request(rid, duration)

    async def active_host_grants(
        self,
        session_id: Optional[str],
        runtime_kind: Optional[str] = None,
        any_runtime: bool = False,
    ) -> dict:
        """Hosts approved for this session right now: {host: grant row}.

        Enforcement passes the harness and gets an exact match on it; the
        pane's read passes ``any_runtime`` because it already names the one
        session. No session, no grants: there is no device-wide host grant.
        """
        if not session_id:
            return {}
        sql = (
            "SELECT * FROM jit_access_grants WHERE tool_id LIKE ? "
            "AND session_id = ? AND revoked_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > datetime('now')) "
            # A response rung's approval only lifts that rung's own hold.
            "AND request_id NOT IN (SELECT id FROM jit_access_requests WHERE rule_source = 'rung') "
            # A delegation approval launches a task; it is never a grant.
            "AND request_id NOT IN (SELECT id FROM jit_access_requests WHERE rule_source = 'delegate')"
        )
        params: tuple = (f"{EGRESS_TOOL_PREFIX}%", session_id)
        if not any_runtime:
            sql += " AND COALESCE(runtime_kind,'') = COALESCE(?,'')"
            params = params + (runtime_kind,)
        rows = await self.db.fetch_all(sql + " ORDER BY granted_at DESC", params)
        out: dict = {}
        for r in rows or []:
            host = str(r["tool_id"])[len(EGRESS_TOOL_PREFIX):].lower()
            if host and host not in out:
                out[host] = dict(r)
        return out

    # ----------------------------------------------------------- delegation

    async def create_delegate_request(
        self,
        tool_id: str,
        runtime_kind: Optional[str],
        session_id: Optional[str],
        trace_id: Optional[str],
        justification: Optional[str],
    ) -> Optional[dict]:
        """File a delegation approval. Never deduplicated (each delegation
        is its own decision) and never granted. Returns None when the
        pending queue is full."""
        row = await self.db.fetch_one(
            "SELECT COUNT(*) AS n FROM jit_access_requests WHERE status = 'pending' "
            "AND tool_id NOT LIKE ?",
            (f"{EGRESS_TOOL_PREFIX}%",),
        )
        if row and row["n"] >= MAX_PENDING_REQUESTS:
            logger.warning("Delegation request rejected: pending queue full (%s)", row["n"])
            return None
        rid = f"jitreq_{uuid.uuid4().hex[:20]}"
        # The approver reads the whole prompt, so this cap is the delegation
        # prompt cap plus room for the summary line.
        just = (justification or "").strip()[:MAX_DELEGATE_JUSTIFICATION_CHARS] or None
        await self.db.execute(
            "INSERT INTO jit_access_requests "
            "(id, tool_id, function_name, runtime_kind, session_id, trace_id, "
            " justification, rule_source) VALUES (?, ?, ?, ?, ?, ?, ?, 'delegate')",
            (rid, tool_id, "delegate", runtime_kind, session_id, trace_id, just),
        )
        return await self.get_request(rid)

    async def decide_delegate_request(
        self, request_id: str, approve: bool, reason: Optional[str] = None
    ) -> bool:
        """Move a pending delegation request to approved or denied. No grant
        row is written. True only for the one caller that made the move."""
        status = "approved" if approve else "denied"
        cur = await self.db.execute(
            "UPDATE jit_access_requests SET status = ?, "
            "decided_at = CURRENT_TIMESTAMP, decided_by = 'local-user', "
            "deny_reason = ? WHERE id = ? AND status = 'pending' AND rule_source = 'delegate' "
            f"AND NOT {self._lapsed_sql()}",
            (status, None if approve else ((reason or "").strip()[:200] or None), request_id),
        )
        return bool(getattr(cur, "rowcount", 0))

    async def set_justification(self, request_id: str, justification: Optional[str]) -> None:
        """Replace a delegation request's justification (the prompt is
        removed from it once it is no longer needed)."""
        await self.db.execute(
            "UPDATE jit_access_requests SET justification = ? WHERE id = ? AND rule_source = 'delegate'",
            (justification, request_id),
        )

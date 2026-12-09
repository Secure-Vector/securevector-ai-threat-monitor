"""
Repository for agent egress governance.

Three concerns, deliberately kept separate:

- **Policy** — the active destination policy (preset + allow/deny lists).
  Exactly one row is active at a time.
- **Audit** — one row per *destination reached*, not per tool call. A single
  Bash command can reach several hosts with different consequences, and
  collapsing that into one row would erase the distinction the policy exists
  to make.
- **Containment proofs** — results of the controlled self-test, hash-chained
  so a removed or edited proof is detectable.

Data boundaries: no prompt text, no tool output, no credential value ever
lands here. `evidence` is a truncated, already-redacted command fragment kept
for display only, and callers must treat it as untrusted text.
"""

import json
import logging
import uuid
from typing import Optional

from securevector.app.database.connection import DatabaseConnection

logger = logging.getLogger(__name__)

# An agent in a scan loop can generate destinations far faster than a human
# reads them. The cap bounds a single call's audit fan-out; the aggregate
# volume signal (distinct hosts per run) is what actually carries meaning at
# that scale, and it survives truncation.
MAX_ATTEMPTS_PER_CALL = 50
MAX_EVIDENCE_CHARS = 200

# A destination reached without passing the evaluator: a harness-native tool
# that fires no hook, read back from a local transcript afterwards. It shares
# the table so one session has one list of destinations, and its own action so
# it is never counted as a verdict.
OBSERVED_ACTION = "observed"
# Searches have no host. They still left the machine, so they are recorded
# against a fixed pseudo-host. It is not a destination anyone can allowlist,
# probe or resolve, so every count *of hosts* excludes it.
OBSERVED_PSEUDO_HOST = "web-search"


class EgressRepository:
    """Repository for egress policy, per-destination audit, and proofs."""

    def __init__(self, db: DatabaseConnection):
        self.db = db

    # --------------------------------------------------------------- policy

    async def get_active_policy(self) -> Optional[dict]:
        """Return the active policy row, or None when nothing is active."""
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT id, name, preset, allowlist, denylist, fail_closed, "
            "ci_profile, baseline_enabled, source, policy_version "
            "FROM egress_policies WHERE is_active = 1 LIMIT 1"
        )
        row = await cur.fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "name": row[1],
            "preset": row[2],
            "allowlist": self._load_list(row[3]),
            "denylist": self._load_list(row[4]),
            "fail_closed": bool(row[5]),
            "ci_profile": bool(row[6]),
            "baseline_enabled": bool(row[7]),
            "source": row[8],
            "policy_version": row[9],
        }

    @staticmethod
    def _load_list(raw) -> list:
        """Parse a JSON host list, degrading to empty rather than raising.

        A corrupt allowlist must not take enforcement down. Degrading to empty
        is the safe direction: it makes the policy stricter, never looser.
        """
        try:
            value = json.loads(raw or "[]")
            return [str(v) for v in value] if isinstance(value, list) else []
        except (ValueError, TypeError):
            logger.warning("Corrupt egress host list in policy row; treating as empty")
            return []

    async def update_policy(
        self,
        policy_id: int,
        preset: Optional[str] = None,
        allowlist: Optional[list] = None,
        denylist: Optional[list] = None,
        fail_closed: Optional[bool] = None,
        ci_profile: Optional[bool] = None,
        baseline_enabled: Optional[bool] = None,
    ) -> None:
        """Patch the named policy. Only supplied fields change."""
        sets, params = [], []
        if preset is not None:
            sets.append("preset = ?")
            params.append(preset)
        if allowlist is not None:
            sets.append("allowlist = ?")
            params.append(json.dumps(sorted({str(h).strip().lower() for h in allowlist if str(h).strip()})))
        if denylist is not None:
            sets.append("denylist = ?")
            params.append(json.dumps(sorted({str(h).strip().lower() for h in denylist if str(h).strip()})))
        if fail_closed is not None:
            sets.append("fail_closed = ?")
            params.append(1 if fail_closed else 0)
        if ci_profile is not None:
            sets.append("ci_profile = ?")
            params.append(1 if ci_profile else 0)
        if baseline_enabled is not None:
            sets.append("baseline_enabled = ?")
            params.append(1 if baseline_enabled else 0)
        if not sets:
            return
        sets.append("updated_at = CURRENT_TIMESTAMP")
        params.append(policy_id)
        conn = await self.db.connect()
        await conn.execute(
            f"UPDATE egress_policies SET {', '.join(sets)} WHERE id = ?", params
        )
        await conn.commit()

    async def promote_host(self, policy_id: int, host: str) -> bool:
        """Add a host to the allowlist. This is the deny-time promotion path.

        Promotion at deny-time (rather than proactive allowlist authoring) is
        what keeps this policy maintainable: nobody maintains an allowlist, but
        everybody clicks allow when something they recognise is stopped.
        """
        host = (host or "").strip().lower()
        if not host:
            return False
        policy = await self.get_active_policy()
        if not policy:
            return False
        allow = set(policy["allowlist"])
        if host in allow:
            return True
        allow.add(host)
        await self.update_policy(policy_id, allowlist=sorted(allow))
        # Mark the matching denied rows as promoted so the promotion-rate
        # health signal can distinguish "policy caught something real" from
        # "policy is mis-set and the user is clicking through it".
        conn = await self.db.connect()
        await conn.execute(
            "UPDATE egress_audit SET promoted = 1, promoted_at = CURRENT_TIMESTAMP "
            "WHERE host = ? AND action = 'block' AND promoted = 0",
            (host,),
        )
        await conn.commit()
        return True

    # ---------------------------------------------------------------- audit

    async def log_attempts(self, verdicts, tool_name=None, runtime_kind=None,
                           session_id=None, request_id=None,
                           session_verified: bool = False) -> int:
        """Persist one row per evaluated destination. Returns rows written.

        `session_verified` says the session id was proven by the launched
        task's hook token; only such rows can ever be granted from."""
        from securevector.app.services.call_rules import mask_values

        conn = await self.db.connect()
        written = 0
        for verdict in list(verdicts)[:MAX_ATTEMPTS_PER_CALL]:
            attempt = verdict.attempt
            await conn.execute(
                """
                INSERT INTO egress_audit (
                    host, port, scheme, operation, kind, action, rule_id,
                    severity, confidence, detector, tool_name, runtime_kind,
                    session_id, request_id, evidence, reason, session_verified
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    # A secret value the session read is never stored (sequence rules' value match).
                    mask_values(session_id, attempt.host), attempt.port, attempt.scheme, attempt.operation,
                    attempt.kind, verdict.action, verdict.rule_id, verdict.severity,
                    attempt.confidence, attempt.detector, tool_name, runtime_kind,
                    session_id, request_id,
                    mask_values(session_id, attempt.evidence or "")[:MAX_EVIDENCE_CHARS],
                    verdict.reason,
                    1 if (session_id and session_verified) else 0,
                ),
            )
            written += 1
        await conn.commit()
        return written

    async def record(self, *, host: str, port: Optional[int] = None,
                     scheme: Optional[str] = None, operation: str = "read",
                     kind: str = "web", action: str = "observed",
                     rule_id: Optional[str] = None,
                     severity: Optional[str] = None,
                     confidence: str = "LOW",
                     detector: str = "observer",
                     tool_name: Optional[str] = None,
                     runtime_kind: Optional[str] = None,
                     session_id: Optional[str] = None,
                     request_id: Optional[str] = None,
                     evidence: Optional[str] = None,
                     reason: Optional[str] = None) -> None:
        """Write one row that no policy decided.

        `log_attempts` persists verdicts; this persists a destination that was
        reached without ever passing the evaluator, which is why it takes an
        action rather than a verdict. The only such action today is `observed`.
        """
        conn = await self.db.connect()
        await conn.execute(
            """
            INSERT INTO egress_audit (
                host, port, scheme, operation, kind, action, rule_id,
                severity, confidence, detector, tool_name, runtime_kind,
                session_id, request_id, evidence, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (host, port, scheme, operation, kind, action, rule_id, severity,
             confidence, detector, tool_name, runtime_kind, session_id,
             request_id, (evidence or "")[:MAX_EVIDENCE_CHARS] or None, reason),
        )
        await conn.commit()

    async def recent(self, limit: int = 100, action: Optional[str] = None) -> list:
        """Recent egress rows, newest first."""
        conn = await self.db.connect()
        sql = (
            "SELECT id, timestamp, host, port, operation, kind, action, rule_id, "
            "severity, confidence, detector, tool_name, runtime_kind, evidence, "
            "reason, promoted FROM egress_audit"
        )
        params = []
        if action:
            sql += " WHERE action = ?"
            params.append(action)
        sql += " ORDER BY timestamp DESC, id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        cur = await conn.execute(sql, params)
        cols = ["id", "timestamp", "host", "port", "operation", "kind", "action",
                "rule_id", "severity", "confidence", "detector", "tool_name",
                "runtime_kind", "evidence", "reason", "promoted"]
        return [dict(zip(cols, r)) for r in await cur.fetchall()]

    # Rules whose block a promotion cannot clear. Baseline verdicts are decided
    # before the allowlist is consulted, so adding one of these hosts to the
    # allowlist changes nothing: publish interdiction and the metadata endpoint
    # are severe enough to cost an explicit policy edit. A UI that offers a
    # one-click allow here would be offering a button that does not work.
    NON_PROMOTABLE_RULES = ("sv.egress.package_publish", "sv.egress.cloud_metadata",
                            "policy.denylist", "sv.self.control_api")

    async def destination_inventory(self, days: int = 30) -> list:
        """Distinct destinations seen, with counts. The blast-radius number.

        This is the figure nobody currently has: how many external hosts the
        agents on this machine actually reached.
        """
        conn = await self.db.connect()
        placeholders = ", ".join("?" for _ in self.NON_PROMOTABLE_RULES)
        cur = await conn.execute(
            f"""
            SELECT host,
                   COUNT(*)                                        AS calls,
                   SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) AS blocked,
                   SUM(CASE WHEN action = 'observed' THEN 1 ELSE 0 END) AS observed,
                   SUM(CASE WHEN operation = 'write' THEN 1 ELSE 0 END) AS writes,
                   MAX(CASE WHEN action = 'block'
                             AND rule_id IN ({placeholders})
                            THEN 1 ELSE 0 END)                     AS hard_blocked,
                   MAX(CASE WHEN action = 'block' AND session_verified = 1
                            THEN 1 ELSE 0 END)                     AS verified_blocked,
                   MIN(timestamp)                                  AS first_seen,
                   MAX(timestamp)                                  AS last_seen
            FROM egress_audit
            WHERE host IS NOT NULL
              AND host != ?
              AND timestamp >= datetime('now', ?)
            GROUP BY host
            ORDER BY calls DESC
            """,
            (*self.NON_PROMOTABLE_RULES, OBSERVED_PSEUDO_HOST,
             f"-{max(1, int(days))} days"),
        )
        cols = ["host", "calls", "blocked", "observed", "writes",
                "hard_blocked", "first_seen", "last_seen"]
        rows = [dict(zip(cols, r)) for r in await cur.fetchall()]
        for row in rows:
            row["promotable"] = not row.pop("hard_blocked")
            # A host only ever seen in a transcript was reached, but nothing
            # decided it. The inventory keeps it, flagged, rather than either
            # hiding real reach or implying a verdict nobody gave.
            row["observed_only"] = (row["observed"] or 0) >= (row["calls"] or 0)
        return rows

    async def session_destinations(self, session_id: str, limit: int = 50) -> list:
        """Every external host one session reached, blocked ones first.

        `destination_inventory` answers "where did this machine go"; the
        attached-terminal panel needs "where did *this* task go", which is the
        same grouping narrowed to one session so the operator reads the reach
        of the agent in front of them rather than the machine's whole history.
        """
        conn = await self.db.connect()
        placeholders = ", ".join("?" for _ in self.NON_PROMOTABLE_RULES)
        cur = await conn.execute(
            f"""
            SELECT host,
                   COUNT(*)                                        AS calls,
                   SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) AS blocked,
                   SUM(CASE WHEN action = 'observed' THEN 1 ELSE 0 END) AS observed,
                   SUM(CASE WHEN operation = 'write' THEN 1 ELSE 0 END) AS writes,
                   MAX(CASE WHEN action = 'block'
                             AND rule_id IN ({placeholders})
                            THEN 1 ELSE 0 END)                     AS hard_blocked,
                   MAX(CASE WHEN action = 'block' AND session_verified = 1
                            THEN 1 ELSE 0 END)                     AS verified_blocked,
                   MIN(timestamp)                                  AS first_seen,
                   MAX(timestamp)                                  AS last_seen,
                   (SELECT b.rule_id FROM egress_audit b
                     WHERE b.session_id = ? AND b.host = egress_audit.host
                       AND b.action = 'block'
                     ORDER BY b.timestamp DESC, b.id DESC LIMIT 1)  AS rule_id,
                   (SELECT b.reason FROM egress_audit b
                     WHERE b.session_id = ? AND b.host = egress_audit.host
                       AND b.action = 'block'
                     ORDER BY b.timestamp DESC, b.id DESC LIMIT 1)  AS reason
            FROM egress_audit
            WHERE host IS NOT NULL
              AND session_id = ?
            GROUP BY host
            ORDER BY blocked DESC, calls DESC
            LIMIT ?
            """,
            (*self.NON_PROMOTABLE_RULES, session_id, session_id, session_id,
             max(1, min(int(limit), 500))),
        )
        # rule_id / reason: the rule behind the host's most recent block in
        # this session (None for a host that was never blocked here).
        cols = ["host", "calls", "blocked", "observed", "writes",
                "hard_blocked", "verified_blocked", "first_seen", "last_seen",
                "rule_id", "reason"]
        return [dict(zip(cols, r)) for r in await cur.fetchall()]

    async def session_block(self, session_id: str, host: str) -> Optional[dict]:
        """The most recent block of `host` in one session, or None.

        A session host grant is only ever offered for a block that really
        happened in that session; this is the row it is checked against, and
        where the grant takes its harness from (not from the client).

        Only a verified row counts: one the launched task's Guard wrote with
        its hook token. A row a Guard from before 6.1.0 wrote, or one a
        linked or external session claimed, is listed but never granted from.
        """
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT rule_id, reason, runtime_kind, timestamp FROM egress_audit "
            "WHERE session_id = ? AND host = ? AND action = 'block' "
            "AND session_verified = 1 "
            "ORDER BY timestamp DESC, id DESC LIMIT 1",
            (session_id, host),
        )
        row = await cur.fetchone()
        if not row:
            return None
        return dict(zip(["rule_id", "reason", "runtime_kind", "timestamp"], row))

    async def add_denied_host(self, policy_id: int, host: str) -> None:
        """Add one (already validated) host to the policy denylist."""
        policy = await self.get_active_policy()
        deny = set((policy or {}).get("denylist") or [])
        if host not in deny:
            deny.add(host)
            await self.update_policy(policy_id, denylist=sorted(deny))

    async def remove_denied_host(self, policy_id: int, host: str) -> bool:
        """Remove one host from the denylist. False when it was not listed."""
        policy = await self.get_active_policy()
        deny = set((policy or {}).get("denylist") or [])
        if host not in deny:
            return False
        deny.discard(host)
        await self.update_policy(policy_id, denylist=sorted(deny))
        return True

    # One refused call: rows written for the same evaluation share a
    # request_id (one row per host); without one, the second and the tool.
    _CALL_KEY_SQL = "COALESCE(request_id, timestamp || '|' || COALESCE(tool_name, ''))"

    async def blocked_calls(self, session_ids, limit: int = 5000,
                            window_days: Optional[int] = None) -> list:
        """Refused egress calls for these sessions, one row per call (deduped
        and grouped in SQL), newest first so the row cap drops the oldest.
        Each row: session_id, runtime_kind, called_at (the call's first
        stamp), tool_name, hosts and rule_ids (comma lists), call_key.
        `window_days` keeps only refusals inside the same window the runs
        list reads, so a run's count never mixes in older refusals."""
        ids = [s for s in dict.fromkeys(session_ids or []) if s][:500]
        if not ids:
            return []
        conn = await self.db.connect()
        marks = ", ".join("?" for _ in ids)
        since_sql, since_args = "", ()
        if window_days is not None:
            since_sql = " AND timestamp >= datetime('now', ?)"
            since_args = (f"-{max(1, int(window_days))} days",)
        cur = await conn.execute(
            f"""
            SELECT session_id,
                   MAX(runtime_kind)          AS runtime_kind,
                   MIN(timestamp)             AS called_at,
                   MAX(tool_name)             AS tool_name,
                   GROUP_CONCAT(DISTINCT host)    AS hosts,
                   GROUP_CONCAT(DISTINCT rule_id) AS rule_ids,
                   {self._CALL_KEY_SQL}       AS call_key
            FROM egress_audit
            WHERE session_id IN ({marks}) AND action = 'block' AND host IS NOT NULL{since_sql}
            GROUP BY session_id, call_key
            ORDER BY called_at DESC
            LIMIT ?
            """,
            (*ids, *since_args, max(1, min(int(limit), 50000))),
        )
        cols = ["session_id", "runtime_kind", "called_at", "tool_name", "hosts", "rule_ids", "call_key"]
        out = []
        for r in await cur.fetchall():
            row = dict(zip(cols, r))
            row["hosts"] = sorted(h for h in (row["hosts"] or "").split(",") if h)
            row["rule_ids"] = sorted(x for x in (row["rule_ids"] or "").split(",") if x)
            out.append(row)
        return out

    async def session_blocked_call_count(self, session_id: str) -> int:
        """How many calls in one session egress refused (one per call, not
        per host), keyed the same way as `blocked_calls`."""
        conn = await self.db.connect()
        cur = await conn.execute(
            f"""
            SELECT COUNT(DISTINCT {self._CALL_KEY_SQL})
            FROM egress_audit
            WHERE session_id = ? AND action = 'block' AND host IS NOT NULL
            """,
            (session_id,),
        )
        row = await cur.fetchone()
        return int(row[0] or 0) if row else 0

    async def session_scope(self, days: int = 7, limit: int = 50) -> list:
        """Per-session egress shape: how wide, how novel, how fast.

        The pattern carries information no individual destination does. A host
        counts as *novel* only when its earliest appearance anywhere on this
        device falls inside the session, so a session hammering familiar
        infrastructure does not look like a session discovering new hosts.
        """
        conn = await self.db.connect()
        cur = await conn.execute(
            """
            WITH firsts AS (
                -- Keyed on the row id, not the timestamp. `timestamp` has
                -- one-second resolution, so several sessions inside the same
                -- second would each claim to have discovered the same host.
                -- The id is monotonic and settles it.
                SELECT host, MIN(id) AS first_id
                FROM egress_audit
                WHERE host IS NOT NULL AND action != ?
                GROUP BY host
            )
            SELECT a.session_id,
                   COUNT(DISTINCT a.host)                                   AS distinct_hosts,
                   COUNT(DISTINCT CASE WHEN a.id = f.first_id
                                       THEN a.host END)                     AS novel_hosts,
                   COUNT(*)                                                 AS calls,
                   MIN(a.timestamp)                                         AS started_at,
                   MAX(a.timestamp)                                         AS ended_at,
                   (julianday(MAX(a.timestamp)) - julianday(MIN(a.timestamp)))
                       * 1440.0                                             AS span_minutes
            FROM egress_audit a
            JOIN firsts f ON f.host = a.host
            WHERE a.session_id IS NOT NULL
              AND a.host IS NOT NULL
              AND a.action != ?
              AND a.timestamp >= datetime('now', ?)
            GROUP BY a.session_id
            ORDER BY novel_hosts DESC, distinct_hosts DESC
            LIMIT ?
            """,
            (OBSERVED_ACTION, OBSERVED_ACTION,
             f"-{max(1, int(days))} days", max(1, min(int(limit), 500))),
        )
        cols = ["session_id", "distinct_hosts", "novel_hosts", "calls",
                "started_at", "ended_at", "span_minutes"]
        return [dict(zip(cols, r)) for r in await cur.fetchall()]

    async def attempts_for_replay(self, days: int = 30, limit: int = 20000) -> list:
        """Recorded destinations in a window, shaped for counterfactual replay.

        `evidence` is not selected. Replay decides on destination facts alone,
        and pulling a display string it cannot use would move redacted command
        fragments through a code path that has no reason to see them.

        `observed` rows are excluded. They were never evaluated by any policy,
        so counting them would let replay report that a candidate preset
        "would have blocked" a call no preset can reach.
        """
        conn = await self.db.connect()
        cur = await conn.execute(
            """
            SELECT host, port, scheme, operation, kind, action, rule_id,
                   confidence, detector
            FROM egress_audit
            WHERE timestamp >= datetime('now', ?)
              AND action != 'observed'
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (f"-{max(1, int(days))} days", max(1, min(int(limit), 100000))),
        )
        cols = ["host", "port", "scheme", "operation", "kind", "action",
                "rule_id", "confidence", "detector"]
        return [dict(zip(cols, r)) for r in await cur.fetchall()]

    async def blast_radius(self, days: int = 30, new_within_days: int = 7) -> dict:
        """The headline counter: how far the agents on this machine can reach.

        Deliberately a count of *destinations*, not of blocks. A blocked-events
        number measures the product; a destination count measures the exposure,
        and the exposure is what the operator did not previously have any way
        to see. It is also the one number that stays interesting when the
        policy is working and nothing is being blocked at all.

        `first_seen_recently` is the movement in that number. A steady host set
        is a steady blast radius; a set that grew this week grew for a reason.
        """
        conn = await self.db.connect()
        cur = await conn.execute(
            """
            SELECT
              COUNT(DISTINCT host)                                            AS hosts,
              COUNT(DISTINCT CASE WHEN operation = 'write' THEN host END)     AS write_hosts,
              COUNT(*)                                                        AS calls,
              SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END)               AS blocked,
              COUNT(DISTINCT CASE WHEN kind = 'mcp' THEN host END)            AS mcp_hosts
            FROM egress_audit
            WHERE host IS NOT NULL AND host != ?
              AND timestamp >= datetime('now', ?)
            """,
            (OBSERVED_PSEUDO_HOST, f"-{max(1, int(days))} days"),
        )
        row = await cur.fetchone() or (0, 0, 0, 0, 0)

        # A host is "new" only if it was never seen before the recent window,
        # not merely if it appears in it. Anything else counts every routine
        # destination as new every week and the signal dies.
        cur = await conn.execute(
            """
            SELECT COUNT(*) FROM (
                SELECT host FROM egress_audit
                WHERE host IS NOT NULL AND host != ?
                GROUP BY host
                HAVING MIN(timestamp) >= datetime('now', ?)
            )
            """,
            (OBSERVED_PSEUDO_HOST, f"-{max(1, int(new_within_days))} days"),
        )
        new_row = await cur.fetchone()

        return {
            "window_days": days,
            "distinct_hosts": row[0] or 0,
            "write_capable_hosts": row[1] or 0,
            "mcp_hosts": row[4] or 0,
            "total_calls": row[2] or 0,
            "blocked_calls": row[3] or 0,
            "first_seen_recently": (new_row[0] or 0) if new_row else 0,
            "new_within_days": new_within_days,
            "coverage": (
                "Counts destinations SecureVector observed at the agent tool "
                "boundary. Traffic from a process these hooks do not cover is "
                "not included, and a remote MCP server counts as one "
                "destination however many hosts it reaches downstream."
            ),
        }

    async def known_hosts(self) -> frozenset:
        """Every host seen before. Feeds hardened-preset first-seen detection."""
        conn = await self.db.connect()
        cur = await conn.execute(
            # Observed rows are excluded. First-seen detection asks "has the
            # policy seen this host before"; a host that only ever appeared in
            # a transcript has never been through the evaluator at all, and
            # counting it would silently retire the first-seen check for it.
            "SELECT DISTINCT host FROM egress_audit "
            "WHERE host IS NOT NULL AND action != ?",
            (OBSERVED_ACTION,),
        )
        return frozenset(r[0].lower() for r in await cur.fetchall() if r[0])

    async def promotion_rate(self, days: int = 30) -> dict:
        """Blocks vs blocks-later-promoted.

        A policy whose denials are all promoted is mis-set. Surfacing that is
        the honest alternative to waiting for the user to disable the feature:
        no security product measures its own false-positive rate out loud.
        """
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT COUNT(*), SUM(promoted) FROM egress_audit "
            "WHERE action = 'block' AND timestamp >= datetime('now', ?)",
            (f"-{max(1, int(days))} days",),
        )
        row = await cur.fetchone()
        blocks = (row[0] or 0) if row else 0
        promoted = (row[1] or 0) if row else 0
        rate = (promoted / blocks) if blocks else 0.0
        return {
            "window_days": days,
            "blocks": blocks,
            "promoted": promoted,
            "promotion_rate": round(rate, 3),
            # Threshold is a judgement call, stated rather than hidden: if more
            # than half of blocks get promoted the policy is fighting the user.
            "policy_health": "mis-set" if blocks >= 4 and rate > 0.5 else "ok",
        }

    # ----------------------------------------------------- containment proof

    async def save_proof(self, probes: list, verdict: str, coverage=None,
                         trigger: str = "manual", policy_preset=None) -> dict:
        """Persist a completed proof, chained to the previous one."""
        import hashlib

        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT result_hash FROM containment_proofs "
            "ORDER BY started_at DESC, rowid DESC LIMIT 1"
        )
        prev_row = await cur.fetchone()
        prev_hash = prev_row[0] if prev_row else None

        proof_id = str(uuid.uuid4())
        reached = sum(1 for p in probes if p.get("reached"))
        blocked = sum(1 for p in probes if p.get("blocked_by_securevector"))
        payload = json.dumps(probes, sort_keys=True)
        result_hash = hashlib.sha256(
            f"{proof_id}|{verdict}|{payload}|{prev_hash or ''}".encode("utf-8")
        ).hexdigest()

        await conn.execute(
            """
            INSERT INTO containment_proofs (
                id, completed_at, trigger, verdict, probes, reached_count,
                blocked_count, coverage, policy_preset, result_hash, prev_hash
            ) VALUES (?, CURRENT_TIMESTAMP, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (proof_id, trigger, verdict, payload, reached, blocked,
             json.dumps(coverage or []), policy_preset, result_hash, prev_hash),
        )
        await conn.commit()
        return {
            "id": proof_id, "verdict": verdict, "reached_count": reached,
            "blocked_count": blocked, "result_hash": result_hash,
        }

    async def latest_proof(self) -> Optional[dict]:
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT id, started_at, completed_at, trigger, verdict, probes, "
            "reached_count, blocked_count, coverage, policy_preset, result_hash "
            "FROM containment_proofs ORDER BY started_at DESC, rowid DESC LIMIT 1"
        )
        row = await cur.fetchone()
        if not row:
            return None
        return {
            "id": row[0], "started_at": row[1], "completed_at": row[2],
            "trigger": row[3], "verdict": row[4],
            "probes": json.loads(row[5] or "[]"),
            "reached_count": row[6], "blocked_count": row[7],
            "coverage": json.loads(row[8] or "[]"),
            "policy_preset": row[9], "result_hash": row[10],
        }

    async def recent_proofs_full(self, limit: int = 2) -> list:
        """The last N proofs including probe detail, newest first.

        Drift needs the probe arrays, which `proof_history` deliberately omits
        to keep the list view cheap.
        """
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT id, started_at, completed_at, trigger, verdict, probes, "
            "reached_count, blocked_count, coverage, policy_preset, result_hash, "
            "prev_hash FROM containment_proofs "
            "ORDER BY started_at DESC, rowid DESC LIMIT ?",
            (max(1, min(int(limit), 50)),),
        )
        out = []
        for row in await cur.fetchall():
            out.append({
                "id": row[0], "started_at": row[1], "completed_at": row[2],
                "trigger": row[3], "verdict": row[4],
                "probes": json.loads(row[5] or "[]"),
                "reached_count": row[6], "blocked_count": row[7],
                "coverage": json.loads(row[8] or "[]"),
                "policy_preset": row[9], "result_hash": row[10],
                "prev_hash": row[11],
            })
        return out

    async def get_proof(self, proof_id: str) -> Optional[dict]:
        """One proof by id, with probe detail. Used by the attestation export."""
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT id, started_at, completed_at, trigger, verdict, probes, "
            "reached_count, blocked_count, coverage, policy_preset, result_hash, "
            "prev_hash FROM containment_proofs WHERE id = ?",
            (proof_id,),
        )
        row = await cur.fetchone()
        if not row:
            return None
        return {
            "id": row[0], "started_at": row[1], "completed_at": row[2],
            "trigger": row[3], "verdict": row[4],
            "probes": json.loads(row[5] or "[]"),
            "reached_count": row[6], "blocked_count": row[7],
            "coverage": json.loads(row[8] or "[]"),
            "policy_preset": row[9], "result_hash": row[10], "prev_hash": row[11],
        }

    async def proof_history(self, limit: int = 20) -> list:
        conn = await self.db.connect()
        cur = await conn.execute(
            "SELECT id, started_at, verdict, reached_count, blocked_count, "
            "policy_preset FROM containment_proofs "
            "ORDER BY started_at DESC, rowid DESC LIMIT ?",
            (max(1, min(int(limit), 200)),),
        )
        cols = ["id", "started_at", "verdict", "reached_count", "blocked_count",
                "policy_preset"]
        return [dict(zip(cols, r)) for r in await cur.fetchall()]

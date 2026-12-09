# Tool Permissions & Tool Activity

SecureVector inspects every tool call your AI agent makes and records a decision on the **Tool Activity** page: `allow`, `block`, or `log_only`. This guide explains how the decision is made, how to enforce it, and which integrations participate.

## How the decision is made

Two inputs combine to produce the `action` column in Tool Activity:

1. **The tool's permission policy** in SecureVector — one of `allow`, `block`, or `log_only`. Configurable on the **Tool Permissions** page.
2. **Block Mode**: a global setting for proxy traffic (Dashboard → Block Mode, `block_mode` in `svconfig.yml`, `block_threats` in the settings API). It does not start the proxy. With Block Mode off, `block` policies are demoted to `log_only` so nothing is actually rejected.

| Tool policy (SV) | Block Mode | Recorded action | What actually happens |
|---|---|---|---|
| **allow** | either | `allow` | Tool call runs. Logged as allowed. |
| **block** | **ON** (proxy running) | `block` | Proxy rejects the tool call before the LLM sees a result. Gateway log: `TOOL BLOCKED — <tool>`. |
| **block** | **OFF** | `log_only` | Tool call still runs. Logged with note `(audit only — enable proxy to block)`. Gateway log: `TOOL AUDIT (would block) — <tool>`. |
| **log_only** | either | `log_only` | Tool call runs. Always logged for audit trail. |

### Quick guide

- **Want a passive audit trail without changing agent behavior?** Keep Block Mode OFF — everything is captured as `log_only` or `allow`.
- **Want hard enforcement?** Turn Block Mode ON and start the proxy — `block` policies start rejecting tool calls at the proxy layer.

## Which integrations log tool calls?

The decision logic above is universal — it's SecureVector's policy engine. **Whether a tool call actually lands in the Tool Activity log depends on the path it takes.**

| Integration path | Logged? | Captured by |
|---|---|---|
| **OpenClaw / ClawdBot with plugin installed** | ✅ | Plugin captures MCP tools (`read`, `exec`, `write`) **and** LLM tool calls. See [OpenClaw integration](./OPENCLAW.md). |
| **LangChain / LangGraph / CrewAI / n8n / direct SDK via proxy** (`OPENAI_BASE_URL=http://localhost:8742/...`) | ✅ | Proxy intercepts LLM function-call responses and enforces + logs. |
| **Direct SDK to provider** (no proxy, no plugin) | ❌ | Neither intercept path sees the traffic. |
| **Ollama local calls that bypass both** | ❌ | Same as above. |
| **Custom integration** | Optional | POST to `/api/tool-permissions/call-audit` from your own callback — useful for framework-specific audit hooks. |

OpenClaw users get the richest audit because the plugin also captures MCP-only tools (file reads, shell execs, workspace edits) that never touch the proxy. Other integrations see their function-calling tool calls when traffic routes through the multi-provider proxy on port 8742.

## Essential tools and custom tools

SecureVector ships **66 essential tool definitions** covering workspace I/O, shell execution, network calls, credentials, and more. **54 of them default to `block`** (activated when Block Mode is on); the rest default to `allow` or `log_only`.

To override defaults or add project-specific tools:

1. Open the **Tool Permissions** page in the SecureVector UI.
2. Edit any essential tool's policy (`allow` / `block` / `log_only`), or click **+ Add Custom Tool** to register a new one by name.

Custom tools are matched by name against the tool invocations your agent makes — so a custom entry for `my_internal_api` will catch calls to that function regardless of which framework issued them.

## Audit trail integrity (known limitation)

Tool Activity entries are stored in a local SQLite database (`threat_intel.db` in SecureVector's data dir). **The log is not tamper-evident today.** Any process running as the same OS user — including a compromised agent — can delete or modify rows directly. Fine for operational visibility; not court-admissible forensic evidence.

**Forgery, not just deletion.** The audit API binds to `127.0.0.1` with no auth — any local process can POST forged entries to `/api/tool-permissions/call-audit` (e.g. log a fake `action: allow` to cover its tracks). Timestamps are server-generated (`called_at` defaults to `CURRENT_TIMESTAMP`), but every other field is client-supplied, so agent attribution is weak. Request authentication and signed client tokens are tracked alongside the forwarder work on the roadmap.

**Retention.** Entries are pruned based on the `retention_days` setting (default: 30 days). The DB file survives uninstall — remove it manually from the data dir if you want a clean wipe.

**If you need stronger guarantees right now** there's no built-in off-host forwarder yet. Workarounds:
- **Poll the audit endpoint** on a cron and ship batches to your SIEM:
  `GET /api/tool-permissions/call-audit?limit=200`, track the max `id` you've shipped, resume from there next run.
- **Mount the data dir on an append-only / WORM volume** if your infra supports it.
- **Forward at the collector** — if your agent already pipes stdout/stderr to a log aggregator, the plugin's `[securevector-guard] TOOL AUDIT / BLOCKED` console lines end up there too.

None of these are great. Built-in forwarding is the real answer and it's coming.

**On the roadmap:**
- **Hash-chained rows** — each row stores `prev_hash` + `hash(row)` with a `/verify` endpoint that walks the chain. Catches **casual** tampering and disk corruption. It does **not** defend against an attacker with local write access who recomputes the chain from their modification point forward — for that threat model, ship events off-host.
- **Built-in off-host forwarder** — durable SQLite outbox + background worker with at-least-once delivery. Initial sinks: **generic HTTPS webhook + syslog**. Splunk HEC / Datadog / other vendor formats may follow based on user demand — they're mostly thin wrappers over the webhook sink.

## API reference

```bash
# Read settings (block_threats is Block Mode, tool_permissions_enabled)
curl http://localhost:8741/api/settings

# Turn Block Mode on or off
curl -X PUT http://localhost:8741/api/settings \
  -H "Content-Type: application/json" \
  -d '{"block_threats": true}'

# List recent audit entries
curl "http://localhost:8741/api/tool-permissions/call-audit?limit=50"

# Audit stats (total/blocked/allowed/log_only)
curl http://localhost:8741/api/tool-permissions/call-audit/stats

# Custom integration — log a tool call from your own code
curl -X POST http://localhost:8741/api/tool-permissions/call-audit \
  -H "Content-Type: application/json" \
  -d '{
    "tool_id": "my_custom_tool",
    "function_name": "session:my-agent",
    "action": "allow",
    "risk": "read",
    "reason": "Passed custom policy",
    "is_essential": false,
    "args_preview": "query=..."
  }'
```

## See also

- [OpenClaw integration guide](./OPENCLAW.md) — plugin install, monitor mode, Block Mode
- Tool Permissions page in the SecureVector UI — view and edit per-tool policies

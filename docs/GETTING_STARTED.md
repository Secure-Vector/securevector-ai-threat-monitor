# Getting Started with SecureVector

Security, Observability and Governance for AI Agents. Scans inputs for prompt injection, outputs for data leaks. 100% local by default.

## Prerequisites

- **Python 3.9+** (MCP integration requires 3.10+)
- **pip** package manager

## Installation

```bash
# Full app — dashboard, LLM proxy, self-hosted (~60MB)
pip install securevector-ai-monitor[app]

# Lightweight SDK — API only (~18MB)
pip install securevector-ai-monitor

# MCP server — Claude Desktop, Cursor (~38MB)
pip install securevector-ai-monitor[mcp]
```

Binary installers: [Windows](https://github.com/Secure-Vector/securevector-ai-threat-monitor/releases/latest) | [macOS](https://github.com/Secure-Vector/securevector-ai-threat-monitor/releases/latest) | [Linux](https://github.com/Secure-Vector/securevector-ai-threat-monitor/releases/latest)

---

## Getting Started

Start the app, then connect your agent. Pick the first option that fits.

```bash
securevector-app --web
```

Open **Connect Agents** in the sidebar.

### 1. Plugin (coding agents)

Claude Code, Codex, GitHub Copilot CLI, Cursor, OpenCode, Antigravity and OpenClaw: install the SecureVector Guard plugin from the agent's page. Every tool call gets a verdict and an audit row. No proxy needed.

### 2. SDK (frameworks and your own code)

Python `@guard`, Node and TypeScript, LangChain, LangGraph, CrewAI and Hermes: install the SDK shown on the framework's page. It covers tool calls and model calls.

### 3. LLM proxy (fallback for tools with no plugin or SDK)

Open **LLM proxy** under Connect Agents and click **Start proxy**. The proxy runs on port `8742` and covers model traffic only, for 13 providers. The page shows one snippet per provider, for example:

```bash
# OpenAI
export OPENAI_BASE_URL=http://localhost:8742/openai/v1

# Anthropic
export ANTHROPIC_BASE_URL=http://localhost:8742/anthropic

# Ollama
export OPENAI_BASE_URL=http://localhost:8742/ollama/v1
```

Your API key passes through; SecureVector never stores it. The same page shows requests, the last request time and errors.

### Examples

**OpenClaw / ClawdBot (Monitor Mode — no proxy needed)**

The SecureVector Guard plugin runs inside OpenClaw natively. It scans prompts, audits tool calls, tracks costs, and logs everything to the dashboard — with zero latency and no proxy.

```bash
# Terminal 1: Start SecureVector
securevector-app --web

# Install the plugin from the Integrations tab, or:
curl -X POST http://localhost:8741/api/hooks/install

# Terminal 2: Start OpenClaw — the plugin loads automatically
openclaw gateway
```

Flow: `Telegram → OpenClaw (SecureVector plugin scans inline) → LLM Provider`

**OpenClaw (Block Mode — proxy intercepts threats)**

Turn on **Block Mode** to block threats in proxy traffic. Block Mode does not start the proxy; start it from the OpenClaw page.

```bash
# 1. Turn on Block Mode from the dashboard, then click Start on the OpenClaw page
# 2. Restart OpenClaw with proxy env vars:

# Linux / macOS
OPENAI_BASE_URL=http://localhost:8742/openai/v1 openclaw gateway

# Windows (PowerShell)
$env:OPENAI_BASE_URL="http://localhost:8742/openai/v1"; openclaw gateway
```

Flow: `Telegram → OpenClaw (plugin monitors) → SecureVector proxy (blocks threats) → LLM Provider`

> To stop using the proxy, stop it on the OpenClaw page, unset the env vars and restart OpenClaw. The plugin keeps monitoring without the proxy.

**Ollama + Open WebUI**

You run Ollama locally and chat through Open WebUI. Point Open WebUI at the SecureVector proxy instead of Ollama directly — every chat message is scanned before reaching your model.

```bash
# Terminal 1: Start SecureVector proxy
securevector-app --proxy --provider ollama --web

# Open WebUI: Settings → Connections
# Set Ollama URL to: http://localhost:8742/ollama
```

Flow: `Open WebUI → SecureVector (scans) → Ollama`

---

## How Scanning Works

<img src="securevector-architecture.svg" alt="SecureVector Architecture" width="100%">

**SecureVector** protects your AI agents at three layers:

- **Pre-install**: the [Skill Scanner](SKILL_SCANNER.md) checks agent skill packages for shell access, network calls, and hidden risks before you install them.
- **Runtime**: every tool call lands in a SHA-256 hash-chained audit log; prompts, responses, and natural-language tool inputs are scanned for injection, data leaks, and unauthorized access ([what it detects](DETECTION.md)).
- **Observe**: the [SIEM Forwarder](siem/README.md) ships threats + audits to your SOC in OCSF 1.3.0 (Splunk, Datadog, Sentinel, Chronicle, QRadar, OTLP, webhook, NDJSON). Metadata-only by default.

100% local: events only leave the machine when you configure a SIEM destination you control.

SecureVector scans traffic in both directions. Input scanning runs on every request by default. Output scanning is optional and can be toggled from the header.

### Input Scanning (User → LLM)

Scans the last user message **before** it reaches the LLM. Always active when the proxy is running.

Detects:
- Prompt injection (instruction override, role manipulation)
- Jailbreak attempts (DAN, hypothetical scenarios)
- Data exfiltration requests (credential seeking, system info gathering)
- Social engineering and manipulation tactics
- System override attempts

### Output Scanning (LLM → User)

Scans LLM responses **before** they reach the client. Toggle with the **Output** button in the header. Sensitive data is automatically redacted when stored.

Detects:
- Credential leakage (API keys, tokens, passwords, SSH keys)
- System prompt exposure (LLM revealing its own instructions)
- PII disclosure (SSN, credit card numbers)
- Jailbreak success indicators (signs the LLM was compromised)
- Encoded or obfuscated malicious content

---

## Threat Modes

**Block Mode** decides what happens to a threat in proxy traffic. Turn it on from the dashboard. It is `block_mode` in `svconfig.yml` and `block_threats` in the settings API. Plugins and SDKs block tool calls on their own, whatever this setting says.

### Log Mode (default)

Threats are detected and recorded in the dashboard. Traffic is **not** interrupted.

### Block Mode

Threats in proxy traffic are **blocked**:
- **Input threats**: stopped before reaching the LLM
- **Output threats**: stopped before reaching the client
- All threats are still logged to the dashboard

---

## AI Analysis (Optional)

SecureVector uses a two-stage detection pipeline.

### Stage 1: Pattern Matching (Default)

- Always active — no configuration needed
- Regex-based community rules + your custom rules
- Processing time: **< 5ms** per scan
- No external dependencies
- Covers 90-97% of known attack patterns

### Stage 2: AI Analysis (Optional)

- Uses a secondary LLM to evaluate flagged input
- Provides semantic understanding beyond regex patterns
- **Runs on input scans only** — output scanning always uses fast regex
- Adds **1-3 seconds** of latency per scan (depends on model and provider)
- Reduces false positives by combining regex confidence (40%) with LLM confidence (60%)

### When to Enable AI Analysis

| Scenario | Recommendation |
|----------|---------------|
| Maximum throughput, minimal latency | Use pattern matching alone |
| Need to reduce false positives | Enable AI Analysis |
| Running Ollama locally | Good option — keeps everything local |
| Can't tolerate added latency | Stay with pattern matching |
| High-security environment | Enable both AI Analysis and Block Mode |

### How to Enable

1. Click **AI Analysis** in the header bar
2. Select a provider (Ollama for fully local, or OpenAI/Anthropic)
3. Click **Test Connection**, then **Save**

---

## Cloud Mode (Optional)

Optionally connect to SecureVector Cloud for multi-stage ML-powered analysis designed to minimize false positives through proprietary threat intelligence. When enabled, scans are routed to the cloud API and results appear in a centralized dashboard in your account.

**What Cloud Mode adds:**
- **Advanced ML-powered threat detection beyond regex**
- Centralized dashboard at [app.securevector.io](https://app.securevector.io)
- **Industry-specific rule creation**
- **Notification system for webhook and email alerts**
- Replaces local AI Analysis when active
- Falls back to local analysis if cloud is unreachable

### Setup

1. **Create Account** — Sign up at [app.securevector.io](https://app.securevector.io) (free tier available)
2. **Get API Key** — Go to Access Management, accept the Terms of Service and Privacy Policy, then create a new API key
3. **Add Key** — Go to `localhost/settings` and add the key you just created on app.securevector.io
4. **Connect** — Click **Cloud Connect** in the header

When connected, scans are routed to `scan.securevector.io` and results appear in both the local dashboard and the cloud dashboard.

---

## Agent Framework Integrations

Every integration has a page under **Connect Agents** in the sidebar:

| Integration | How it connects |
|-------------|-----------------|
| **Claude Code, Codex, Copilot CLI, Cursor, OpenCode, Antigravity** | Guard plugin |
| **OpenClaw** | Guard plugin, plus the proxy when you want Block Mode |
| **Python, Node, LangChain, LangGraph, CrewAI, Hermes** | SDK |
| **n8n** | [n8n community node](https://www.npmjs.com/package/n8n-nodes-securevector) |
| **Anything else (Ollama, Open WebUI, raw HTTP clients)** | LLM proxy |

---

## API Reference

SecureVector exposes a full REST API with interactive documentation:

- **OpenAPI Spec (Swagger)**: `http://localhost:8741/docs` — interactive API explorer with all endpoints, request/response schemas, and try-it-out functionality
- **Analyze endpoint**: `POST /analyze` — scan any text for threats
- **Threat Intel**: `GET /api/threat-intel` — list detected threats
- **Rules**: `GET /api/rules` — list all detection rules
- **Health**: `GET /health` — server status check

---

## Further Reading

- [OpenClaw Setup](OPENCLAW.md) — Plugin install, monitor mode, Block Mode
- [API Specification](API_SPECIFICATION.md) — Full REST API reference with schemas
- [Use Cases & Examples](USECASES.md) — Real-world integration examples
- [MCP Server Guide](MCP_GUIDE.md) — Claude Desktop and Cursor setup
- [Installation Guide](INSTALLATION.md) — Binary installers, service setup
- [SDK Usage](SDK_USAGE.md) — Python SDK reference
- Interactive API docs: `http://localhost:8741/docs`

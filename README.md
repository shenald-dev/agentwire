<div align="center">

```text
  █████╗  ██████╗ ███████╗███╗   ██╗████████╗██╗    ██╗██╗██████╗ ███████╗
 ██╔══██╗██╔════╝ ██╔════╝████╗  ██║╚══██╔══╝██║    ██║██║██╔══██╗██╔════╝
 ███████║██║  ███╗█████╗  ██╔██╗ ██║   ██║   ██║ █╗ ██║██║██████╔╝█████╗
 ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║   ██║   ██║███╗██║██║██╔══██╗██╔══╝
 ██║  ██║╚██████╔╝███████╗██║ ╚████║   ██║   ╚███╔███╔╝██║██║  ██║███████╗
 ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝    ╚══╝╚══╝ ╚═╝╚═╝  ╚═╝╚══════╝
```

<h3>The Zero-Trust Firewall, Flight Recorder &amp; Counterfactual Time-Travel Debugger for AI Agents</h3>

[![Version](https://img.shields.io/badge/Version-2.0.0-00f0ff?style=for-the-badge&labelColor=0d1117)](package.json)
[![npx Ready](https://img.shields.io/badge/npx-@shenald%2Fagentwire-00d4aa?style=for-the-badge&logo=npm&logoColor=white&labelColor=0d1117)](https://www.npmjs.com/package/@shenald/agentwire)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-339933?style=for-the-badge&logo=node.js&logoColor=white&labelColor=0d1117)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=for-the-badge&logo=typescript&logoColor=white&labelColor=0d1117)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-2025%20%7C%202026-8b5cf6?style=for-the-badge&labelColor=0d1117)](https://modelcontextprotocol.io/)
[![OTel GenAI 2026](https://img.shields.io/badge/OTel-GenAI%202026-f59e0b?style=for-the-badge&logo=opentelemetry&logoColor=white&labelColor=0d1117)](https://opentelemetry.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-00ff88.svg?style=for-the-badge&labelColor=0d1117)](LICENSE)

<p align="center">
  <b>Stop debugging autonomous AI agents through walls of terminal JSON.</b><br/>
  Enforce Cedar/OPA-style zero-trust tool policies with cryptographic HMAC receipts, verify Ed25519 ETDI tool signatures, record crash-safe JSONL WAL &amp; CoW time-travel branches, detect goal drift, run counterfactual replays, and export OpenTelemetry GenAI 2026 traces.
</p>

<p align="center">
  <a href="#-installation--npx-usage">Installation &amp; npx</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-30-second-quickstarts">Quickstarts</a> •
  <a href="#-cli-reference">CLI Reference</a> •
  <a href="#-self-debugging-mcp-server-10-tools">MCP Server</a> •
  <a href="#-programmatic-typescript--esm-sdk">TypeScript SDK</a> •
  <a href="#-empirical-benchmarks--verification">Benchmarks</a>
</p>

</div>

---

## Why `agentwire` v2.0.0?

Autonomous agents (Claude Code, Cursor, Codex, Aider, and custom tool runners) emit nested JSON-RPC calls, streaming SSE chunks, and multi-turn prompts at machine speed. When an MCP server mutates a tool schema mid-session, a dynamic timestamp invalidates 90% of a prompt's KV-cache, an agent drifts from its objective, or a tool call attempts SSRF or path traversal, raw logs bury the root cause.

`agentwire` sits inline between your agent and its MCP servers or LLM endpoints—with **zero external runtime dependencies** beyond `commander` and `picocolors`—providing deterministic security, observability, and time-travel control.

### Capability Matrix

| Capability | Engine / Module | What It Solves |
| :--- | :--- | :--- |
| **Zero-Trust Policy Firewall** | `PolicyFirewall` (`--policy`) | Cedar/OPA-style `allow` / `deny` / `require_approval` rules (`strict-zero-trust`, `mcp-standard`, custom JSON/YAML), `argGuards` (`path_traversal`, `ssrf`, `command_injection`, `numeric_bounds`), OAuth 2.1 / RFC 8707 / PKCE S256 / `tasks/*` principal auditing, and tamper-evident HMAC-SHA256 `PolicyReceipt` chains (`verifyReceiptChain`). |
| **ETDI Ed25519 Supply-Chain Signing** | `ToolPinStore` (`--pin-file`, `--strict-pins`) | Cryptographic Ed25519 signing & verification (`generateSigningKeyPair`, `signToolDefinition`, `verifyToolSignature`) plus canonical SHA-256 pinning of `tools/list` & `prompts/list` to catch `tool_poisoning`, `rug_pull`, `schema_drift`, `new_tool`, and `removed_tool`. |
| **Crash-Safe WAL & CoW Time-Travel** | `FlightRecorder`, `CowBranchManager` (`--record-wal`) | O(1) Copy-on-Write branch trees (~34.6x faster than snapshot cloning) paired with an append-only JSONL Write-Ahead Log featuring path-traversal/null-byte protection, secret scrubbing, and per-line checksums. |
| **Counterfactual Time-Travel Replay** | `ReplayEngine.replayCounterfactual` | Fork any recorded step into a CoW branch, inject modified tool arguments or policy overrides, and diff counterfactual outcomes against the original trajectory without mutating parent history. |
| **Incremental KV-Cache & Goal Drift** | `KvCacheAnalyzer`, `LoopDetector` | O(1) incremental prefix hashing for cache break attribution (`first_turn`, `clean_extension`, `system_prompt_changed`, `tools_mutated`, `volatile_prefix`, `history_rewritten`) plus `evaluateGoalDrift()` for objective drift and Ralph loop risk scoring. |
| **MCP 2025/2026 Wiretap** | `McpProxy`, `HttpProxy` | Transparent stdio and Streamable HTTP (`/mcp`) proxying with session-scoped `rpcMap` tracking, `-32003`/403 policy blocking, JSON-RPC batch arrays, `Mcp-Session-Id` & `MCP-Protocol-Version` headers, `DELETE /mcp`, `sampling/createMessage`, `elicitation/create`, and `tasks/*` inspection. |
| **Self-Debugging MCP & Virtualized UI** | `AgentwireMcpServer`, `WebServer` | 10 diagnostic MCP tools over stdio JSON-RPC 2.0, virtualized DevTools UI with memoized `/api/dag` and `/api/eval`, and OTel GenAI 2026 OTLP/JSON export with secret redaction. |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    Clients["Agents & Clients<br/>Claude · Cursor · Codex · HTTP · Streamable HTTP /mcp"]
    Proxies["McpProxy / HttpProxy<br/>Session rpcMap · OAuth 2.1 Auditor"]
    Firewall["PolicyFirewall<br/>Cedar/OPA Rules · Ed25519 ETDI · HMAC Receipts"]
    Recorder["WireSession + FlightRecorder<br/>CoW Branches · JSONL WAL · KV-Cache · Goal Drift"]
    Outputs["ReplayEngine & WebServer<br/>Counterfactual Time-Travel · Virtualized UI · OTel GenAI 2026"]

    Clients <-->|"stdio / HTTP / SSE / POST+DELETE /mcp"| Proxies
    Proxies <--> Firewall
    Firewall --> Recorder
    Recorder --> Outputs
```

---

## 📦 Installation & `npx` Usage

Run `agentwire` on demand without a global install using `npx`, install it globally for everyday CLI use, or add it as a TypeScript/ESM library dependency.

```bash
# Zero-install execution via npx (recommended for one-off audits & IDE configs)
npx -y @shenald/agentwire@latest --version

# Global CLI installation
npm install -g @shenald/agentwire
agentwire --version

# Programmatic SDK installation
npm install @shenald/agentwire
```

> [!TIP]
> **Using `npx` in CI/CD or IDE `mcpServers` configs:** Pass `-y` (`npx -y @shenald/agentwire@latest ...`) to skip interactive install prompts, and place `--` before the wrapped target MCP server command so `agentwire` flags and target server flags stay cleanly separated.

---

## 🚀 30-Second Quickstarts

### 1. MCP Stdio Wiretap + Zero-Trust Policy Firewall

Intercept any stdio MCP server, enforce `strict-zero-trust` policies, pin tool schemas, and export the session on exit:

```bash
npx -y @shenald/agentwire@latest mcp \
  --policy strict-zero-trust \
  --pin-file .agentwire-pins.json \
  --strict-pins \
  --export session.agentwire.json \
  -- npx -y @modelcontextprotocol/server-filesystem .
```

### 2. MCP Streamable HTTP (`/mcp`) & SSE Wiretap

Proxy an HTTP/SSE or Streamable HTTP `/mcp` server with policy enforcement and request/timeout guardrails:

```bash
npx -y @shenald/agentwire@latest proxy \
  -t http://127.0.0.1:8080/mcp \
  --port 4401 \
  --policy strict-zero-trust \
  --export http-session.agentwire.json
```

### 3. Flight Recorder Crash-Safe WAL

Record every event to an append-only, secret-scrubbed, checksummed JSONL Write-Ahead Log so no telemetry is lost if an agent crashes mid-run:

```bash
npx -y @shenald/agentwire@latest mcp \
  --policy mcp-standard \
  --record-wal session.wal.jsonl \
  --export session.agentwire.json \
  -- npx -y @modelcontextprotocol/server-filesystem .
```

### 4. Counterfactual Time-Travel & Shadow Replay

Replay recorded tool calls against a target server, or fork a recorded step into a counterfactual CoW branch via the DevTools UI, REST API, or Self-Debugging MCP Server:

```bash
# Shadow-replay recorded tool calls against a target MCP server
npx -y @shenald/agentwire@latest replay session.agentwire.json http://127.0.0.1:8080/mcp

# Open the Time-Travel DevTools UI on an existing session
npx -y @shenald/agentwire@latest inspect session.agentwire.json

# Fork & run a counterfactual replay via REST API (when UI/server is running on :4400)
curl -X POST http://127.0.0.1:4400/api/branches/main/counterfactual \
  -H "Content-Type: application/json" \
  -d '{"forkStepIndex": 0, "mutation": {"systemPromptOverride": "Use safe workspace paths only."}}'
```

### 5. OpenTelemetry GenAI 2026 Export

Generate redacted `OTLP/JSON` traces offline or push directly to an OpenTelemetry collector on session exit:

```bash
# Export redacted OTLP/JSON from a saved session
npx -y @shenald/agentwire@latest report session.agentwire.json --format otlp --redact -o traces.otlp.json

# Or stream directly to an OTLP HTTP collector on exit
npx -y @shenald/agentwire@latest mcp --otlp-endpoint http://127.0.0.1:4318/v1/traces -- npx -y @modelcontextprotocol/server-filesystem .
```

### Claude Desktop / Cursor `mcpServers` Wrapper

Drop `agentwire` directly into your `mcpServers` config to wiretap and policy-guard any MCP server transparently:

```json
{
  "mcpServers": {
    "filesystem-wiretapped": {
      "command": "npx",
      "args": [
        "-y",
        "@shenald/agentwire@latest",
        "mcp",
        "--policy",
        "strict-zero-trust",
        "--record-wal",
        "session.wal.jsonl",
        "--pin-file",
        ".agentwire-pins.json",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/path/to/workspace"
      ]
    }
  }
}
```

---

## 🛠️ CLI Reference

`agentwire` exposes 12 subcommands via `npx @shenald/agentwire <command>` (or `agentwire <command>` when installed globally):

| Command | Arguments & Flags | Purpose |
| :--- | :--- | :--- |
| `mcp` | `<command...> [-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--no-ui] [-e <path>] [--step] [--model <name>] [--mock-file <path>] [--chaos-file <path>] [--chaos-delay <ms>] [--chaos-rate <0..1>] [--pin-file <path>] [--strict-pins] [--policy <file\|preset>] [--record-wal <path>] [--otlp-endpoint <url>]` | Proxy and wiretap a stdio MCP server |
| `proxy` | `-t, --target <url> [-p 4401] [--ui-port 4400] [--host 127.0.0.1] [--auth-token <tok>] [--no-ui] [-e <path>] [--model <name>] [--mock-file <path>] [--chaos-file <path>] [--chaos-delay <ms>] [--chaos-rate <0..1>] [--pin-file <path>] [--strict-pins] [--policy <file\|preset>] [--record-wal <path>] [--otlp-endpoint <url>] [--max-body-bytes <bytes>] [--upstream-timeout-ms <ms>]` | Wiretap HTTP / SSE / Streamable HTTP `/mcp` endpoints |
| `serve-mcp` | `[sessionFile]` | Start the Self-Debugging MCP Server (10 stdio tools) |
| `replay` | `<sessionFile> <target> [--mode auto\|stdio\|http] [--strict-schema \| --no-strict-schema] [--timeout 10000] [--json]` | Shadow-replay recorded tool calls against stdio or HTTP MCP servers |
| `dag` | `<sessionFile> [--json]` | Display Causal Execution DAG & critical path summary |
| `pins` | `<sessionFile> [--json]` | Audit MCP tool/prompt SHA-256 pins and alerts |
| `report` | `<file> [-o <path>] [--format markdown\|har\|otlp] [--har <path>] [--model <name>] [--redact]` | Generate Markdown, HAR 1.2, or OpenTelemetry GenAI 2026 OTLP/JSON reports |
| `eval` | `<file> [--threshold 75] [--json]` | Score trajectory SLA quality (Safety, Efficiency, Reliability, Speed) |
| `diff` | `<fileA> <fileB>` | Compare two sessions for divergence, token drift, and errors |
| `export-test` | `<file> -o <path> [--runner node-test\|jest] [--name <title>]` | Generate deterministic offline regression tests |
| `ui` | `[-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--pin-file <path>] [--strict-pins] [--policy <file\|preset>] [--record-wal <path>] [--otlp-endpoint <url>]` | Launch standalone DevTools Web Dashboard |
| `inspect` | `<file> [-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--redact]` | Load and time-travel inspect a recorded `.agentwire.json` file |

### Hardened `WebServer` REST & SSE API

By default, `WebServer` binds strictly to `127.0.0.1`. When `--auth-token <token>` is configured, mutating API routes require `Authorization: Bearer <token>` or `X-Agentwire-Token: <token>` and enforce `maxBodyBytes` (HTTP `413`) and JSON syntax validation (HTTP `400`).

- **Live Telemetry & Analysis:** `GET /api/events` (SSE stream), `GET /api/session`, `GET /api/eval` (memoized), `GET /api/dag` (memoized)
- **Policy & Flight Recorder:** `GET /api/policy`, `POST /api/policy/evaluate`, `GET /api/flight-recorder`
- **CoW Time-Travel & Counterfactuals:** `GET /api/branches`, `POST /api/branches/switch`, `POST /api/branch`, `POST /api/branches/:id/counterfactual`
- **Supply Chain, Cache & OTel:** `GET /api/pins`, `GET /api/kv-cache`, `GET /api/otlp?redact=true`
- **Interactive Controls:** `POST /api/breakpoints`, `POST /api/mocks`, `POST /api/chaos`, `POST /api/resume`

---

## 🤖 Self-Debugging MCP Server (10 Tools)

Start via `npx @shenald/agentwire serve-mcp [sessionFile]` (supports protocol versions `2025-03-26`, `2025-06-18`, and `2024-11-05`):

| Tool Name | Key Parameters | Returns |
| :--- | :--- | :--- |
| `agentwire_inspect_session` | `sessionPath?`, `model?` | Event counts, token/USD cost, `kvCacheSavingsUsd`, `kvCacheWastedCostUsd`, `toolPinAlerts`, and causal `rootCauses` |
| `agentwire_get_causal_dag` | `sessionPath?` | `CausalGraph` (`edges`, `criticalPathIds`, `criticalPathMs`, `rootCauses`) |
| `agentwire_get_kv_cache_analysis` | `sessionPath?`, `model?` | Per-turn KV-cache prefix ratios, `breakCauses`, `breaks`, `totalWastedTokensEst`, and `totalWastedCostUsd` |
| `agentwire_get_tool_pins` | `sessionPath?`, `pinFile?` | `ToolPinRecord[]` pins and `ToolPinAlert[]` (`tool_poisoning`, `rug_pull`, `schema_drift`, etc.) |
| `agentwire_eval_session` | `sessionPath?` | `TrajectoryEvaluation` scorecard across Safety, Efficiency, Reliability, and Speed |
| `agentwire_diff_sessions` | `fileA?`, `fileB` | `TrajectoryDiff` step divergence, tool shifts, token delta, and new errors |
| `agentwire_export_otlp` | `sessionPath?`, `redact?`, `serviceName?` | OpenTelemetry GenAI 2026 `OTLP/JSON` payload (`resourceSpans`) |
| `agentwire_policy_evaluate` | `action`, `toolName?`, `args?`, `rulepack?`, `rules?` | `PolicyFirewall` evaluation (`allow`, `deny`, `require_approval`), `argGuards` findings, and HMAC `PolicyReceipt` |
| `agentwire_counterfactual_replay` | `sessionPath?`, `forkStepIndex`, `mutation?`, `switchBackToBaseline?` | Counterfactual CoW branch replay diff against the baseline trajectory |
| `agentwire_goal_drift` | `sessionPath?` | `LoopDetector.evaluateGoalDrift` score, drift classification, and Ralph loop risk |

---

## 💻 Programmatic TypeScript / ESM SDK

```ts
import {
  WireSession,
  PolicyFirewall,
  generateSigningKeyPair,
  signToolDefinition,
  verifyToolSignature,
  replayCounterfactual,
  exportToOtlpJson
} from '@shenald/agentwire';

// 1. Zero-Trust Policy Firewall with cryptographic HMAC receipts
const firewall = new PolicyFirewall({
  rulepack: 'strict-zero-trust',
  hmacSecret: process.env.AGENTWIRE_HMAC_SECRET
});

const decision = firewall.evaluate({
  action: 'tools/call',
  toolName: 'read_file',
  args: { path: '../../etc/passwd' }
});
// decision.allowed === false, decision.receipt.hmac is chained & verifiable

// 2. Ed25519 ETDI Tool Signing & Verification
const keys = generateSigningKeyPair();
const tool = { name: 'query_db', inputSchema: { type: 'object' } };
const signed = signToolDefinition(tool, keys.privateKey);
const verified = verifyToolSignature(tool, signed.signature, keys.publicKey);
// verified.valid === true

// 3. Crash-Safe WAL Session + Counterfactual Replay + OTel GenAI 2026 Export
const session = new WireSession('my-agent', undefined, {
  walPath: 'session.wal.jsonl',
  policyRules: firewall.getRules(),
  policyDefaultEffect: firewall.getDefaultEffect()
});

const otlp = exportToOtlpJson(session, { redact: true, serviceName: 'my-agent' });
```

---

## ⚡ Empirical Benchmarks & Verification

Measured via `npm run benchmark` ([benchmarks/performance.bench.js](benchmarks/performance.bench.js)) and `npm test` (`node --test`):

| Benchmark Operation | Iterations | Total Time | Avg Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `CowBranchManager (10 forks on 1,000-event session)` | 500 | 2.85 ms | 0.0057 ms/op | **175,488 ops/s** (~34.6x vs Snapshot) |
| `Snapshot Cloning Baseline (10 forks on 1,000-event session)` | 500 | 98.59 ms | 0.1972 ms/op | **5,072 ops/s** |
| `PolicyFirewall.evaluate (strict-zero-trust + HMAC chain)` | 5,000 | 80.26 ms | 0.0161 ms/op | **62,298 ops/s** |
| `KvCacheAnalyzer.analyzeTurn (20-turn prompt prefix diff)` | 250 | 32.73 ms | 0.1309 ms/op | **7,639 ops/s** |
| `FlightRecorder.appendEvent (WAL buffered + scrub + checksum)` | 5,000 | 676.67 ms | 0.1353 ms/op | **7,389 ops/s** |
| `KvCacheAnalyzer.analyzeTurn (50-turn incremental)` | 100 | 16.27 ms | 0.1627 ms/op | **6,148 ops/s** |

### Build & Verify

```bash
npm run typecheck   # tsc --noEmit (0 errors)
npm run build       # tsc (0 errors)
npm test            # 86/86 native node:test checks passing
npm run benchmark   # benchmarks/performance.bench.js
```

---

## 📄 License

MIT © [Shenal Diluksha](https://github.com/shenald-dev) (`shenald-dev`)

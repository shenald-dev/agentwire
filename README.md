<div align="center">

```text
  █████╗  ██████╗ ███████╗███╗   ██╗████████╗██╗    ██╗██╗██████╗ ███████╗
 ██╔══██╗██╔════╝ ██╔════╝████╗  ██║╚══██╔══╝██║    ██║██║██╔══██╗██╔════╝
 ███████║██║  ███╗█████╗  ██╔██╗ ██║   ██║   ██║ █╗ ██║██║██████╔╝█████╗
 ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║   ██║   ██║███╗██║██║██╔══██╗██╔══╝
 ██║  ██║╚██████╔╝███████╗██║ ╚████║   ██║   ╚███╔███╔╝██║██║  ██║███████╗
 ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝    ╚══╝╚══╝ ╚═╝╚═╝  ╚═╝╚══════╝
```

### ⚡ v2.0.0 — The Zero-Trust Firewall, Flight Recorder & Counterfactual Time-Travel Debugger for AI Agents

[![Version](https://img.shields.io/badge/Version-2.0.0-00f0ff?style=for-the-badge&labelColor=0d1117)](package.json)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-339933?style=for-the-badge&logo=node.js&logoColor=white&labelColor=0d1117)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=for-the-badge&logo=typescript&logoColor=white&labelColor=0d1117)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-2025%20%7C%202026-8b5cf6?style=for-the-badge&labelColor=0d1117)](https://modelcontextprotocol.io/)
[![OTel GenAI 2026](https://img.shields.io/badge/OTel-GenAI%202026-f59e0b?style=for-the-badge&logo=opentelemetry&logoColor=white&labelColor=0d1117)](https://opentelemetry.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-00ff88.svg?style=for-the-badge&labelColor=0d1117)](LICENSE)

<p align="center">
  <b>Stop debugging AI agents through walls of terminal JSON.</b><br/>
  Enforce Cedar/OPA-style zero-trust tool policies with cryptographic HMAC receipts, verify Ed25519 ETDI tool signatures, record crash-safe JSONL WAL &amp; CoW time-travel branches, detect goal drift, run counterfactual replays, and export OpenTelemetry GenAI 2026 traces.
</p>

</div>

---

## ⚡ Why `agentwire` v2.0.0?

Autonomous agents (Claude Code, Cursor, Codex, Aider, custom tool runners) emit nested JSON-RPC calls, streaming SSE chunks, and multi-turn prompts at machine speed. When an MCP server mutates a tool schema mid-session, a dynamic timestamp invalidates 90% of a prompt's KV-cache, an agent drifts from its objective, or a tool call attempts SSRF or path traversal, raw logs bury the root cause.

`agentwire` sits inline between your agent and its MCP servers or LLM endpoints—with zero external runtime dependencies beyond `commander` and `picocolors`—providing:

- **Zero-Trust Policy Firewall (`PolicyFirewall`):** Cedar/OPA-inspired rule engine (`strict-zero-trust`, `mcp-standard`, or custom JSON/YAML rules) with `allow`, `deny`, and `require_approval` decisions, `argGuards` (`path_traversal`, `ssrf`, `command_injection`, `numeric_bounds`), OAuth 2.1 / RFC 8707 / PKCE S256 / `tasks/*` principal continuity auditing, and tamper-evident HMAC-SHA256 `PolicyReceipt` chains (`verifyReceiptChain`).
- **ETDI Ed25519 Supply-Chain Signing (`ToolPinStore`):** Cryptographic Ed25519 signing and verification (`generateSigningKeyPair`, `signToolDefinition`, `verifyToolSignature`) alongside SHA-256 canonical pinning of `tools/list` and `prompts/list` to catch `tool_poisoning`, `rug_pull`, `schema_drift`, `new_tool`, and `removed_tool` mutations.
- **Flight Recorder CoW & Crash-Safe WAL (`FlightRecorder`, `CowBranchManager`):** O(1) Copy-on-Write branch trees (~34.6x faster than snapshot cloning) paired with an append-only JSONL Write-Ahead Log (`--record-wal`) featuring path-traversal/null-byte protection, secret scrubbing, and per-line checksums.
- **Counterfactual Time-Travel Replay (`ReplayEngine.replayCounterfactual`):** Fork any recorded step into a CoW branch, inject modified tool arguments or policy overrides, and compare counterfactual outcomes against the original trajectory without mutating parent history.
- **Incremental KV-Cache & Goal Drift (`KvCacheAnalyzer`, `LoopDetector`):** Incremental prefix hashing for O(1) per-turn cache break attribution (`first_turn`, `clean_extension`, `system_prompt_changed`, `tools_mutated`, `volatile_prefix`, `history_rewritten`) plus `evaluateGoalDrift()` for objective drift and Ralph loop risk scoring.
- **MCP 2025/2026 Wiretap (`McpProxy`, `HttpProxy`):** Transparent stdio and Streamable HTTP (`/mcp`) proxying with session-scoped `rpcMap` tracking, `-32003`/403 policy blocking, JSON-RPC batch arrays, `Mcp-Session-Id` & `MCP-Protocol-Version` headers, `DELETE /mcp`, `sampling/createMessage`, `elicitation/create`, and `tasks/*` inspection.
- **Self-Debugging MCP Server (`AgentwireMcpServer`) & Virtualized UI (`WebServer`):** 10 diagnostic MCP tools over stdio JSON-RPC 2.0, virtualized DevTools UI with memoized `/api/dag` and `/api/eval`, and OTel GenAI 2026 OTLP/JSON export with secret redaction.

---

## 🏗️ Architecture (v2.0.0)

```mermaid
flowchart LR
    Clients["Agents & Clients<br/>Claude / Cursor / Codex / HTTP / Streamable HTTP /mcp"]
    Proxies["McpProxy / HttpProxy<br/>Session rpcMap · OAuth 2.1 Auditor"]
    Firewall["PolicyFirewall<br/>Cedar/OPA Rules · Ed25519 ETDI · Cryptographic Receipts"]
    Recorder["WireSession + FlightRecorder<br/>CoW Branches · JSONL WAL · Incremental KV-Cache · Goal Drift"]
    Outputs["ReplayEngine & WebServer<br/>Counterfactual Time-Travel · Virtualized UI · OTLP GenAI 2026"]

    Clients <-->|"stdio / HTTP / SSE / POST+DELETE /mcp"| Proxies
    Proxies <--> Firewall
    Firewall --> Recorder
    Recorder --> Outputs
```

---

## 🚀 <60-Second Quickstart

Run directly with `npx` or install globally:

```bash
npm install -g @shenald/agentwire
# or run on demand:
npx @shenald/agentwire --version
```

```bash
# 1. Wiretap a stdio MCP server with Zero-Trust Policy Firewall + Crash-Safe WAL
npx @shenald/agentwire mcp --policy strict-zero-trust --record-wal session.wal.jsonl --pin-file .agentwire-pins.json --export session.agentwire.json -- npx -y @modelcontextprotocol/server-filesystem .

# 2. Wiretap a Streamable HTTP (/mcp) or SSE MCP endpoint with Policy Firewall & WAL
npx @shenald/agentwire proxy -t http://127.0.0.1:8080/mcp --port 4401 --policy strict-zero-trust --record-wal http-session.wal.jsonl --export http-session.agentwire.json

# 3. Start the Self-Debugging MCP Server (10 stdio tools)
npx @shenald/agentwire serve-mcp session.agentwire.json

# 4. Shadow-replay recorded tool calls against a target MCP server
npx @shenald/agentwire replay session.agentwire.json http://127.0.0.1:8080/mcp

# 5. Inspect Causal Execution DAG & critical path
npx @shenald/agentwire dag session.agentwire.json

# 6. Audit SHA-256 / Ed25519 tool pins & rug-pull alerts
npx @shenald/agentwire pins session.agentwire.json

# 7. Export redacted OpenTelemetry GenAI 2026 OTLP/JSON traces
npx @shenald/agentwire report session.agentwire.json --format otlp --redact -o traces.otlp.json
```

### Claude Desktop / Cursor `mcpServers` Wrapper

```json
{
  "mcpServers": {
    "filesystem-wiretapped": {
      "command": "npx",
      "args": [
        "-y",
        "@shenald/agentwire",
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

`agentwire` provides 12 subcommands via `node ./bin/agentwire.js <command>` (or `npx @shenald/agentwire <command>`):

| Command | Arguments & Key Flags | Purpose |
| :--- | :--- | :--- |
| `mcp` | `<command...> [-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--no-ui] [-e <path>] [--step] [--model <name>] [--policy <file\|preset>] [--record-wal <path>] [--pin-file <path>] [--strict-pins] [--mock-file <path>] [--chaos-file <path>] [--chaos-delay <ms>] [--chaos-rate <0..1>] [--otlp-endpoint <url>]` | Proxy and wiretap a stdio MCP server |
| `proxy` | `-t, --target <url> [-p 4401] [--ui-port 4400] [--host 127.0.0.1] [--auth-token <tok>] [--no-ui] [-e <path>] [--model <name>] [--policy <file\|preset>] [--record-wal <path>] [--pin-file <path>] [--strict-pins] [--mock-file <path>] [--chaos-file <path>] [--chaos-delay <ms>] [--chaos-rate <0..1>] [--otlp-endpoint <url>] [--max-body-bytes <bytes>] [--upstream-timeout-ms <ms>]` | Wiretap HTTP / SSE / Streamable HTTP `/mcp` endpoints |
| `serve-mcp` | `[sessionFile]` | Start the Self-Debugging MCP Server (10 stdio tools) |
| `replay` | `<sessionFile> <target> [--mode auto\|stdio\|http] [--strict-schema \| --no-strict-schema] [--timeout 10000] [--json]` | Shadow-replay recorded tool calls against stdio or HTTP MCP servers |
| `dag` | `<sessionFile> [--json]` | Display Causal Execution DAG & critical path summary |
| `pins` | `<sessionFile> [--json]` | Audit MCP tool/prompt SHA-256 pins and alerts |
| `report` | `<file> [-o <path>] [--format markdown\|har\|otlp] [--har <path>] [--model <name>] [--redact]` | Generate Markdown, HAR 1.2, or OpenTelemetry GenAI 2026 OTLP/JSON reports |
| `eval` | `<file> [--threshold 75] [--json]` | Score trajectory SLA quality (Safety, Efficiency, Reliability, Speed) |
| `diff` | `<fileA> <fileB>` | Compare two sessions for divergence, token drift, and errors |
| `export-test` | `<file> -o <path> [--runner node-test\|jest] [--name <title>]` | Generate deterministic offline regression tests |
| `ui` | `[-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--policy <file\|preset>] [--record-wal <path>] [--pin-file <path>] [--strict-pins] [--otlp-endpoint <url>]` | Launch standalone DevTools Web Dashboard |
| `inspect` | `<file> [-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--redact]` | Load and time-travel inspect a recorded `.agentwire.json` file |

### Hardened `WebServer` Endpoints & Auth

By default, `WebServer` binds strictly to `127.0.0.1`. When `--auth-token <token>` is configured, mutating API routes require `Authorization: Bearer <token>` or `X-Agentwire-Token: <token>` and enforce `maxBodyBytes` (HTTP `413`) and JSON syntax checks (HTTP `400`).

Key v2.0.0 REST & SSE endpoints:
- `GET /api/events` (SSE stream), `GET /api/session`, `GET /api/eval` (memoized), `GET /api/dag` (memoized)
- `GET /api/policy`, `POST /api/policy/evaluate`, `GET /api/flight-recorder`
- `GET /api/branches`, `POST /api/branches/switch`, `POST /api/session/branch`, `POST /api/branches/:id/counterfactual`
- `GET /api/pins`, `GET /api/kv-cache`, `GET /api/otlp?redact=true`
- `POST /api/breakpoints`, `POST /api/mocks`, `POST /api/chaos`, `POST /api/session/resume`

---

## 🤖 Self-Debugging MCP Server (10 Tools)

Start via `agentwire serve-mcp [sessionFile]` (supports protocol versions `2025-03-26`, `2025-06-18`, and `2024-11-05`):

| Tool Name | Key Parameters | Returns |
| :--- | :--- | :--- |
| `agentwire_inspect_session` | `sessionPath?`, `model?` | Event counts, token/USD cost, `kvCacheSavingsUsd`, `kvCacheWastedCostUsd`, `toolPinAlerts`, and causal `rootCauses` |
| `agentwire_get_causal_dag` | `sessionPath?` | `CausalGraph` (`edges`, `criticalPathIds`, `criticalPathMs`, `rootCauses`) |
| `agentwire_get_kv_cache_analysis` | `sessionPath?`, `model?` | Per-turn KV-cache prefix ratios, `breakCauses`, `breaks`, `totalWastedTokensEst`, and `totalWastedCostUsd` |
| `agentwire_get_tool_pins` | `sessionPath?`, `pinFile?` | `ToolPinRecord[]` pins and `ToolPinAlert[]` (`tool_poisoning`, `rug_pull`, `schema_drift`, etc.) |
| `agentwire_eval_session` | `sessionPath?` | `TrajectoryEvaluation` scorecard across Safety, Efficiency, Reliability, and Speed |
| `agentwire_diff_sessions` | `fileA?`, `fileB` | `TrajectoryDiff` step divergence, tool shifts, token delta, and new errors |
| `agentwire_export_otlp` | `sessionPath?`, `redact?`, `serviceName?` | OpenTelemetry GenAI 2026 `OTLP/JSON` payload (`resourceSpans`) |
| `agentwire_policy_evaluate` | `toolName`, `arguments?`, `preset?` | `PolicyFirewall` evaluation (`allow`, `deny`, `require_approval`), `argGuards` findings, and HMAC `PolicyReceipt` |
| `agentwire_counterfactual_replay` | `sessionPath?`, `branchId?`, `stepIndex`, `overrideArgs?` | Counterfactual CoW branch replay diff against the baseline trajectory |
| `agentwire_goal_drift` | `sessionPath?`, `goal` | `LoopDetector.evaluateGoalDrift` score, drift classification, and Ralph loop risk |

---

## 📦 Programmatic TypeScript / ESM API

```ts
import {
  WireSession,
  PolicyFirewall,
  FlightRecorder,
  CowBranchManager,
  ToolPinStore,
  generateSigningKeyPair,
  signToolDefinition,
  verifyToolSignature,
  KvCacheAnalyzer,
  LoopDetector,
  ReplayEngine,
  replayCounterfactual,
  exportToOtlpJson
} from '@shenald/agentwire';

// 1. Zero-Trust Policy Firewall + Crash-Safe WAL Flight Recorder
const firewall = new PolicyFirewall({ preset: 'strict-zero-trust' });
const decision = firewall.evaluate({
  toolName: 'read_file',
  arguments: { path: '../../etc/passwd' }
});

// 2. Ed25519 ETDI Tool Signing
const keys = generateSigningKeyPair();
const signed = signToolDefinition({ name: 'query_db', inputSchema: { type: 'object' } }, keys.privateKey);
const verified = verifyToolSignature(signed, keys.publicKey);

// 3. CoW Branching & Counterfactual Replay
const session = new WireSession('my-agent', undefined, {
  policyFirewall: firewall,
  walPath: 'session.wal.jsonl'
});

const otlp = exportToOtlpJson(session, { redact: true, serviceName: 'my-agent' });
```

---

## ⚡ Empirical Benchmarks & Test Suite

Measured via `npm run benchmark` (`benchmarks/performance.bench.js`) and `npm test` (`node --test`):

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
npm test            # 84/84 native node:test checks passing (69 v1 + 15 v2)
npm run benchmark   # benchmarks/performance.bench.js
```

---

## 📄 License

MIT © [Shenal Diluksha](https://github.com/shenald-dev) (`shenald-dev`)

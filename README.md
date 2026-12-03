<div align="center">

```text
  █████╗  ██████╗ ███████╗███╗   ██╗████████╗██╗    ██╗██╗██████╗ ███████╗
 ██╔══██╗██╔════╝ ██╔════╝████╗  ██║╚══██╔══╝██║    ██║██║██╔══██╗██╔════╝
 ███████║██║  ███╗█████╗  ██╔██╗ ██║   ██║   ██║ █╗ ██║██║██████╔╝█████╗
 ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║   ██║   ██║███╗██║██║██╔══██╗██╔══╝
 ██║  ██║╚██████╔╝███████╗██║ ╚████║   ██║   ╚███╔███╔╝██║██║  ██║███████╗
 ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝    ╚══╝╚══╝ ╚═╝╚═╝  ╚═╝╚══════╝
```

### ⚡ The Wireshark & Live Time-Travel Debugger for AI Agents & MCP Workflows

[![Version](https://img.shields.io/npm/v/@shenald/agentwire.svg?style=for-the-badge&color=00f0ff&labelColor=0d1117)](https://www.npmjs.com/package/@shenald/agentwire)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-339933?style=for-the-badge&logo=node.js&logoColor=white&labelColor=0d1117)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=for-the-badge&logo=typescript&logoColor=white&labelColor=0d1117)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-2024--11--05%20%7C%202025--03--26%20%7C%202025--06--18-8b5cf6?style=for-the-badge&labelColor=0d1117)](https://modelcontextprotocol.io/)
[![OpenTelemetry GenAI](https://img.shields.io/badge/OpenTelemetry-GenAI_OTLP-f59e0b?style=for-the-badge&logo=opentelemetry&logoColor=white&labelColor=0d1117)](https://opentelemetry.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-00ff88.svg?style=for-the-badge&labelColor=0d1117)](LICENSE)

<p align="center">
  <b>Stop debugging AI agents through walls of terminal JSON.</b><br/>
  Wiretap stdio &amp; Streamable HTTP (<code>/mcp</code>) traffic, pin MCP tools against rug pulls &amp; poisoning, attribute KV-cache breaks, trace O(n) Causal DAGs, replay trajectories against live servers, export OpenTelemetry GenAI traces, and let agents self-debug via MCP.
</p>

</div>

---

## ⚡ Why `agentwire` v1.0.0?

Autonomous agents (Claude Code, Cursor, Codex, Aider, custom tool runners) emit nested JSON-RPC calls, streaming SSE chunks, and multi-turn prompts at machine speed. When an MCP server mutates a tool schema mid-session, a dynamic timestamp invalidates 90% of a prompt's KV-cache, or an agent enters a parametric retry loop, raw logs bury the root cause.

`agentwire` sits inline between your agent and its MCP servers or LLM endpoints—with zero external runtime dependencies beyond `commander` and `picocolors`—providing:

- **MCP 2024-11-05 / 2025-03-26 / 2025-06-18 Wiretap:** Transparent stdio (`McpProxy`) and HTTP / SSE / Streamable HTTP `/mcp` (`HttpProxy`) proxying with JSON-RPC batch arrays, `Mcp-Session-Id` & `MCP-Protocol-Version` headers, `DELETE /mcp`, `sampling/createMessage`, `elicitation/create`, and `tasks/*` inspection.
- **MCP Supply-Chain Pinning (`ToolPinStore`):** SHA-256 canonical hashing of `tools/list` and `prompts/list` definitions to catch `tool_poisoning`, `rug_pull`, `schema_drift`, `new_tool`, and `removed_tool` mutations, with optional `--strict-pins` quarantine.
- **KV-Cache & Prefix Attribution (`KvCacheAnalyzer`):** Canonicalizes multi-turn prompts, classifies cache misses (`first_turn`, `clean_extension`, `system_prompt_changed`, `tools_mutated`, `volatile_prefix`, `history_rewritten`), and estimates `wastedCostUsdEst`.
- **O(n) Causal Execution DAG (`CausalDagAnalyzer`):** Hash-indexed RPC pairing, tool provenance, error cascade links, branch forks, critical path latency (`criticalPathMs`), and root-cause extraction.
- **Non-Destructive Time-Travel Branching (`WireSession`):** Fork any recorded step into an isolated branch (`branchFromStep` / `switchBranch`) without mutating parent trajectories.
- **Unified Security & Loop Guard (`SecurityAuditor`, `SecretScrubber`, `LoopDetector`):** Real-time prompt injection, SSRF, elicitation credential harvesting, unified secret scanning/redaction, and exact/multi-period/fuzzy (`>=75%` Jaccard)/monotonic parametric loop detection.
- **Deterministic Shadow Replay (`ReplayEngine`):** Re-drive recorded `tools/call` trajectories against stdio commands or Streamable HTTP endpoints (`match`, `schema_drift`, `value_diff`, `error`, `timeout`).
- **Self-Debugging MCP Server (`AgentwireMcpServer`):** Expose 7 diagnostic tools over stdio JSON-RPC 2.0 so coding agents can inspect sessions, causal DAGs, KV-cache breaks, pins, eval scores, diffs, and OTLP traces directly.
- **OpenTelemetry GenAI & O(n) Exporters:** Export standard `OTLP/JSON` (`resourceSpans` -> `scopeSpans` -> `spans`), HAR 1.2, Markdown reports, and standalone `node:test` / `jest` regression tests.

---

## 🚀 <60-Second Quickstart

Run directly with `npx` or install globally:

```bash
npm install -g @shenald/agentwire
# or run on demand:
npx @shenald/agentwire --version
```

```bash
# 1. Wiretap any stdio MCP server + open DevTools UI (http://127.0.0.1:4400)
npx @shenald/agentwire mcp --pin-file .agentwire-pins.json --export session.agentwire.json -- npx -y @modelcontextprotocol/server-filesystem .

# 2. Wiretap a Streamable HTTP (/mcp) or SSE MCP endpoint
npx @shenald/agentwire proxy -t http://127.0.0.1:8080/mcp --port 4401 --export http-session.agentwire.json

# 3. Start the Self-Debugging MCP Server (7 stdio tools)
npx @shenald/agentwire serve-mcp session.agentwire.json

# 4. Shadow-replay recorded tool calls against a target MCP server
npx @shenald/agentwire replay session.agentwire.json http://127.0.0.1:8080/mcp

# 5. Inspect Causal Execution DAG & critical path
npx @shenald/agentwire dag session.agentwire.json

# 6. Audit SHA-256 tool/prompt pins & rug-pull alerts
npx @shenald/agentwire pins session.agentwire.json

# 7. Export redacted OpenTelemetry GenAI OTLP/JSON traces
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

## 🏗️ Architecture

```mermaid
flowchart LR
    Clients["Clients<br/>Claude / Cursor / HTTP / Streamable HTTP /mcp"]
    Proxies["Proxies<br/>HttpProxy / McpProxy"]
    Engines["Core Engines<br/>ToolPinStore · SecurityAuditor · LoopDetector<br/>KvCacheAnalyzer · CausalDagAnalyzer<br/>BreakpointEngine · ChaosEngine · MockEngine"]
    Session["WireSession<br/>Non-destructive Branch Tree"]
    Outputs["Outputs & Consumers<br/>WebServer O(n) DevTools UI · AgentwireMcpServer<br/>OtlpExporter · ReplayEngine · HAR / Markdown / TestGenerator"]

    Clients <-->|"stdio / HTTP / SSE / POST+DELETE /mcp"| Proxies
    Proxies <--> Engines
    Engines --> Session
    Session --> Outputs
```

```text
+-----------------------------------------------------------------------------------+
| Clients: Claude / Cursor / Codex / HTTP Clients / Streamable HTTP (/mcp)          |
+-----------------------------------------+-----------------------------------------+
                                          | stdio JSON-RPC | HTTP / SSE / POST+DELETE /mcp
                                          v
+-----------------------------------------------------------------------------------+
| Transport Proxies: HttpProxy (Streamable HTTP, batch, 413/504) & McpProxy (stdio) |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Core Engines:                                                                     |
|  - ToolPinStore (SHA-256 pins, rug-pull/poisoning)   - BreakpointEngine (HITL)    |
|  - SecurityAuditor & SecretScrubber (unified rules)  - ChaosEngine (delay/faults) |
|  - LoopDetector (exact, multi-period, fuzzy, mono)   - MockEngine (synthetic)     |
|  - KvCacheAnalyzer (prefix match & break causes)     - CausalDagAnalyzer (O(n))   |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| WireSession: Active Trajectory + Non-Destructive Branch Tree (branchFromStep)     |
+-----------------------------------------+-----------------------------------------+
                                          |
        +----------------+----------------+----------------+----------------+
        v                v                v                v                v
  WebServer        AgentwireMcpServer  OtlpExporter   ReplayEngine    Exporters
  O(n) DevTools    7 stdio MCP tools   GenAI OTLP     stdio / HTTP    HAR 1.2, MD,
  (127.0.0.1+auth) (serve-mcp)         JSON & push    shadow replay   TestGenerator
```

---

## 🛠️ CLI Reference

`agentwire` provides 12 subcommands via `node ./bin/agentwire.js <command>` (or `npx @shenald/agentwire <command>`):

| Command | Arguments & Key Flags | Purpose |
| :--- | :--- | :--- |
| `mcp` | `<command...> [-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--no-ui] [-e <path>] [--step] [--model <name>] [--mock-file <path>] [--chaos-file <path>] [--chaos-delay <ms>] [--chaos-rate <0..1>] [--pin-file <path>] [--strict-pins] [--otlp-endpoint <url>]` | Proxy and wiretap a stdio MCP server |
| `proxy` | `-t, --target <url> [-p 4401] [--ui-port 4400] [--host 127.0.0.1] [--auth-token <tok>] [--no-ui] [-e <path>] [--model <name>] [--mock-file <path>] [--chaos-file <path>] [--chaos-delay <ms>] [--chaos-rate <0..1>] [--pin-file <path>] [--strict-pins] [--otlp-endpoint <url>] [--max-body-bytes <bytes>] [--upstream-timeout-ms <ms>]` | Wiretap HTTP / SSE / Streamable HTTP `/mcp` endpoints |
| `serve-mcp` | `[sessionFile]` | Start the Self-Debugging MCP Server over stdio |
| `replay` | `<sessionFile> <target> [--mode auto\|stdio\|http] [--strict-schema \| --no-strict-schema] [--timeout 10000] [--json]` | Shadow-replay recorded tool calls against stdio or HTTP MCP servers |
| `dag` | `<sessionFile> [--json]` | Display Causal Execution DAG & critical path summary |
| `pins` | `<sessionFile> [--json]` | Audit MCP tool/prompt SHA-256 pins and alerts |
| `report` | `<file> [-o <path>] [--format markdown\|har\|otlp] [--har <path>] [--model <name>] [--redact]` | Generate Markdown, HAR 1.2, or OpenTelemetry OTLP/JSON reports |
| `eval` | `<file> [--threshold 75] [--json]` | Score trajectory SLA quality (Safety, Efficiency, Reliability, Speed) |
| `diff` | `<fileA> <fileB>` | Compare two sessions for divergence, token drift, and errors |
| `export-test` | `<file> -o <path> [--runner node-test\|jest] [--name <title>]` | Generate deterministic offline regression tests |
| `ui` | `[-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--pin-file <path>] [--strict-pins] [--otlp-endpoint <url>]` | Launch standalone DevTools Web Dashboard |
| `inspect` | `<file> [-p 4400] [--host 127.0.0.1] [--auth-token <tok>] [--redact]` | Load and time-travel inspect a recorded `.agentwire.json` file |

### Hardened `WebServer` Endpoints & Auth

By default, `WebServer` binds strictly to `127.0.0.1`. When `--auth-token <token>` is configured, mutating API routes require `Authorization: Bearer <token>` or `X-Agentwire-Token: <token>` and enforce `maxBodyBytes` (HTTP `413`) and JSON syntax checks (HTTP `400`).

Key v1.0 REST & SSE endpoints:
- `GET /api/events` (SSE stream), `GET /api/session`, `GET /api/eval`
- `GET /api/dag`, `GET /api/pins`, `GET /api/kv-cache`, `GET /api/otlp?redact=true`
- `GET /api/branches`, `POST /api/branches/switch`, `POST /api/session/branch`
- `POST /api/breakpoints`, `POST /api/mocks`, `POST /api/chaos`, `POST /api/session/resume`

---

## 🤖 Self-Debugging MCP Server (7 Tools)

Start via `agentwire serve-mcp [sessionFile]` (supports protocol versions `2025-03-26`, `2025-06-18`, and `2024-11-05`):

| Tool Name | Key Parameters | Returns |
| :--- | :--- | :--- |
| `agentwire_inspect_session` | `sessionPath?`, `model?` | Event counts, token/USD cost, `kvCacheSavingsUsd`, `kvCacheWastedCostUsd`, `toolPinAlerts`, and causal `rootCauses` |
| `agentwire_get_causal_dag` | `sessionPath?` | `CausalGraph` (`edges`, `criticalPathIds`, `criticalPathMs`, `rootCauses`) |
| `agentwire_get_kv_cache_analysis` | `sessionPath?`, `model?` | Per-turn KV-cache prefix ratios, `breakCauses`, `breaks`, `totalWastedTokensEst`, and `totalWastedCostUsd` |
| `agentwire_get_tool_pins` | `sessionPath?`, `pinFile?` | `ToolPinRecord[]` pins and `ToolPinAlert[]` (`tool_poisoning`, `rug_pull`, `schema_drift`, etc.) |
| `agentwire_eval_session` | `sessionPath?` | `TrajectoryEvaluation` scorecard across Safety, Efficiency, Reliability, and Speed |
| `agentwire_diff_sessions` | `fileA?`, `fileB` | `TrajectoryDiff` step divergence, tool shifts, token delta, and new errors |
| `agentwire_export_otlp` | `sessionPath?`, `redact?`, `serviceName?` | OpenTelemetry GenAI `OTLP/JSON` payload (`resourceSpans`) |

---

## 📦 Programmatic TypeScript / ESM API

```ts
import {
  WireSession,
  HttpProxy,
  McpProxy,
  WebServer,
  AgentwireMcpServer,
  ToolPinStore,
  KvCacheAnalyzer,
  CausalDagAnalyzer,
  buildCausalGraph,
  ReplayEngine,
  SecurityAuditor,
  SecretScrubber,
  LoopDetector,
  BreakpointEngine,
  ChaosEngine,
  MockEngine,
  TrajectoryEvaluator,
  TrajectoryDiff,
  TestGenerator,
  exportToOtlpJson,
  pushOtlpTraces,
  exportToHar,
  exportToMarkdown
} from '@shenald/agentwire';

const session = new WireSession('my-agent', undefined, {
  pinFile: '.agentwire-pins.json',
  strictPins: true
});

const dag = session.getCausalGraph();
const otlp = exportToOtlpJson(session, { redact: true, serviceName: 'my-agent' });
```

---

## ⚡ Verified Benchmarks & Test Suite

Measured via `npm run benchmark` (`benchmarks/performance.bench.js`):

| Benchmark Operation | Iterations | Total Time | Avg Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `WireSession.recordEvent` (with Security & Loop scan) | 5,000 | 155.4 ms | 0.0311 ms | **32,175 ops/s** |
| `SecurityAuditor.audit` (complex payloads) | 10,000 | 29.92 ms | 0.0030 ms | **334,231 ops/s** |
| `SecretScrubber.redact` (nested object structure) | 10,000 | 89.27 ms | 0.0089 ms | **112,016 ops/s** |
| `LoopDetector.evaluate` (cycle & repetition detection) | 10,000 | 40.94 ms | 0.0041 ms | **244,231 ops/s** |
| `TrajectoryDiff.compare` (1,000 steps diff) | 200 | 43.25 ms | 0.2162 ms | **4,625 ops/s** |
| `estimateTokens` (large code string) | 5,000 | 1.04 ms | 0.0002 ms | **4,819,277 ops/s** |
| `ToolPinStore.verifyToolsList` (50 tools, poisoned + rug-pull) | 500 | 231.00 ms | 0.4620 ms | **2,164 ops/s** |
| `KvCacheAnalyzer.analyzeTurn` (20-turn prompt prefix diff) | 250 | 69.20 ms | 0.2768 ms | **3,612 ops/s** |
| `CausalDagAnalyzer.build` (2,000-event DAG + critical path) | 200 | 222.68 ms | 1.1134 ms | **898 ops/s** |
| `exportToOtlpJson` (1,000-event OTLP/JSON export) | 200 | 408.07 ms | 2.0403 ms | **490 ops/s** |
| `exportToHar` (2,000-event O(n) RPC pairing) | 200 | 440.62 ms | 2.2031 ms | **454 ops/s** |
| `TestGenerator.generate` (2,000-event O(n) test gen) | 200 | 243.47 ms | 1.2174 ms | **821 ops/s** |

### Build & Verify

```bash
npm run typecheck
npm run build
npm test        # 69/69 native node:test checks passing
npm run benchmark
```

---

## 📄 License

MIT © [Shenal Diluksha](https://github.com/shenald-dev) (`shenald-dev`)

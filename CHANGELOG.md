# Changelog

All notable changes to **`agentwire`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Wired `SessionOptions.policyRules`, `policyDefaultEffect`, and `policyHmacSecret` in the `WireSession` constructor to automatically initialize and attach a `PolicyFirewall` evaluator.
- Updated `ReplayEngine.replayCounterfactual` policy overrides to evaluate via `PolicyFirewall`, fixing glob `resourcePattern` handling (avoiding `RegExp` syntax crashes on patterns like `*_db`) and aligning `argGuards`, `principals`, and `maxCostUsd` checks with runtime policy enforcement.
- Corrected `README.md` REST endpoint paths (`/api/branch`, `/api/resume`), counterfactual request body fields (`forkStepIndex`, `mutation`), MCP tool parameter documentation, and test count.

## [2.0.0] - 2026-12-03

### Added
- **Zero-Trust Policy Firewall (`PolicyFirewall` & `--policy`)**:
  - Cedar/OPA-inspired policy rule engine supporting `strict-zero-trust`, `mcp-standard`, and custom JSON/YAML rulepacks with `allow`, `deny`, and `require_approval` decisions.
  - Built-in `argGuards` for `path_traversal`, `ssrf`, `command_injection`, and `numeric_bounds` enforcement.
  - `auditAuthContext()` for OAuth 2.1 Bearer, RFC 8707 resource indicators, PKCE S256, and `tasks/*` principal continuity validation.
  - Tamper-evident HMAC-SHA256 `PolicyReceipt` chains with `verifyReceiptChain()`.
- **ETDI Ed25519 Tool Signing (`ToolPinStore`)**:
  - Added `generateSigningKeyPair()`, `signToolDefinition()`, and `verifyToolSignature()` for cryptographic Ed25519 verification of MCP tool definitions.
- **Flight Recorder CoW Branching & Crash-Safe WAL (`FlightRecorder`, `CowBranchManager`, `--record-wal`)**:
  - O(1) Copy-on-Write branch tree (`CowBranchManager`) with parent-chain delta storage and `WireSession.exportJson()` integration.
  - Append-only JSONL Write-Ahead Log (`FlightRecorder`) with `appendEvent()`, `flush()`, `loadFromWal()`, path-traversal and null-byte rejection (`validateSafeWalPath`), secret scrubbing, and per-entry checksums.
- **Counterfactual Time-Travel Replay (`ReplayEngine.replayCounterfactual`)**:
  - Fork any recorded step into a CoW branch, inject counterfactual argument/policy overrides, and diff outcomes against the original execution.
- **Goal Drift & Ralph Loop Detection (`LoopDetector.evaluateGoalDrift`)**:
  - Evaluates trajectory alignment against a stated goal (`on-topic` vs `drifted`) and scores Ralph loop risk.
- **v2.0.0 Self-Debugging MCP Tools & WebServer Routes**:
  - Added 3 MCP tools to `AgentwireMcpServer` (10 total): `agentwire_policy_evaluate`, `agentwire_counterfactual_replay`, and `agentwire_goal_drift`.
  - Added `WebServer` routes: `GET /api/policy`, `POST /api/policy/evaluate`, `POST /api/branches/:id/counterfactual`, and `GET /api/flight-recorder`.
- **v2.0.0 Test Suites**:
  - Added 15 new tests across `tests/v2-flight-recorder.test.js` (4 tests), `tests/v2-policy-firewall.test.js` (5 tests), and `tests/v2-counterfactual-replay.test.js` (6 tests), bringing the suite to 84/84 passing.

### Changed
- **OpenTelemetry GenAI 2026 Exporter (`OtlpExporter`)**:
  - Updated `exportToOtlpJson()` to emit GenAI 2026 semantic attributes with secret redaction and `2.0.0` service/instrumentation metadata.
- **Session-Scoped `HttpProxy` & `McpProxy` Enforcement**:
  - Enforced `PolicyFirewall` checks on `HttpProxy` and `McpProxy` with session-scoped `rpcMap` tracking and JSON-RPC `-32003` / HTTP `403` blocking.
- **CLI Version & Flags**:
  - Bumped package and CLI version to `2.0.0` and added `--policy <file|preset>` and `--record-wal <path>` flags to `mcp`, `proxy`, and `ui` commands.

### Optimized
- **Copy-on-Write Branching**:
  - `CowBranchManager` achieves 175,488 ops/s across 10 forks on a 1,000-event session (~34.6x faster than snapshot cloning at 5,072 ops/s).
- **Incremental KV-Cache Prefix Hashing (`KvCacheAnalyzer`)**:
  - Added incremental prefix hashing achieving 7,639 ops/s on 20-turn diffs and 6,148 ops/s on 50-turn incremental runs.
- **Virtualized DevTools UI & Memoized Endpoints (`WebServer`, `public/index.html`)**:
  - Added memoized `/api/dag` and `/api/eval` caching and virtualized UI rendering for high-volume trajectories.

### Fixed
- Fixed `LoopDetector.extractEventText()` crashing on circular `payload.arguments` by canonicalizing via `LoopDetector.canonicalize(args)`.
- Updated `tests/v1-server-cli.test.js` `tools/list` assertion to accommodate the 3 new v2.0.0 MCP tools alongside the 7 v1.0.0 tools.

---

## [1.0.0] - 2026-12-03

### Added
- **MCP 2025/2026 Protocol Support (`HttpProxy` & `McpProxy`)**:
  - Streamable HTTP (`/mcp`) transport with `POST /mcp` (JSON and SSE streaming), `DELETE /mcp` session teardown, `Mcp-Session-Id`, and `MCP-Protocol-Version` headers (`2024-11-05`, `2025-03-26`, `2025-06-18`).
  - JSON-RPC 2.0 batch request/response array handling and W3C `_meta.traceparent` propagation.
  - Inspection and security auditing for `sampling/createMessage`, `elicitation/create`, and `tasks/*` methods.
- **MCP Supply-Chain Pinning (`ToolPinStore` & `agentwire pins`)**:
  - Deterministic sorted-key SHA-256 pinning for `tools/list` and `prompts/list` definitions with persistent JSON pin files (`--pin-file`) and `--strict-pins` quarantine mode.
  - Real-time detection for `tool_poisoning`, `rug_pull`, `schema_drift`, `new_tool`, and `removed_tool`.
- **KV-Cache Prefix Attribution (`KvCacheAnalyzer`)**:
  - Multi-turn prompt canonicalization and longest-common-prefix diffing classifying `first_turn`, `clean_extension`, `system_prompt_changed`, `tools_mutated`, `volatile_prefix`, and `history_rewritten` breaks with `wastedTokensEst` and `wastedCostUsdEst`.
- **Causal Execution DAG & Non-Destructive Branching (`CausalDagAnalyzer` & `WireSession`)**:
  - Hash-indexed O(n) causal graph construction (`rpc_pair`, `tool_provenance`, `caused_error`, `branch_fork`, `next_step`), critical path duration (`criticalPathMs`), and automated `rootCauses` identification (`agentwire dag`).
  - Non-destructive `WireSession.branchFromStep()` and `switchBranch()` preserving all parallel trajectory branches across `exportJson` / `importJson`.
- **OpenTelemetry GenAI Exporter (`OtlpExporter` & `report --format otlp`)**:
  - Standard `OTLP/JSON` (`resourceSpans` / `scopeSpans` / `spans`) export with OpenTelemetry GenAI semantic attributes, optional `SecretScrubber` redaction, and `pushOtlpTraces()` / `--otlp-endpoint` HTTP export.
- **Deterministic Shadow Replay (`ReplayEngine` & `agentwire replay`)**:
  - Re-drives recorded `tools/call` trajectories against stdio MCP commands or Streamable HTTP `/mcp` endpoints, reporting `match`, `schema_drift`, `value_diff`, `error`, and `timeout` statuses plus p50 latency comparisons.
- **Self-Debugging MCP Server (`AgentwireMcpServer` & `agentwire serve-mcp`)**:
  - Stdio JSON-RPC 2.0 MCP server exposing 7 diagnostic tools: `agentwire_inspect_session`, `agentwire_get_causal_dag`, `agentwire_get_kv_cache_analysis`, `agentwire_get_tool_pins`, `agentwire_eval_session`, `agentwire_diff_sessions`, and `agentwire_export_otlp`.
- **Expanded Model Pricing & Telemetry**:
  - Updated pricing catalog and OpenAI/Anthropic/Gemini cache-read/write and reasoning token accounting, plus Web UI model-aware cost and context-window gauges.
- **v1.0 Test & Benchmark Coverage**:
  - Added 20 new v1.0 unit and integration tests across `tests/v1-security-pinning.test.js`, `tests/v1-kv-dag-otlp.test.js`, `tests/v1-protocol-replay.test.js`, and `tests/v1-server-cli.test.js` (69/69 passing) and 6 new v1.0 benchmarks in `benchmarks/performance.bench.js`.

### Changed
- **Unified `SecurityAuditor` & `SecretScrubber`**:
  - Consolidated secret patterns across backend and DevTools UI (`sk-`, `sk-ant-`, `AIza`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`, `hf_`, `xox[baprs]-`, `AKIA`, `pk_live_`/`rk_live_`, Bearer tokens, JWTs, and PEM private keys).
  - Added detection for `elicitation/create` credential-harvesting forms and `sampling/createMessage` prompt injection.
- **Enhanced `LoopDetector`**:
  - Added Jaccard similarity-based `fuzzy_repeat` (`>=75%`) detection and monotonic `parametric_loop` detection (e.g., incrementing `offset`/`page` parameters).
- **Hardened `WebServer` Defaults**:
  - Default bind host changed to `127.0.0.1` (`--host`), added `--auth-token` (`Authorization: Bearer` / `X-Agentwire-Token`) enforcement on mutation endpoints, `maxBodyBytes` (`413`) enforcement, and malformed JSON (`400`) validation.
  - Added REST endpoints for `/api/dag`, `/api/pins`, `/api/kv-cache`, `/api/otlp`, `/api/branches`, and `POST /api/branches/switch`.

### Optimized
- **O(n) Exporters & Generators**:
  - Rewrote `exportToHar` and `TestGenerator.generate` to pair out-of-order `rpcId` events via O(n) hash maps instead of O(n²) nested scans.
  - Eliminated duplicate security/loop audits inside `TrajectoryEvaluator` when `event.audited` is already recorded.
- **O(n) DevTools Dashboard (`public/index.html`)**:
  - Replaced full-list DOM rebuilds with incremental SSE card appends (`cardElementsByIndex`), incremental token totals, precomputed lowercase `_searchText`, debounced search/evaluation refreshes, and O(1) selection state toggling.
  - Added v1.0 inspector views for Branch Tree switching, Tool-Pin / Rug-Pull alerts, KV-Cache prefix health, Causal DAG critical path & root causes, and 1-click OTLP download.

### Fixed
- Fixed OpenAI legacy secret key detection regex in `SecurityAuditor` (missing closing quantifier brace) and guarded cached regex rules against ReDoS.
- Fixed `McpProxy` step-through mode (`--step`) deadlocking on an isolated `BreakpointEngine`, added serialized message queue ordering, child process `error` handling, and `dispose()` cleanup across `McpProxy` and `BreakpointEngine`.
- Added circular reference protection to `LoopDetector.canonicalize` and guarded period-4 oscillation checks against identical repeats.
- Hardened `WebServer` static file path containment using URI decoding and `path.relative` checks to block URL-encoded traversal and sibling directory prefix bypasses, plus malformed URL/stream error guards.
- Prevented unbounded response body buffering for SSE streams in `HttpProxy`, preserved upstream query strings, and added `maxBodyBytes` (`413`), `upstreamTimeoutMs` (`504`), and client request error handling.

---

## [0.3.0] - 2026-11-19

### Flagship Evolution — Security Guardrails, Chaos Studio, SLA Evaluation & Reproduction Generator

- 🛡️ **Prompt Injection, SSRF & Data Exfiltration Guard**:
  - Heuristic defense against indirect prompt injection, instruction overrides (`disregard previous instructions`), developer mode bypasses, delimiter injections, and markdown image exfiltration.
  - SSRF detection targeting AWS/GCP/Azure instance metadata endpoints (`169.254.169.254`, `metadata.google.internal`), loopback addresses (`127.0.0.1`, `localhost`), and private RFC 1918 subnets.
  - Covert exfiltration pattern detection (outbound webhook POSTs with sensitive file payloads, DNS tunneling).
- 🧹 **Automated Secret Scrubber & Redaction Engine (`SecretScrubber` / `--redact`)**:
  - Automatically identifies and masks credentials in strings, arrays, and complex nested objects (`sk-proj-****[REDACTED]`, `ghp_****[REDACTED]`, `AIza****[REDACTED]`, `AKIA****[REDACTED]`, private keys).
  - Web UI 1-click secret redaction toggle and CLI `--redact` flag for sharing sanitized traces safely.
- 🔥 **Chaos & Fault Simulation Studio (`ChaosEngine` / `--chaos-*`)**:
  - Synthetic latency jitter injection (`--chaos-delay <ms>`) to test agent timeout handling and race conditions.
  - Configurable error rate simulation (`--chaos-rate <rate>`) and HTTP 429 rate limit mocking.
  - `failCount` support to simulate transient network faults (fail $N$ times, then succeed) for retry testing.
  - Interactive Chaos Studio inside the DevTools Web Dashboard.
- 📊 **Agent Trajectory Quality & SLA Evaluation Engine (`agentwire eval`)**:
  - Quantitative scoring (0-100) and letter grades (A+ to F) across Safety, Efficiency, Reliability, and Speed.
  - CI/CD quality gate enforcement (`agentwire eval <file> --threshold 80`) with non-zero exit code on SLA violation.
  - Actionable system prompt and tool constraint optimization recommendations.
- 🧪 **Deterministic Reproduction Test Generator (`agentwire export-test`)**:
  - 1-click generation of runnable offline regression test scripts (`node:test` and `jest` formats) from recorded `.agentwire.json` session files.
  - Zero LLM token cost reproduction and regression testing for CI/CD pipelines.
- 🔄 **Advanced Multi-Period Loop & Error Thrashing Detector**:
  - Extended from period 2 to arbitrary period-$k$ cycle detection ($k=3$ e.g. $A \rightarrow B \rightarrow C \rightarrow A \rightarrow B \rightarrow C$, $k=4$).
  - Error thrashing detector alerting when 3 consecutive tool calls fail without strategy adaptation.
- 💰 **Expanded Model Pricing & Cache Hit Accounting**:
  - Added Claude 3.7 Sonnet, Claude 3.5 Haiku, OpenAI o1, o1-mini, o3-mini, GPT-4.5 Preview, Gemini 2.0 Flash/Pro, DeepSeek V3/R1, and Llama 3.3 70B.
  - Support for prompt caching discounts (up to 90% savings) and reasoning/thinking token metrics.
- ⚡ **High-Throughput Benchmarking Suite**:
  - New reproducible benchmark script (`npm run benchmark`) measuring over 92,000 events/sec throughput and sub-millisecond latencies.
- 🔒 **Adversarial Resilience, Security & Proxy Hardening**:
  - WebServer static path traversal containment protection (`403 Forbidden` on directory escapes).
  - Native HTTPS upstream proxying support (`https://` targets with TLS handshakes).
  - Base path prefix preservation on target URLs (`https://api.openai.com/v1` path routing).
  - RFC 7230 request smuggling prevention (stripping conflicting `Transfer-Encoding: chunked` headers).
  - Robust SSE line buffer reassembly across fragmented TCP packets.
  - Circular reference protection in `SecurityAuditor` and `SecretScrubber` with `Date`, `RegExp`, and `Buffer` preservation.
  - Multi-rule combined chaos latency + fault injection execution.
- 🧪 **Expanded Test Suite**:
  - 49 native tests across 16 suites executing in ~650ms with zero test failures.

---

## [0.2.0] - 2026-11-03

### Major v1 Evolution — Security, Loop Detection, Mocking & Multi-Transport Wiretap

- 🌐 **HTTP & SSE Proxy Wiretap (`agentwire proxy`)**:
  - Full support for remote HTTP and Server-Sent Event (SSE) MCP servers and LLM endpoints.
  - Transparent forward proxying, request/response payload capture, and live event streaming.
- 🛡️ **Autonomous Security & Leak Auditor**:
  - Real-time heuristic detection of secret & credential exposures (OpenAI keys, Anthropic keys, GitHub PATs, AWS Access Keys, private keys, bearer tokens).
  - High-confidence path traversal detection (`../../`, `/etc/passwd`, sensitive dotfiles, Windows system paths).
  - Destructive command interception (`rm -rf /`, `DROP DATABASE`, `mkfs`, raw disk formats).
- 🔄 **Infinite Loop & Oscillation Detector**:
  - Instant detection of consecutive identical tool calls (e.g. repeated failure to read a nonexistent file).
  - Period-2 cyclical oscillation detection (`[toolA ⇄ toolB]`) catching agent hallucination loops before context exhaustion.
- 🎭 **Virtual Tool Mocking Engine (`--mock-file`)**:
  - Intercept tool calls matching name and argument regexes and inject synthetic responses without executing actual tools.
  - Allows offline unit testing of agent trajectories, chaos engineering, and simulated server error conditions.
- ⚖️ **Trajectory Diff Engine (`agentwire diff`)**:
  - Side-by-side comparative analysis of two agent trajectories.
  - Automatically identifies exact divergence step index, tool selection drift, token count variations, and error emergence.
- 💰 **Token Valuation, Cost & Context Exhaustion Gauge**:
  - Live cost tracking across Claude 3.5 Sonnet, Claude 3 Opus, GPT-4o, GPT-4o Mini, and Gemini 1.5 Pro.
  - Real-time context window usage gauge alerting users when an agent approaches 70% (warning) or 90% (critical) capacity.
- 📑 **Diagnostic Markdown & HAR 1.2 Exporters**:
  - `agentwire report <session.json>`: Generates executive Markdown audit summaries with security findings, breakpoint log, and cost analysis.
  - Standard HTTP Archive (HAR 1.2) export for importing agent trajectories into Chrome DevTools, Proxyman, or Charles.
- 🐾 **Step-Through Single-Step Mode (`agentwire mcp --step`)**:
  - Developer step-through debugging pausing after every tool invocation for granular inspection.
- 🧪 **Comprehensive Test Suite**:
  - Expanded test suite to 29 native tests across 10 suites (`node:test`), maintaining sub-400ms execution with zero external test dependencies.

---

## [0.1.0] - 2026-11-03

### Initial Release
- ⚡ **The Wireshark for AI Agents**: Transparently intercept, inspect, and wiretap Model Context Protocol (MCP) JSON-RPC streams and agent tool calls.
- ⏸️ **Breakpoints for Agents**: Pause execution before destructive tool calls (`rm -rf`, `drop table`, custom regex), inspect parameters, approve, modify arguments inline, or abort.
- 📊 **Visual Token Waterfall**: Real-time token consumption telemetry tracking prompt tokens, completion tokens, and tool result payloads.
- ⏪ **Time-Travel Trajectory Replay**: Rewind to step `N`, fork an alternative reasoning branch, and explore new trajectories without restarting sessions.
- 🌐 **Embedded DevTools Web Dashboard**: Built-in zero-dependency dark-mode cybernetic SPA with real-time Server-Sent Events (SSE) updates (`agentwire ui` / `http://localhost:4400`).
- 🖥️ **Terminal Live Card Mode**: High-contrast ANSI event cards for headless terminal power users.
- 🧪 **Automated Native Verification**: 100% pass rate across 14 comprehensive unit and integration tests via `node:test` (<350ms).
- 📦 **Zero-Install Execution**: Seamless `npx agentwire` and `npx @shenald/agentwire` support.

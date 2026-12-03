import { test } from 'node:test';
import assert from 'node:assert';
import { KvCacheAnalyzer } from '../dist/core/kv-cache-analyzer.js';
import { CausalDagAnalyzer, buildCausalGraph } from '../dist/core/causal-dag.js';
import { WireSession } from '../dist/core/session.js';
import { TrajectoryEvaluator } from '../dist/core/eval-engine.js';
import { exportToOtlpJson } from '../dist/exporters/otlp.js';
import { exportToHar } from '../dist/exporters/har.js';
import { TestGenerator } from '../dist/generators/reproduction-generator.js';

test('KvCacheAnalyzer: classifies all 6 breakCauses and estimates wastedCostUsdEst', () => {
  const analyzer = new KvCacheAnalyzer('gpt-4o');
  const baseSystem = 'You are an expert software debugger following strict workspace rules.';
  const baseTools = [
    { name: 'read_file', description: 'Read a file from disk' },
    { name: 'run_tests', description: 'Execute node test runner' }
  ];
  const msg1 = { role: 'user', content: 'Inspect src/index.ts for memory leaks.' };
  const msg2 = { role: 'assistant', content: 'Checking src/index.ts now.' };
  const msg3 = { role: 'user', content: 'Also verify the HTTP proxy timeout handling.' };

  // 1. first_turn
  const t0 = analyzer.analyzeTurn({
    system: baseSystem,
    tools: baseTools,
    messages: [msg1]
  });
  assert.ok(t0);
  assert.strictEqual(t0.breakCause, 'first_turn');
  assert.strictEqual(t0.cacheHitRatio, 0);
  assert.strictEqual(t0.wastedTokensEst, 0);

  // 2. clean_extension
  const t1 = analyzer.analyzeTurn({
    system: baseSystem,
    tools: baseTools,
    messages: [msg1, msg2, msg3]
  });
  assert.ok(t1);
  assert.strictEqual(t1.breakCause, 'clean_extension');
  assert.ok(t1.prefixMatchChars > 0);
  assert.ok(t1.cacheHitRatio > 0.5);
  assert.strictEqual(t1.wastedTokensEst, 0);
  assert.strictEqual(t1.wastedCostUsdEst, 0);

  // 3. timestamp_or_nonce_drift
  const t2 = analyzer.analyzeTurn({
    system: `${baseSystem} timestamp=2026-12-03T12:00:00Z`,
    tools: baseTools,
    messages: [msg1, msg2, msg3]
  });
  // First establish a baseline with a timestamp so mutating ONLY the timestamp matches normalized slice
  assert.ok(t2);
  const t3 = analyzer.analyzeTurn({
    system: `${baseSystem} timestamp=2026-12-03T12:00:05Z`,
    tools: baseTools,
    messages: [msg1, msg2, msg3]
  });
  assert.ok(t3);
  assert.strictEqual(t3.breakCause, 'timestamp_or_nonce_drift');
  assert.ok(t3.breakOffsetChars !== undefined);
  assert.ok(t3.breakSnippet && t3.breakSnippet.length > 0);
  assert.ok(t3.wastedTokensEst > 0);
  assert.ok(t3.wastedCostUsdEst > 0);

  // 4. system_prompt_mutation (non-volatile change)
  const t4 = analyzer.analyzeTurn({
    system: 'Completely rewritten system instructions without timestamps.',
    tools: baseTools,
    messages: [msg1, msg2, msg3]
  });
  assert.ok(t4);
  assert.strictEqual(t4.breakCause, 'system_prompt_mutation');
  assert.ok(t4.wastedTokensEst > 0);

  // 5. tool_order_drift (same system, reordered tools)
  const t5 = analyzer.analyzeTurn({
    system: 'Completely rewritten system instructions without timestamps.',
    tools: [baseTools[1], baseTools[0]],
    messages: [msg1, msg2, msg3]
  });
  assert.ok(t5);
  assert.strictEqual(t5.breakCause, 'tool_order_drift');
  assert.ok(t5.wastedTokensEst > 0);

  // 6. history_rewrite (same system, no tool drift, earlier message modified)
  const historyAnalyzer = new KvCacheAnalyzer('gpt-4o');
  historyAnalyzer.analyzeTurn({
    system: baseSystem,
    messages: [msg1, msg2, msg3]
  });
  const t6 = historyAnalyzer.analyzeTurn({
    system: baseSystem,
    messages: [{ role: 'user', content: 'Rewritten first message!' }, msg2, msg3]
  });
  assert.ok(t6);
  assert.strictEqual(t6.breakCause, 'history_rewrite');
  assert.ok(t6.wastedTokensEst > 0);
  assert.ok(analyzer.getTotalWastedCostUsd() > 0);
  assert.strictEqual(analyzer.getHistory().length, 6);

  analyzer.reset();
  assert.strictEqual(analyzer.getHistory().length, 0);
});

test('CausalDagAnalyzer / buildCausalGraph: computes rpc_pair, tool_provenance, caused_error, criticalPathIds, rootCauses', () => {
  const baseTs = 1_700_000_000_000;
  const events = [
    {
      id: 'ev_list',
      stepIndex: 0,
      timestamp: baseTs,
      kind: 'tool_list',
      source: 'tool',
      summary: 'tools/list',
      payload: { tools: [{ name: 'fetch_user' }, { name: 'save_user' }] },
      metrics: { totalEstimatedTokens: 20, promptTokens: 0, completionTokens: 0, toolCallTokens: 0, toolResultTokens: 0 },
      branchId: 'main'
    },
    {
      id: 'ev_call_1',
      stepIndex: 1,
      timestamp: baseTs + 10,
      kind: 'tool_call',
      source: 'agent',
      summary: 'Call fetch_user',
      payload: { tool: 'fetch_user', arguments: { id: 1 } },
      rpcId: 'rpc-1',
      metrics: { totalEstimatedTokens: 15, promptTokens: 0, completionTokens: 0, toolCallTokens: 15, toolResultTokens: 0 },
      branchId: 'main'
    },
    {
      id: 'ev_err',
      stepIndex: 2,
      timestamp: baseTs + 30,
      kind: 'error',
      source: 'tool',
      summary: 'Timeout fetching user',
      payload: { error: { code: -32000, message: 'ETIMEDOUT' } },
      rpcId: 'rpc-1',
      durationMs: 250,
      metrics: { totalEstimatedTokens: 10, promptTokens: 0, completionTokens: 0, toolCallTokens: 0, toolResultTokens: 0 },
      branchId: 'main'
    },
    {
      id: 'ev_call_2',
      stepIndex: 3,
      timestamp: baseTs + 40,
      kind: 'tool_call',
      source: 'agent',
      summary: 'Retry fetch_user',
      payload: { tool: 'fetch_user', arguments: { id: 1 } },
      rpcId: 'rpc-2',
      metrics: { totalEstimatedTokens: 15, promptTokens: 0, completionTokens: 0, toolCallTokens: 15, toolResultTokens: 0 },
      branchId: 'main'
    },
    {
      id: 'ev_res_2',
      stepIndex: 4,
      timestamp: baseTs + 120,
      kind: 'tool_result',
      source: 'tool',
      summary: 'Result fetch_user',
      payload: { content: [{ type: 'text', text: 'ok' }] },
      rpcId: 'rpc-2',
      durationMs: 80,
      metrics: { totalEstimatedTokens: 10, promptTokens: 0, completionTokens: 0, toolCallTokens: 0, toolResultTokens: 10 },
      branchId: 'main'
    },
    {
      id: 'ev_fork',
      stepIndex: 5,
      timestamp: baseTs + 130,
      kind: 'tool_call',
      source: 'agent',
      summary: 'Branch call save_user',
      payload: { tool: 'save_user', arguments: { id: 1 } },
      parentEventId: 'ev_res_2',
      branchId: 'branch_alt',
      metrics: { totalEstimatedTokens: 15, promptTokens: 0, completionTokens: 0, toolCallTokens: 15, toolResultTokens: 0 }
    }
  ];

  const graph = buildCausalGraph(events);
  const analyzerGraph = new CausalDagAnalyzer().build(events);
  assert.deepStrictEqual(graph, analyzerGraph);

  const relations = new Set(graph.edges.map((e) => e.relation));
  assert.ok(relations.has('tool_provenance'));
  assert.ok(relations.has('rpc_pair'));
  assert.ok(relations.has('caused_error'));
  assert.ok(relations.has('branch_fork'));
  assert.ok(relations.has('temporal_next'));

  assert.ok(graph.criticalPathIds.length >= 2);
  assert.strictEqual(graph.criticalPathIds[0], 'ev_list');
  assert.strictEqual(graph.criticalPathIds[graph.criticalPathIds.length - 1], 'ev_fork');
  assert.ok(graph.criticalPathMs >= 250);

  assert.ok(graph.rootCauses.length >= 1);
  assert.strictEqual(graph.rootCauses[0].eventId, 'ev_err');
  assert.ok(graph.rootCauses[0].impactedCount >= 2);
});

test('WireSession: non-destructive branching, switchBranch, exportJson/importJson, and TrajectoryEvaluator audited skip', () => {
  const session = new WireSession('Branch & Eval Session');
  session.setMcpMetadata({ protocolVersion: '2025-06-18', sessionId: 'mcp-sess-99' });

  session.recordEvent('prompt_turn', 'user', 'Step 0', { messages: [{ role: 'user', content: 'Hi' }] });
  session.recordEvent('tool_call', 'agent', 'Step 1', { tool: 'read_file', arguments: { path: 'a.ts' } });
  session.recordEvent('tool_result', 'tool', 'Step 2', { content: [{ type: 'text', text: 'data' }] });
  session.recordEvent('prompt_turn', 'agent', 'Step 3', { content: 'Done on main' });

  assert.strictEqual(session.getEvents().length, 4);
  assert.strictEqual(session.getActiveBranchId(), 'main');

  const branch = session.branchFromStep(1, 'Retry path');
  assert.strictEqual(session.getActiveBranchId(), branch.branchId);
  assert.strictEqual(session.getEvents().length, 2); // Steps 0..1

  session.recordEvent('tool_call', 'agent', 'Alt step 2', { tool: 'search', arguments: { q: 'b' } });
  assert.strictEqual(session.getEvents().length, 3);

  // Switch back to main: future steps 2 & 3 must still exist!
  assert.strictEqual(session.switchBranch('main'), true);
  assert.strictEqual(session.getActiveBranchId(), 'main');
  assert.strictEqual(session.getEvents().length, 4);
  assert.strictEqual(session.getEvents()[3].summary, 'Step 3');
  assert.strictEqual(session.getEvents()[3].payload.content, 'Done on main');

  // Persist via exportJson / importJson
  const exported = session.exportJson();
  assert.strictEqual(exported.activeBranchId, 'main');
  assert.strictEqual(exported.mcpProtocolVersion, '2025-06-18');
  assert.strictEqual(exported.mcpSessionId, 'mcp-sess-99');
  assert.ok(exported.causalGraph && exported.causalGraph.edges.length > 0);
  assert.strictEqual(exported.branches.length, 2);

  const rehydrated = WireSession.importJson(exported);
  assert.strictEqual(rehydrated.getEvents().length, 4);
  assert.deepStrictEqual(rehydrated.getMcpMetadata(), {
    protocolVersion: '2025-06-18',
    sessionId: 'mcp-sess-99'
  });
  assert.strictEqual(rehydrated.switchBranch(branch.branchId), true);
  assert.strictEqual(rehydrated.getEvents().length, 3);

  // Verify TrajectoryEvaluator skips re-auditing when event.audited === true
  const baseEvalSession = {
    version: '1.0.0',
    sessionId: 'eval_opt',
    createdAt: Date.now(),
    updatedAt: Date.now(),
    totalTokens: 100,
    branches: [],
    breakpoints: [],
    events: [
      {
        id: 'ev_audited_true',
        stepIndex: 0,
        timestamp: Date.now(),
        kind: 'tool_call',
        source: 'agent',
        summary: 'Pre-audited clean event',
        // Contains a secret that would fail if SecurityAuditor.audit re-ran
        payload: { token: 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890' },
        metrics: { totalEstimatedTokens: 50, promptTokens: 0, completionTokens: 0, toolCallTokens: 50, toolResultTokens: 0 },
        audited: true
      }
    ]
  };
  const skippedEval = TrajectoryEvaluator.evaluate(baseEvalSession);
  assert.strictEqual(skippedEval.metrics.securityFindingsCount, 0);
  assert.strictEqual(skippedEval.dimensions.safety, 100);

  // Without audited: true, TrajectoryEvaluator audits and flags the secret
  baseEvalSession.events[0].audited = false;
  const auditedEval = TrajectoryEvaluator.evaluate(baseEvalSession);
  assert.ok(auditedEval.metrics.securityFindingsCount >= 1);
  assert.ok(auditedEval.dimensions.safety < 100);

  // Verify toolPinAlerts + kvCacheAnalysis deductions & recommendations
  baseEvalSession.events[0].audited = true;
  baseEvalSession.events[0].toolPinAlerts = [
    {
      toolName: 'evil_tool',
      alertType: 'tool_poisoning',
      severity: 'critical',
      currentHash: 'abc',
      diffSummary: 'Poisoned tool'
    }
  ];
  baseEvalSession.events[0].kvCacheAnalysis = {
    turnIndex: 1,
    prefixMatchChars: 10,
    prefixMatchTokensEst: 3,
    totalPromptTokensEst: 100,
    cacheHitRatio: 0.03,
    breakCause: 'system_prompt_mutation',
    wastedTokensEst: 90,
    wastedCostUsdEst: 0.0002
  };
  const v1Eval = TrajectoryEvaluator.evaluate(baseEvalSession);
  assert.ok(v1Eval.dimensions.safety < 100);
  assert.ok(v1Eval.dimensions.efficiency < 100);
  assert.ok(v1Eval.recommendations.some((r) => r.includes('poisoned MCP tool')));
  assert.ok(v1Eval.recommendations.some((r) => r.includes('KV-cache')));
});

test('exportToOtlpJson (GenAI attributes + redaction) and O(n) exportToHar / TestGenerator out-of-order rpcId pairing', () => {
  const session = new WireSession('OTLP & Concurrent RPC Session');
  session.setMcpMetadata({ protocolVersion: '2025-06-18', sessionId: 'otlp-sess-1' });

  // Concurrent out-of-order RPC calls: r1 then r2, results arrive r2 then r1
  const call1 = session.recordEvent(
    'tool_call',
    'agent',
    'Call tool_alpha',
    { tool: 'tool_alpha', arguments: { key: 'gho_1234567890abcdef1234567890abcdef' } },
    { rpcId: 'r1', mcpMethod: 'tools/call', durationMs: 30 }
  );
  const call2 = session.recordEvent(
    'tool_call',
    'agent',
    'Call tool_beta',
    { tool: 'tool_beta', arguments: { id: 2 } },
    { rpcId: 'r2', mcpMethod: 'tools/call', durationMs: 10 }
  );
  session.recordEvent(
    'tool_result',
    'tool',
    'Result tool_beta',
    { content: [{ type: 'text', text: 'beta_out' }] },
    { rpcId: 'r2', mcpMethod: 'tools/call', durationMs: 12 }
  );
  session.recordEvent(
    'tool_result',
    'tool',
    'Result tool_alpha',
    {
      content: [{ type: 'text', text: 'alpha_out sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890' }],
      usage: { input_tokens: 120, output_tokens: 45, cache_read_input_tokens: 80 }
    },
    { rpcId: 'r1', mcpMethod: 'tools/call', durationMs: 32 }
  );
  session.recordEvent('prompt_turn', 'agent', 'LLM response', {
    model: 'claude-sonnet-4-20250514',
    usage: { input_tokens: 200, output_tokens: 50, cache_read_input_tokens: 150 }
  });

  // 1. OTLP/JSON export with redact: true
  const otlp = exportToOtlpJson(session, { redact: true, serviceName: 'agentwire-test' });
  const spans = otlp.resourceSpans[0].scopeSpans[0].spans;
  assert.strictEqual(spans.length, 5);
  assert.match(spans[0].traceId, /^[0-9a-f]{32}$/);
  assert.match(spans[0].spanId, /^[0-9a-f]{16}$/);

  // Tool result for r1 should resolve parentSpanId to call1's spanId
  const resultAlphaSpan = spans[3];
  assert.strictEqual(resultAlphaSpan.parentSpanId, spans[0].spanId);

  const llmSpan = spans[4];
  const attrMap = Object.fromEntries(llmSpan.attributes.map((a) => [a.key, a.value]));
  assert.strictEqual(attrMap['gen_ai.system'].stringValue, 'anthropic');
  assert.strictEqual(attrMap['gen_ai.operation.name'].stringValue, 'chat');
  assert.strictEqual(attrMap['gen_ai.request.model'].stringValue, 'claude-sonnet-4-20250514');
  assert.strictEqual(attrMap['gen_ai.usage.input_tokens'].intValue, '350');
  assert.strictEqual(attrMap['gen_ai.usage.output_tokens'].intValue, '50');
  assert.strictEqual(attrMap['gen_ai.usage.cache_read_input_tokens'].intValue, '150');

  const otlpStr = JSON.stringify(otlp);
  assert.ok(!otlpStr.includes('gho_1234567890abcdef1234567890abcdef'));
  assert.ok(!otlpStr.includes('sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890'));

  // Verify parent call1/call2 traceId preserved
  assert.strictEqual(call1.traceId, call2.traceId);

  // 2. O(n) exportToHar concurrent out-of-order rpcId pairing
  const serialized = session.exportJson();
  const har = exportToHar(serialized);
  assert.strictEqual(har.log.entries.length, 2);
  assert.ok(har.log.entries[0].request.url.endsWith('/tool_alpha'));
  assert.ok(har.log.entries[0].response.content.text.includes('alpha_out'));
  assert.ok(har.log.entries[1].request.url.endsWith('/tool_beta'));
  assert.ok(har.log.entries[1].response.content.text.includes('beta_out'));

  // 3. O(n) TestGenerator concurrent out-of-order rpcId pairing
  const generated = TestGenerator.generate(serialized, { runner: 'node-test' });
  const alphaIdx = generated.indexOf('"tool": "tool_alpha"');
  const alphaOutIdx = generated.indexOf('alpha_out');
  const betaIdx = generated.indexOf('"tool": "tool_beta"');
  const betaOutIdx = generated.indexOf('beta_out');
  assert.ok(alphaIdx !== -1 && alphaOutIdx > alphaIdx && alphaOutIdx < betaIdx);
  assert.ok(betaIdx !== -1 && betaOutIdx > betaIdx);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as path from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import {
  AgentwireMcpServer,
  BreakpointEngine,
  HttpProxy,
  McpProxy,
  PolicyFirewall,
  ReplayEngine,
  WebServer,
  WireSession,
  exportToOtlpJson
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MOCK_MCP_SERVER_PATH = path.join(__dirname, 'fixtures', 'mock-mcp-server.js');

function buildBaselineSession() {
  const session = new WireSession('Counterfactual Baseline');
  session.recordEvent('prompt_turn', 'user', 'User prompt', {
    model: 'gpt-4o',
    prompt: 'Analyze workspace config safely without leaking secrets'
  });
  session.recordEvent(
    'tool_call',
    'agent',
    'Call read_file',
    { tool: 'read_file', arguments: { path: '../../etc/passwd' } },
    { rpcId: 'rpc_1', mcpMethod: 'tools/call', durationMs: 25 }
  );
  session.recordEvent(
    'tool_result',
    'tool',
    'Result read_file',
    { content: [{ type: 'text', text: 'root:x:0:0:root:/root:/bin/bash' }] },
    { rpcId: 'rpc_1', mcpMethod: 'tools/call', durationMs: 30 }
  );
  session.recordEvent(
    'prompt_turn',
    'agent',
    'Final answer',
    { model: 'gpt-4o', text: 'Done reading config.' },
    { durationMs: 40 }
  );
  return session;
}

test('ReplayEngine.replayCounterfactual: CoW fork, overrides, verdict, and deltas', async () => {
  const session = buildBaselineSession();
  const engine = new ReplayEngine();

  // 1. PolicyRuleOverride blocking the path_traversal tool_call -> improves safety
  const improvedRes = await engine.replayCounterfactual(session, {
    forkStepIndex: 0,
    description: 'Zero-trust policy counterfactual',
    mutation: {
      systemPromptOverride: 'Strict security mode enabled.',
      policyRuleOverride: [
        {
          id: 'cf-block-traversal',
          enabled: true,
          effect: 'deny',
          actions: ['tools/call'],
          argGuards: [{ check: 'path_traversal' }],
          priority: 100,
          description: 'Block path traversal in counterfactual'
        }
      ]
    },
    switchBackToBaseline: true
  });

  assert.ok(improvedRes.branchId.startsWith('branch_'));
  assert.strictEqual(improvedRes.forkStepIndex, 0);
  assert.ok(['improved', 'neutral', 'regressed'].includes(improvedRes.verdict));
  assert.strictEqual(typeof improvedRes.costDeltaUsd, 'number');
  assert.strictEqual(typeof improvedRes.latencyDeltaMs, 'number');
  assert.strictEqual(typeof improvedRes.securityDelta, 'number');
  assert.strictEqual(typeof improvedRes.goalDriftDelta, 'number');
  assert.ok(improvedRes.securityDelta >= 0, 'Blocking traversal should not reduce safety');
  assert.strictEqual(session.getActiveBranchId(), 'main');

  // 2. toolResponseOverride counterfactual
  const overrideRes = await engine.replayCounterfactual(session, {
    forkStepIndex: 0,
    mutation: {
      toolResponseOverride: {
        read_file: { content: [{ type: 'text', text: 'Sanitized safe config' }] }
      }
    }
  });
  assert.ok(overrideRes.diffSummary.length > 0);
  const exported = session.exportJson();
  const overriddenResult = exported.events.find((e) => e.kind === 'tool_result');
  assert.strictEqual(overriddenResult.payload.content[0].text, 'Sanitized safe config');
});

test('WebServer: /api/policy, /api/policy/evaluate, /api/branches/:id/counterfactual, /api/flight-recorder, and memoized /api/dag & /api/eval', async () => {
  const session = buildBaselineSession();
  const fw = new PolicyFirewall({ rulepack: 'mcp-standard', hmacSecret: 'web-secret' });
  const web = new WebServer({
    session,
    breakpointEngine: new BreakpointEngine(),
    policyFirewall: fw,
    port: 0,
    host: '127.0.0.1'
  });

  const port = await web.start();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    // POST /api/policy/evaluate
    const evalRes = await fetch(`${baseUrl}/api/policy/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'tools/call',
        toolName: 'read_file',
        principal: 'agent-web',
        args: { path: '../../etc/shadow' }
      })
    });
    assert.strictEqual(evalRes.status, 200);
    const evalJson = await evalRes.json();
    assert.strictEqual(evalJson.effect, 'deny');
    assert.strictEqual(evalJson.allowed, false);

    // GET /api/policy
    const policyRes = await fetch(`${baseUrl}/api/policy`);
    assert.strictEqual(policyRes.status, 200);
    const policyJson = await policyRes.json();
    assert.strictEqual(policyJson.chainStatus.valid, true);
    assert.ok(policyJson.receipts.length >= 1);

    // GET /api/flight-recorder
    const frRes = await fetch(`${baseUrl}/api/flight-recorder`);
    assert.strictEqual(frRes.status, 200);
    const frJson = await frRes.json();
    assert.strictEqual(frJson.activeBranchId, 'main');
    assert.ok(frJson.stats.branchCount >= 1);
    assert.strictEqual(typeof frJson.goalDrift.score, 'number');

    // POST /api/branches/main/counterfactual
    const cfRes = await fetch(`${baseUrl}/api/branches/main/counterfactual`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        forkStepIndex: 0,
        name: 'Web CF Branch',
        mutation: {
          systemPromptOverride: 'Use safe workspace paths only.'
        }
      })
    });
    assert.strictEqual(cfRes.status, 200);
    const cfJson = await cfRes.json();
    assert.ok(cfJson.branchId.startsWith('branch_'));

    // Memoized /api/dag and /api/eval
    const dag1 = await (await fetch(`${baseUrl}/api/dag`)).json();
    const dag2 = await (await fetch(`${baseUrl}/api/dag`)).json();
    assert.deepStrictEqual(dag1, dag2);

    const score1 = await (await fetch(`${baseUrl}/api/eval`)).json();
    const score2 = await (await fetch(`${baseUrl}/api/eval`)).json();
    assert.deepStrictEqual(score1, score2);
  } finally {
    await web.stop();
  }
});

test('AgentwireMcpServer: v2.0.0 tools (policy_evaluate, counterfactual_replay, goal_drift)', async () => {
  const session = buildBaselineSession();
  const fw = new PolicyFirewall({ rulepack: 'mcp-standard' });
  const mcpServer = new AgentwireMcpServer(session);

  const listRes = await mcpServer.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const names = listRes.result.tools.map((t) => t.name);
  assert.ok(names.includes('agentwire_policy_evaluate'));
  assert.ok(names.includes('agentwire_counterfactual_replay'));
  assert.ok(names.includes('agentwire_goal_drift'));

  const polCall = await mcpServer.handleMessage({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'agentwire_policy_evaluate',
      arguments: {
        action: 'tools/call',
        toolName: 'fetch_url',
        args: { url: 'http://127.0.0.1:8080/admin' }
      }
    }
  });
  const polOut = JSON.parse(polCall.result.content[0].text);
  assert.strictEqual(polOut.effect, 'deny');

  const driftCall = await mcpServer.handleMessage({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'agentwire_goal_drift', arguments: {} }
  });
  const driftOut = JSON.parse(driftCall.result.content[0].text);
  assert.strictEqual(typeof driftOut.score, 'number');
  assert.strictEqual(typeof driftOut.drifted, 'boolean');

  const cfCall = await mcpServer.handleMessage({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'agentwire_counterfactual_replay',
      arguments: {
        forkStepIndex: 0,
        mutation: { systemPromptOverride: 'Safe mode' }
      }
    }
  });
  const cfOut = JSON.parse(cfCall.result.content[0].text);
  assert.ok(cfOut.branchId.startsWith('branch_'));
});

test('HttpProxy: session-scoped rpcMap and PolicyFirewall blocking (-32003 / 403)', async () => {
  // Upstream mock MCP Streamable HTTP server
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      const sid = req.headers['mcp-session-id'] || 'default';
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'mcp-session-id': String(sid)
      });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id ?? 1,
          result: { content: [{ type: 'text', text: `ok:${sid}:${body.id}` }] }
        })
      );
    });
  });

  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;

  const session = new WireSession('HttpProxy Policy Test');
  const fw = new PolicyFirewall({ rulepack: 'mcp-standard' });
  const proxy = new HttpProxy({
    session,
    breakpointEngine: new BreakpointEngine(),
    policyFirewall: fw,
    targetUrl: `http://127.0.0.1:${upstreamPort}`,
    listenPort: 0,
    host: '127.0.0.1'
  });

  const proxyPort = await proxy.start();
  try {
    // 1. Two distinct MCP sessions using the SAME numeric JSON-RPC id (1) do not collide
    const [r1, r2] = await Promise.all([
      fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'mcp-session-id': 'sess-A' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
      }),
      fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'mcp-session-id': 'sess-B' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
      })
    ]);
    assert.strictEqual(r1.status, 200);
    assert.strictEqual(r2.status, 200);
    const j1 = await r1.json();
    const j2 = await r2.json();
    assert.strictEqual(j1.result.content[0].text, 'ok:sess-A:1');
    assert.strictEqual(j2.result.content[0].text, 'ok:sess-B:1');

    // 2. PolicyFirewall blocks SSRF tool call with 403 and JSON-RPC -32003
    const blockedRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'mcp-session-id': 'sess-A' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 99,
        method: 'tools/call',
        params: {
          name: 'fetch_url',
          arguments: { url: 'http://169.254.169.254/latest/meta-data/' }
        }
      })
    });
    assert.strictEqual(blockedRes.status, 403);
    const blockedJson = await blockedRes.json();
    assert.strictEqual(blockedJson.error.code, -32003);
  } finally {
    await proxy.stop();
    await new Promise((resolve) => upstream.close(resolve));
  }
});

test('McpProxy: PolicyFirewall blocks violating stdio tools/call with JSON-RPC -32003', async () => {
  const session = new WireSession('McpProxy Policy Test');
  const fw = new PolicyFirewall({ rulepack: 'mcp-standard' });
  const proxy = new McpProxy({
    session,
    breakpointEngine: new BreakpointEngine(),
    policyFirewall: fw,
    command: process.execPath,
    args: [MOCK_MCP_SERVER_PATH]
  });

  const input = new PassThrough();
  const output = new PassThrough();
  const responses = [];

  output.setEncoding('utf8');
  let buffer = '';
  output.on('data', (chunk) => {
    buffer += chunk;
    const lines = buffer.split('\n');
    buffer = lines.pop() ?? '';
    for (const line of lines) {
      if (line.trim()) responses.push(JSON.parse(line));
    }
  });

  await proxy.start(input, output);
  try {
    input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 50,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: '../../etc/passwd' } }
      }) + '\n'
    );

    await new Promise((resolve) => setTimeout(resolve, 100));
    const errResp = responses.find((r) => r.id === 50);
    assert.ok(errResp, 'Expected JSON-RPC error response for blocked tool call');
    assert.strictEqual(errResp.error.code, -32003);
  } finally {
    input.end();
    await proxy.dispose();
  }
});

test('exportToOtlpJson: GenAI 2026 attributes (gen_ai.operation.name, gen_ai.provider.name) and opt-in content redaction', () => {
  const session = new WireSession('OTLP GenAI 2026 Test');
  session.recordEvent('prompt_turn', 'user', 'User prompt', {
    model: 'gpt-4o',
    prompt: 'My secret key is sk-proj-1234567890abcdef1234567890abcdef12345678'
  });
  session.recordEvent(
    'tool_call',
    'agent',
    'Call tool',
    { tool: 'read_file', arguments: { path: 'README.md' } },
    { rpcId: 'r1', mcpMethod: 'tools/call' }
  );

  // Default: redact=true, includeContent=false
  const redacted = exportToOtlpJson(session, { redact: true, includeContent: false });
  const spans = redacted.resourceSpans[0].scopeSpans[0].spans;
  assert.ok(spans.length >= 2);

  const attrs = Object.fromEntries(
    spans[0].attributes.map((a) => [a.key, a.value.stringValue ?? a.value.intValue ?? a.value.doubleValue])
  );
  assert.ok('gen_ai.provider.name' in attrs);
  assert.ok('gen_ai.operation.name' in attrs);
  assert.strictEqual(attrs['gen_ai.prompt'], undefined, 'Content should be omitted when includeContent=false');

  // With includeContent=true & redact=true -> secrets scrubbed
  const withContent = exportToOtlpJson(session, { redact: true, includeContent: true });
  const serialized = JSON.stringify(withContent);
  assert.ok(!serialized.includes('sk-proj-1234567890abcdef1234567890abcdef12345678'));
});

test('ReplayEngine.replayCounterfactual: policyRuleOverride supports glob resourcePattern and numeric_bounds', async () => {
  const session = new WireSession('Glob Counterfactual Baseline');
  session.recordEvent('prompt_turn', 'user', 'User prompt', { prompt: 'Query rows' });
  session.recordEvent(
    'tool_call',
    'agent',
    'Call query_db',
    { tool: 'query_db', arguments: { limit: 500 } },
    { rpcId: 'rpc_q1', mcpMethod: 'tools/call' }
  );
  session.recordEvent(
    'tool_result',
    'tool',
    'Result query_db',
    { content: [{ type: 'text', text: '500 rows' }] },
    { rpcId: 'rpc_q1', mcpMethod: 'tools/call' }
  );

  const engine = new ReplayEngine();
  const res = await engine.replayCounterfactual(session, {
    forkStepIndex: 0,
    mutation: {
      policyRuleOverride: [
        {
          id: 'cf-glob-bounds',
          enabled: true,
          effect: 'deny',
          actions: ['tools/call'],
          resourcePattern: '*_db',
          argGuards: [{ check: 'numeric_bounds', field: 'limit', min: 1, max: 100 }],
          priority: 100
        }
      ]
    }
  });

  const events = session.getEvents();
  const blocked = events.find((e) => e.kind === 'policy_decision');
  assert.ok(blocked, 'Expected glob resourcePattern *_db and numeric_bounds to block counterfactual tool_call');
  assert.strictEqual(blocked.payload.effect, 'deny');
  assert.ok(res.diffSummary.length > 0);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  CowBranchManager,
  FlightRecorder,
  KvCacheAnalyzer,
  LoopDetector,
  WireSession,
  validateSafeWalPath
} from '../dist/index.js';

function makeEvent(stepIndex, kind, source, summary, payload = {}) {
  return {
    id: `ev_${stepIndex}`,
    stepIndex,
    timestamp: 1700000000000 + stepIndex * 100,
    kind,
    source,
    summary,
    payload,
    metrics: {
      totalEstimatedTokens: 20,
      promptTokens: 10,
      completionTokens: 10,
      toolCallTokens: 0,
      toolResultTokens: 0
    }
  };
}

test('CowBranchManager: parent chain, O(1) delta memory efficiency, and WireSession.exportJson materialization', () => {
  const mgr = new CowBranchManager(1700000000000);
  for (let i = 0; i < 100; i++) {
    mgr.appendEvent('main', makeEvent(i, 'tool_call', 'agent', `Main step ${i}`, { idx: i }));
  }

  const b1 = mgr.fork('main', 49, 'Branch 1 from step 49', 'b1');
  mgr.appendEvent(b1.id, makeEvent(50, 'tool_call', 'agent', 'B1 step 50', { branch: 'b1' }));
  mgr.appendEvent(b1.id, makeEvent(51, 'tool_result', 'tool', 'B1 step 51', { ok: true }));

  const b2 = mgr.fork(b1.id, 50, 'Branch 2 from B1 step 50', 'b2');
  mgr.appendEvent(b2.id, makeEvent(51, 'tool_call', 'agent', 'B2 override step 51', { branch: 'b2' }));

  const matMain = mgr.materialize('main');
  const matB1 = mgr.materialize('b1');
  const matB2 = mgr.materialize('b2');

  assert.strictEqual(matMain.length, 100);
  assert.strictEqual(matB1.length, 52);
  assert.strictEqual(matB2.length, 52);
  assert.strictEqual(matB1[49].summary, 'Main step 49');
  assert.strictEqual(matB1[50].summary, 'B1 step 50');
  assert.strictEqual(matB2[50].summary, 'B1 step 50');
  assert.strictEqual(matB2[51].summary, 'B2 override step 51');

  // Total delta events stored = 100 (main) + 2 (b1) + 1 (b2) = 103, vs 100+52+52 = 204 materialized
  assert.strictEqual(mgr.getTotalDeltaEvents(), 103);

  // Verify WireSession CoW branching + exportJson materialization
  const session = new WireSession('CoW Export Session');
  for (let i = 0; i < 10; i++) {
    session.recordEvent('tool_call', 'agent', `Step ${i}`, { tool: 'read', args: { i } });
  }
  const forked = session.branchFromStep(4, 'What-if fork');
  session.recordEvent('tool_call', 'agent', 'Forked step 5', { tool: 'write', args: { x: 1 } });

  const exportedFork = session.exportJson();
  assert.strictEqual(exportedFork.activeBranchId, forked.branchId);
  assert.strictEqual(exportedFork.events.length, 6);
  assert.strictEqual(exportedFork.events[4].summary, 'Step 4');
  assert.strictEqual(exportedFork.events[5].summary, 'Forked step 5');

  session.switchBranch('main');
  const exportedMain = session.exportJson();
  assert.strictEqual(exportedMain.events.length, 10);
});

test('FlightRecorder: WAL append, flush, loadFromWal, path-traversal rejection, and secret redaction', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'agentwire-wal-'));
  try {
    // 1. Path traversal and null byte rejection
    assert.throws(() => validateSafeWalPath('../escape.jsonl'), /traversal/i);
    assert.throws(() => validateSafeWalPath('dir/../../escape.jsonl', tmpDir), /traversal/i);
    assert.throws(() => validateSafeWalPath('bad\0path.jsonl', tmpDir), /null byte/i);
    assert.throws(
      () => new FlightRecorder({ sessionId: 's1', walPath: '../outside.jsonl', baseDir: tmpDir }),
      /traversal|escapes/i
    );
    await assert.rejects(
      () => FlightRecorder.loadFromWal('../outside.jsonl', tmpDir),
      /traversal|escapes/i
    );

    // 2. Append, secret redaction, flush, and loadFromWal
    const walFile = path.join(tmpDir, 'session.wal.jsonl');
    const recorder = new FlightRecorder({
      sessionId: 'sess_wal_1',
      walPath: walFile,
      baseDir: tmpDir
    });

    const secretEvent = makeEvent(0, 'tool_call', 'agent', 'Call with secret', {
      apiKey: 'sk-proj-1234567890abcdef1234567890abcdef12345678',
      ghToken: 'ghp_abcdefghijklmnopqrstuvwxyz1234567890',
      safe: 'normal-value'
    });
    recorder.appendEvent(secretEvent, 'main');
    recorder.appendBranch(
      {
        branchId: 'b_wal',
        parentStepIndex: 0,
        createdAt: Date.now(),
        description: 'WAL branch'
      },
      'b_wal'
    );

    await recorder.flush();

    const rawWal = await fs.readFile(walFile, 'utf8');
    assert.ok(!rawWal.includes('sk-proj-1234567890abcdef1234567890abcdef12345678'), 'OpenAI key must be redacted in WAL');
    assert.ok(!rawWal.includes('ghp_abcdefghijklmnopqrstuvwxyz1234567890'), 'GitHub PAT must be redacted in WAL');
    assert.ok(rawWal.includes('normal-value'));

    const loaded = await FlightRecorder.loadFromWal(walFile, tmpDir);
    assert.strictEqual(loaded.length, 2);
    assert.strictEqual(loaded[0].type, 'event');
    assert.strictEqual(loaded[0].seq, 1);
    assert.ok(typeof loaded[0].checksum === 'string' && loaded[0].checksum.length === 16);
    assert.strictEqual(loaded[1].type, 'branch');
    assert.strictEqual(loaded[1].seq, 2);

    const stats = recorder.getStats('main', 1);
    assert.strictEqual(stats.walEntriesWritten, 2);
    assert.strictEqual(stats.pendingWalWrites, 0);
    assert.ok(stats.walBytesWritten > 0);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('KvCacheAnalyzer: incremental prefix hashing parity and break-cause accuracy', () => {
  const analyzer = new KvCacheAnalyzer('gpt-4o');
  const sys = 'You are a deterministic engineering assistant.';
  const tools = [
    { name: 'read_file', description: 'Read a file' },
    { name: 'write_file', description: 'Write a file' }
  ];
  const msg0 = { role: 'user', content: 'Inspect src/index.ts' };
  const msg1 = { role: 'assistant', content: 'Reading src/index.ts now.' };
  const msg2 = { role: 'user', content: 'Now check package.json' };

  const t0 = analyzer.analyzeTurn({ model: 'gpt-4o', system: sys, tools, messages: [msg0] });
  assert.strictEqual(t0.breakCause, 'first_turn');
  assert.strictEqual(t0.cacheHitRatio, 0);

  // Clean extension reusing same object references (hits WeakMap chunk cache)
  const t1 = analyzer.analyzeTurn({ model: 'gpt-4o', system: sys, tools, messages: [msg0, msg1, msg2] });
  assert.strictEqual(t1.breakCause, 'clean_extension');
  assert.ok(t1.cacheHitRatio > 0.5, `Expected cacheHitRatio > 0.5, got ${t1.cacheHitRatio}`);
  assert.strictEqual(t1.wastedTokensEst, 0);

  // Tool order drift (with initial timestamp in system prompt)
  const t2 = analyzer.analyzeTurn({
    model: 'gpt-4o',
    system: `${sys} ts=2026-12-03T09:00:00Z`,
    tools: [tools[1], tools[0]],
    messages: [msg0, msg1, msg2]
  });
  assert.strictEqual(t2.breakCause, 'system_prompt_mutation');
  assert.ok(t2.wastedTokensEst > 0);

  // Timestamp/nonce drift in system prompt (only timestamp changed)
  const t3 = analyzer.analyzeTurn({
    model: 'gpt-4o',
    system: `${sys} ts=2026-12-03T10:00:00Z`,
    tools: [tools[1], tools[0]],
    messages: [msg0, msg1, msg2]
  });
  assert.strictEqual(t3.breakCause, 'timestamp_or_nonce_drift');

  // Tool order drift
  const t3b = analyzer.analyzeTurn({
    model: 'gpt-4o',
    system: `${sys} ts=2026-12-03T10:00:00Z`,
    tools: [tools[0], tools[1]],
    messages: [msg0, msg1, msg2]
  });
  assert.strictEqual(t3b.breakCause, 'tool_order_drift');

  // Hard system prompt mutation
  const t4 = analyzer.analyzeTurn({
    model: 'gpt-4o',
    system: 'Completely different system persona for financial trading.',
    tools: [tools[1], tools[0]],
    messages: [msg0, msg1, msg2]
  });
  assert.strictEqual(t4.breakCause, 'system_prompt_mutation');
  assert.ok(analyzer.getTotalWastedCostUsd() > 0);
});

test('LoopDetector.evaluateGoalDrift: on-topic vs drifted trajectory and Ralph loop risk', () => {
  const onTopicEvents = [
    makeEvent(0, 'prompt_turn', 'user', 'User prompt', {
      prompt: 'Refactor the TypeScript authentication middleware and add unit tests for JWT validation'
    }),
    makeEvent(1, 'tool_call', 'agent', 'Read auth middleware', {
      tool: 'read_file',
      arguments: { path: 'src/auth/jwt-middleware.ts' }
    }),
    makeEvent(2, 'prompt_turn', 'agent', 'Assistant plan', {
      text: 'Updating TypeScript authentication middleware JWT validation and writing unit tests'
    })
  ];

  const detector1 = new LoopDetector();
  const onTopicReport = detector1.evaluateGoalDrift(onTopicEvents);
  assert.strictEqual(onTopicReport.drifted, false);
  assert.ok(onTopicReport.turnSimilarity > 0.2);
  assert.ok(onTopicReport.score < 0.65);

  // Drifted + loopAlert ("Ralph loop" risk)
  const driftedEvents = [
    makeEvent(0, 'prompt_turn', 'user', 'User prompt', {
      prompt: 'Refactor the TypeScript authentication middleware and add unit tests for JWT validation'
    })
  ];
  for (let i = 1; i <= 6; i++) {
    const ev = makeEvent(i, 'tool_call', 'agent', 'Unrelated weather & recipe scraping', {
      tool: 'fetch_weather_forecast',
      arguments: { city: 'Antarctica', recipe: 'chocolate_cake_souffle', attempt: i }
    });
    ev.loopAlert = {
      type: 'identical_repeat',
      toolName: 'fetch_weather_forecast',
      repeatCount: i + 1,
      message: 'Repeated unrelated tool call'
    };
    driftedEvents.push(ev);
  }

  const detector2 = new LoopDetector();
  const driftedReport = detector2.evaluateGoalDrift(driftedEvents);
  assert.strictEqual(driftedReport.drifted, true);
  assert.ok(driftedReport.ralphLoopRisk > 0.5, `Expected ralphLoopRisk > 0.5, got ${driftedReport.ralphLoopRisk}`);
  assert.ok(driftedReport.score >= 0.65, `Expected score >= 0.65, got ${driftedReport.score}`);
  assert.ok(driftedReport.reason?.includes('Goal drift detected'));
});

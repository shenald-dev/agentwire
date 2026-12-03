/**
 * agentwire - Deterministic Shadow-Replay Engine
 * Re-drives recorded MCP tools/call trajectories against a live stdio MCP command
 * or Streamable HTTP /mcp endpoint, detecting schema drift, value diffs, errors,
 * timeouts, and p50 latency deltas.
 */

import { spawn, ChildProcess } from 'node:child_process';
import * as readline from 'node:readline';
import { performance } from 'node:perf_hooks';
import {
  CounterfactualMutation,
  CounterfactualResult,
  PolicyRule,
  ReplayReport,
  ReplayStepResult,
  SerializedSession,
  WireEvent
} from '../types.js';
import { WireSession } from './session.js';
import { TrajectoryDiff } from './diff-engine.js';

export interface ReplayEngineOptions {
  timeoutMs?: number;
  headers?: Record<string, string>;
}

export interface ReplayRunOptions {
  mode?: 'auto' | 'stdio' | 'http';
  timeoutMs?: number;
  strictSchema?: boolean;
}

export interface CounterfactualReplayOptions {
  forkStepIndex: number;
  mutation: CounterfactualMutation;
  description?: string;
  switchBackToBaseline?: boolean;
}

interface RecordedToolStep {
  stepIndex: number;
  toolName: string;
  arguments: Record<string, unknown>;
  rpcId: string | number;
  baselineDurationMs: number;
  baselineResult: unknown;
  hasBaseline: boolean;
}

interface IndexedResult {
  index: number;
  event: WireEvent;
}

interface QueueBucket {
  head: number;
  items: IndexedResult[];
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: string | number | null;
  result?: unknown;
  error?: { code?: number; message?: string; data?: unknown };
}

class ReplayTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReplayTimeoutError';
  }
}

function isWireSession(session: WireSession | SerializedSession): session is WireSession {
  return typeof (session as WireSession).exportJson === 'function';
}

function getRpcKey(ev: WireEvent): string | undefined {
  const raw = ev.rpcId ?? ev.payload?.id ?? ev.metadata?.rpcId;
  return raw !== undefined && raw !== null ? String(raw) : undefined;
}

function getToolName(ev: WireEvent): string | undefined {
  const raw = ev.payload?.tool || ev.payload?.name || ev.payload?.params?.name || ev.metadata?.toolName;
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
}

function dequeueNextResult(
  bucket: QueueBucket | undefined,
  minIndex: number,
  usedResultIndices: Set<number>
): WireEvent | undefined {
  if (!bucket) return undefined;
  while (bucket.head < bucket.items.length) {
    const candidate = bucket.items[bucket.head];
    if (usedResultIndices.has(candidate.index) || candidate.index <= minIndex) {
      bucket.head++;
      continue;
    }
    bucket.head++;
    usedResultIndices.add(candidate.index);
    return candidate.event;
  }
  return undefined;
}

function unwrapBaselinePayload(payload: unknown): unknown {
  if (
    payload &&
    typeof payload === 'object' &&
    !Array.isArray(payload) &&
    'jsonrpc' in payload &&
    'result' in payload
  ) {
    return (payload as Record<string, unknown>).result;
  }
  return payload;
}

function extractRecordedSteps(serialized: SerializedSession): RecordedToolStep[] {
  const events = serialized.events || [];
  const resultsByRpcId = new Map<string, QueueBucket>();
  const resultsByToolName = new Map<string, QueueBucket>();
  const unnamedResults: QueueBucket = { head: 0, items: [] };
  const usedResultIndices = new Set<number>();

  const pushBucket = (map: Map<string, QueueBucket>, key: string, item: IndexedResult) => {
    let bucket = map.get(key);
    if (!bucket) {
      bucket = { head: 0, items: [] };
      map.set(key, bucket);
    }
    bucket.items.push(item);
  };

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev.kind !== 'tool_result') continue;

    const item: IndexedResult = { index: i, event: ev };
    const rpcKey = getRpcKey(ev);
    if (rpcKey !== undefined) {
      pushBucket(resultsByRpcId, rpcKey, item);
      continue;
    }

    const resultToolName = getToolName(ev);
    if (resultToolName) {
      pushBucket(resultsByToolName, resultToolName, item);
    } else {
      unnamedResults.items.push(item);
    }
  }

  const steps: RecordedToolStep[] = [];
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev.kind !== 'tool_call') continue;

    const toolName = getToolName(ev) || 'unknown_tool';
    const rawArgs = ev.payload?.arguments ?? ev.payload?.args ?? ev.payload?.params?.arguments ?? {};
    const args =
      rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
        ? (rawArgs as Record<string, unknown>)
        : {};
    const rpcId = ev.rpcId ?? ev.payload?.id ?? ev.metadata?.rpcId ?? ev.stepIndex;
    const rpcKey = getRpcKey(ev);

    const pairedResult =
      (rpcKey !== undefined
        ? dequeueNextResult(resultsByRpcId.get(rpcKey), i, usedResultIndices)
        : undefined) ||
      dequeueNextResult(resultsByToolName.get(toolName), i, usedResultIndices) ||
      dequeueNextResult(unnamedResults, i, usedResultIndices);

    const baselineDurationMs =
      typeof ev.durationMs === 'number' && Number.isFinite(ev.durationMs) && ev.durationMs >= 0
        ? ev.durationMs
        : typeof pairedResult?.durationMs === 'number' &&
            Number.isFinite(pairedResult.durationMs) &&
            pairedResult.durationMs >= 0
          ? pairedResult.durationMs
          : 0;

    steps.push({
      stepIndex: ev.stepIndex,
      toolName,
      arguments: args,
      rpcId,
      baselineDurationMs,
      baselineResult: pairedResult ? unwrapBaselinePayload(pairedResult.payload) : undefined,
      hasBaseline: Boolean(pairedResult)
    });
  }

  return steps;
}

function splitCommandArgs(commandLine: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }

  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function getValueType(val: unknown): string {
  if (val === null) return 'null';
  if (Array.isArray(val)) return 'array';
  return typeof val;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function collectSchemaDrift(
  base: unknown,
  actual: unknown,
  path: string,
  strictSchema: boolean,
  drifts: string[]
): void {
  if (drifts.length >= 10) return;
  const baseType = getValueType(base);
  const actualType = getValueType(actual);
  if (baseType !== actualType) {
    drifts.push(`Type mismatch at ${path}: expected ${baseType}, got ${actualType}`);
    return;
  }

  if (isPlainObject(base) && isPlainObject(actual)) {
    for (const key of Object.keys(base)) {
      if (!(key in actual)) {
        drifts.push(`Missing key ${path}.${key}`);
      } else {
        collectSchemaDrift(base[key], actual[key], `${path}.${key}`, strictSchema, drifts);
      }
    }
    if (strictSchema) {
      for (const key of Object.keys(actual)) {
        if (!(key in base)) {
          drifts.push(`Unexpected key ${path}.${key}`);
        }
      }
    }
    return;
  }

  if (Array.isArray(base) && Array.isArray(actual)) {
    const minLen = Math.min(base.length, actual.length);
    for (let i = 0; i < minLen; i++) {
      collectSchemaDrift(base[i], actual[i], `${path}[${i}]`, strictSchema, drifts);
    }
  }
}

function collectValueDiffs(base: unknown, actual: unknown, path: string, diffs: string[]): void {
  if (diffs.length >= 10 || Object.is(base, actual)) return;

  if (Array.isArray(base) && Array.isArray(actual)) {
    if (base.length !== actual.length) {
      diffs.push(`Array length changed at ${path}: ${base.length} -> ${actual.length}`);
    }
    const minLen = Math.min(base.length, actual.length);
    for (let i = 0; i < minLen; i++) {
      collectValueDiffs(base[i], actual[i], `${path}[${i}]`, diffs);
    }
    return;
  }

  if (isPlainObject(base) && isPlainObject(actual)) {
    const allKeys = new Set([...Object.keys(base), ...Object.keys(actual)]);
    for (const key of allKeys) {
      if (!(key in base)) {
        diffs.push(`Added key ${path}.${key}`);
      } else if (!(key in actual)) {
        diffs.push(`Removed key ${path}.${key}`);
      } else {
        collectValueDiffs(base[key], actual[key], `${path}.${key}`, diffs);
      }
    }
    return;
  }

  diffs.push(`Value changed at ${path}`);
}

function previewValue(val: unknown): string | undefined {
  if (val === undefined) return undefined;
  try {
    const text = typeof val === 'string' ? val : JSON.stringify(val);
    return text.length > 200 ? `${text.slice(0, 197)}...` : text;
  } catch {
    return String(val).slice(0, 200);
  }
}

function computeMedian(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median =
    sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return Number(median.toFixed(2));
}

function parseSseJsonRpc(bodyText: string, expectedId: string | number): JsonRpcResponse | null {
  const blocks = bodyText.split(/\r?\n\r?\n/);
  const parsedMessages: JsonRpcResponse[] = [];

  for (const block of blocks) {
    const dataLines: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length === 0) continue;

    const payloadText = dataLines.join('\n').trim();
    if (!payloadText || payloadText === '[DONE]') continue;

    try {
      const parsed = JSON.parse(payloadText);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item && typeof item === 'object') parsedMessages.push(item as JsonRpcResponse);
        }
      } else if (parsed && typeof parsed === 'object') {
        parsedMessages.push(parsed as JsonRpcResponse);
      }
    } catch {
      // Ignore non-JSON SSE control frames
    }
  }

  const exact = parsedMessages.find((m) => m.id !== undefined && String(m.id) === String(expectedId));
  if (exact) return exact;

  for (let i = parsedMessages.length - 1; i >= 0; i--) {
    if ('result' in parsedMessages[i] || 'error' in parsedMessages[i]) {
      return parsedMessages[i];
    }
  }
  return parsedMessages[0] ?? null;
}

export class ReplayEngine {
  private readonly defaultTimeoutMs: number;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: ReplayEngineOptions = {}) {
    this.defaultTimeoutMs = options.timeoutMs ?? 10_000;
    this.defaultHeaders = { ...(options.headers || {}) };
  }

  /**
   * Replays recorded tools/call events from a WireSession or SerializedSession
   * against a stdio MCP command or Streamable HTTP /mcp endpoint.
   */
  public async replay(
    session: WireSession | SerializedSession,
    target: string,
    options: ReplayRunOptions = {}
  ): Promise<ReplayReport> {
    const serialized = isWireSession(session) ? session.exportJson() : session;
    const steps = extractRecordedSteps(serialized);
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const strictSchema = options.strictSchema ?? true;
    const mode =
      options.mode && options.mode !== 'auto'
        ? options.mode
        : /^https?:\/\//i.test(target.trim())
          ? 'http'
          : 'stdio';

    if (steps.length === 0) {
      return {
        target,
        totalSteps: 0,
        matched: 0,
        drifted: 0,
        errors: 0,
        p50LatencyDeltaMs: 0,
        results: []
      };
    }

    const results =
      mode === 'http'
        ? await this.replayHttp(steps, target, timeoutMs, strictSchema)
        : await this.replayStdio(steps, target, timeoutMs, strictSchema);

    let matched = 0;
    let drifted = 0;
    let errors = 0;
    const deltas: number[] = [];

    for (const r of results) {
      if (r.status === 'match') matched++;
      else if (r.status === 'schema_drift' || r.status === 'value_diff') drifted++;
      else errors++;
      deltas.push(r.replayDurationMs - r.baselineDurationMs);
    }

    return {
      target,
      totalSteps: results.length,
      matched,
      drifted,
      errors,
      p50LatencyDeltaMs: computeMedian(deltas),
      results
    };
  }

  private evaluateResponse(
    step: RecordedToolStep,
    response: JsonRpcResponse,
    replayDurationMs: number,
    strictSchema: boolean
  ): ReplayStepResult {
    const roundedReplayMs = Number(replayDurationMs.toFixed(2));
    const baselinePreview = previewValue(step.baselineResult);

    if (response.error) {
      const msg = response.error.message || JSON.stringify(response.error);
      return {
        stepIndex: step.stepIndex,
        toolName: step.toolName,
        rpcId: step.rpcId,
        status: 'error',
        baselineDurationMs: step.baselineDurationMs,
        replayDurationMs: roundedReplayMs,
        diffSummary: `JSON-RPC error (${response.error.code ?? 'unknown'}): ${msg}`,
        baselinePreview,
        replayPreview: previewValue(response.error)
      };
    }

    const actualResult = 'result' in response ? response.result : response;
    const replayPreview = previewValue(actualResult);

    const baselineIsError = Boolean(
      isPlainObject(step.baselineResult) && step.baselineResult.isError === true
    );
    const replayIsError = Boolean(isPlainObject(actualResult) && actualResult.isError === true);
    if (replayIsError && !baselineIsError) {
      return {
        stepIndex: step.stepIndex,
        toolName: step.toolName,
        rpcId: step.rpcId,
        status: 'error',
        baselineDurationMs: step.baselineDurationMs,
        replayDurationMs: roundedReplayMs,
        diffSummary: 'Tool returned isError=true during replay',
        baselinePreview,
        replayPreview
      };
    }

    if (!step.hasBaseline) {
      return {
        stepIndex: step.stepIndex,
        toolName: step.toolName,
        rpcId: step.rpcId,
        status: 'match',
        baselineDurationMs: step.baselineDurationMs,
        replayDurationMs: roundedReplayMs,
        diffSummary: 'No baseline result recorded; replay succeeded',
        replayPreview
      };
    }

    const schemaDrifts: string[] = [];
    collectSchemaDrift(step.baselineResult, actualResult, '$', strictSchema, schemaDrifts);
    if (schemaDrifts.length > 0) {
      return {
        stepIndex: step.stepIndex,
        toolName: step.toolName,
        rpcId: step.rpcId,
        status: 'schema_drift',
        baselineDurationMs: step.baselineDurationMs,
        replayDurationMs: roundedReplayMs,
        diffSummary: schemaDrifts.slice(0, 3).join('; '),
        baselinePreview,
        replayPreview
      };
    }

    const valueDiffs: string[] = [];
    collectValueDiffs(step.baselineResult, actualResult, '$', valueDiffs);
    if (valueDiffs.length > 0) {
      return {
        stepIndex: step.stepIndex,
        toolName: step.toolName,
        rpcId: step.rpcId,
        status: 'value_diff',
        baselineDurationMs: step.baselineDurationMs,
        replayDurationMs: roundedReplayMs,
        diffSummary: valueDiffs.slice(0, 3).join('; '),
        baselinePreview,
        replayPreview
      };
    }

    return {
      stepIndex: step.stepIndex,
      toolName: step.toolName,
      rpcId: step.rpcId,
      status: 'match',
      baselineDurationMs: step.baselineDurationMs,
      replayDurationMs: roundedReplayMs,
      baselinePreview,
      replayPreview
    };
  }

  private buildFailureStep(
    step: RecordedToolStep,
    status: 'error' | 'timeout',
    durationMs: number,
    message: string
  ): ReplayStepResult {
    return {
      stepIndex: step.stepIndex,
      toolName: step.toolName,
      rpcId: step.rpcId,
      status,
      baselineDurationMs: step.baselineDurationMs,
      replayDurationMs: Number(durationMs.toFixed(2)),
      diffSummary: message,
      baselinePreview: previewValue(step.baselineResult)
    };
  }

  private async replayStdio(
    steps: RecordedToolStep[],
    target: string,
    timeoutMs: number,
    strictSchema: boolean
  ): Promise<ReplayStepResult[]> {
    const tokens = splitCommandArgs(target.trim());
    if (tokens.length === 0) {
      return steps.map((step) => this.buildFailureStep(step, 'error', 0, 'Empty stdio target command'));
    }

    const command = tokens[0];
    const args = tokens.slice(1);
    const isWindows = process.platform === 'win32';
    const isBatchOrCmd = isWindows && (command.endsWith('.cmd') || command.endsWith('.bat'));

    let child: ChildProcess;
    try {
      child = spawn(command, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: isBatchOrCmd
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return steps.map((step) => this.buildFailureStep(step, 'error', 0, `Spawn failed: ${msg}`));
    }

    const pending = new Map<
      string,
      {
        resolve: (res: JsonRpcResponse) => void;
        reject: (err: Error) => void;
        timer: NodeJS.Timeout;
      }
    >();
    let exitedError: Error | null = null;

    const rejectAllPending = (err: Error) => {
      exitedError = err;
      for (const [key, entry] of pending.entries()) {
        clearTimeout(entry.timer);
        pending.delete(key);
        entry.reject(err);
      }
    };

    const rl = readline.createInterface({
      input: child.stdout!,
      terminal: false
    });

    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const parsed = JSON.parse(trimmed);
        const messages: JsonRpcResponse[] = Array.isArray(parsed) ? parsed : [parsed];
        for (const msg of messages) {
          if (msg && msg.id !== undefined && msg.id !== null) {
            const entry = pending.get(String(msg.id));
            if (entry) {
              clearTimeout(entry.timer);
              pending.delete(String(msg.id));
              entry.resolve(msg);
            }
          }
        }
      } catch {
        // Ignore non-JSON lines on stdout
      }
    });

    child.on('error', (err) => {
      rejectAllPending(err);
    });

    child.on('exit', (code, signal) => {
      rejectAllPending(
        new Error(`Stdio MCP server exited early (code=${code ?? 'null'}, signal=${signal ?? 'null'})`)
      );
    });

    const sendNotification = (method: string, params?: unknown) => {
      if (!child.stdin || child.stdin.destroyed || exitedError) return;
      const msg = JSON.stringify({ jsonrpc: '2.0', method, ...(params !== undefined ? { params } : {}) });
      child.stdin.write(`${msg}\n`);
    };

    const sendRequest = (wireId: string, method: string, params: unknown): Promise<JsonRpcResponse> => {
      if (exitedError) {
        return Promise.reject(exitedError);
      }
      if (!child.stdin || child.stdin.destroyed) {
        return Promise.reject(new Error('Stdio child stdin is closed'));
      }

      return new Promise<JsonRpcResponse>((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(wireId);
          reject(new ReplayTimeoutError(`Stdio MCP request "${method}" timed out after ${timeoutMs}ms`));
        }, timeoutMs);

        pending.set(wireId, { resolve, reject, timer });

        try {
          const payload = JSON.stringify({ jsonrpc: '2.0', id: wireId, method, params });
          child.stdin!.write(`${payload}\n`);
        } catch (err) {
          clearTimeout(timer);
          pending.delete(wireId);
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    };

    const results: ReplayStepResult[] = [];

    try {
      // MCP stdio handshake: initialize -> notifications/initialized
      await sendRequest('__agentwire_init__', 'initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'agentwire-replay', version: '2.0.0' }
      });
      sendNotification('notifications/initialized');

      for (let idx = 0; idx < steps.length; idx++) {
        const step = steps[idx];
        const wireId = `replay_${idx}_${String(step.rpcId)}`;
        const started = performance.now();

        try {
          const response = await sendRequest(wireId, 'tools/call', {
            name: step.toolName,
            arguments: step.arguments
          });
          const elapsed = performance.now() - started;
          results.push(this.evaluateResponse(step, response, elapsed, strictSchema));
        } catch (err) {
          const elapsed = performance.now() - started;
          const status = err instanceof ReplayTimeoutError ? 'timeout' : 'error';
          const msg = err instanceof Error ? err.message : String(err);
          results.push(this.buildFailureStep(step, status, elapsed, msg));
        }
      }
    } catch (initErr) {
      const msg = initErr instanceof Error ? initErr.message : String(initErr);
      const status = initErr instanceof ReplayTimeoutError ? 'timeout' : 'error';
      for (const step of steps) {
        results.push(this.buildFailureStep(step, status, 0, `MCP initialize failed: ${msg}`));
      }
    } finally {
      for (const entry of pending.values()) {
        clearTimeout(entry.timer);
      }
      pending.clear();
      rl.close();
      try {
        if (child.stdin && !child.stdin.destroyed) {
          child.stdin.end();
        }
      } catch {
        // Ignore stream close errors
      }
      if (!child.killed && child.exitCode === null) {
        child.kill();
      }
    }

    return results;
  }

  private async postStreamableHttp(
    url: string,
    payload: Record<string, unknown>,
    timeoutMs: number,
    sessionId?: string
  ): Promise<{ response: JsonRpcResponse | null; sessionId?: string }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...this.defaultHeaders
      };
      if (sessionId) {
        headers['Mcp-Session-Id'] = sessionId;
      }

      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal
      });

      const returnedSessionId = res.headers.get('mcp-session-id') || sessionId;
      if (res.status === 202 || res.status === 204) {
        return { response: null, sessionId: returnedSessionId };
      }

      const bodyText = await res.text();
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText}: ${bodyText.slice(0, 200)}`);
      }

      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      const requestId = payload.id as string | number | undefined;

      if (contentType.includes('text/event-stream')) {
        const parsed = parseSseJsonRpc(bodyText, requestId ?? '');
        if (!parsed) {
          throw new Error('Empty or invalid SSE response from Streamable HTTP MCP endpoint');
        }
        return { response: parsed, sessionId: returnedSessionId };
      }

      if (!bodyText.trim()) {
        return { response: null, sessionId: returnedSessionId };
      }

      const json = JSON.parse(bodyText);
      if (Array.isArray(json)) {
        const match =
          requestId !== undefined
            ? (json.find((item) => item && String(item.id) === String(requestId)) as JsonRpcResponse | undefined)
            : (json[0] as JsonRpcResponse | undefined);
        return { response: match ?? null, sessionId: returnedSessionId };
      }

      return { response: json as JsonRpcResponse, sessionId: returnedSessionId };
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new ReplayTimeoutError(`HTTP MCP request timed out after ${timeoutMs}ms`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  private async replayHttp(
    steps: RecordedToolStep[],
    targetUrl: string,
    timeoutMs: number,
    strictSchema: boolean
  ): Promise<ReplayStepResult[]> {
    let mcpSessionId: string | undefined;
    const results: ReplayStepResult[] = [];

    try {
      // Streamable HTTP MCP handshake: initialize -> notifications/initialized
      try {
        const initRes = await this.postStreamableHttp(
          targetUrl,
          {
            jsonrpc: '2.0',
            id: '__agentwire_init__',
            method: 'initialize',
            params: {
              protocolVersion: '2025-03-26',
              capabilities: {},
              clientInfo: { name: 'agentwire-replay', version: '2.0.0' }
            }
          },
          timeoutMs
        );
        mcpSessionId = initRes.sessionId;

        if (initRes.response?.error && initRes.response.error.code !== -32601) {
          throw new Error(
            `MCP initialize error (${initRes.response.error.code ?? 'unknown'}): ${initRes.response.error.message || 'failed'}`
          );
        }

        // Send notifications/initialized (best-effort; servers may return 202/204/200)
        try {
          await this.postStreamableHttp(
            targetUrl,
            { jsonrpc: '2.0', method: 'notifications/initialized' },
            timeoutMs,
            mcpSessionId
          );
        } catch {
          // Non-fatal if server ignores notification endpoints
        }
      } catch (initErr) {
        const status = initErr instanceof ReplayTimeoutError ? 'timeout' : 'error';
        const msg = initErr instanceof Error ? initErr.message : String(initErr);
        return steps.map((step) => this.buildFailureStep(step, status, 0, `MCP initialize failed: ${msg}`));
      }

      for (let idx = 0; idx < steps.length; idx++) {
        const step = steps[idx];
        const wireId = `replay_${idx}_${String(step.rpcId)}`;
        const started = performance.now();

        try {
          const { response, sessionId } = await this.postStreamableHttp(
            targetUrl,
            {
              jsonrpc: '2.0',
              id: wireId,
              method: 'tools/call',
              params: {
                name: step.toolName,
                arguments: step.arguments
              }
            },
            timeoutMs,
            mcpSessionId
          );
          if (sessionId) mcpSessionId = sessionId;

          const elapsed = performance.now() - started;
          if (!response) {
            results.push(
              this.buildFailureStep(step, 'error', elapsed, 'Empty response returned for tools/call')
            );
          } else {
            results.push(this.evaluateResponse(step, response, elapsed, strictSchema));
          }
        } catch (err) {
          const elapsed = performance.now() - started;
          const status = err instanceof ReplayTimeoutError ? 'timeout' : 'error';
          const msg = err instanceof Error ? err.message : String(err);
          results.push(this.buildFailureStep(step, status, elapsed, msg));
        }
      }
    } finally {
      if (mcpSessionId) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), Math.min(2000, timeoutMs));
        try {
          await fetch(targetUrl, {
            method: 'DELETE',
            headers: {
              'Mcp-Session-Id': mcpSessionId,
              ...this.defaultHeaders
            },
            signal: controller.signal
          });
        } catch {
          // Best-effort session teardown
        } finally {
          clearTimeout(timer);
        }
      }
    }

    return results;
  }

  /**
   * Forks a Copy-on-Write branch at `forkStepIndex`, applies a CounterfactualMutation
   * (frozen recorded-state stubbing + mutated tool response, system prompt, or policy rules),
   * and returns TrajectoryDiff + TrajectoryEvaluator deltas.
   */
  public async replayCounterfactual(
    session: WireSession | SerializedSession,
    options: CounterfactualReplayOptions
  ): Promise<CounterfactualResult> {
    const wireSession = isWireSession(session) ? session : WireSession.importJson(session);
    const baselineSerialized = wireSession.exportJson();
    const baselineEval = wireSession.evaluateTrajectory();
    const baselineDrift = wireSession.getGoalDriftReport();
    const originalBranchId = wireSession.getActiveBranchId();

    const { forkStepIndex, mutation } = options;
    if (forkStepIndex < 0 || forkStepIndex >= baselineSerialized.events.length) {
      throw new Error(`Invalid counterfactual forkStepIndex: ${forkStepIndex}`);
    }

    const branchDesc =
      options.description || mutation.description || `Counterfactual @ step ${forkStepIndex}`;
    const branch = wireSession.branchFromStep(forkStepIndex, branchDesc);

    if (mutation.systemPromptOverride !== undefined) {
      wireSession.recordEvent(
        'prompt_turn',
        'system',
        'Counterfactual system prompt override',
        { system: mutation.systemPromptOverride },
        { counterfactualOverride: true }
      );
    }

    const postForkEvents = baselineSerialized.events.slice(forkStepIndex + 1);
    const blockedRpcIds = new Set<string>();
    const overriddenByRpcId = new Map<string, unknown>();
    const overriddenByToolName = new Map<string, unknown[]>();

    const evaluatePolicyOverride = (
      toolName: string,
      args: Record<string, unknown>
    ): { allowed: boolean; rule?: PolicyRule; reason?: string } => {
      const rules = mutation.policyRuleOverride;
      if (!rules || rules.length === 0) return { allowed: true };
      const sorted = [...rules]
        .filter((r) => r.enabled !== false)
        .sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));

      for (const rule of sorted) {
        const actionMatch = rule.actions.some(
          (a) => a === '*' || a === 'tools/call' || a === 'tools/*'
        );
        if (!actionMatch) continue;

        if (rule.resourcePattern) {
          const re = new RegExp(rule.resourcePattern, 'i');
          if (!re.test(toolName)) continue;
        }

        if (rule.argGuards && rule.argGuards.length > 0) {
          const argsStr = JSON.stringify(args);
          const guardMatched = rule.argGuards.some((g) => {
            if (g.check === 'path_traversal') return /\.\.[\\/]/.test(argsStr);
            if (g.check === 'ssrf') return /169\.254\.169\.254|127\.0\.0\.1|localhost/i.test(argsStr);
            if (g.check === 'command_injection') return /[;&|`$()]/.test(argsStr);
            if (g.check === 'regex' && g.pattern) return new RegExp(g.pattern, 'i').test(argsStr);
            return false;
          });
          if (!guardMatched) continue;
        }

        if (rule.effect === 'deny' || rule.effect === 'require_approval') {
          return {
            allowed: false,
            rule,
            reason: rule.description || `Counterfactual policy '${rule.id}' (${rule.effect})`
          };
        }
        if (rule.effect === 'allow') {
          return { allowed: true, rule };
        }
      }
      return { allowed: true };
    };

    for (const ev of postForkEvents) {
      if (ev.kind === 'prompt_turn' && ev.source === 'system' && mutation.systemPromptOverride !== undefined) {
        continue;
      }

      if (ev.kind === 'tool_call') {
        const toolName = getToolName(ev) || 'unknown_tool';
        const rawArgs = ev.payload?.arguments ?? ev.payload?.args ?? ev.payload?.params?.arguments ?? {};
        const args =
          rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
            ? (rawArgs as Record<string, unknown>)
            : {};
        const rpcKey = getRpcKey(ev);

        const policyCheck = evaluatePolicyOverride(toolName, args);
        if (!policyCheck.allowed) {
          if (rpcKey !== undefined) blockedRpcIds.add(rpcKey);
          wireSession.recordEvent(
            'policy_decision',
            'system',
            `Counterfactual blocked '${toolName}' (${policyCheck.rule?.id || 'policy'})`,
            {
              tool: toolName,
              arguments: args,
              effect: policyCheck.rule?.effect || 'deny',
              reason: policyCheck.reason
            },
            { ...ev.metadata, counterfactualOverride: true }
          );
          continue;
        }

        wireSession.recordEvent(ev.kind, ev.source, ev.summary, ev.payload, ev.metadata);

        if (mutation.toolResponseOverride) {
          let overrideVal: unknown;
          let hasOverride = false;
          if (typeof mutation.toolResponseOverride === 'function') {
            overrideVal = mutation.toolResponseOverride(ev.stepIndex, toolName, args);
            hasOverride = overrideVal !== undefined;
          } else if (Object.prototype.hasOwnProperty.call(mutation.toolResponseOverride, toolName)) {
            overrideVal = mutation.toolResponseOverride[toolName];
            hasOverride = true;
          }

          if (hasOverride) {
            if (rpcKey !== undefined) {
              overriddenByRpcId.set(rpcKey, overrideVal);
            } else {
              const list = overriddenByToolName.get(toolName) || [];
              list.push(overrideVal);
              overriddenByToolName.set(toolName, list);
            }
          }
        }
        continue;
      }

      if (ev.kind === 'tool_result') {
        const rpcKey = getRpcKey(ev);
        const toolName = getToolName(ev) || 'unknown_tool';
        if (rpcKey !== undefined && blockedRpcIds.has(rpcKey)) {
          continue;
        }

        if (rpcKey !== undefined && overriddenByRpcId.has(rpcKey)) {
          const overridePayload = overriddenByRpcId.get(rpcKey);
          overriddenByRpcId.delete(rpcKey);
          wireSession.recordEvent(
            'tool_result',
            ev.source,
            `${ev.summary} [counterfactual override]`,
            overridePayload,
            { ...ev.metadata, counterfactualOverride: true }
          );
          continue;
        }

        const toolOverrides = overriddenByToolName.get(toolName);
        if (toolOverrides && toolOverrides.length > 0) {
          const overridePayload = toolOverrides.shift();
          wireSession.recordEvent(
            'tool_result',
            ev.source,
            `${ev.summary} [counterfactual override]`,
            overridePayload,
            { ...ev.metadata, counterfactualOverride: true }
          );
          continue;
        }
      }

      wireSession.recordEvent(ev.kind, ev.source, ev.summary, ev.payload, ev.metadata);
    }

    const counterfactualSerialized = wireSession.exportJson();
    const counterfactualEval = wireSession.evaluateTrajectory();
    const counterfactualDrift = wireSession.getGoalDriftReport();
    const diff = TrajectoryDiff.compare(baselineSerialized, counterfactualSerialized);

    if (options.switchBackToBaseline) {
      wireSession.switchBranch(originalBranchId);
    }

    const costDeltaUsd = Number(
      (counterfactualEval.metrics.totalCostUsd - baselineEval.metrics.totalCostUsd).toFixed(6)
    );
    const latencyDeltaMs = Number(
      (counterfactualEval.metrics.durationMs - baselineEval.metrics.durationMs).toFixed(2)
    );
    const securityDelta = counterfactualEval.dimensions.safety - baselineEval.dimensions.safety;
    const goalDriftDelta = Number((counterfactualDrift.score - baselineDrift.score).toFixed(4));
    const overallScoreDelta = counterfactualEval.overallScore - baselineEval.overallScore;

    let verdict: CounterfactualResult['verdict'] = 'neutral';
    if (
      overallScoreDelta > 0 ||
      (overallScoreDelta === 0 && (securityDelta > 0 || costDeltaUsd < 0 || goalDriftDelta < 0))
    ) {
      verdict = 'improved';
    } else if (overallScoreDelta < 0 || securityDelta < 0) {
      verdict = 'regressed';
    }

    const summaryParts: string[] = [];
    if (diff.divergenceReason) {
      summaryParts.push(diff.divergenceReason);
    } else {
      summaryParts.push(`Counterfactual branch ${branch.branchId} matched baseline structure`);
    }
    summaryParts.push(
      `score=${overallScoreDelta >= 0 ? '+' : ''}${overallScoreDelta}`,
      `safety=${securityDelta >= 0 ? '+' : ''}${securityDelta}`,
      `costDelta=$${costDeltaUsd.toFixed(6)}`
    );

    return {
      branchId: branch.branchId,
      forkStepIndex,
      verdict,
      costDeltaUsd,
      latencyDeltaMs,
      securityDelta,
      goalDriftDelta,
      overallScoreDelta,
      diffSummary: summaryParts.join(' | '),
      baselineEvaluation: baselineEval,
      counterfactualEvaluation: counterfactualEval
    };
  }
}

export async function replayCounterfactual(
  session: WireSession | SerializedSession,
  options: CounterfactualReplayOptions
): Promise<CounterfactualResult> {
  const engine = new ReplayEngine();
  return engine.replayCounterfactual(session, options);
}

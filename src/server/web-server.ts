/**
 * agentwire - DevTools Web Server
 * Real-time SSE streaming, session introspection, breakpoint & mock controls,
 * chaos injection studio, trajectory evaluation, causal DAG, tool pins,
 * KV-cache attribution, and OTLP/Markdown/HAR/Test export formats.
 */

import * as http from 'node:http';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type * as net from 'node:net';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WireSession } from '../core/session.js';
import { BreakpointEngine } from '../core/breakpoints.js';
import { MockEngine } from '../core/mock-engine.js';
import { ChaosEngine } from '../core/chaos-engine.js';
import { exportToMarkdown } from '../exporters/markdown.js';
import { exportToHar } from '../exporters/har.js';
import { exportToOtlpJson } from '../exporters/otlp.js';
import { TrajectoryDiff } from '../core/diff-engine.js';
import { TrajectoryEvaluator } from '../core/eval-engine.js';
import { TestGenerator } from '../generators/reproduction-generator.js';
import { KvCacheAnalyzer } from '../core/kv-cache-analyzer.js';
import { ToolPinStore, VerifiablePrompt, VerifiableTool } from '../core/tool-pin-store.js';
import { PolicyFirewall, AuthAuditFinding } from '../core/policy-firewall.js';
import { ReplayEngine } from '../core/replay-engine.js';
import {
  CausalGraph,
  CounterfactualMutation,
  KvCacheAnalysis,
  PolicyContext,
  PolicyReceipt,
  SerializedSession,
  ToolPinAlert,
  ToolPinRecord,
  TrajectoryEvaluation,
  WireEvent
} from '../types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MB
const LOCAL_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i;

export interface WebServerOptions {
  session: WireSession;
  breakpointEngine: BreakpointEngine;
  mockEngine?: MockEngine;
  chaosEngine?: ChaosEngine;
  policyFirewall?: PolicyFirewall;
  port?: number;
  host?: string;
  authToken?: string;
  maxBodyBytes?: number;
  publicDir?: string;
}

class HttpBodyError extends Error {
  public readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

export class WebServer {
  private server?: http.Server;
  private session: WireSession;
  private breakpointEngine: BreakpointEngine;
  private mockEngine: MockEngine;
  private chaosEngine: ChaosEngine;
  private policyFirewall: PolicyFirewall;
  private port: number;
  private actualPort?: number;
  private host: string;
  private authToken?: string;
  private maxBodyBytes: number;
  private publicDir: string;
  private sseClients: Set<http.ServerResponse> = new Set();
  private sockets: Set<net.Socket> = new Set();
  private cachedDag?: { key: string; value: CausalGraph };
  private cachedEval?: { key: string; value: TrajectoryEvaluation };
  private cachedSessionExport?: { key: string; value: SerializedSession };

  constructor(options: WebServerOptions) {
    this.session = options.session;
    this.breakpointEngine = options.breakpointEngine;
    this.mockEngine = options.mockEngine || new MockEngine();
    this.chaosEngine = options.chaosEngine || new ChaosEngine();
    this.policyFirewall = options.policyFirewall || new PolicyFirewall({ rulepack: 'mcp-standard' });
    this.port = options.port ?? 4400;
    this.host = options.host ?? '127.0.0.1';
    this.authToken = options.authToken;
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.publicDir = options.publicDir || path.resolve(__dirname, '../../public');

    // Subscribe to session events and broadcast via SSE
    this.session.on('event', (event: WireEvent) => {
      this.broadcastSse({ type: 'event', data: event, cost: this.session.getCostEvaluation() });
    });

    this.session.on('security', (event: WireEvent) => {
      this.broadcastSse({ type: 'security_alert', data: event });
    });

    this.breakpointEngine.on('hit', (hit) => {
      this.broadcastSse({ type: 'breakpoint_hit', data: hit });
    });

    this.breakpointEngine.on('resumed', (data) => {
      this.broadcastSse({ type: 'breakpoint_resumed', data });
    });

    this.breakpointEngine.on('alert', (alert) => {
      this.broadcastSse({ type: 'breakpoint_alert', data: alert });
    });

    this.chaosEngine.on('fault_injected', (fault) => {
      this.broadcastSse({ type: 'chaos_fault', data: fault });
    });

    this.chaosEngine.on('delay_injected', (data) => {
      this.broadcastSse({ type: 'chaos_delay', data });
    });
  }

  /**
   * Starts the DevTools HTTP server
   */
  public start(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        this.handleRequest(req, res);
      });

      this.server.on('connection', (socket) => {
        this.sockets.add(socket);
        socket.on('close', () => {
          this.sockets.delete(socket);
        });
      });

      this.server.on('error', (err) => {
        reject(err);
      });

      this.server.listen(this.port, this.host, () => {
        const address = this.server?.address();
        const actualPort = typeof address === 'object' && address ? address.port : this.port;
        this.actualPort = actualPort;
        resolve(actualPort);
      });
    });
  }

  /**
   * Stops the server and closes all active SSE responses and sockets
   */
  public stop(): Promise<void> {
    return new Promise((resolve) => {
      for (const client of this.sseClients) {
        try {
          client.end();
        } catch {
          // Ignore close errors
        }
      }
      this.sseClients.clear();

      for (const socket of this.sockets) {
        try {
          socket.destroy();
        } catch {
          // Ignore socket destroy errors
        }
      }
      this.sockets.clear();

      if (this.server) {
        const srv = this.server;
        this.server = undefined;
        if (typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
        srv.close(() => resolve());
      } else {
        resolve();
      }
    });
  }

  private resolveCorsOrigin(req: http.IncomingMessage): string {
    const port = this.actualPort ?? this.port;
    const defaultHost = this.host === '0.0.0.0' || this.host === '::' ? '127.0.0.1' : this.host;
    const defaultOrigin = `http://${defaultHost}:${port}`;
    const originHeader = req.headers.origin;

    if (!originHeader || typeof originHeader !== 'string') {
      return defaultOrigin;
    }

    if (LOCAL_ORIGIN_RE.test(originHeader)) {
      return originHeader;
    }

    try {
      const parsed = new URL(originHeader);
      if (parsed.hostname === defaultHost || parsed.hostname === this.host) {
        return originHeader;
      }
    } catch {
      // Fall back to default origin
    }

    return defaultOrigin;
  }

  private isAuthorized(req: http.IncomingMessage): boolean {
    if (!this.authToken) return true;

    let candidate: string | undefined;
    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string') {
      const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
      if (match) {
        candidate = match[1].trim();
      }
    }

    if (!candidate) {
      const tokenHeader = req.headers['x-agentwire-token'];
      if (typeof tokenHeader === 'string') {
        candidate = tokenHeader.trim();
      }
    }

    if (!candidate) return false;

    const expectedBuf = Buffer.from(this.authToken, 'utf-8');
    const actualBuf = Buffer.from(candidate, 'utf-8');
    if (expectedBuf.length !== actualBuf.length) {
      return false;
    }
    return timingSafeEqual(expectedBuf, actualBuf);
  }

  private getCacheKey(): string {
    return `${this.session.getRevision()}:${this.session.getActiveBranchId()}`;
  }

  private getMemoizedExportJson(): SerializedSession {
    const key = this.getCacheKey();
    if (!this.cachedSessionExport || this.cachedSessionExport.key !== key) {
      this.cachedSessionExport = { key, value: this.session.exportJson() };
    }
    return this.cachedSessionExport.value;
  }

  private getMemoizedCausalGraph(): CausalGraph {
    const key = this.getCacheKey();
    if (!this.cachedDag || this.cachedDag.key !== key) {
      this.cachedDag = { key, value: this.session.getCausalGraph() };
    }
    return this.cachedDag.value;
  }

  private getMemoizedEvaluation(): TrajectoryEvaluation {
    const key = this.getCacheKey();
    if (!this.cachedEval || this.cachedEval.key !== key) {
      this.cachedEval = { key, value: this.session.evaluateTrajectory() };
    }
    return this.cachedEval.value;
  }

  private collectPolicyReceipts(): PolicyReceipt[] {
    const seen = new Set<string>();
    const merged: PolicyReceipt[] = [];
    for (const r of [...this.session.getPolicyReceipts(), ...this.policyFirewall.getReceipts()]) {
      if (!seen.has(r.receiptId)) {
        seen.add(r.receiptId);
        merged.push(r);
      }
    }
    return merged;
  }

  private sendJson(res: http.ServerResponse, statusCode: number, data: unknown): void {
    res.writeHead(statusCode, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(data));
  }

  private handleJsonMutation(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    handler: (data: any) => void
  ): void {
    this.readJsonBody(req, (err, data) => {
      if (err) {
        const statusCode = err instanceof HttpBodyError ? err.statusCode : 400;
        this.sendJson(res, statusCode, { ok: false, error: err.message });
        return;
      }
      handler(data);
    });
  }

  /**
   * Internal HTTP router
   */
  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    let url: URL;
    try {
      url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('400 Bad Request');
      return;
    }
    const pathname = url.pathname;
    const method = req.method?.toUpperCase();

    // Restricted CORS headers (localhost / same-host origin)
    res.setHeader('Access-Control-Allow-Origin', this.resolveCorsOrigin(req));
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Agentwire-Token');

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Enforce optional authToken on mutation/admin routes
    if (
      this.authToken &&
      pathname.startsWith('/api/') &&
      (method === 'POST' || method === 'DELETE' || method === 'PUT' || method === 'PATCH')
    ) {
      if (!this.isAuthorized(req)) {
        this.sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        return;
      }
    }

    // API Routes
    if (pathname === '/api/events' && method === 'GET') {
      this.handleSseStream(req, res);
      return;
    }

    if (pathname === '/api/session' && method === 'GET') {
      this.sendJson(res, 200, this.getMemoizedExportJson());
      return;
    }

    if (pathname === '/api/eval' && method === 'GET') {
      this.sendJson(res, 200, this.getMemoizedEvaluation());
      return;
    }

    if (pathname === '/api/dag' && method === 'GET') {
      this.sendJson(res, 200, this.getMemoizedCausalGraph());
      return;
    }

    if (pathname === '/api/policy' && method === 'GET') {
      const receipts = this.collectPolicyReceipts();
      const chainStatus = this.policyFirewall.verifyReceiptChain(receipts);
      const authFindings: AuthAuditFinding[] = [];
      for (const ev of this.session.getEvents()) {
        if (Array.isArray(ev.metadata?.authFindings)) {
          authFindings.push(...(ev.metadata.authFindings as AuthAuditFinding[]));
        } else if (Array.isArray(ev.metadata?.authAudit?.findings)) {
          authFindings.push(...(ev.metadata.authAudit.findings as AuthAuditFinding[]));
        }
      }
      this.sendJson(res, 200, {
        defaultEffect: this.policyFirewall.getDefaultEffect(),
        rules: this.policyFirewall.getRules(),
        receipts,
        chainStatus,
        authFindings
      });
      return;
    }

    if (pathname === '/api/policy/evaluate' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        if (!data || typeof data.action !== 'string' || data.action.trim().length === 0) {
          this.sendJson(res, 400, { ok: false, error: 'Missing required PolicyContext.action' });
          return;
        }
        const ctx: PolicyContext = {
          action: data.action.trim(),
          principal: typeof data.principal === 'string' ? data.principal : undefined,
          resource: typeof data.resource === 'string' ? data.resource : undefined,
          toolName: typeof data.toolName === 'string' ? data.toolName : undefined,
          args: data.args && typeof data.args === 'object' && !Array.isArray(data.args) ? data.args : undefined,
          estimatedCostUsd: typeof data.estimatedCostUsd === 'number' ? data.estimatedCostUsd : undefined,
          sessionId: typeof data.sessionId === 'string' ? data.sessionId : this.session.id,
          stepIndex: typeof data.stepIndex === 'number' ? data.stepIndex : undefined,
          metadata: data.metadata && typeof data.metadata === 'object' ? data.metadata : undefined
        };
        const decision = this.policyFirewall.evaluate(ctx);
        if (data.record !== false) {
          this.session.recordPolicyReceipt(decision.receipt);
          this.broadcastSse({ type: 'policy_decision', data: decision });
        }
        this.sendJson(res, 200, decision);
      });
      return;
    }

    if (pathname === '/api/flight-recorder' && method === 'GET') {
      this.sendJson(res, 200, {
        stats: this.session.getFlightRecorderStats(),
        goalDrift: this.session.getGoalDriftReport(),
        activeBranchId: this.session.getActiveBranchId(),
        branches: this.session.getBranches()
      });
      return;
    }

    if (pathname === '/api/pins' && method === 'GET') {
      const store = this.session.getToolPinStore();
      let pins: ToolPinRecord[] = store.getPins();
      let alerts: ToolPinAlert[] = store.getAlerts();
      const eventAlerts = this.session.getEvents().flatMap((ev) => ev.toolPinAlerts || []);

      if (pins.length === 0) {
        const tempStore = new ToolPinStore();
        const replayedAlerts: ToolPinAlert[] = [];
        for (const ev of this.session.getEvents()) {
          if (ev.kind === 'tool_list' && Array.isArray(ev.payload?.tools)) {
            replayedAlerts.push(
              ...tempStore.verifyToolsList(
                ev.payload.tools as VerifiableTool[],
                typeof ev.metadata?.sourceServer === 'string'
                  ? ev.metadata.sourceServer
                  : this.session.agentName
              )
            );
          } else if (ev.mcpMethod === 'prompts/list' && Array.isArray(ev.payload?.prompts)) {
            replayedAlerts.push(
              ...tempStore.verifyPromptsList(
                ev.payload.prompts as VerifiablePrompt[],
                typeof ev.metadata?.sourceServer === 'string'
                  ? ev.metadata.sourceServer
                  : this.session.agentName
              )
            );
          }
        }
        pins = tempStore.getPins();
        if (alerts.length === 0) {
          alerts = eventAlerts.length > 0 ? eventAlerts : replayedAlerts;
        }
      } else if (alerts.length === 0 && eventAlerts.length > 0) {
        alerts = eventAlerts;
      }

      this.sendJson(res, 200, {
        strict: store.isStrict(),
        pins,
        alerts
      });
      return;
    }

    if (pathname === '/api/kv-cache' && method === 'GET') {
      let turns: KvCacheAnalysis[] = this.session.getKvCacheAnalyzer().getHistory();
      if (turns.length === 0) {
        const events = this.session.getEvents();
        const recorded = events
          .map((ev) => ev.kvCacheAnalysis)
          .filter((item): item is KvCacheAnalysis => Boolean(item));
        if (recorded.length > 0) {
          turns = recorded;
        } else {
          const analyzer = new KvCacheAnalyzer(this.session.modelKey);
          for (const ev of events) {
            if (ev.kind === 'prompt_turn') {
              const analyzed = analyzer.analyzeTurn(ev.payload);
              if (analyzed) turns.push(analyzed);
            }
          }
        }
      }

      const breakCauses: Record<string, number> = {};
      let totalWastedTokensEst = 0;
      let totalWastedCostUsd = 0;
      let hitRatioSum = 0;
      let breakCount = 0;

      for (const t of turns) {
        breakCauses[t.breakCause] = (breakCauses[t.breakCause] || 0) + 1;
        totalWastedTokensEst += t.wastedTokensEst || 0;
        totalWastedCostUsd += t.wastedCostUsdEst || 0;
        hitRatioSum += t.cacheHitRatio || 0;
        if (t.breakCause !== 'first_turn' && t.breakCause !== 'clean_extension') {
          breakCount++;
        }
      }

      this.sendJson(res, 200, {
        turns,
        breakCauses,
        breakCount,
        totalWastedTokensEst,
        totalWastedCostUsd: Number(totalWastedCostUsd.toFixed(6)),
        avgCacheHitRatio: turns.length > 0 ? Number((hitRatioSum / turns.length).toFixed(4)) : 0
      });
      return;
    }

    if (pathname === '/api/otlp' && method === 'GET') {
      const redactParam = url.searchParams.get('redact');
      const redact = redactParam === 'true' || redactParam === '1';
      const otlp = exportToOtlpJson(this.session, { redact });
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="agentwire-${this.session.id}.otlp.json"`
      });
      res.end(JSON.stringify(otlp, null, 2));
      return;
    }

    if (pathname === '/api/branches' && method === 'GET') {
      this.sendJson(res, 200, {
        activeBranchId: this.session.getActiveBranchId(),
        branches: this.session.getBranches()
      });
      return;
    }

    const counterfactualMatch = /^\/api\/branches\/([^/]+)\/counterfactual$/.exec(pathname);
    if (counterfactualMatch && method === 'POST') {
      const targetBranchId = decodeURIComponent(counterfactualMatch[1]);
      this.handleJsonMutation(req, res, async (data) => {
        const forkStepIndex = Number(data?.forkStepIndex);
        if (!Number.isInteger(forkStepIndex) || forkStepIndex < 0) {
          this.sendJson(res, 400, { ok: false, error: 'Invalid forkStepIndex' });
          return;
        }
        if (targetBranchId && targetBranchId !== 'active' && targetBranchId !== this.session.getActiveBranchId()) {
          const switched = this.session.switchBranch(targetBranchId);
          if (!switched) {
            this.sendJson(res, 404, { ok: false, error: `Branch not found: ${targetBranchId}` });
            return;
          }
        }
        const mutation: CounterfactualMutation =
          data?.mutation && typeof data.mutation === 'object' ? data.mutation : {};
        const name = typeof data?.name === 'string' && data.name.trim().length > 0 ? data.name.trim() : undefined;
        try {
          const engine = new ReplayEngine();
          const result = await engine.replayCounterfactual(this.session, {
            forkStepIndex,
            mutation,
            description: name
          });
          const exported = this.getMemoizedExportJson();
          const branches = this.session.getBranches();
          const activeBranchId = this.session.getActiveBranchId();
          this.broadcastSse({
            type: 'branch_created',
            activeBranchId,
            branches,
            session: exported,
            counterfactual: result,
            cost: this.session.getCostEvaluation()
          });
          this.sendJson(res, 200, result);
        } catch (err: any) {
          this.sendJson(res, 400, { ok: false, error: err?.message || 'Counterfactual replay failed' });
        }
      });
      return;
    }

    if (pathname === '/api/branches/switch' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const branchId = typeof data?.branchId === 'string' ? data.branchId : '';
        if (!branchId) {
          this.sendJson(res, 400, { ok: false, error: 'Missing branchId' });
          return;
        }
        const ok = this.session.switchBranch(branchId);
        if (!ok) {
          this.sendJson(res, 404, { ok: false, error: `Branch not found: ${branchId}` });
          return;
        }
        const exported = this.session.exportJson();
        const branches = this.session.getBranches();
        const activeBranchId = this.session.getActiveBranchId();
        this.broadcastSse({
          type: 'branch_switched',
          activeBranchId,
          branches,
          session: exported,
          cost: this.session.getCostEvaluation()
        });
        this.sendJson(res, 200, { ok: true, activeBranchId, branches, session: exported });
      });
      return;
    }

    if (pathname === '/api/redact' && method === 'POST') {
      const sanitized = this.session.exportJson({ redact: true });
      this.sendJson(res, 200, sanitized);
      return;
    }

    if (pathname === '/api/breakpoints' && method === 'GET') {
      this.sendJson(res, 200, this.breakpointEngine.getRules());
      return;
    }

    if (pathname === '/api/breakpoints' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        this.breakpointEngine.addRule(data);
        this.sendJson(res, 201, { ok: true, rules: this.breakpointEngine.getRules() });
      });
      return;
    }

    if (pathname === '/api/breakpoints' && method === 'DELETE') {
      this.handleJsonMutation(req, res, (data) => {
        const ok = this.breakpointEngine.removeRule(data.id);
        this.sendJson(res, 200, { ok, rules: this.breakpointEngine.getRules() });
      });
      return;
    }

    if (pathname === '/api/breakpoints/toggle' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const ok = this.breakpointEngine.toggleRule(data.id, data.enabled);
        this.sendJson(res, 200, { ok, rules: this.breakpointEngine.getRules() });
      });
      return;
    }

    // Mock API
    if (pathname === '/api/mocks' && method === 'GET') {
      this.sendJson(res, 200, this.mockEngine.getMocks());
      return;
    }

    if (pathname === '/api/mocks' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        this.mockEngine.addMock(data);
        this.sendJson(res, 201, { ok: true, mocks: this.mockEngine.getMocks() });
      });
      return;
    }

    if (pathname === '/api/mocks' && method === 'DELETE') {
      this.handleJsonMutation(req, res, (data) => {
        const ok = this.mockEngine.removeMock(data.id);
        this.sendJson(res, 200, { ok, mocks: this.mockEngine.getMocks() });
      });
      return;
    }

    // Chaos API
    if (pathname === '/api/chaos' && method === 'GET') {
      this.sendJson(res, 200, this.chaosEngine.getRules());
      return;
    }

    if (pathname === '/api/chaos' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        this.chaosEngine.addRule(data);
        this.sendJson(res, 201, { ok: true, chaosRules: this.chaosEngine.getRules() });
      });
      return;
    }

    if (pathname === '/api/chaos' && method === 'DELETE') {
      this.handleJsonMutation(req, res, (data) => {
        const ok = this.chaosEngine.removeRule(data.id);
        this.sendJson(res, 200, { ok, chaosRules: this.chaosEngine.getRules() });
      });
      return;
    }

    if (pathname === '/api/chaos/toggle' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const ok = this.chaosEngine.toggleRule(data.id, data.enabled);
        this.sendJson(res, 200, { ok, chaosRules: this.chaosEngine.getRules() });
      });
      return;
    }

    if (pathname === '/api/resume' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const { hitId, action, payload } = data;
        let success = false;
        if (hitId) {
          success = this.breakpointEngine.resume(hitId, action || 'continue', payload);
        } else {
          success = this.breakpointEngine.resumeNext(action || 'continue', payload);
        }
        this.sendJson(res, 200, { ok: success });
      });
      return;
    }

    if (pathname === '/api/branch' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const { stepIndex, description } = data;
        try {
          const branch = this.session.branchFromStep(Number(stepIndex), description);
          const exported = this.session.exportJson();
          const branches = this.session.getBranches();
          const activeBranchId = this.session.getActiveBranchId();
          this.broadcastSse({
            type: 'branch_created',
            branch,
            activeBranchId,
            branches,
            session: exported,
            cost: this.session.getCostEvaluation()
          });
          this.sendJson(res, 200, { ok: true, branch, activeBranchId, branches, session: exported });
        } catch (err: any) {
          this.sendJson(res, 400, { ok: false, error: err.message });
        }
      });
      return;
    }

    if (pathname === '/api/diff' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const otherSession = data.session || data;
        const diff = TrajectoryDiff.compare(this.session.exportJson(), otherSession);
        this.sendJson(res, 200, diff);
      });
      return;
    }

    // Export formats
    if (pathname === '/api/export/markdown' && method === 'GET') {
      const model = url.searchParams.get('model') || this.session.modelKey;
      const md = exportToMarkdown(this.session.exportJson(), model);
      res.writeHead(200, {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': `attachment; filename="agentwire-${this.session.id}.md"`
      });
      res.end(md);
      return;
    }

    if (pathname === '/api/export/har' && method === 'GET') {
      const har = exportToHar(this.session.exportJson());
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="agentwire-${this.session.id}.har"`
      });
      res.end(JSON.stringify(har, null, 2));
      return;
    }

    if (pathname === '/api/export/test' && method === 'POST') {
      this.handleJsonMutation(req, res, (data) => {
        const testScript = TestGenerator.generate(this.session.exportJson(), {
          runner: data.runner || 'node-test',
          testName: data.testName
        });
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(testScript);
      });
      return;
    }

    // Static Assets with Path Traversal Protection
    let decodedPathname: string;
    try {
      decodedPathname = decodeURIComponent(pathname);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('400 Bad Request');
      return;
    }
    const safePathname = decodedPathname === '/' ? 'index.html' : decodedPathname.replace(/^\/+/, '');
    const resolvedPublicDir = path.resolve(this.publicDir);
    const resolvedFilePath = path.resolve(resolvedPublicDir, safePathname);
    const relativePath = path.relative(resolvedPublicDir, resolvedFilePath);

    if (relativePath === '' || relativePath.startsWith('..') || path.isAbsolute(relativePath)) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('403 Forbidden');
      return;
    }

    if (fs.existsSync(resolvedFilePath) && fs.statSync(resolvedFilePath).isFile()) {
      const ext = path.extname(resolvedFilePath);
      const mimeTypes: Record<string, string> = {
        '.html': 'text/html',
        '.css': 'text/css',
        '.js': 'application/javascript',
        '.json': 'application/json',
        '.svg': 'image/svg+xml'
      };
      res.writeHead(200, { 'Content-Type': mimeTypes[ext] || 'text/plain' });
      const stream = fs.createReadStream(resolvedFilePath);
      stream.on('error', () => {
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('500 Internal Server Error');
        } else {
          res.destroy();
        }
      });
      stream.pipe(res);
    } else {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('404 Not Found');
    }
  }

  /**
   * SSE Stream Handler
   */
  private handleSseStream(req: http.IncomingMessage, res: http.ServerResponse): void {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });

    res.write(`data: ${JSON.stringify({ type: 'init', session: this.session.exportJson() })}\n\n`);

    this.sseClients.add(res);

    res.on('error', () => {
      this.sseClients.delete(res);
    });

    req.on('close', () => {
      this.sseClients.delete(res);
    });
  }

  /**
   * Broadcasts a JSON message to all connected SSE clients with backpressure protection
   */
  private broadcastSse(data: any): void {
    const payload = `data: ${JSON.stringify(data)}\n\n`;
    for (const client of this.sseClients) {
      if (client.writableEnded || client.destroyed) {
        this.sseClients.delete(client);
        continue;
      }
      if (client.writableNeedDrain && client.writableLength > this.maxBodyBytes) {
        // Drop dangerously backed-up slow consumer to prevent OOM
        this.sseClients.delete(client);
        try {
          client.destroy();
        } catch {
          // Ignore destroy failure
        }
        continue;
      }
      try {
        const flushed = client.write(payload);
        if (!flushed) {
          // Wait for drain implicitly; client stays subscribed unless buffer exceeds threshold
        }
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  private readJsonBody(
    req: http.IncomingMessage,
    callback: (err: Error | null, data?: any) => void
  ): void {
    let settled = false;
    const finish = (err: Error | null, data?: any) => {
      if (settled) return;
      settled = true;
      callback(err, data);
    };

    const contentLengthHeader = req.headers['content-length'];
    if (contentLengthHeader) {
      const declaredLength = Number(contentLengthHeader);
      if (Number.isFinite(declaredLength) && declaredLength > this.maxBodyBytes) {
        req.resume();
        finish(new HttpBodyError(413, `Request body exceeds maximum of ${this.maxBodyBytes} bytes`));
        return;
      }
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on('error', (err) => {
      finish(new HttpBodyError(400, err.message || 'Request stream error'));
    });

    req.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > this.maxBodyBytes) {
        req.pause();
        finish(new HttpBodyError(413, `Request body exceeds maximum of ${this.maxBodyBytes} bytes`));
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled) return;
      const raw = Buffer.concat(chunks).toString('utf-8').trim();
      if (!raw) {
        finish(null, {});
        return;
      }
      try {
        const json = JSON.parse(raw);
        finish(null, json);
      } catch {
        finish(new HttpBodyError(400, 'Malformed JSON request body'));
      }
    });
  }
}

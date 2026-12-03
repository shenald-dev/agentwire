/**
 * agentwire - HTTP / SSE & MCP Streamable HTTP Proxy Wiretap
 * Intercepts HTTP, Server-Sent Event (SSE), and MCP Streamable HTTP (/mcp) streams
 * with live pass-through, JSON-RPC batch correlation, W3C traceparent injection,
 * provider usage extraction, chaos injection, security audits, and breakpoints.
 */

import * as http from 'node:http';
import * as https from 'node:https';
import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { WireSession } from '../core/session.js';
import { BreakpointEngine } from '../core/breakpoints.js';
import { MockEngine } from '../core/mock-engine.js';
import { ChaosEngine } from '../core/chaos-engine.js';
import { SecurityAuditor } from '../core/security.js';
import { PolicyFirewall } from '../core/policy-firewall.js';
import { extractUsageMetrics } from '../utils/tokens.js';
import { EventKind, PolicyDecision, ToolPinAlert, UsageMetrics, WireEvent } from '../types.js';

const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MB
const DEFAULT_UPSTREAM_TIMEOUT_MS = 60_000; // 60s
const TRACEPARENT_REGEX = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const DEFAULT_RPC_SESSION_KEY = '__default__';
const RPC_ENTRY_TTL_MS = 5 * 60 * 1000;
const MAX_RPC_ENTRIES_PER_SESSION = 10_000;
const MAX_RPC_SESSIONS = 1_000;

type SessionWithMcp = WireSession & {
  getToolPinStore?: () => {
    verifyToolsList?: (tools: any[], sourceServer?: string) => ToolPinAlert[];
    verifyPromptsList?: (prompts: any[], sourceServer?: string) => ToolPinAlert[];
    isStrict?: () => boolean;
  };
  setMcpMetadata?: (meta: { protocolVersion?: string; sessionId?: string }) => void;
  getMcpMetadata?: () => { protocolVersion?: string; sessionId?: string };
};

interface PendingHttpRpc {
  method?: string;
  toolName?: string;
  startTime: number;
  createdAt: number;
  reqEvent: WireEvent;
}

export interface HttpProxyOptions {
  session: WireSession;
  breakpointEngine: BreakpointEngine;
  mockEngine?: MockEngine;
  chaosEngine?: ChaosEngine;
  policyFirewall?: PolicyFirewall;
  strictPolicy?: boolean;
  targetUrl: string;
  listenPort: number;
  host?: string;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
  strictPins?: boolean;
}

export class HttpProxy extends EventEmitter {
  private server?: http.Server;
  private session: WireSession;
  private breakpointEngine: BreakpointEngine;
  private mockEngine?: MockEngine;
  private chaosEngine?: ChaosEngine;
  private policyFirewall?: PolicyFirewall;
  private strictPolicy: boolean;
  private targetUrl: URL;
  private listenPort: number;
  private host?: string;
  private maxBodyBytes: number;
  private upstreamTimeoutMs: number;
  private strictPins: boolean;
  private activeProxyReqs: Set<http.ClientRequest> = new Set();
  private activeClientResponses: Set<http.ServerResponse> = new Set();
  private sessionRpcMaps: Map<string, Map<string | number, PendingHttpRpc>> = new Map();
  private rpcCleanupTimer?: NodeJS.Timeout;

  constructor(options: HttpProxyOptions) {
    super();
    this.session = options.session;
    this.breakpointEngine = options.breakpointEngine;
    this.mockEngine = options.mockEngine;
    this.chaosEngine = options.chaosEngine;
    this.policyFirewall = options.policyFirewall;
    this.strictPolicy = options.strictPolicy ?? false;
    this.targetUrl = new URL(options.targetUrl);
    this.listenPort = options.listenPort;
    this.host = options.host;
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.upstreamTimeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
    this.strictPins = options.strictPins ?? false;
  }

  public start(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        this.handleRequest(req, res);
      });

      this.server.on('error', (err) => reject(err));

      const onListen = () => {
        if (!this.rpcCleanupTimer) {
          this.rpcCleanupTimer = setInterval(() => {
            this.cleanupExpiredRpcs();
          }, 60_000);
          this.rpcCleanupTimer.unref();
        }
        const address = this.server?.address();
        const port = typeof address === 'object' && address ? address.port : this.listenPort;
        this.session.recordEvent(
          'session_start',
          'proxy',
          `HTTP Wiretap active on port ${port} -> ${this.targetUrl.href}`,
          {
            listenPort: port,
            targetUrl: this.targetUrl.href
          }
        );
        resolve(port);
      };

      if (this.host) {
        this.server.listen(this.listenPort, this.host, onListen);
      } else {
        this.server.listen(this.listenPort, onListen);
      }
    });
  }

  public stop(): Promise<void> {
    if (this.rpcCleanupTimer) {
      clearInterval(this.rpcCleanupTimer);
      this.rpcCleanupTimer = undefined;
    }
    this.sessionRpcMaps.clear();

    for (const proxyReq of this.activeProxyReqs) {
      proxyReq.destroy();
    }
    this.activeProxyReqs.clear();

    for (const clientRes of this.activeClientResponses) {
      if (!clientRes.writableEnded && !clientRes.destroyed) {
        clientRes.end();
      }
    }
    this.activeClientResponses.clear();

    return new Promise((resolve) => {
      if (this.server) {
        this.server.close(() => resolve());
      } else {
        resolve();
      }
    });
  }

  private getHeaderString(
    headers: http.IncomingHttpHeaders,
    name: string
  ): string | undefined {
    const val = headers[name.toLowerCase()];
    if (Array.isArray(val)) return val[0];
    return typeof val === 'string' && val.length > 0 ? val : undefined;
  }

  private parseTraceparent(header?: string): { traceId: string; spanId: string } | null {
    if (!header) return null;
    const match = TRACEPARENT_REGEX.exec(header.trim());
    if (!match) return null;
    return { traceId: match[1].toLowerCase(), spanId: match[2].toLowerCase() };
  }

  private ensureTraceContext(
    event: WireEvent,
    incomingHeader?: string,
    metaTraceparent?: unknown
  ): { traceId: string; spanId: string; traceparent: string } {
    const parsedMeta =
      typeof metaTraceparent === 'string' ? this.parseTraceparent(metaTraceparent) : null;
    const parsedHeader = this.parseTraceparent(incomingHeader);

    const traceId =
      parsedMeta?.traceId ||
      parsedHeader?.traceId ||
      event.traceId ||
      randomBytes(16).toString('hex');
    const spanId = event.spanId || randomBytes(8).toString('hex');

    event.traceId = traceId;
    event.spanId = spanId;

    return {
      traceId,
      spanId,
      traceparent: `00-${traceId}-${spanId}-01`
    };
  }

  private updateSessionMcpMetadata(protocolVersion?: string, sessionId?: string): void {
    const sess = this.session as SessionWithMcp;
    if ((protocolVersion || sessionId) && typeof sess.setMcpMetadata === 'function') {
      sess.setMcpMetadata({
        ...(protocolVersion ? { protocolVersion } : {}),
        ...(sessionId ? { sessionId } : {})
      });
    }
  }

  private getSessionMcpMetadata(): { protocolVersion?: string; sessionId?: string } {
    const sess = this.session as SessionWithMcp;
    if (typeof sess.getMcpMetadata === 'function') {
      return sess.getMcpMetadata() || {};
    }
    return {};
  }

  private isJsonRpcObject(val: unknown): val is Record<string, any> {
    if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
    const obj = val as Record<string, any>;
    return (
      obj.jsonrpc === '2.0' ||
      typeof obj.method === 'string' ||
      'result' in obj ||
      'error' in obj
    );
  }

  private classifyMcpRequestKind(method?: string): EventKind {
    if (!method) return 'prompt_turn';
    if (method === 'tools/call') return 'tool_call';
    if (method === 'initialize') return 'mcp_initialize';
    if (method === 'sampling/createMessage') return 'sampling_request';
    if (method === 'elicitation/create') return 'elicitation_request';
    if (method.startsWith('tasks/')) return 'task_update';
    return 'prompt_turn';
  }

  private auditIfNeeded(event: WireEvent, payload: unknown): void {
    const findings = event.audited
      ? (event.securityFindings ?? [])
      : SecurityAuditor.audit(payload);
    if (!event.audited && findings.length > 0 && !event.securityFindings) {
      event.securityFindings = findings;
    }
    if (findings.length > 0) {
      this.session.recordEvent(
        'error',
        'proxy',
        `Security Alert: ${findings[0].description}`,
        { findings }
      );
    }
  }

  private applyUsageToEvent(event: WireEvent, payload: unknown): UsageMetrics | null {
    const usage = extractUsageMetrics(payload);
    if (!usage) return null;

    event.metadata = { ...(event.metadata || {}), usage };
    if (usage.promptTokens > 0 || usage.completionTokens > 0) {
      if (event.kind === 'tool_result') {
        event.metrics = {
          ...event.metrics,
          promptTokens: usage.promptTokens,
          completionTokens: usage.completionTokens,
          ...(usage.cachedTokens ? { cacheReadTokens: usage.cachedTokens } : {}),
          ...(usage.cacheWriteTokens ? { cacheWriteTokens: usage.cacheWriteTokens } : {}),
          ...(usage.reasoningTokens ? { reasoningTokens: usage.reasoningTokens } : {})
        };
      }
    }
    return usage;
  }

  private buildTargetUrl(rawPath: string): URL {
    let incomingPathname = rawPath;
    let incomingSearch = '';
    try {
      const parsed = new URL(rawPath, 'http://agentwire.local');
      incomingPathname = parsed.pathname;
      incomingSearch = parsed.search;
    } catch {
      const qIdx = rawPath.indexOf('?');
      if (qIdx !== -1) {
        incomingPathname = rawPath.slice(0, qIdx);
        incomingSearch = rawPath.slice(qIdx);
      }
    }

    const basePath = this.targetUrl.pathname.replace(/\/$/, '');
    const normalizedIncoming = incomingPathname.startsWith('/')
      ? incomingPathname
      : `/${incomingPathname}`;
    const fullPath = basePath ? `${basePath}${normalizedIncoming}` : normalizedIncoming;

    const targetReqUrl = new URL(fullPath, this.targetUrl.origin);

    if (this.targetUrl.search && incomingSearch) {
      const merged = new URLSearchParams(this.targetUrl.search);
      const incParams = new URLSearchParams(incomingSearch);
      for (const [k, v] of incParams.entries()) {
        merged.set(k, v);
      }
      targetReqUrl.search = merged.toString();
    } else if (this.targetUrl.search) {
      targetReqUrl.search = this.targetUrl.search;
    } else if (incomingSearch) {
      targetReqUrl.search = incomingSearch;
    }

    return targetReqUrl;
  }

  private sendJsonResponse(
    clientRes: http.ServerResponse,
    statusCode: number,
    payload: unknown,
    extraHeaders?: Record<string, string>
  ): void {
    if (clientRes.headersSent || clientRes.destroyed || clientRes.writableEnded) return;
    const body = JSON.stringify(payload);
    clientRes.writeHead(statusCode, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
      ...(extraHeaders || {})
    });
    clientRes.end(body);
  }

  private verifyToolPinAlerts(
    tools: any[],
    sourceServer: string,
    mcpProtocolVersion?: string,
    mcpSessionId?: string,
    rpcId?: string | number,
    parentEventId?: string,
    traceId?: string
  ): { blocked: boolean; alerts: ToolPinAlert[] } {
    const sess = this.session as SessionWithMcp;
    const pinStore = typeof sess.getToolPinStore === 'function' ? sess.getToolPinStore() : undefined;
    if (!pinStore || typeof pinStore.verifyToolsList !== 'function') {
      return { blocked: false, alerts: [] };
    }

    const alerts = pinStore.verifyToolsList(tools, sourceServer) || [];
    if (alerts.length === 0) {
      return { blocked: false, alerts };
    }

    const hasPoisoning = alerts.some((a) => a.alertType === 'tool_poisoning');
    const hasRugPull = alerts.some(
      (a) => a.alertType === 'rug_pull' || a.alertType === 'schema_drift'
    );

    if (hasPoisoning || hasRugPull) {
      const alertKind: EventKind = hasPoisoning ? 'tool_poisoning' : 'rug_pull';
      this.session.recordEvent(
        alertKind,
        'proxy',
        `MCP ${alertKind}: ${alerts[0].toolName} — ${alerts[0].diffSummary}`,
        { tools, alerts },
        {
          toolPinAlerts: alerts,
          skipPinVerification: true,
          rpcId,
          mcpMethod: 'tools/list',
          mcpProtocolVersion,
          mcpSessionId,
          parentEventId,
          traceId
        }
      );

      const isStrict = Boolean(this.strictPins || pinStore.isStrict?.());
      return { blocked: isStrict, alerts };
    }

    return { blocked: false, alerts };
  }

  private getSessionRpcKey(sessionId?: string): string {
    return sessionId && sessionId.trim().length > 0 ? sessionId.trim() : DEFAULT_RPC_SESSION_KEY;
  }

  private getSessionRpcMap(sessionId?: string): Map<string | number, PendingHttpRpc> {
    const key = this.getSessionRpcKey(sessionId);
    let map = this.sessionRpcMaps.get(key);
    if (!map) {
      if (this.sessionRpcMaps.size >= MAX_RPC_SESSIONS) {
        const oldestSession = this.sessionRpcMaps.keys().next().value;
        if (oldestSession !== undefined) {
          this.sessionRpcMaps.delete(oldestSession);
        }
      }
      map = new Map<string | number, PendingHttpRpc>();
      this.sessionRpcMaps.set(key, map);
    }
    return map;
  }

  private trackPendingRpc(
    sessionId: string | undefined,
    rpcId: string | number | undefined,
    entry: Omit<PendingHttpRpc, 'createdAt'>
  ): void {
    if (rpcId === undefined || rpcId === null) return;
    const map = this.getSessionRpcMap(sessionId);
    if (map.size >= MAX_RPC_ENTRIES_PER_SESSION) {
      const oldestKey = map.keys().next().value;
      if (oldestKey !== undefined) {
        map.delete(oldestKey);
      }
    }
    map.set(rpcId, {
      ...entry,
      createdAt: Date.now()
    });
  }

  private consumePendingRpc(
    sessionId: string | undefined,
    rpcId: string | number | undefined
  ): PendingHttpRpc | undefined {
    if (rpcId === undefined || rpcId === null) return undefined;
    const now = Date.now();
    const key = this.getSessionRpcKey(sessionId);
    const sessionMap = this.sessionRpcMaps.get(key);
    if (sessionMap && sessionMap.has(rpcId)) {
      const entry = sessionMap.get(rpcId);
      sessionMap.delete(rpcId);
      if (entry && now - entry.createdAt <= RPC_ENTRY_TTL_MS) {
        return entry;
      }
      return undefined;
    }

    if (key !== DEFAULT_RPC_SESSION_KEY) {
      const defaultMap = this.sessionRpcMaps.get(DEFAULT_RPC_SESSION_KEY);
      if (defaultMap && defaultMap.has(rpcId)) {
        const entry = defaultMap.get(rpcId);
        defaultMap.delete(rpcId);
        if (entry && now - entry.createdAt <= RPC_ENTRY_TTL_MS) {
          return entry;
        }
      }
    }

    return undefined;
  }

  private cleanupExpiredRpcs(now = Date.now()): void {
    for (const [sessionKey, map] of this.sessionRpcMaps.entries()) {
      for (const [rpcId, entry] of map.entries()) {
        if (now - entry.createdAt > RPC_ENTRY_TTL_MS) {
          map.delete(rpcId);
        }
      }
      if (map.size === 0) {
        this.sessionRpcMaps.delete(sessionKey);
      }
    }
  }

  private isPolicyEvaluatedMethod(method?: string): boolean {
    if (!method) return false;
    return (
      method === 'tools/call' ||
      method === 'sampling/createMessage' ||
      method === 'elicitation/create' ||
      method.startsWith('tasks/')
    );
  }

  private evaluatePolicyForMcp(
    method: string,
    params: unknown,
    sessionId?: string,
    principal?: string,
    traceId?: string
  ): { blocked: boolean; decision: PolicyDecision } | null {
    if (!this.policyFirewall || !this.isPolicyEvaluatedMethod(method)) {
      return null;
    }
    const paramsObj =
      params && typeof params === 'object' && !Array.isArray(params)
        ? (params as Record<string, unknown>)
        : {};
    const toolName =
      method === 'tools/call' && typeof paramsObj.name === 'string' ? paramsObj.name : undefined;
    const args =
      method === 'tools/call' &&
      paramsObj.arguments &&
      typeof paramsObj.arguments === 'object' &&
      !Array.isArray(paramsObj.arguments)
        ? (paramsObj.arguments as Record<string, unknown>)
        : paramsObj;

    const decision = this.policyFirewall.evaluate({
      action: method,
      principal,
      toolName,
      resource: toolName ?? method,
      args,
      sessionId,
      metadata: traceId ? { traceId } : undefined
    });

    this.session.recordPolicyReceipt(decision.receipt);
    this.session.recordEvent(
      'policy_decision',
      'proxy',
      `Policy ${decision.effect}: ${method}${toolName ? `(${toolName})` : ''} [${decision.ruleId}]`,
      {
        action: method,
        toolName,
        effect: decision.effect,
        ruleId: decision.ruleId,
        reason: decision.reason,
        receipt: decision.receipt
      },
      {
        mcpMethod: method,
        ...(sessionId ? { mcpSessionId: sessionId } : {}),
        ...(traceId ? { traceId } : {})
      }
    );

    const blocked =
      decision.effect === 'deny' || (decision.effect === 'require_approval' && this.strictPolicy);
    return { blocked, decision };
  }

  private recordMcpResponseMessage(
    resMsg: Record<string, any>,
    fallbackStartTime: number,
    mcpProtocolVersion?: string,
    mcpSessionId?: string
  ): { blocked: boolean; alerts: ToolPinAlert[] } {
    const rpcId = resMsg.id;
    const pending = this.consumePendingRpc(mcpSessionId, rpcId);

    const durationMs = Math.max(
      0,
      Number((performance.now() - (pending?.startTime ?? fallbackStartTime)).toFixed(2))
    );
    const method =
      typeof resMsg.method === 'string' ? resMsg.method : pending?.method;
    const baseMeta: Record<string, any> = {
      durationMs,
      ...(rpcId !== undefined ? { rpcId } : {}),
      ...(method ? { mcpMethod: method } : {}),
      ...(mcpProtocolVersion ? { mcpProtocolVersion } : {}),
      ...(mcpSessionId ? { mcpSessionId } : {}),
      ...(pending?.reqEvent ? { parentEventId: pending.reqEvent.id, traceId: pending.reqEvent.traceId } : {})
    };

    // Server-to-client requests over SSE / Streamable HTTP
    if (typeof resMsg.method === 'string') {
      const kind = this.classifyMcpRequestKind(resMsg.method);
      const ev = this.session.recordEvent(
        kind,
        'tool',
        `MCP Server Request: ${resMsg.method}`,
        resMsg,
        baseMeta
      );
      this.auditIfNeeded(ev, resMsg);
      const policyOutcome = this.evaluatePolicyForMcp(
        resMsg.method,
        resMsg.params,
        mcpSessionId,
        undefined,
        ev.traceId
      );
      if (policyOutcome?.blocked) {
        return { blocked: true, alerts: [] };
      }
      return { blocked: false, alerts: [] };
    }

    // Error response
    if (resMsg.error) {
      this.session.recordEvent(
        'error',
        'tool',
        `MCP Error (${method || 'rpc'}): ${resMsg.error.message || 'unknown'}`,
        resMsg.error,
        baseMeta
      );
      return { blocked: false, alerts: [] };
    }

    // Initialize response
    if (method === 'initialize' || resMsg.result?.protocolVersion) {
      const negotiatedVersion = resMsg.result?.protocolVersion || mcpProtocolVersion;
      this.updateSessionMcpMetadata(negotiatedVersion, mcpSessionId);
      this.session.recordEvent(
        'mcp_initialize',
        'tool',
        `MCP Initialize Response (${negotiatedVersion || 'ok'})`,
        resMsg,
        {
          ...baseMeta,
          mcpMethod: 'initialize',
          ...(negotiatedVersion ? { mcpProtocolVersion: negotiatedVersion } : {})
        }
      );
      return { blocked: false, alerts: [] };
    }

    // tools/list response
    if (Array.isArray(resMsg.result?.tools)) {
      const pinCheck = this.verifyToolPinAlerts(
        resMsg.result.tools,
        this.targetUrl.href,
        mcpProtocolVersion,
        mcpSessionId,
        rpcId,
        pending?.reqEvent?.id,
        pending?.reqEvent?.traceId
      );
      this.session.recordEvent(
        'tool_list',
        'tool',
        `MCP tools/list (${resMsg.result.tools.length} tools)`,
        resMsg,
        {
          ...baseMeta,
          mcpMethod: 'tools/list',
          skipPinVerification: true,
          ...(pinCheck.alerts.length > 0 ? { toolPinAlerts: pinCheck.alerts } : {})
        }
      );
      return pinCheck;
    }

    // tasks/* response
    if (method?.startsWith('tasks/') || resMsg.result?.task !== undefined || resMsg.result?.tasks !== undefined) {
      this.session.recordEvent(
        'task_update',
        'tool',
        `MCP Task Update (${method || 'tasks'})`,
        resMsg,
        baseMeta
      );
      return { blocked: false, alerts: [] };
    }

    // Standard JSON-RPC result
    const summary = pending?.toolName
      ? `Tool result (${pending.toolName})`
      : `MCP Response (id: ${rpcId ?? 'none'})`;
    const ev = this.session.recordEvent(
      resMsg.result ? 'tool_result' : 'prompt_turn',
      'tool',
      summary,
      resMsg,
      baseMeta
    );
    this.applyUsageToEvent(ev, resMsg);
    return { blocked: false, alerts: [] };
  }

  private handleRequest(clientReq: http.IncomingMessage, clientRes: http.ServerResponse): void {
    this.activeClientResponses.add(clientRes);
    clientRes.on('error', (err) => {
      this.activeClientResponses.delete(clientRes);
      this.session.recordEvent('error', 'proxy', `Client response stream error: ${err.message}`, {
        error: err.message
      });
    });
    clientRes.on('close', () => {
      this.activeClientResponses.delete(clientRes);
    });

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let bodyTooLarge = false;
    let clientErrored = false;

    clientReq.on('error', (err) => {
      clientErrored = true;
      this.session.recordEvent('error', 'proxy', `Client request error: ${err.message}`, {
        error: err.message
      });
      this.sendJsonResponse(clientRes, 400, { error: `Bad request: ${err.message}` });
    });

    clientReq.on('data', (chunk: Buffer | string) => {
      if (bodyTooLarge || clientErrored) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > this.maxBodyBytes) {
        bodyTooLarge = true;
        chunks.length = 0;
        this.session.recordEvent(
          'error',
          'proxy',
          `Request body exceeded maxBodyBytes (${this.maxBodyBytes})`,
          { totalBytes, maxBodyBytes: this.maxBodyBytes }
        );
        this.sendJsonResponse(clientRes, 413, {
          error: 'Payload Too Large',
          maxBodyBytes: this.maxBodyBytes
        });
        clientReq.resume();
        return;
      }
      chunks.push(buf);
    });

    clientReq.on('end', async () => {
      if (bodyTooLarge || clientErrored || clientRes.destroyed || clientRes.writableEnded) {
        return;
      }

      const rawBodyBuf = chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0);
      let body = rawBodyBuf.length > 0 ? rawBodyBuf.toString('utf-8') : '';
      let parsedBody: any = null;
      if (body) {
        try {
          parsedBody = JSON.parse(body);
        } catch {
          // Raw non-JSON body
        }
      }

      const method = (clientReq.method || 'GET').toUpperCase();
      const rawPath = clientReq.url || '/';
      const incomingSessionId = this.getHeaderString(clientReq.headers, 'mcp-session-id');
      const incomingProtoVersion = this.getHeaderString(
        clientReq.headers,
        'mcp-protocol-version'
      );
      const incomingTraceparent = this.getHeaderString(clientReq.headers, 'traceparent');

      const sessionMeta = this.getSessionMcpMetadata();
      const mcpSessionId = incomingSessionId || sessionMeta.sessionId;
      let mcpProtocolVersion = incomingProtoVersion || sessionMeta.protocolVersion;

      if (incomingSessionId || incomingProtoVersion) {
        this.updateSessionMcpMetadata(incomingProtoVersion, incomingSessionId);
      }

      const targetReqUrl = this.buildTargetUrl(rawPath);
      let authPrincipal = this.getHeaderString(clientReq.headers, 'x-agent-principal');
      if (this.policyFirewall && (rawPath.includes('/mcp') || Boolean(mcpSessionId))) {
        const firstTaskId = Array.isArray(parsedBody)
          ? parsedBody.find((it) => typeof it?.params?.taskId === 'string')?.params?.taskId
          : typeof parsedBody?.params?.taskId === 'string'
            ? parsedBody.params.taskId
            : undefined;
        const authAudit = this.policyFirewall.auditAuthContext(
          clientReq.headers,
          targetReqUrl.href,
          method,
          {
            principal: authPrincipal,
            taskId: firstTaskId
          }
        );
        if (authAudit.principal) {
          authPrincipal = authAudit.principal;
        }
        if (!authAudit.compliant && authAudit.findings.length > 0) {
          this.session.recordEvent(
            'error',
            'proxy',
            `OAuth 2.1 Audit (${authAudit.findings[0].code}): ${authAudit.findings[0].message}`,
            { authAudit, path: rawPath },
            {
              ...(mcpSessionId ? { mcpSessionId } : {}),
              ...(mcpProtocolVersion ? { mcpProtocolVersion } : {})
            }
          );
        }
      }

      const localBatchResponses: any[] = [];
      let traceparentToForward = incomingTraceparent;
      let bodyModified = false;

      const isBatch = Array.isArray(parsedBody);
      const isSingleRpc = !isBatch && this.isJsonRpcObject(parsedBody);

      if (isBatch || isSingleRpc) {
        const items: any[] = isBatch ? parsedBody : [parsedBody];
        const forwardedItems: any[] = [];

        for (const item of items) {
          if (!this.isJsonRpcObject(item)) {
            forwardedItems.push(item);
            continue;
          }

          const rpcMethod: string | undefined =
            typeof item.method === 'string' ? item.method : undefined;
          const isToolCall = rpcMethod === 'tools/call';
          const toolName: string = isToolCall
            ? item.params?.name || rawPath
            : rpcMethod || rawPath;

          const itemProto =
            incomingProtoVersion ||
            item.params?._meta?.['io.modelcontextprotocol/protocolVersion'] ||
            item.params?.protocolVersion ||
            mcpProtocolVersion;
          if (itemProto) {
            mcpProtocolVersion = itemProto;
            this.updateSessionMcpMetadata(itemProto, mcpSessionId);
          }

          const kind = this.classifyMcpRequestKind(rpcMethod);
          const eventPayload = isToolCall
            ? {
                ...item,
                tool: toolName,
                name: toolName,
                arguments: item.params?.arguments ?? {}
              }
            : item;

          const summary = isToolCall
            ? `HTTP ${method} ${rawPath} -> tools/call(${toolName})`
            : rpcMethod === 'initialize'
              ? `MCP Initialize (${itemProto || 'unknown'})`
              : `HTTP ${method} ${rawPath}${rpcMethod ? ` (${rpcMethod})` : ''}`;

          const reqEvent = this.session.recordEvent(kind, 'agent', summary, eventPayload);
          if (item.id !== undefined) reqEvent.rpcId = item.id;
          if (rpcMethod) reqEvent.mcpMethod = rpcMethod;
          if (itemProto) reqEvent.mcpProtocolVersion = itemProto;
          if (mcpSessionId) reqEvent.mcpSessionId = mcpSessionId;

          const traceCtx = this.ensureTraceContext(
            reqEvent,
            incomingTraceparent,
            item.params?._meta?.traceparent
          );
          traceparentToForward = traceCtx.traceparent;

          // Inject _meta.traceparent without overwriting existing _meta keys (such as protocolVersion)
          if (rpcMethod) {
            item.params = item.params && typeof item.params === 'object' ? item.params : {};
            const meta =
              item.params._meta && typeof item.params._meta === 'object'
                ? item.params._meta
                : {};
            if (!meta.traceparent) {
              meta.traceparent = traceCtx.traceparent;
              bodyModified = true;
            }
            item.params._meta = meta;
          }

          this.auditIfNeeded(reqEvent, eventPayload);

          // Policy Firewall
          if (rpcMethod) {
            const policyOutcome = this.evaluatePolicyForMcp(
              rpcMethod,
              item.params,
              mcpSessionId,
              authPrincipal,
              reqEvent.traceId
            );
            if (policyOutcome?.blocked) {
              const { decision } = policyOutcome;
              const errorPayload = {
                jsonrpc: '2.0',
                id: item.id ?? null,
                error: {
                  code: -32003,
                  message: `Blocked by agentwire policy firewall [${decision.ruleId}]: ${decision.reason}`,
                  data: {
                    effect: decision.effect,
                    ruleId: decision.ruleId,
                    receipt: decision.receipt
                  }
                }
              };
              if (!isBatch) {
                this.sendJsonResponse(clientRes, 403, errorPayload);
                return;
              }
              if (item.id !== undefined) {
                localBatchResponses.push(errorPayload);
              }
              continue;
            }
          }

          // Chaos Engine
          if (this.chaosEngine) {
            const chaosTargetArgs = isToolCall ? item.params?.arguments : item;
            const chaosResult = await this.chaosEngine.evaluate(toolName, chaosTargetArgs);
            if (chaosResult.action === 'delay') {
              reqEvent.isChaosInjected = true;
              this.session.recordEvent(
                'chaos_fault',
                'proxy',
                `Chaos Latency Injected (${chaosResult.delayMs}ms) on ${toolName}`,
                { delayMs: chaosResult.delayMs, rule: chaosResult.hitRule }
              );
            }
            if (chaosResult.shouldIntercept) {
              reqEvent.isChaosInjected = true;
              this.session.recordEvent(
                'chaos_fault',
                'proxy',
                `Chaos Injected (${chaosResult.action}) on ${toolName}`,
                chaosResult.errorResponse
              );
              if (!isBatch) {
                const statusCode =
                  chaosResult.action === 'rate_limit'
                    ? 429
                    : chaosResult.hitRule?.errorStatusCode || 500;
                this.sendJsonResponse(clientRes, statusCode, chaosResult.errorResponse);
                return;
              }
              if (item.id !== undefined) {
                localBatchResponses.push({
                  jsonrpc: '2.0',
                  id: item.id,
                  result: chaosResult.errorResponse
                });
              }
              continue;
            }
          }

          // Mock Engine
          if (isToolCall && this.mockEngine) {
            const mock = this.mockEngine.match(toolName, item.params?.arguments);
            if (mock) {
              reqEvent.isMocked = true;
              const mockResponse = {
                jsonrpc: '2.0',
                id: item.id,
                result: mock.response
              };
              const mockEv = this.session.recordEvent(
                'tool_result',
                'proxy',
                `Mock response for ${toolName}`,
                mockResponse
              );
              mockEv.rpcId = item.id;
              mockEv.mcpMethod = 'tools/call';
              mockEv.mcpProtocolVersion = itemProto;
              mockEv.mcpSessionId = mcpSessionId;
              mockEv.parentEventId = reqEvent.id;
              mockEv.traceId = reqEvent.traceId;
              mockEv.durationMs = 0;

              if (!isBatch) {
                this.sendJsonResponse(clientRes, 200, mockResponse);
                return;
              }
              if (item.id !== undefined) {
                localBatchResponses.push(mockResponse);
              }
              continue;
            }
          }

          // Breakpoints
          const cost = this.session.getCostEvaluation();
          const evalResult = await this.breakpointEngine.evaluate(
            reqEvent,
            cost.contextUsedPct
          );
          if (evalResult.aborted) {
            if (!isBatch) {
              this.sendJsonResponse(clientRes, 403, {
                error: 'Aborted by agentwire breakpoint rule'
              });
              return;
            }
            if (item.id !== undefined) {
              localBatchResponses.push({
                jsonrpc: '2.0',
                id: item.id,
                error: {
                  code: -32000,
                  message: 'Aborted by agentwire breakpoint rule'
                }
              });
            }
            continue;
          }

          if (evalResult.modifiedPayload && item.params) {
            item.params.arguments = evalResult.modifiedPayload;
            bodyModified = true;
          }

          if (item.id !== undefined) {
            this.trackPendingRpc(mcpSessionId, item.id, {
              method: rpcMethod,
              toolName: isToolCall ? toolName : undefined,
              startTime: performance.now(),
              reqEvent
            });
          }
          forwardedItems.push(item);
        }

        if (isBatch) {
          if (forwardedItems.length === 0) {
            this.sendJsonResponse(clientRes, 200, localBatchResponses);
            return;
          }
          if (bodyModified || forwardedItems.length !== items.length) {
            body = JSON.stringify(forwardedItems);
          }
        } else if (bodyModified) {
          body = JSON.stringify(parsedBody);
        }
      } else {
        // Non-JSON-RPC HTTP / REST / GET SSE / DELETE MCP teardown
        const isDeleteMcp = method === 'DELETE' && (rawPath.includes('/mcp') || Boolean(mcpSessionId));
        const eventKind: EventKind = isDeleteMcp ? 'session_end' : 'prompt_turn';
        const reqEvent = this.session.recordEvent(
          eventKind,
          'agent',
          `HTTP ${method} ${rawPath}`,
          parsedBody || body || { method, path: rawPath }
        );
        if (mcpProtocolVersion) reqEvent.mcpProtocolVersion = mcpProtocolVersion;
        if (mcpSessionId) reqEvent.mcpSessionId = mcpSessionId;

        const traceCtx = this.ensureTraceContext(reqEvent, incomingTraceparent);
        traceparentToForward = traceCtx.traceparent;

        this.auditIfNeeded(reqEvent, parsedBody || body);

        if (this.chaosEngine) {
          const chaosResult = await this.chaosEngine.evaluate(rawPath, parsedBody);
          if (chaosResult.action === 'delay') {
            reqEvent.isChaosInjected = true;
            this.session.recordEvent(
              'chaos_fault',
              'proxy',
              `Chaos Latency Injected (${chaosResult.delayMs}ms) on ${rawPath}`,
              { delayMs: chaosResult.delayMs, rule: chaosResult.hitRule }
            );
          }
          if (chaosResult.shouldIntercept) {
            reqEvent.isChaosInjected = true;
            this.session.recordEvent(
              'chaos_fault',
              'proxy',
              `Chaos Injected (${chaosResult.action}) on ${rawPath}`,
              chaosResult.errorResponse
            );
            const statusCode =
              chaosResult.action === 'rate_limit'
                ? 429
                : chaosResult.hitRule?.errorStatusCode || 500;
            this.sendJsonResponse(clientRes, statusCode, chaosResult.errorResponse);
            return;
          }
        }

        const cost = this.session.getCostEvaluation();
        const evalResult = await this.breakpointEngine.evaluate(reqEvent, cost.contextUsedPct);
        if (evalResult.aborted) {
          this.sendJsonResponse(clientRes, 403, {
            error: 'Aborted by agentwire breakpoint rule'
          });
          return;
        }
      }

      // Forward request to target preserving base path prefix and query string
      const headers: http.OutgoingHttpHeaders = {
        ...clientReq.headers,
        host: this.targetUrl.host
      };
      delete headers['content-length'];
      delete headers['transfer-encoding'];

      if (traceparentToForward && !headers['traceparent']) {
        headers['traceparent'] = traceparentToForward;
      }

      const sendBuf =
        bodyModified || (rawBodyBuf.length === 0 && body.length > 0)
          ? Buffer.from(body, 'utf-8')
          : body.length > 0
            ? rawBodyBuf
            : Buffer.alloc(0);

      if (sendBuf.length > 0 || method === 'POST' || method === 'PUT' || method === 'PATCH') {
        headers['Content-Length'] = sendBuf.length;
      }

      const isHttps = targetReqUrl.protocol === 'https:';
      const requestFn = isHttps ? https.request : http.request;
      const requestStart = performance.now();
      let timedOut = false;

      const proxyReq = requestFn(
        targetReqUrl,
        { method, headers },
        (targetRes) => {
          const resSessionId =
            this.getHeaderString(targetRes.headers, 'mcp-session-id') || mcpSessionId;
          const resProtoVersion =
            this.getHeaderString(targetRes.headers, 'mcp-protocol-version') || mcpProtocolVersion;
          if (resSessionId || resProtoVersion) {
            this.updateSessionMcpMetadata(resProtoVersion, resSessionId);
          }

          const contentType = (targetRes.headers['content-type'] || '').toLowerCase();
          const isSse = contentType.includes('text/event-stream');

          if (isSse && method === 'GET') {
            // Long-lived GET SSE stream shouldn't be killed by short RPC idle timeout
            proxyReq.setTimeout(0);
          }

          targetRes.on('error', (err) => {
            this.session.recordEvent(
              'error',
              'proxy',
              `Upstream response stream error: ${err.message}`,
              { error: err.message }
            );
            if (!clientRes.headersSent) {
              this.sendJsonResponse(clientRes, 502, {
                error: `agentwire bad gateway: ${err.message}`
              });
            } else if (!clientRes.writableEnded && !clientRes.destroyed) {
              clientRes.end();
            }
          });

          if (isSse) {
            if (!clientRes.headersSent && !clientRes.destroyed) {
              clientRes.writeHead(targetRes.statusCode || 200, targetRes.headers);
            }

            let sseBuffer = '';
            let currentDataLines: string[] = [];

            const flushSseEvent = () => {
              if (currentDataLines.length === 0) return;
              const dataContent = currentDataLines.join('\n').trim();
              currentDataLines = [];
              if (!dataContent || dataContent === '[DONE]') return;

              const chunkDurationMs = Math.max(
                0,
                Number((performance.now() - requestStart).toFixed(2))
              );

              try {
                const parsed = JSON.parse(dataContent);
                if (Array.isArray(parsed) && parsed.some((item) => this.isJsonRpcObject(item))) {
                  for (const item of parsed) {
                    if (this.isJsonRpcObject(item)) {
                      this.recordMcpResponseMessage(
                        item,
                        requestStart,
                        resProtoVersion,
                        resSessionId
                      );
                    }
                  }
                  return;
                }
                if (this.isJsonRpcObject(parsed)) {
                  this.recordMcpResponseMessage(
                    parsed,
                    requestStart,
                    resProtoVersion,
                    resSessionId
                  );
                  return;
                }
                const ev = this.session.recordEvent(
                  'prompt_turn',
                  'tool',
                  'SSE Stream Chunk',
                  parsed
                );
                ev.durationMs = chunkDurationMs;
                if (resSessionId) ev.mcpSessionId = resSessionId;
                if (resProtoVersion) ev.mcpProtocolVersion = resProtoVersion;
                this.applyUsageToEvent(ev, parsed);
              } catch {
                const ev = this.session.recordEvent('prompt_turn', 'tool', 'SSE Stream Chunk', {
                  text: dataContent
                });
                ev.durationMs = chunkDurationMs;
                if (resSessionId) ev.mcpSessionId = resSessionId;
                if (resProtoVersion) ev.mcpProtocolVersion = resProtoVersion;
              }
            };

            const processSseLine = (rawLine: string) => {
              const line = rawLine.replace(/\r$/, '');
              if (line === '') {
                flushSseEvent();
                return;
              }
              if (line.startsWith(':')) {
                return; // SSE comment / keepalive
              }
              if (line.startsWith('data:')) {
                const content = line.slice(5).replace(/^ /, '');
                if (currentDataLines.length > 0) {
                  // If previous data block is already valid JSON, flush before starting next event
                  const prev = currentDataLines.join('\n').trim();
                  if (prev === '[DONE]') {
                    flushSseEvent();
                  } else {
                    try {
                      JSON.parse(prev);
                      flushSseEvent();
                    } catch {
                      // Multi-line JSON data payload
                    }
                  }
                }
                currentDataLines.push(content);
              }
            };

            let pausedForDrain = false;
            targetRes.on('data', (chunk: Buffer | string) => {
              const str = typeof chunk === 'string' ? chunk : chunk.toString('utf-8');
              if (!clientRes.destroyed && !clientRes.writableEnded) {
                const canContinue = clientRes.write(chunk);
                if (!canContinue && !pausedForDrain && !targetRes.destroyed) {
                  pausedForDrain = true;
                  targetRes.pause();
                  clientRes.once('drain', () => {
                    pausedForDrain = false;
                    if (!targetRes.destroyed && !targetRes.readableEnded) {
                      targetRes.resume();
                    }
                  });
                }
              }

              sseBuffer += str;
              let offset = 0;
              let newlineIdx: number;
              while ((newlineIdx = sseBuffer.indexOf('\n', offset)) !== -1) {
                const line = sseBuffer.slice(offset, newlineIdx);
                offset = newlineIdx + 1;
                processSseLine(line);
              }
              if (offset > 0) {
                sseBuffer = offset < sseBuffer.length ? sseBuffer.slice(offset) : '';
              }
            });

            targetRes.on('end', () => {
              if (sseBuffer.length > 0) {
                processSseLine(sseBuffer);
                sseBuffer = '';
              }
              flushSseEvent();
              if (!clientRes.writableEnded && !clientRes.destroyed) {
                clientRes.end();
              }
            });
            return;
          }

          // Non-SSE response: buffer up to maxBodyBytes for parsing & strictPins enforcement; stream through if larger
          const resChunks: Buffer[] = [];
          let resBytes = 0;
          let passthroughMode = false;

          targetRes.on('data', (chunk: Buffer | string) => {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (passthroughMode) {
              if (!clientRes.destroyed && !clientRes.writableEnded) {
                clientRes.write(buf);
              }
              return;
            }

            resBytes += buf.length;
            if (resBytes > this.maxBodyBytes) {
              passthroughMode = true;
              if (!clientRes.headersSent && !clientRes.destroyed) {
                clientRes.writeHead(targetRes.statusCode || 200, targetRes.headers);
                for (const prev of resChunks) {
                  clientRes.write(prev);
                }
                clientRes.write(buf);
              }
              resChunks.length = 0;
              return;
            }
            resChunks.push(buf);
          });

          targetRes.on('end', () => {
            const durationMs = Math.max(
              0,
              Number((performance.now() - requestStart).toFixed(2))
            );

            if (passthroughMode) {
              if (!clientRes.writableEnded && !clientRes.destroyed) {
                clientRes.end();
              }
              this.session.recordEvent(
                'prompt_turn',
                'tool',
                `HTTP Response ${targetRes.statusCode} (${rawPath}) [streamed > maxBodyBytes]`,
                { bytes: resBytes }
              ).durationMs = durationMs;
              return;
            }

            const fullResBuf = resChunks.length > 0 ? Buffer.concat(resChunks) : Buffer.alloc(0);
            const resBody = fullResBuf.length > 0 ? fullResBuf.toString('utf-8') : '';

            let parsedRes: any = null;
            if (resBody) {
              try {
                parsedRes = JSON.parse(resBody);
              } catch {
                // Non-JSON response
              }
            }

            let strictBlocked = false;
            let blockedAlerts: ToolPinAlert[] = [];
            let blockedRpcId: string | number | undefined;

            if (Array.isArray(parsedRes) && parsedRes.some((item) => this.isJsonRpcObject(item))) {
              for (const item of parsedRes) {
                if (this.isJsonRpcObject(item)) {
                  const res = this.recordMcpResponseMessage(
                    item,
                    requestStart,
                    resProtoVersion,
                    resSessionId
                  );
                  if (res.blocked) {
                    strictBlocked = true;
                    blockedAlerts = res.alerts;
                    blockedRpcId = item.id;
                  }
                }
              }
            } else if (this.isJsonRpcObject(parsedRes)) {
              const res = this.recordMcpResponseMessage(
                parsedRes,
                requestStart,
                resProtoVersion,
                resSessionId
              );
              if (res.blocked) {
                strictBlocked = true;
                blockedAlerts = res.alerts;
                blockedRpcId = parsedRes.id;
              }
            } else if (parsedRes !== null || resBody.length > 0) {
              const ev = this.session.recordEvent(
                parsedRes?.result ? 'tool_result' : 'prompt_turn',
                'tool',
                `HTTP Response ${targetRes.statusCode} (${rawPath})`,
                parsedRes ?? resBody
              );
              ev.durationMs = durationMs;
              if (resSessionId) ev.mcpSessionId = resSessionId;
              if (resProtoVersion) ev.mcpProtocolVersion = resProtoVersion;
              this.applyUsageToEvent(ev, parsedRes);
            }

            if (strictBlocked) {
              this.sendJsonResponse(clientRes, 403, {
                jsonrpc: '2.0',
                id: blockedRpcId ?? null,
                error: {
                  code: -32001,
                  message: 'MCP tools/list blocked by agentwire strictPins policy',
                  data: { alerts: blockedAlerts }
                }
              });
              return;
            }

            // Merge any local batch mock/chaos responses if this was a split batch
            if (isBatch && localBatchResponses.length > 0 && Array.isArray(parsedRes)) {
              const merged = [...parsedRes, ...localBatchResponses];
              const mergedBody = JSON.stringify(merged);
              const outHeaders = { ...targetRes.headers };
              delete outHeaders['content-length'];
              delete outHeaders['transfer-encoding'];
              if (!clientRes.headersSent && !clientRes.destroyed) {
                clientRes.writeHead(targetRes.statusCode || 200, {
                  ...outHeaders,
                  'Content-Type': 'application/json',
                  'Content-Length': Buffer.byteLength(mergedBody)
                });
                clientRes.end(mergedBody);
              }
              return;
            }

            if (!clientRes.headersSent && !clientRes.destroyed) {
              clientRes.writeHead(targetRes.statusCode || 200, targetRes.headers);
            }
            if (!clientRes.writableEnded && !clientRes.destroyed) {
              clientRes.end(fullResBuf);
            }
          });
        }
      );

      this.activeProxyReqs.add(proxyReq);

      proxyReq.setTimeout(this.upstreamTimeoutMs, () => {
        timedOut = true;
        const durationMs = Math.max(
          0,
          Number((performance.now() - requestStart).toFixed(2))
        );
        const ev = this.session.recordEvent(
          'error',
          'proxy',
          `Upstream request timed out after ${this.upstreamTimeoutMs}ms (${rawPath})`,
          { timeoutMs: this.upstreamTimeoutMs, path: rawPath }
        );
        ev.durationMs = durationMs;
        proxyReq.destroy(new Error(`Upstream timeout after ${this.upstreamTimeoutMs}ms`));
        if (!clientRes.headersSent) {
          this.sendJsonResponse(clientRes, 504, {
            error: `Upstream request timed out after ${this.upstreamTimeoutMs}ms`
          });
        }
      });

      const cleanupProxyReq = () => {
        this.activeProxyReqs.delete(proxyReq);
      };
      proxyReq.on('close', cleanupProxyReq);

      // Abort upstream request if client disconnects early
      const onClientReqClose = () => {
        if (!clientReq.complete && !proxyReq.destroyed) {
          proxyReq.destroy();
        }
      };
      const onClientResClose = () => {
        if (!clientRes.writableFinished && !proxyReq.destroyed) {
          proxyReq.destroy();
        }
      };
      clientReq.on('close', onClientReqClose);
      clientRes.on('close', onClientResClose);

      proxyReq.on('error', (err) => {
        this.activeProxyReqs.delete(proxyReq);
        if (timedOut) return;
        const durationMs = Math.max(
          0,
          Number((performance.now() - requestStart).toFixed(2))
        );
        const ev = this.session.recordEvent(
          'error',
          'proxy',
          `HTTP Forwarding error: ${err.message}`,
          { error: err.message }
        );
        ev.durationMs = durationMs;
        if (!clientRes.headersSent) {
          this.sendJsonResponse(clientRes, 502, {
            error: `agentwire bad gateway: ${err.message}`
          });
        } else if (!clientRes.writableEnded && !clientRes.destroyed) {
          clientRes.end();
        }
      });

      if (sendBuf.length > 0) {
        proxyReq.write(sendBuf);
      }
      proxyReq.end();
    });
  }
}

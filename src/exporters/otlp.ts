/**
 * agentwire - OpenTelemetry GenAI (OTLP/JSON) Exporter
 * Emits standard OTLP/JSON traces (resourceSpans -> scopeSpans -> spans) using
 * OpenTelemetry GenAI semantic conventions with optional SecretScrubber redaction.
 */

import { createHash } from 'node:crypto';
import { SerializedSession, WireEvent } from '../types.js';
import { WireSession } from '../core/session.js';
import { SecretScrubber } from '../core/security.js';
import { extractUsageMetrics } from '../utils/tokens.js';

export interface OtlpExportOptions {
  redact?: boolean;
  serviceName?: string;
  includeContent?: boolean;
}

export interface OtlpPushOptions extends OtlpExportOptions {
  timeoutMs?: number;
}

interface OtlpAttribute {
  key: string;
  value:
    | { stringValue: string }
    | { intValue: string }
    | { doubleValue: number }
    | { boolValue: boolean };
}

const HEX_32_RE = /^[0-9a-f]{32}$/i;
const HEX_16_RE = /^[0-9a-f]{16}$/i;
const ALL_ZERO_RE = /^0+$/;

function isWireSession(session: WireSession | SerializedSession): session is WireSession {
  return typeof (session as WireSession).exportJson === 'function';
}

function normalizeHexId(
  candidate: string | undefined,
  length: 32 | 16,
  fallbackSeed: string
): string {
  const re = length === 32 ? HEX_32_RE : HEX_16_RE;
  if (candidate && re.test(candidate) && !ALL_ZERO_RE.test(candidate)) {
    return candidate.toLowerCase();
  }
  const digest = createHash('sha256').update(fallbackSeed).digest('hex').slice(0, length);
  return ALL_ZERO_RE.test(digest) ? `${digest.slice(0, -1)}1` : digest;
}

function strAttr(key: string, val: string): OtlpAttribute {
  return { key, value: { stringValue: val } };
}

function intAttr(key: string, val: number): OtlpAttribute {
  return { key, value: { intValue: String(Math.round(val)) } };
}

function doubleAttr(key: string, val: number): OtlpAttribute {
  return { key, value: { doubleValue: val } };
}

function boolAttr(key: string, val: boolean): OtlpAttribute {
  return { key, value: { boolValue: val } };
}

function extractModelName(ev: WireEvent): string | undefined {
  const candidates = [
    ev.payload?.model,
    ev.payload?.request?.model,
    ev.payload?.params?.model,
    ev.metadata?.model
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim().length > 0) {
      return c.trim();
    }
  }
  return undefined;
}

function extractToolName(ev: WireEvent): string | undefined {
  const candidates = [
    ev.payload?.tool,
    ev.payload?.name,
    ev.payload?.params?.name,
    ev.metadata?.toolName
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim().length > 0) {
      return c.trim();
    }
  }
  return undefined;
}

function inferGenAiSystem(ev: WireEvent, model: string | undefined, usageProvider?: string): string {
  if (usageProvider && usageProvider !== 'unknown') {
    return usageProvider;
  }
  if (typeof ev.metadata?.provider === 'string' && ev.metadata.provider.length > 0) {
    return ev.metadata.provider;
  }
  if (model) {
    const lower = model.toLowerCase();
    if (lower.includes('claude')) return 'anthropic';
    if (lower.includes('gemini')) return 'gemini';
    if (lower.includes('gpt') || /^o[134](?:-|$)/.test(lower)) return 'openai';
    if (lower.includes('deepseek')) return 'deepseek';
    if (lower.includes('llama')) return 'meta';
    if (lower.includes('grok')) return 'xai';
  }
  if (
    ev.kind === 'tool_call' ||
    ev.kind === 'tool_result' ||
    ev.kind === 'mcp_initialize' ||
    ev.kind === 'tool_list' ||
    ev.kind === 'tool_poisoning' ||
    ev.kind === 'rug_pull' ||
    ev.kind === 'elicitation_request' ||
    ev.kind === 'sampling_request' ||
    ev.kind === 'task_update'
  ) {
    return 'mcp';
  }
  return 'agentwire';
}

function inferOperationName(ev: WireEvent): string {
  if (ev.mcpMethod && (ev.mcpMethod.startsWith('resources/') || ev.mcpMethod === 'retrieval')) {
    return 'retrieval';
  }
  if (ev.metadata?.operation === 'retrieval') {
    return 'retrieval';
  }
  switch (ev.kind) {
    case 'tool_call':
    case 'tool_result':
      return 'execute_tool';
    case 'prompt_turn':
    case 'sampling_request':
      return 'chat';
    case 'session_start':
    case 'session_end':
      return 'invoke_agent';
    case 'mcp_initialize':
      return 'initialize';
    case 'tool_list':
      return 'tools/list';
    default:
      return ev.mcpMethod || ev.kind;
  }
}

function inferSpanKind(ev: WireEvent): number {
  switch (ev.kind) {
    case 'tool_call':
    case 'prompt_turn':
    case 'sampling_request':
      return 3; // SPAN_KIND_CLIENT
    case 'elicitation_request':
      return 2; // SPAN_KIND_SERVER
    default:
      return 1; // SPAN_KIND_INTERNAL
  }
}

function toUnixNanoString(ms: number): string {
  const safeMs = Number.isFinite(ms) && ms >= 0 ? ms : 0;
  const wholeMs = Math.trunc(safeMs);
  const subMsNanos = Math.round((safeMs - wholeMs) * 1_000_000);
  return String(BigInt(wholeMs) * 1_000_000n + BigInt(subMsNanos));
}

function buildSpanName(ev: WireEvent, operationName: string, toolName?: string, model?: string): string {
  if (toolName && (ev.kind === 'tool_call' || ev.kind === 'tool_result')) {
    return `${operationName} ${toolName}`;
  }
  if (model && ev.kind === 'prompt_turn') {
    return `${operationName} ${model}`;
  }
  return ev.summary || operationName;
}

/**
 * Exports a WireSession or SerializedSession into OTLP/JSON (ExportTraceServiceRequest) format
 * following OpenTelemetry GenAI semantic conventions.
 */
export function exportToOtlpJson(
  session: WireSession | SerializedSession,
  options: OtlpExportOptions = {}
): Record<string, unknown> {
  const redact = Boolean(options.redact);
  const includeContent = Boolean(options.includeContent);
  let serialized: SerializedSession;

  if (isWireSession(session)) {
    serialized = session.exportJson({ redact });
  } else {
    serialized = redact ? SecretScrubber.redact(session).redacted : session;
  }

  const serviceName = options.serviceName || serialized.agentName || 'agentwire';
  const sessionTraceId = normalizeHexId(
    serialized.events?.[0]?.traceId,
    32,
    `agentwire:trace:${serialized.sessionId}`
  );
  const events = serialized.events || [];

  // Pre-compute span IDs and RPC call span mapping for parent resolution in O(n)
  const eventIdToSpanId = new Map<string, string>();
  const rpcCallSpanIds = new Map<string, string>();
  const resolvedSpanIds = events.map((ev, idx) => {
    const spanId = normalizeHexId(
      ev.spanId,
      16,
      `agentwire:span:${serialized.sessionId}:${ev.id || idx}:${ev.stepIndex}`
    );
    if (ev.id) {
      eventIdToSpanId.set(ev.id, spanId);
    }
    if (ev.kind === 'tool_call' && ev.rpcId !== undefined && ev.rpcId !== null) {
      rpcCallSpanIds.set(String(ev.rpcId), spanId);
    }
    return spanId;
  });

  const spans = events.map((ev, idx) => {
    const traceId = normalizeHexId(ev.traceId, 32, sessionTraceId);
    const spanId = resolvedSpanIds[idx];

    let parentSpanId: string | undefined;
    if (ev.parentEventId) {
      parentSpanId =
        eventIdToSpanId.get(ev.parentEventId) ||
        (HEX_16_RE.test(ev.parentEventId) && !ALL_ZERO_RE.test(ev.parentEventId)
          ? ev.parentEventId.toLowerCase()
          : undefined);
    } else if (ev.kind === 'tool_result' && ev.rpcId !== undefined && ev.rpcId !== null) {
      parentSpanId = rpcCallSpanIds.get(String(ev.rpcId));
    }

    const startMs = typeof ev.timestamp === 'number' && Number.isFinite(ev.timestamp) ? ev.timestamp : serialized.createdAt || 0;
    const durationMs = typeof ev.durationMs === 'number' && Number.isFinite(ev.durationMs) && ev.durationMs >= 0 ? ev.durationMs : 0;
    const endMs = startMs + durationMs;

    const model = extractModelName(ev);
    const toolName = extractToolName(ev);
    const usage = extractUsageMetrics(ev.payload);
    const system = inferGenAiSystem(ev, model, usage?.provider);
    const operationName = inferOperationName(ev);

    const conversationId =
      typeof ev.metadata?.conversationId === 'string' && ev.metadata.conversationId.length > 0
        ? ev.metadata.conversationId
        : serialized.sessionId;

    const attributes: OtlpAttribute[] = [
      strAttr('gen_ai.system', system),
      strAttr('gen_ai.provider.name', system),
      strAttr('gen_ai.operation.name', operationName),
      strAttr('gen_ai.conversation.id', conversationId),
      strAttr('agentwire.event.id', ev.id || `ev_${idx}`),
      strAttr('agentwire.event.kind', ev.kind),
      intAttr('agentwire.step_index', ev.stepIndex),
      strAttr('agentwire.source', ev.source),
      strAttr('agentwire.summary', ev.summary || '')
    ];

    if (model) {
      attributes.push(strAttr('gen_ai.request.model', model));
    }
    if (toolName) {
      attributes.push(strAttr('gen_ai.tool.name', toolName));
      attributes.push(strAttr('mcp.tool.name', toolName));
    }

    const inputTokens =
      usage?.promptTokens ??
      (ev.metrics?.promptTokens && ev.metrics.promptTokens > 0
        ? ev.metrics.promptTokens
        : ev.kind === 'prompt_turn'
          ? ev.metrics?.promptTokens
          : undefined);
    if (typeof inputTokens === 'number' && Number.isFinite(inputTokens)) {
      attributes.push(intAttr('gen_ai.usage.input_tokens', inputTokens));
    }

    const outputTokens =
      usage?.completionTokens ??
      (ev.metrics?.completionTokens && ev.metrics.completionTokens > 0
        ? ev.metrics.completionTokens
        : ev.kind === 'prompt_turn'
          ? ev.metrics?.completionTokens
          : undefined);
    if (typeof outputTokens === 'number' && Number.isFinite(outputTokens)) {
      attributes.push(intAttr('gen_ai.usage.output_tokens', outputTokens));
    }

    const cacheReadTokens = usage?.cachedTokens ?? ev.metrics?.cacheReadTokens;
    if (typeof cacheReadTokens === 'number' && Number.isFinite(cacheReadTokens)) {
      attributes.push(intAttr('gen_ai.usage.cache_read_input_tokens', cacheReadTokens));
    }

    if (ev.mcpMethod) {
      attributes.push(strAttr('mcp.method.name', ev.mcpMethod));
    }
    if (ev.mcpProtocolVersion) {
      attributes.push(strAttr('mcp.protocol.version', ev.mcpProtocolVersion));
    }
    if (ev.mcpSessionId) {
      attributes.push(strAttr('mcp.session.id', ev.mcpSessionId));
    }
    if (ev.rpcId !== undefined && ev.rpcId !== null) {
      attributes.push(strAttr('rpc.jsonrpc.request_id', String(ev.rpcId)));
    }
    if (ev.branchId) {
      attributes.push(strAttr('agentwire.branch_id', ev.branchId));
    }
    if (ev.isMocked) {
      attributes.push(boolAttr('agentwire.mocked', true));
    }
    if (ev.isChaosInjected) {
      attributes.push(boolAttr('agentwire.chaos_injected', true));
    }
    if (ev.kvCacheAnalysis) {
      attributes.push(doubleAttr('agentwire.kv_cache.hit_ratio', ev.kvCacheAnalysis.cacheHitRatio));
      attributes.push(strAttr('agentwire.kv_cache.break_cause', ev.kvCacheAnalysis.breakCause));
      attributes.push(intAttr('agentwire.kv_cache.wasted_tokens', ev.kvCacheAnalysis.wastedTokensEst));
    }
    if (ev.toolPinAlerts && ev.toolPinAlerts.length > 0) {
      attributes.push(intAttr('agentwire.tool_pin.alert_count', ev.toolPinAlerts.length));
    }

    const policyEffect = ev.policyDecision?.effect ?? ev.policyReceipt?.effect;
    const policyReceiptId = ev.policyReceipt?.receiptId ?? ev.policyDecision?.receipt?.receiptId;
    const policyRuleId = ev.policyDecision?.ruleId ?? ev.policyReceipt?.ruleId;
    if (policyEffect) {
      attributes.push(strAttr('agentwire.policy.effect', policyEffect));
    }
    if (policyReceiptId) {
      attributes.push(strAttr('agentwire.policy.receipt_id', policyReceiptId));
    }
    if (policyRuleId) {
      attributes.push(strAttr('agentwire.policy.rule_id', policyRuleId));
    }

    if (ev.payload !== undefined) {
      const payloadJson = JSON.stringify(ev.payload) ?? '';
      if (includeContent) {
        if (ev.kind === 'prompt_turn') {
          attributes.push(strAttr('gen_ai.output.messages', payloadJson));
        } else {
          attributes.push(strAttr('agentwire.event.payload', payloadJson));
        }
      } else if (payloadJson.length > 0) {
        const payloadHash = createHash('sha256').update(payloadJson).digest('hex');
        attributes.push(strAttr('agentwire.payload.sha256', payloadHash));
      }
    }

    const spanEvents: Array<Record<string, unknown>> = [];
    if (ev.securityFindings) {
      for (const finding of ev.securityFindings) {
        spanEvents.push({
          timeUnixNano: toUnixNanoString(startMs),
          name: `security.${finding.category}`,
          attributes: [
            strAttr('security.severity', finding.severity),
            strAttr('security.description', finding.description),
            strAttr('security.matched_pattern', finding.matchedPattern)
          ]
        });
      }
    }
    if (ev.loopAlert) {
      spanEvents.push({
        timeUnixNano: toUnixNanoString(startMs),
        name: `loop.${ev.loopAlert.type}`,
        attributes: [
          strAttr('loop.tool_name', ev.loopAlert.toolName),
          strAttr('loop.message', ev.loopAlert.message)
        ]
      });
    }
    if (ev.toolPinAlerts) {
      for (const alert of ev.toolPinAlerts) {
        spanEvents.push({
          timeUnixNano: toUnixNanoString(startMs),
          name: `mcp.pin.${alert.alertType}`,
          attributes: [
            strAttr('mcp.tool.name', alert.toolName),
            strAttr('mcp.pin.severity', alert.severity),
            strAttr('mcp.pin.diff_summary', alert.diffSummary)
          ]
        });
      }
    }

    const isError =
      ev.kind === 'error' ||
      ev.kind === 'tool_poisoning' ||
      ev.kind === 'rug_pull' ||
      Boolean(ev.payload?.isError) ||
      Boolean(ev.payload?.error);

    const span: Record<string, unknown> = {
      traceId,
      spanId,
      ...(parentSpanId ? { parentSpanId } : {}),
      name: buildSpanName(ev, operationName, toolName, model),
      kind: inferSpanKind(ev),
      startTimeUnixNano: toUnixNanoString(startMs),
      endTimeUnixNano: toUnixNanoString(endMs),
      attributes,
      status: isError
        ? { code: 2, message: ev.summary || 'Error' }
        : { code: 1 }
    };

    if (spanEvents.length > 0) {
      span.events = spanEvents;
    }

    return span;
  });

  const resourceAttributes: OtlpAttribute[] = [
    strAttr('service.name', serviceName),
    strAttr('service.version', '2.0.0'),
    strAttr('agentwire.session.id', serialized.sessionId)
  ];
  if (serialized.agentName) {
    resourceAttributes.push(strAttr('gen_ai.agent.name', serialized.agentName));
  }
  if (serialized.mcpProtocolVersion) {
    resourceAttributes.push(strAttr('mcp.protocol.version', serialized.mcpProtocolVersion));
  }
  if (serialized.mcpSessionId) {
    resourceAttributes.push(strAttr('mcp.session.id', serialized.mcpSessionId));
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: resourceAttributes
        },
        scopeSpans: [
          {
            scope: {
              name: '@shenald/agentwire',
              version: '2.0.0'
            },
            spans
          }
        ]
      }
    ]
  };
}

/**
 * Exports and pushes OTLP/JSON traces to an OpenTelemetry collector HTTP endpoint (e.g. /v1/traces).
 */
export async function pushOtlpTraces(
  endpoint: string,
  session: WireSession | SerializedSession,
  options: OtlpPushOptions = {}
): Promise<{ ok: boolean; status: number }> {
  const payload = exportToOtlpJson(session, options);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    return {
      ok: response.ok,
      status: response.status
    };
  } catch {
    return {
      ok: false,
      status: 0
    };
  } finally {
    clearTimeout(timer);
  }
}

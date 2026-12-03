/**
 * agentwire - Self-Debugging MCP Server (stdio JSON-RPC 2.0)
 * Exposes session inspection, causal DAGs, KV-cache attribution,
 * tool-pin supply-chain auditing, evaluation, diffing, and OTLP export
 * over Model Context Protocol (2025-03-26, 2025-06-18, 2024-11-05).
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as readline from 'node:readline';
import {
  CausalGraph,
  CounterfactualMutation,
  KvCacheAnalysis,
  PolicyContext,
  PolicyRule,
  SerializedSession,
  ToolPinAlert,
  ToolPinRecord,
  WireEvent
} from '../types.js';
import { WireSession } from '../core/session.js';
import { buildCausalGraph } from '../core/causal-dag.js';
import { KvCacheAnalyzer } from '../core/kv-cache-analyzer.js';
import { ToolPinStore, VerifiablePrompt, VerifiableTool } from '../core/tool-pin-store.js';
import { TrajectoryEvaluator } from '../core/eval-engine.js';
import { TrajectoryDiff } from '../core/diff-engine.js';
import { PolicyFirewall, PolicyRulepackName } from '../core/policy-firewall.js';
import { ReplayEngine } from '../core/replay-engine.js';
import { exportToOtlpJson } from '../exporters/otlp.js';
import { calculateSessionCost } from '../utils/cost.js';

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2025-06-18', '2024-11-05'] as const;
const DEFAULT_PROTOCOL_VERSION = '2025-03-26';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface LoadedSessionContext {
  serialized: SerializedSession;
  wireSession?: WireSession;
}

interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'agentwire_inspect_session',
    description:
      'Summarize an agentwire session: event counts, token/USD cost, kvCacheSavingsUsd, toolPinAlerts, and causal rootCauses.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file (defaults to server session).'
        },
        model: {
          type: 'string',
          description: 'Optional model key for cost attribution (e.g. claude-sonnet-4-6, gpt-4o).'
        }
      }
    }
  },
  {
    name: 'agentwire_get_causal_dag',
    description: 'Build and return the O(n) Causal Execution DAG (edges, criticalPathIds, criticalPathMs, rootCauses).',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        }
      }
    }
  },
  {
    name: 'agentwire_get_kv_cache_analysis',
    description: 'Return KV-cache prefix-match turns, break causes, and total wasted cost in USD.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        },
        model: {
          type: 'string',
          description: 'Optional model key for wasted KV-cache cost estimation.'
        }
      }
    }
  },
  {
    name: 'agentwire_get_tool_pins',
    description: 'Return MCP tool/prompt pins and rug-pull, tool-poisoning, or schema-drift alerts.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        },
        pinFile: {
          type: 'string',
          description: 'Optional path to a baseline ToolPinStore JSON file.'
        }
      }
    }
  },
  {
    name: 'agentwire_eval_session',
    description: 'Run TrajectoryEvaluator.evaluate on a session to compute Safety, Efficiency, Reliability, and Speed scores.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        }
      }
    }
  },
  {
    name: 'agentwire_diff_sessions',
    description: 'Compare two recorded session files via TrajectoryDiff.compare to pinpoint divergence and token drift.',
    inputSchema: {
      type: 'object',
      properties: {
        fileA: {
          type: 'string',
          description: 'Path to baseline session A (.agentwire.json). Optional if server has a default session.'
        },
        fileB: {
          type: 'string',
          description: 'Path to comparison session B (.agentwire.json).'
        }
      },
      required: ['fileB']
    }
  },
  {
    name: 'agentwire_export_otlp',
    description: 'Export a session as OpenTelemetry GenAI OTLP/JSON traces with optional secret redaction.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        },
        redact: {
          type: 'boolean',
          description: 'Redact API keys and credentials using SecretScrubber before export.'
        },
        serviceName: {
          type: 'string',
          description: 'Optional OpenTelemetry resource service.name.'
        }
      }
    }
  },
  {
    name: 'agentwire_policy_evaluate',
    description:
      'Evaluate a PolicyContext against PolicyFirewall rules (or a built-in rulepack) and return a tamper-evident PolicyDecision & PolicyReceipt.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          description: 'Action name (e.g. tools/call, resources/read, sampling/createMessage).'
        },
        principal: {
          type: 'string',
          description: 'Optional principal / agent identity.'
        },
        resource: {
          type: 'string',
          description: 'Optional target resource URI or identifier.'
        },
        toolName: {
          type: 'string',
          description: 'Optional MCP tool name.'
        },
        args: {
          type: 'object',
          description: 'Optional tool arguments object.'
        },
        estimatedCostUsd: {
          type: 'number',
          description: 'Optional estimated USD cost.'
        },
        rulepack: {
          type: 'string',
          enum: ['strict-zero-trust', 'mcp-standard'],
          description: 'Optional built-in rulepack (defaults to mcp-standard).'
        },
        rules: {
          type: 'array',
          description: 'Optional custom PolicyRule[] array to evaluate against.'
        }
      },
      required: ['action']
    }
  },
  {
    name: 'agentwire_counterfactual_replay',
    description:
      'Fork a Copy-on-Write branch at forkStepIndex, apply a CounterfactualMutation, and return verdict and cost/latency/safety/goalDrift deltas.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        },
        forkStepIndex: {
          type: 'number',
          description: '0-based step index at which to fork the counterfactual branch.'
        },
        mutation: {
          type: 'object',
          description: 'CounterfactualMutation (toolResponseOverride, systemPromptOverride, policyRuleOverride, description).'
        },
        description: {
          type: 'string',
          description: 'Optional branch description.'
        },
        switchBackToBaseline: {
          type: 'boolean',
          description: 'Switch active branch back to baseline after replay.'
        }
      },
      required: ['forkStepIndex']
    }
  },
  {
    name: 'agentwire_goal_drift',
    description: 'Evaluate semantic goal-drift and Ralph-loop risk across a session trajectory.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionPath: {
          type: 'string',
          description: 'Optional path to an .agentwire.json session file.'
        }
      }
    }
  }
];

function isWireSession(value: unknown): value is WireSession {
  return Boolean(value && typeof value === 'object' && typeof (value as WireSession).exportJson === 'function');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export class AgentwireMcpServer {
  private defaultSession?: WireSession;
  private defaultSessionPath?: string;
  private initialized = false;
  private rl?: readline.Interface;

  constructor(sessionOrPath?: WireSession | string) {
    if (typeof sessionOrPath === 'string' && sessionOrPath.trim().length > 0) {
      this.defaultSessionPath = path.resolve(sessionOrPath);
    } else if (isWireSession(sessionOrPath)) {
      this.defaultSession = sessionOrPath;
    }
  }

  /**
   * Starts reading newline-delimited JSON-RPC 2.0 messages from stdin and writing responses to stdout.
   */
  public start(
    input: NodeJS.ReadableStream = process.stdin,
    output: NodeJS.WritableStream = process.stdout
  ): void {
    if (this.rl) {
      return;
    }

    this.rl = readline.createInterface({
      input,
      terminal: false
    });

    this.rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        const parseError = {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' }
        };
        output.write(`${JSON.stringify(parseError)}\n`);
        return;
      }

      void this.handleMessage(parsed)
        .then((response) => {
          if (response !== null && response !== undefined) {
            output.write(`${JSON.stringify(response)}\n`);
          }
        })
        .catch((err) => {
          const internalError = {
            jsonrpc: '2.0',
            id: isPlainObject(parsed) && parsed.id !== undefined ? parsed.id : null,
            error: {
              code: -32603,
              message: err instanceof Error ? err.message : 'Internal error'
            }
          };
          output.write(`${JSON.stringify(internalError)}\n`);
        });
    });
  }

  /**
   * Stops the stdio readline listener if active.
   */
  public stop(): void {
    if (this.rl) {
      this.rl.close();
      this.rl = undefined;
    }
  }

  /**
   * Handles a single JSON-RPC 2.0 message or batch array (exposed for unit tests & stdio).
   */
  public async handleMessage(msg: unknown): Promise<unknown> {
    if (Array.isArray(msg)) {
      if (msg.length === 0) {
        return {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Invalid Request' }
        };
      }
      const responses: unknown[] = [];
      for (const item of msg) {
        const res = await this.handleSingleMessage(item);
        if (res !== null && res !== undefined) {
          responses.push(res);
        }
      }
      return responses.length > 0 ? responses : null;
    }

    return this.handleSingleMessage(msg);
  }

  private async handleSingleMessage(msg: unknown): Promise<unknown> {
    if (!isPlainObject(msg)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' }
      };
    }

    const req = msg as JsonRpcRequest;
    const hasId = req.id !== undefined;
    const id = req.id ?? null;

    if (typeof req.method !== 'string' || req.method.length === 0) {
      if (!hasId) return null;
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request: missing method' }
      };
    }

    const method = req.method;
    const params = isPlainObject(req.params) ? req.params : {};

    if (method === 'notifications/initialized') {
      this.initialized = true;
      return hasId ? { jsonrpc: '2.0', id, result: {} } : null;
    }

    if (!hasId && method.startsWith('notifications/')) {
      return null;
    }

    if (method === 'initialize') {
      const requestedVersion =
        typeof params.protocolVersion === 'string' ? params.protocolVersion : DEFAULT_PROTOCOL_VERSION;
      const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)
        ? requestedVersion
        : DEFAULT_PROTOCOL_VERSION;

      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false }
          },
          serverInfo: {
            name: 'agentwire-mcp',
            version: '2.0.0'
          }
        }
      };
    }

    if (method === 'ping') {
      return {
        jsonrpc: '2.0',
        id,
        result: {}
      };
    }

    if (method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          tools: MCP_TOOLS
        }
      };
    }

    if (method === 'tools/call') {
      const toolName = typeof params.name === 'string' ? params.name : '';
      const args = isPlainObject(params.arguments) ? params.arguments : {};

      if (!toolName) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: 'Invalid params: tool name is required' }
        };
      }

      const knownTool = MCP_TOOLS.some((t) => t.name === toolName);
      if (!knownTool) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: `Unknown tool: ${toolName}` }
        };
      }

      try {
        const resultData = await this.executeTool(toolName, args);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: JSON.stringify(resultData, null, 2)
              }
            ],
            isError: false
          }
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: err instanceof Error ? err.message : String(err)
              }
            ],
            isError: true
          }
        };
      }
    }

    if (!hasId) {
      return null;
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    };
  }

  public isInitialized(): boolean {
    return this.initialized;
  }

  private loadSessionFile(filePath: string): SerializedSession {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Session file not found: ${resolved}`);
    }
    const raw = fs.readFileSync(resolved, 'utf-8');
    return JSON.parse(raw) as SerializedSession;
  }

  private resolveSession(args: Record<string, unknown>): LoadedSessionContext {
    const requestedPath =
      typeof args.sessionPath === 'string' && args.sessionPath.trim().length > 0
        ? args.sessionPath
        : typeof args.sessionFile === 'string' && args.sessionFile.trim().length > 0
          ? args.sessionFile
          : undefined;

    if (requestedPath) {
      return { serialized: this.loadSessionFile(requestedPath) };
    }

    if (this.defaultSession) {
      return {
        serialized: this.defaultSession.exportJson(),
        wireSession: this.defaultSession
      };
    }

    if (this.defaultSessionPath) {
      return { serialized: this.loadSessionFile(this.defaultSessionPath) };
    }

    throw new Error('No session available. Provide sessionPath or initialize AgentwireMcpServer with a session.');
  }

  private collectKvCacheTurns(
    serialized: SerializedSession,
    wireSession?: WireSession,
    modelOverride?: string
  ): {
    turns: KvCacheAnalysis[];
    breakCauses: Record<string, number>;
    breaks: KvCacheAnalysis[];
    totalWastedTokensEst: number;
    totalWastedCostUsd: number;
  } {
    const events = serialized.events || [];
    let turns: KvCacheAnalysis[] = [];

    if (wireSession) {
      turns = wireSession.getKvCacheAnalyzer().getHistory();
    }

    if (turns.length === 0) {
      const recorded = events
        .map((ev) => ev.kvCacheAnalysis)
        .filter((item): item is KvCacheAnalysis => Boolean(item));

      if (recorded.length > 0) {
        turns = recorded;
      } else {
        const analyzer = new KvCacheAnalyzer(modelOverride || wireSession?.modelKey || 'default');
        for (const ev of events) {
          if (ev.kind === 'prompt_turn') {
            const analyzed = analyzer.analyzeTurn(ev.payload);
            if (analyzed) turns.push(analyzed);
          }
        }
      }
    }

    const breakCauses: Record<string, number> = {};
    const breaks: KvCacheAnalysis[] = [];
    let totalWastedTokensEst = 0;
    let totalWastedCostUsd = 0;

    for (const turn of turns) {
      breakCauses[turn.breakCause] = (breakCauses[turn.breakCause] || 0) + 1;
      if (turn.breakCause !== 'first_turn' && turn.breakCause !== 'clean_extension') {
        breaks.push(turn);
      }
      totalWastedTokensEst += turn.wastedTokensEst || 0;
      totalWastedCostUsd += turn.wastedCostUsdEst || 0;
    }

    return {
      turns,
      breakCauses,
      breaks,
      totalWastedTokensEst,
      totalWastedCostUsd: Number(totalWastedCostUsd.toFixed(6))
    };
  }

  private collectToolPinsAndAlerts(
    serialized: SerializedSession,
    wireSession?: WireSession,
    pinFile?: string
  ): { pins: ToolPinRecord[]; alerts: ToolPinAlert[] } {
    const events = serialized.events || [];
    const eventAlerts = events.flatMap((ev) => ev.toolPinAlerts || []);

    if (wireSession && !pinFile) {
      const store = wireSession.getToolPinStore();
      const storePins = store.getPins();
      const storeAlerts = store.getAlerts();
      if (storePins.length > 0 || storeAlerts.length > 0) {
        return {
          pins: storePins,
          alerts: storeAlerts.length > 0 ? storeAlerts : eventAlerts
        };
      }
    }

    const store = new ToolPinStore({ pinFile });
    const replayedAlerts: ToolPinAlert[] = [];

    for (const ev of events) {
      const sourceServer =
        typeof ev.metadata?.sourceServer === 'string' ? ev.metadata.sourceServer : serialized.agentName;
      if (ev.kind === 'tool_list' && Array.isArray(ev.payload?.tools)) {
        replayedAlerts.push(
          ...store.verifyToolsList(ev.payload.tools as VerifiableTool[], sourceServer)
        );
      } else if (ev.mcpMethod === 'prompts/list' && Array.isArray(ev.payload?.prompts)) {
        replayedAlerts.push(
          ...store.verifyPromptsList(ev.payload.prompts as VerifiablePrompt[], sourceServer)
        );
      }
    }

    const combinedAlerts = eventAlerts.length > 0 ? eventAlerts : replayedAlerts;
    return {
      pins: store.getPins(),
      alerts: combinedAlerts
    };
  }

  private computeCostSummary(serialized: SerializedSession, wireSession?: WireSession, model?: string) {
    if (model && model !== 'default') {
      const temp = WireSession.importJson(serialized);
      temp.modelKey = model;
      return temp.getCostEvaluation();
    }
    if (wireSession) {
      return wireSession.getCostEvaluation();
    }
    if (serialized.costEvaluation) {
      return serialized.costEvaluation;
    }
    return calculateSessionCost({ totalEstimatedTokens: serialized.totalTokens || 0 }, 'default');
  }

  private async executeTool(toolName: string, args: Record<string, unknown>): Promise<unknown> {
    switch (toolName) {
      case 'agentwire_inspect_session': {
        const { serialized, wireSession } = this.resolveSession(args);
        const events = serialized.events || [];
        const byKind: Record<string, number> = {};
        let securityFindingsCount = 0;
        let loopAlertCount = 0;

        for (const ev of events) {
          byKind[ev.kind] = (byKind[ev.kind] || 0) + 1;
          if (ev.securityFindings) securityFindingsCount += ev.securityFindings.length;
          if (ev.loopAlert) loopAlertCount++;
        }

        const model = typeof args.model === 'string' ? args.model : undefined;
        const cost = this.computeCostSummary(serialized, wireSession, model);
        const { alerts: toolPinAlerts } = this.collectToolPinsAndAlerts(serialized, wireSession);
        const causalGraph: CausalGraph = serialized.causalGraph || buildCausalGraph(events);
        const kv = this.collectKvCacheTurns(serialized, wireSession, model);

        return {
          sessionId: serialized.sessionId,
          agentName: serialized.agentName,
          version: serialized.version,
          activeBranchId: serialized.activeBranchId || 'main',
          branchCount: (serialized.branches || []).length,
          totalTokens: serialized.totalTokens,
          eventCounts: {
            total: events.length,
            byKind
          },
          cost,
          kvCacheSavingsUsd: cost.kvCacheSavingsUsd ?? cost.cacheSavingsUsd ?? 0,
          kvCacheWastedCostUsd: kv.totalWastedCostUsd,
          toolPinAlerts,
          securityFindingsCount,
          loopAlertCount,
          rootCauses: causalGraph.rootCauses
        };
      }

      case 'agentwire_get_causal_dag': {
        const { serialized, wireSession } = this.resolveSession(args);
        return wireSession ? wireSession.getCausalGraph() : buildCausalGraph(serialized.events || []);
      }

      case 'agentwire_get_kv_cache_analysis': {
        const { serialized, wireSession } = this.resolveSession(args);
        const model = typeof args.model === 'string' ? args.model : undefined;
        return this.collectKvCacheTurns(serialized, wireSession, model);
      }

      case 'agentwire_get_tool_pins': {
        const { serialized, wireSession } = this.resolveSession(args);
        const pinFile = typeof args.pinFile === 'string' ? args.pinFile : undefined;
        return this.collectToolPinsAndAlerts(serialized, wireSession, pinFile);
      }

      case 'agentwire_eval_session': {
        const { serialized } = this.resolveSession(args);
        return TrajectoryEvaluator.evaluate(serialized);
      }

      case 'agentwire_diff_sessions': {
        const fileA =
          typeof args.fileA === 'string' && args.fileA.trim().length > 0
            ? args.fileA
            : typeof args.sessionPathA === 'string' && args.sessionPathA.trim().length > 0
              ? args.sessionPathA
              : undefined;
        const fileB =
          typeof args.fileB === 'string' && args.fileB.trim().length > 0
            ? args.fileB
            : typeof args.sessionPathB === 'string' && args.sessionPathB.trim().length > 0
              ? args.sessionPathB
              : undefined;

        if (!fileB) {
          throw new Error('Missing required parameter: fileB');
        }

        const sessionA = fileA
          ? this.loadSessionFile(fileA)
          : this.resolveSession({}).serialized;
        const sessionB = this.loadSessionFile(fileB);
        return TrajectoryDiff.compare(sessionA, sessionB);
      }

      case 'agentwire_export_otlp': {
        const { serialized } = this.resolveSession(args);
        return exportToOtlpJson(serialized, {
          redact: Boolean(args.redact),
          serviceName: typeof args.serviceName === 'string' ? args.serviceName : undefined
        });
      }

      case 'agentwire_policy_evaluate': {
        const action = typeof args.action === 'string' ? args.action.trim() : '';
        if (!action) {
          throw new Error('Missing required parameter: action');
        }
        const rulepack: PolicyRulepackName =
          args.rulepack === 'strict-zero-trust' || args.rulepack === 'mcp-standard'
            ? args.rulepack
            : 'mcp-standard';
        const customRules = Array.isArray(args.rules) ? (args.rules as PolicyRule[]) : undefined;
        const firewall = customRules
          ? new PolicyFirewall({ rules: customRules })
          : new PolicyFirewall({ rulepack });

        const ctx: PolicyContext = {
          action,
          principal: typeof args.principal === 'string' ? args.principal : undefined,
          resource: typeof args.resource === 'string' ? args.resource : undefined,
          toolName: typeof args.toolName === 'string' ? args.toolName : undefined,
          args: isPlainObject(args.args) ? args.args : undefined,
          estimatedCostUsd: typeof args.estimatedCostUsd === 'number' ? args.estimatedCostUsd : undefined,
          sessionId: typeof args.sessionId === 'string' ? args.sessionId : this.defaultSession?.id,
          stepIndex: typeof args.stepIndex === 'number' ? args.stepIndex : undefined
        };
        return firewall.evaluate(ctx);
      }

      case 'agentwire_counterfactual_replay': {
        const { serialized, wireSession } = this.resolveSession(args);
        const forkStepIndex = Number(args.forkStepIndex);
        if (!Number.isInteger(forkStepIndex) || forkStepIndex < 0) {
          throw new Error('Invalid parameter: forkStepIndex must be a non-negative integer');
        }
        const mutation: CounterfactualMutation = isPlainObject(args.mutation)
          ? (args.mutation as CounterfactualMutation)
          : {};
        const engine = new ReplayEngine();
        return engine.replayCounterfactual(wireSession || serialized, {
          forkStepIndex,
          mutation,
          description: typeof args.description === 'string' ? args.description : undefined,
          switchBackToBaseline:
            typeof args.switchBackToBaseline === 'boolean' ? args.switchBackToBaseline : true
        });
      }

      case 'agentwire_goal_drift': {
        const { serialized, wireSession } = this.resolveSession(args);
        const target = wireSession || WireSession.importJson(serialized);
        return target.getGoalDriftReport();
      }

      default:
        throw new Error(`Unsupported tool: ${toolName}`);
    }
  }
}

/**
 * agentwire - WireSession Engine
 * Manages event trajectories, token waterfalls, non-destructive time-travel branching,
 * KV-cache prefix attribution, causal DAGs, MCP tool pinning, and evaluation scorecards.
 */

import { EventEmitter } from 'node:events';
import { randomBytes, randomUUID } from 'node:crypto';
import {
  WireEvent,
  EventKind,
  SerializedSession,
  TimeTravelBranch,
  BreakpointRule,
  ChaosRule,
  TrajectoryEvaluation,
  CausalGraph
} from '../types.js';
import { computeEventMetrics } from '../utils/tokens.js';
import { calculateSessionCost, CostEvaluation } from '../utils/cost.js';
import { SecurityAuditor, SecretScrubber } from './security.js';
import { LoopDetector } from './loop-detector.js';
import { MockRule } from './mock-engine.js';
import { TrajectoryEvaluator } from './eval-engine.js';
import { ToolPinStore } from './tool-pin-store.js';
import { KvCacheAnalyzer } from './kv-cache-analyzer.js';
import { CausalDagAnalyzer } from './causal-dag.js';

export interface SessionEvents {
  event: (event: WireEvent) => void;
  paused: (event: WireEvent) => void;
  resumed: (event: WireEvent) => void;
  branch: (branch: TimeTravelBranch) => void;
  security: (event: WireEvent) => void;
}

export interface WireSessionOptions {
  pinFile?: string;
  strictPins?: boolean;
}

const TRACE_ID_REGEX = /^[0-9a-f]{32}$/i;

export class WireSession extends EventEmitter {
  public readonly id: string;
  public readonly createdAt: number;
  public updatedAt: number;
  public agentName: string;
  private events: WireEvent[] = [];
  private branches: TimeTravelBranch[] = [];
  private activeBranchId = 'main';
  private totalTokens = 0;
  private promptTokensTotal = 0;
  private completionTokensTotal = 0;
  private cacheReadTokensTotal = 0;
  private cacheWriteTokensTotal = 0;
  private reasoningTokensTotal = 0;
  private breakpoints: BreakpointRule[] = [];
  private mocks: MockRule[] = [];
  private chaosRules: ChaosRule[] = [];
  private loopDetector: LoopDetector = new LoopDetector();
  private readonly traceId: string = randomBytes(16).toString('hex');
  private readonly toolPinStore: ToolPinStore;
  private readonly kvCacheAnalyzer: KvCacheAnalyzer = new KvCacheAnalyzer();
  private readonly causalDagAnalyzer: CausalDagAnalyzer = new CausalDagAnalyzer();
  private mcpProtocolVersion?: string;
  private mcpSessionId?: string;
  public modelKey = 'default';

  constructor(agentName = 'Agent Session', id?: string, options?: WireSessionOptions) {
    super();
    this.id = id || `wire_${randomUUID().slice(0, 8)}`;
    this.agentName = agentName;
    this.createdAt = Date.now();
    this.updatedAt = this.createdAt;
    this.toolPinStore = new ToolPinStore({
      pinFile: options?.pinFile,
      strictPins: options?.strictPins
    });
  }

  private recalculateTotals(): void {
    let total = 0;
    let prompt = 0;
    let completion = 0;
    let cacheRead = 0;
    let cacheWrite = 0;
    let reasoning = 0;

    for (const ev of this.events) {
      const m = ev.metrics;
      if (!m) continue;
      total += m.totalEstimatedTokens || 0;
      prompt += m.promptTokens || 0;
      completion += m.completionTokens || 0;
      cacheRead += m.cacheReadTokens || 0;
      cacheWrite += m.cacheWriteTokens || 0;
      reasoning += m.reasoningTokens || 0;
    }

    this.totalTokens = total;
    this.promptTokensTotal = prompt;
    this.completionTokensTotal = completion;
    this.cacheReadTokensTotal = cacheRead;
    this.cacheWriteTokensTotal = cacheWrite;
    this.reasoningTokensTotal = reasoning;
  }

  private syncActiveBranchSnapshot(): void {
    const active = this.branches.find((b) => b.branchId === this.activeBranchId);
    if (active) {
      active.eventsSnapshot = [...this.events];
    }
  }

  /**
   * Records a new wire event into the active trajectory with automated security,
   * W3C trace context, KV-cache, tool-pin, and loop analysis.
   */
  public recordEvent(
    kind: EventKind,
    source: WireEvent['source'],
    summary: string,
    payload: any,
    metadata?: Record<string, any>
  ): WireEvent {
    const stepIndex = this.events.length;
    const metrics = computeEventMetrics(kind, payload, this.totalTokens);
    this.totalTokens += metrics.totalEstimatedTokens;
    this.promptTokensTotal += metrics.promptTokens;
    this.completionTokensTotal += metrics.completionTokens;
    this.cacheReadTokensTotal += metrics.cacheReadTokens || 0;
    this.cacheWriteTokensTotal += metrics.cacheWriteTokens || 0;
    this.reasoningTokensTotal += metrics.reasoningTokens || 0;
    this.updatedAt = Date.now();

    if (metadata?.mcpProtocolVersion) {
      this.mcpProtocolVersion = String(metadata.mcpProtocolVersion);
    }
    if (metadata?.mcpSessionId) {
      this.mcpSessionId = String(metadata.mcpSessionId);
    }

    // Security Audit (Secret leak, path traversal, prompt injection, SSRF, destructive command)
    const securityFindings = SecurityAuditor.audit(payload);

    const traceId =
      typeof metadata?.traceId === 'string' && TRACE_ID_REGEX.test(metadata.traceId)
        ? metadata.traceId.toLowerCase()
        : this.traceId;
    const spanId = randomBytes(8).toString('hex');

    const event: WireEvent = {
      id: `ev_${stepIndex}_${randomUUID().slice(0, 6)}`,
      stepIndex,
      timestamp: this.updatedAt,
      kind,
      source,
      summary,
      payload,
      metrics,
      ...(typeof metadata?.durationMs === 'number' ? { durationMs: metadata.durationMs } : {}),
      metadata,
      securityFindings: securityFindings.length > 0 ? securityFindings : undefined,
      traceId,
      spanId,
      ...(metadata?.parentEventId ? { parentEventId: String(metadata.parentEventId) } : {}),
      ...(metadata?.rpcId !== undefined ? { rpcId: metadata.rpcId } : {}),
      ...(metadata?.mcpMethod ? { mcpMethod: String(metadata.mcpMethod) } : {}),
      ...(metadata?.mcpProtocolVersion || this.mcpProtocolVersion
        ? { mcpProtocolVersion: String(metadata?.mcpProtocolVersion || this.mcpProtocolVersion) }
        : {}),
      ...(metadata?.mcpSessionId || this.mcpSessionId
        ? { mcpSessionId: String(metadata?.mcpSessionId || this.mcpSessionId) }
        : {}),
      branchId: this.activeBranchId,
      audited: true
    };

    // KV-Cache Prefix Analysis for prompt turns
    if (kind === 'prompt_turn') {
      this.kvCacheAnalyzer.setModel(this.modelKey);
      const kvAnalysis = this.kvCacheAnalyzer.analyzeTurn(payload);
      if (kvAnalysis) {
        event.kvCacheAnalysis = kvAnalysis;
      }
    }

    // MCP Tool/Prompt Supply-Chain Pinning
    if (Array.isArray(metadata?.toolPinAlerts)) {
      if (metadata.toolPinAlerts.length > 0) {
        event.toolPinAlerts = metadata.toolPinAlerts;
      }
    } else if (kind === 'tool_list' && Array.isArray(payload?.tools) && !metadata?.skipPinVerification) {
      const alerts = this.toolPinStore.verifyToolsList(payload.tools, metadata?.sourceServer);
      if (alerts.length > 0) {
        event.toolPinAlerts = alerts;
      }
    } else if (
      metadata?.mcpMethod === 'prompts/list' &&
      Array.isArray(payload?.prompts) &&
      !metadata?.skipPinVerification
    ) {
      const alerts = this.toolPinStore.verifyPromptsList(payload.prompts, metadata?.sourceServer);
      if (alerts.length > 0) {
        event.toolPinAlerts = alerts;
      }
    }

    // Loop Detection for tool calls and errors
    if (kind === 'tool_call' || kind === 'error' || kind === 'tool_result') {
      const loopAlert = this.loopDetector.evaluate(event);
      if (loopAlert) {
        event.loopAlert = loopAlert;
      }
    }

    this.events.push(event);
    const activeBranch = this.branches.find((b) => b.branchId === this.activeBranchId);
    if (activeBranch?.eventsSnapshot) {
      activeBranch.eventsSnapshot.push(event);
    }

    this.emit('event', event);

    if (securityFindings.length > 0) {
      this.emit('security', event);
    }

    return event;
  }

  /**
   * Returns all recorded events in the active branch in sequential order
   */
  public getEvents(): WireEvent[] {
    return [...this.events];
  }

  /**
   * Retrieves an event by its step index
   */
  public getEvent(index: number): WireEvent | undefined {
    return this.events[index];
  }

  /**
   * Total estimated tokens consumed across all recorded events
   */
  public getTotalTokens(): number {
    return this.totalTokens;
  }

  /**
   * Computes real-time financial and context window analytics
   */
  public getCostEvaluation(): CostEvaluation {
    const hasPromptBreakdown = this.promptTokensTotal > 0 || this.completionTokensTotal > 0;
    return calculateSessionCost(
      {
        totalEstimatedTokens: this.totalTokens,
        ...(hasPromptBreakdown
          ? {
              promptTokens: this.promptTokensTotal,
              completionTokens: this.completionTokensTotal
            }
          : {}),
        ...(this.cacheReadTokensTotal > 0 ? { cacheReadTokens: this.cacheReadTokensTotal } : {}),
        ...(this.cacheWriteTokensTotal > 0 ? { cacheWriteTokens: this.cacheWriteTokensTotal } : {}),
        ...(this.reasoningTokensTotal > 0 ? { reasoningTokens: this.reasoningTokensTotal } : {})
      },
      this.modelKey
    );
  }

  /**
   * Computes trajectory evaluation & scoring
   */
  public evaluateTrajectory(): TrajectoryEvaluation {
    return TrajectoryEvaluator.evaluate(this.exportJson());
  }

  /**
   * Exposes the MCP supply-chain ToolPinStore
   */
  public getToolPinStore(): ToolPinStore {
    return this.toolPinStore;
  }

  /**
   * Exposes the KV-cache prompt-prefix analyzer
   */
  public getKvCacheAnalyzer(): KvCacheAnalyzer {
    return this.kvCacheAnalyzer;
  }

  /**
   * Computes the O(n) Causal Execution DAG over the active trajectory
   */
  public getCausalGraph(): CausalGraph {
    return this.causalDagAnalyzer.build(this.events);
  }

  /**
   * Returns negotiated MCP protocol & session metadata
   */
  public getMcpMetadata(): { protocolVersion?: string; sessionId?: string } {
    return {
      ...(this.mcpProtocolVersion !== undefined ? { protocolVersion: this.mcpProtocolVersion } : {}),
      ...(this.mcpSessionId !== undefined ? { sessionId: this.mcpSessionId } : {})
    };
  }

  /**
   * Updates negotiated MCP protocol & session metadata
   */
  public setMcpMetadata(meta: { protocolVersion?: string; sessionId?: string }): void {
    if (meta.protocolVersion !== undefined) {
      this.mcpProtocolVersion = meta.protocolVersion;
    }
    if (meta.sessionId !== undefined) {
      this.mcpSessionId = meta.sessionId;
    }
  }

  /**
   * Time-Travel: Non-destructively forks from stepIndex, preserving full snapshots
   * of all branches so the user can switch back without losing future events.
   */
  public branchFromStep(stepIndex: number, description = 'Time-travel branch'): TimeTravelBranch {
    if (stepIndex < 0 || stepIndex >= this.events.length) {
      throw new Error(`Cannot branch from invalid step index: ${stepIndex}`);
    }

    // Preserve snapshot of the current active branch before switching to the new fork
    const existingActive = this.branches.find((b) => b.branchId === this.activeBranchId);
    if (existingActive) {
      existingActive.eventsSnapshot = [...this.events];
    } else if (this.activeBranchId === 'main') {
      this.branches.push({
        branchId: 'main',
        parentStepIndex: 0,
        createdAt: this.createdAt,
        description: 'Main trajectory',
        eventsSnapshot: [...this.events]
      });
    }

    const slicedEvents = this.events.slice(0, stepIndex + 1);
    const branch: TimeTravelBranch = {
      branchId: `branch_${randomUUID().slice(0, 6)}`,
      parentStepIndex: stepIndex,
      createdAt: Date.now(),
      description,
      parentBranchId: this.activeBranchId,
      eventsSnapshot: [...slicedEvents]
    };

    this.branches.push(branch);
    this.activeBranchId = branch.branchId;
    this.events = [...slicedEvents];

    this.recalculateTotals();
    this.loopDetector.reset();
    this.kvCacheAnalyzer.reset();
    this.emit('branch', branch);
    return branch;
  }

  /**
   * Switches the active trajectory to a previously saved branch snapshot
   */
  public switchBranch(branchId: string): boolean {
    const target = this.branches.find((b) => b.branchId === branchId);
    if (!target) {
      return false;
    }
    if (branchId === this.activeBranchId) {
      return true;
    }

    this.syncActiveBranchSnapshot();
    this.activeBranchId = target.branchId;
    this.events = [...(target.eventsSnapshot || [])];
    this.recalculateTotals();
    this.loopDetector.reset();
    this.kvCacheAnalyzer.reset();
    return true;
  }

  /**
   * Returns the ID of the currently active branch
   */
  public getActiveBranchId(): string {
    return this.activeBranchId;
  }

  /**
   * Get all registered time-travel branches (with cloned event snapshots)
   */
  public getBranches(): TimeTravelBranch[] {
    this.syncActiveBranchSnapshot();
    return this.branches.map((b) => ({
      ...b,
      ...(b.eventsSnapshot ? { eventsSnapshot: [...b.eventsSnapshot] } : {})
    }));
  }

  /**
   * Set active breakpoints for this session
   */
  public setBreakpoints(rules: BreakpointRule[]): void {
    this.breakpoints = [...rules];
  }

  public getBreakpoints(): BreakpointRule[] {
    return [...this.breakpoints];
  }

  /**
   * Set active mock rules
   */
  public setMocks(mocks: MockRule[]): void {
    this.mocks = [...mocks];
  }

  public getMocks(): MockRule[] {
    return [...this.mocks];
  }

  /**
   * Set active chaos rules
   */
  public setChaosRules(rules: ChaosRule[]): void {
    this.chaosRules = [...rules];
  }

  public getChaosRules(): ChaosRule[] {
    return [...this.chaosRules];
  }

  /**
   * Serializes the complete session into a portable JSON structure.
   * If redact is true, sanitizes API keys and tokens before serialization.
   */
  public exportJson(options?: { redact?: boolean }): SerializedSession {
    this.syncActiveBranchSnapshot();
    const rawData: SerializedSession = {
      version: '1.0.0',
      sessionId: this.id,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
      agentName: this.agentName,
      totalTokens: this.totalTokens,
      events: this.events,
      branches: this.getBranches(),
      breakpoints: this.breakpoints,
      mocks: this.mocks,
      chaosRules: this.chaosRules,
      costEvaluation: this.getCostEvaluation(),
      activeBranchId: this.activeBranchId,
      causalGraph: this.getCausalGraph(),
      ...(this.mcpProtocolVersion !== undefined
        ? { mcpProtocolVersion: this.mcpProtocolVersion }
        : {}),
      ...(this.mcpSessionId !== undefined ? { mcpSessionId: this.mcpSessionId } : {})
    };

    if (options?.redact) {
      const { redacted } = SecretScrubber.redact(rawData);
      return redacted;
    }

    return rawData;
  }

  /**
   * Rehydrates a session from serialized JSON
   */
  public static importJson(data: SerializedSession): WireSession {
    const session = new WireSession(data.agentName, data.sessionId);
    (session as any).createdAt = data.createdAt;
    session.updatedAt = data.updatedAt;
    session.events = [...(data.events || [])];
    session.branches = (data.branches || []).map((b) => ({
      ...b,
      ...(b.eventsSnapshot ? { eventsSnapshot: [...b.eventsSnapshot] } : {})
    }));
    session.activeBranchId = data.activeBranchId || 'main';
    session.breakpoints = [...(data.breakpoints || [])];
    session.mocks = [...(data.mocks || [])];
    session.chaosRules = [...(data.chaosRules || [])];
    session.mcpProtocolVersion = data.mcpProtocolVersion;
    session.mcpSessionId = data.mcpSessionId;
    session.recalculateTotals();
    if (typeof data.totalTokens === 'number' && session.totalTokens === 0) {
      session.totalTokens = data.totalTokens;
    }
    return session;
  }
}

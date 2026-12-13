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
  CausalGraph,
  SessionOptions,
  PolicyContext,
  PolicyDecision,
  PolicyReceipt,
  FlightRecorderStats,
  GoalDriftReport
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
import { FlightRecorder } from './flight-recorder.js';
import { PolicyFirewall } from './policy-firewall.js';

export interface SessionEvents {
  event: (event: WireEvent) => void;
  paused: (event: WireEvent) => void;
  resumed: (event: WireEvent) => void;
  branch: (branch: TimeTravelBranch) => void;
  security: (event: WireEvent) => void;
  policy: (receipt: PolicyReceipt) => void;
}

export interface WireSessionOptions extends SessionOptions {}

export type PolicyEvaluatorFn = (ctx: PolicyContext) => PolicyDecision;

const TRACE_ID_REGEX = /^[0-9a-f]{32}$/i;

export class WireSession extends EventEmitter {
  public readonly id: string;
  public readonly createdAt: number;
  public updatedAt: number;
  public agentName: string;
  private events: WireEvent[] = [];
  private activeBranchId = 'main';
  private revision = 0;
  private totalTokens = 0;
  private promptTokensTotal = 0;
  private completionTokensTotal = 0;
  private cacheReadTokensTotal = 0;
  private cacheWriteTokensTotal = 0;
  private reasoningTokensTotal = 0;
  private breakpoints: BreakpointRule[] = [];
  private mocks: MockRule[] = [];
  private chaosRules: ChaosRule[] = [];
  private policyReceipts: PolicyReceipt[] = [];
  private policyEvaluator?: PolicyEvaluatorFn;
  private loopDetector: LoopDetector = new LoopDetector();
  private readonly traceId: string = randomBytes(16).toString('hex');
  private readonly toolPinStore: ToolPinStore;
  private readonly kvCacheAnalyzer: KvCacheAnalyzer = new KvCacheAnalyzer();
  private readonly causalDagAnalyzer: CausalDagAnalyzer = new CausalDagAnalyzer();
  private readonly flightRecorder: FlightRecorder;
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
    this.flightRecorder = new FlightRecorder({
      sessionId: this.id,
      walPath: options?.walPath,
      createdAt: this.createdAt
    });
    if (
      options?.policyRules !== undefined ||
      options?.policyDefaultEffect !== undefined ||
      options?.policyHmacSecret !== undefined
    ) {
      const firewall = new PolicyFirewall({
        rules: options.policyRules,
        defaultEffect: options.policyDefaultEffect,
        hmacSecret: options.policyHmacSecret
      });
      this.setPolicyEvaluator((ctx) => firewall.evaluate(ctx));
    }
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

  /**
   * Returns a monotonically increasing revision counter for memoizing DAG/Eval/Export views.
   */
  public getRevision(): number {
    return this.revision;
  }

  /**
   * Attaches a PolicyFirewall evaluation hook for tool_call / MCP actions.
   */
  public setPolicyEvaluator(evaluator: PolicyEvaluatorFn | undefined): void {
    this.policyEvaluator = evaluator;
  }

  /**
   * Records a cryptographic policy receipt into the session and WAL.
   */
  public recordPolicyReceipt(receipt: PolicyReceipt): void {
    this.policyReceipts.push(receipt);
    this.revision++;
    this.flightRecorder.appendReceipt(receipt, this.activeBranchId);
    this.emit('policy', receipt);
  }

  public getPolicyReceipts(): PolicyReceipt[] {
    return [...this.policyReceipts];
  }

  /**
   * Flushes any buffered Write-Ahead Log entries to disk.
   */
  public async flushWal(): Promise<void> {
    await this.flightRecorder.flush();
  }

  public getFlightRecorderStats(): FlightRecorderStats {
    return this.flightRecorder.getStats(this.activeBranchId, this.events.length);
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

    // Loop Detection for tool calls, errors, and goal drift
    if (kind === 'tool_call' || kind === 'error' || kind === 'tool_result' || kind === 'prompt_turn') {
      const loopAlert = this.loopDetector.evaluate(event);
      if (loopAlert) {
        event.loopAlert = loopAlert;
      }
    }

    // Policy Firewall hook / receipt recording
    const metaDecision = metadata?.policyDecision as PolicyDecision | undefined;
    const metaReceipt = metadata?.policyReceipt as PolicyReceipt | undefined;
    if (metaDecision) {
      event.policyDecision = metaDecision;
      event.policyReceipt = metaDecision.receipt;
      this.recordPolicyReceipt(metaDecision.receipt);
    } else if (metaReceipt) {
      event.policyReceipt = metaReceipt;
      this.recordPolicyReceipt(metaReceipt);
    } else if (this.policyEvaluator && kind === 'tool_call') {
      const toolName = String(payload?.tool || payload?.name || payload?.params?.name || '');
      const rawArgs = payload?.arguments ?? payload?.args ?? payload?.params?.arguments;
      const decision = this.policyEvaluator({
        action: String(metadata?.mcpMethod || 'tools/call'),
        principal: typeof metadata?.principal === 'string' ? metadata.principal : this.agentName,
        resource: toolName || undefined,
        toolName: toolName || undefined,
        args: rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : undefined,
        sessionId: this.id,
        stepIndex
      });
      event.policyDecision = decision;
      event.policyReceipt = decision.receipt;
      this.recordPolicyReceipt(decision.receipt);
    }

    this.events.push(event);
    this.flightRecorder.branchManager.appendEvent(this.activeBranchId, event);
    this.flightRecorder.appendEvent(event, this.activeBranchId);
    this.revision++;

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
   * Computes trajectory evaluation & scoring without cloning branches or rebuilding DAG.
   */
  public evaluateTrajectory(): TrajectoryEvaluation {
    return TrajectoryEvaluator.evaluate({
      version: '2.0.0',
      sessionId: this.id,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
      agentName: this.agentName,
      totalTokens: this.totalTokens,
      events: this.events,
      branches: [],
      breakpoints: this.breakpoints
    });
  }

  /**
   * Evaluates semantic goal-drift and Ralph-loop risk for the active trajectory.
   */
  public getGoalDriftReport(): GoalDriftReport {
    return this.loopDetector.evaluateGoalDrift(this.events);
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
    this.revision++;
  }

  /**
   * Time-Travel: Non-destructively forks from stepIndex using Copy-on-Write branching,
   * avoiding full eventsSnapshot cloning in memory.
   */
  public branchFromStep(stepIndex: number, description = 'Time-travel branch'): TimeTravelBranch {
    if (stepIndex < 0 || stepIndex >= this.events.length) {
      throw new Error(`Cannot branch from invalid step index: ${stepIndex}`);
    }

    const cowNode = this.flightRecorder.branchManager.fork(
      this.activeBranchId,
      stepIndex,
      description
    );
    this.activeBranchId = cowNode.id;
    this.events = this.events.slice(0, stepIndex + 1);

    this.recalculateTotals();
    this.loopDetector.reset();
    this.kvCacheAnalyzer.reset();
    this.revision++;

    const branch = this.flightRecorder.branchManager.toTimeTravelBranch(cowNode.id)!;
    this.flightRecorder.appendBranch(branch, this.activeBranchId);
    this.emit('branch', branch);
    return branch;
  }

  /**
   * Switches the active trajectory to a previously saved CoW branch
   */
  public switchBranch(branchId: string): boolean {
    if (!this.flightRecorder.branchManager.hasBranch(branchId)) {
      return false;
    }
    if (branchId === this.activeBranchId) {
      return true;
    }

    this.activeBranchId = branchId;
    this.events = this.flightRecorder.branchManager.materialize(branchId);
    this.recalculateTotals();
    this.loopDetector.reset();
    this.kvCacheAnalyzer.reset();
    this.revision++;
    return true;
  }

  /**
   * Returns the ID of the currently active branch
   */
  public getActiveBranchId(): string {
    return this.activeBranchId;
  }

  /**
   * Get all registered time-travel branches (with lazy eventsSnapshot getter)
   */
  public getBranches(): TimeTravelBranch[] {
    return this.flightRecorder.branchManager
      .getAllBranches()
      .map((node) => this.flightRecorder.branchManager.toTimeTravelBranch(node.id)!)
      .filter(Boolean);
  }

  /**
   * Set active breakpoints for this session
   */
  public setBreakpoints(rules: BreakpointRule[]): void {
    this.breakpoints = [...rules];
    this.revision++;
  }

  public getBreakpoints(): BreakpointRule[] {
    return [...this.breakpoints];
  }

  /**
   * Set active mock rules
   */
  public setMocks(mocks: MockRule[]): void {
    this.mocks = [...mocks];
    this.revision++;
  }

  public getMocks(): MockRule[] {
    return [...this.mocks];
  }

  /**
   * Set active chaos rules
   */
  public setChaosRules(rules: ChaosRule[]): void {
    this.chaosRules = [...rules];
    this.revision++;
  }

  public getChaosRules(): ChaosRule[] {
    return [...this.chaosRules];
  }

  /**
   * Serializes the complete session into a portable JSON structure.
   * If redact is true, sanitizes API keys and tokens before serialization.
   */
  public exportJson(options?: { redact?: boolean }): SerializedSession {
    const rawData: SerializedSession = {
      version: '2.0.0',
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
      flightRecorderStats: this.getFlightRecorderStats(),
      ...(this.policyReceipts.length > 0 ? { policyReceipts: [...this.policyReceipts] } : {}),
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
    session.activeBranchId = data.activeBranchId || 'main';
    session.flightRecorder.branchManager.loadFromSerialized(
      data.branches || [],
      session.events,
      session.activeBranchId
    );
    session.breakpoints = [...(data.breakpoints || [])];
    session.mocks = [...(data.mocks || [])];
    session.chaosRules = [...(data.chaosRules || [])];
    session.policyReceipts = [...(data.policyReceipts || [])];
    session.mcpProtocolVersion = data.mcpProtocolVersion;
    session.mcpSessionId = data.mcpSessionId;
    session.revision++;
    session.recalculateTotals();
    if (typeof data.totalTokens === 'number' && session.totalTokens === 0) {
      session.totalTokens = data.totalTokens;
    }
    return session;
  }
}

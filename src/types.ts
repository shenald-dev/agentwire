/**
 * agentwire - Type Definitions
 * The Wireshark & Live Time-Travel Debugger for AI Agents & MCP Workflows
 */

import { SecurityFinding } from './core/security.js';
import { LoopAlert } from './core/loop-detector.js';
import { MockRule } from './core/mock-engine.js';
import { CostEvaluation } from './utils/cost.js';

export type EventKind =
  | 'session_start'
  | 'session_end'
  | 'prompt_turn'
  | 'tool_call'
  | 'tool_result'
  | 'breakpoint_hit'
  | 'breakpoint_resume'
  | 'prompt_injection'
  | 'ssrf_alert'
  | 'chaos_fault'
  | 'eval_score'
  | 'error'
  | 'mcp_initialize'
  | 'tool_list'
  | 'tool_poisoning'
  | 'rug_pull'
  | 'elicitation_request'
  | 'sampling_request'
  | 'task_update'
  | 'kv_cache_break'
  | 'replay_result'
  | 'policy_decision'
  | 'goal_drift'
  | 'counterfactual_replay';

export interface WireTokenMetrics {
  totalEstimatedTokens: number;
  promptTokens: number;
  completionTokens: number;
  toolCallTokens: number;
  toolResultTokens: number;
  turnPercentage?: number;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
  reasoningTokens?: number;
}

export interface UsageMetrics {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  cachedTokens?: number;
  cacheWriteTokens?: number;
  reasoningTokens?: number;
  provider?: string;
}

export interface ToolPinRecord {
  toolName: string;
  sha256: string;
  description: string;
  inputSchemaJson: string;
  firstSeenAt: number;
  lastSeenAt: number;
  sourceServer?: string;
}

export interface ToolPinAlert {
  toolName: string;
  alertType: 'tool_poisoning' | 'rug_pull' | 'schema_drift' | 'new_tool' | 'removed_tool';
  severity: 'critical' | 'high' | 'medium' | 'low';
  previousHash?: string;
  currentHash: string;
  diffSummary: string;
  evidence?: string;
}

export interface KvCacheAnalysis {
  turnIndex: number;
  prefixMatchChars: number;
  prefixMatchTokensEst: number;
  totalPromptTokensEst: number;
  cacheHitRatio: number;
  breakOffsetChars?: number;
  breakCause:
    | 'first_turn'
    | 'clean_extension'
    | 'timestamp_or_nonce_drift'
    | 'tool_order_drift'
    | 'system_prompt_mutation'
    | 'history_rewrite';
  breakSnippet?: string;
  wastedTokensEst: number;
  wastedCostUsdEst: number;
}

export interface CausalEdge {
  fromEventId: string;
  toEventId: string;
  relation: 'rpc_pair' | 'tool_provenance' | 'temporal_next' | 'caused_error' | 'branch_fork';
  latencyMs?: number;
}

export interface CausalGraph {
  edges: CausalEdge[];
  criticalPathIds: string[];
  criticalPathMs: number;
  rootCauses: Array<{ eventId: string; summary: string; impactedCount: number }>;
}

export interface ReplayStepResult {
  stepIndex: number;
  toolName: string;
  rpcId: string | number;
  status: 'match' | 'schema_drift' | 'value_diff' | 'error' | 'timeout';
  baselineDurationMs: number;
  replayDurationMs: number;
  diffSummary?: string;
  baselinePreview?: string;
  replayPreview?: string;
}

export interface ReplayReport {
  target: string;
  totalSteps: number;
  matched: number;
  drifted: number;
  errors: number;
  p50LatencyDeltaMs: number;
  results: ReplayStepResult[];
}

export interface ChaosRule {
  id: string;
  enabled: boolean;
  toolName?: string;
  pattern?: string;
  action: 'delay' | 'error' | 'rate_limit' | 'truncate';
  delayMs?: number;
  errorStatusCode?: number;
  errorMessage?: string;
  probability?: number;
  failCount?: number;
  description?: string;
}

export interface TrajectoryEvaluation {
  overallScore: number; // 0 - 100
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  dimensions: {
    efficiency: number;
    safety: number;
    reliability: number;
    speed: number;
  };
  metrics: {
    totalSteps: number;
    toolCalls: number;
    errorRatePct: number;
    redundantCalls: number;
    securityFindingsCount: number;
    loopCount: number;
    totalCostUsd: number;
    durationMs: number;
  };
  recommendations: string[];
}

export interface WireEvent {
  id: string;
  stepIndex: number;
  timestamp: number;
  kind: EventKind;
  source: 'agent' | 'user' | 'tool' | 'system' | 'proxy';
  summary: string;
  payload: any;
  metrics: WireTokenMetrics;
  paused?: boolean;
  durationMs?: number;
  metadata?: Record<string, any>;
  securityFindings?: SecurityFinding[];
  loopAlert?: LoopAlert;
  isMocked?: boolean;
  isChaosInjected?: boolean;
  traceId?: string;
  spanId?: string;
  parentEventId?: string;
  rpcId?: string | number;
  mcpMethod?: string;
  mcpProtocolVersion?: string;
  mcpSessionId?: string;
  branchId?: string;
  kvCacheAnalysis?: KvCacheAnalysis;
  toolPinAlerts?: ToolPinAlert[];
  audited?: boolean;
  policyDecision?: PolicyDecision;
  policyReceipt?: PolicyReceipt;
  goalDrift?: GoalDriftReport;
}

export interface BreakpointRule {
  id: string;
  enabled: boolean;
  type:
    | 'tool_name'
    | 'tool_arg_regex'
    | 'token_threshold'
    | 'context_budget_pct'
    | 'error_status'
    | 'secret_leak'
    | 'path_traversal'
    | 'prompt_injection'
    | 'ssrf_attempt'
    | 'infinite_loop'
    | 'custom_filter'
    | 'tool_poisoning'
    | 'rug_pull'
    | 'elicitation_harvest'
    | 'kv_cache_break';
  pattern: string; // e.g. "bash", "execute_command", "rm -rf", or number string
  action: 'pause' | 'alert' | 'block';
  description?: string;
}

export interface BreakpointHit {
  breakpointId: string;
  event: WireEvent;
  matchedPattern: string;
  pausedAt: number;
  resumeCallback?: (action: 'continue' | 'modify' | 'abort', modifiedPayload?: any) => void;
}

export interface TimeTravelBranch {
  branchId: string;
  parentStepIndex: number;
  createdAt: number;
  description: string;
  parentBranchId?: string;
  forkIndex?: number;
  deltaEvents?: WireEvent[];
  eventsSnapshot?: WireEvent[];
}

export type PolicyEffect = 'allow' | 'deny' | 'require_approval';

export interface PolicyArgGuard {
  field?: string;
  check: 'path_traversal' | 'ssrf' | 'command_injection' | 'numeric_bounds' | 'regex';
  pattern?: string;
  min?: number;
  max?: number;
}

export interface PolicyRule {
  id: string;
  enabled?: boolean;
  effect: PolicyEffect;
  actions: string[];
  principals?: string[];
  resourcePattern?: string;
  argGuards?: PolicyArgGuard[];
  maxCostUsd?: number;
  description?: string;
  priority?: number;
}

export interface PolicyContext {
  action: string;
  principal?: string;
  resource?: string;
  toolName?: string;
  args?: Record<string, unknown>;
  estimatedCostUsd?: number;
  sessionId?: string;
  stepIndex?: number;
  metadata?: Record<string, unknown>;
}

export interface PolicyReceipt {
  receiptId: string;
  timestamp: number;
  decisionHash: string;
  prevReceiptHash: string;
  hmac?: string;
  ruleId: string;
  effect: PolicyEffect;
  reason: string;
  action: string;
  principal?: string;
  resource?: string;
}

export interface PolicyDecision {
  allowed: boolean;
  effect: PolicyEffect;
  ruleId: string;
  reason: string;
  receipt: PolicyReceipt;
  requiresApproval?: boolean;
}

export interface GoalDriftReport {
  score: number; // 0..1
  drifted: boolean;
  baselineTopics: string[];
  currentTopics: string[];
  turnSimilarity?: number;
  ralphLoopRisk?: number;
  reason?: string;
}

export interface CounterfactualMutation {
  toolResponseOverride?:
    | Record<string, unknown>
    | ((stepIndex: number, toolName: string, args: Record<string, unknown>) => unknown);
  systemPromptOverride?: string;
  policyRuleOverride?: PolicyRule[];
  description?: string;
}

export interface CounterfactualResult {
  branchId: string;
  forkStepIndex: number;
  verdict: 'improved' | 'regressed' | 'neutral';
  costDeltaUsd: number;
  latencyDeltaMs: number;
  securityDelta: number;
  goalDriftDelta: number;
  overallScoreDelta?: number;
  diffSummary: string;
  baselineEvaluation?: TrajectoryEvaluation;
  counterfactualEvaluation?: TrajectoryEvaluation;
}

export interface FlightRecorderStats {
  branchCount: number;
  activeBranchId: string;
  totalDeltaEvents: number;
  materializedEvents: number;
  walPath?: string;
  walEntriesWritten: number;
  walBytesWritten: number;
  pendingWalWrites: number;
}

export interface WalEntry {
  seq: number;
  timestamp: number;
  sessionId: string;
  branchId: string;
  type: 'event' | 'branch' | 'policy_receipt' | 'checkpoint';
  event?: WireEvent;
  branch?: TimeTravelBranch;
  receipt?: PolicyReceipt;
  checksum?: string;
}

export interface SessionOptions {
  pinFile?: string;
  strictPins?: boolean;
  walPath?: string;
  policyRules?: PolicyRule[];
  policyDefaultEffect?: PolicyEffect;
  policyHmacSecret?: string;
}

export interface SerializedSession {
  version: string;
  sessionId: string;
  createdAt: number;
  updatedAt: number;
  agentName?: string;
  totalTokens: number;
  events: WireEvent[];
  branches: TimeTravelBranch[];
  breakpoints: BreakpointRule[];
  mocks?: MockRule[];
  chaosRules?: ChaosRule[];
  costEvaluation?: CostEvaluation;
  evaluation?: TrajectoryEvaluation;
  activeBranchId?: string;
  causalGraph?: CausalGraph;
  mcpProtocolVersion?: string;
  mcpSessionId?: string;
  policyReceipts?: PolicyReceipt[];
  goalDriftReport?: GoalDriftReport;
  flightRecorderStats?: FlightRecorderStats;
}

export interface AgentwireOptions {
  port?: number;
  host?: string;
  webUi?: boolean;
  quiet?: boolean;
  exportPath?: string;
  inspectFile?: string;
  breakpoints?: BreakpointRule[];
  mocks?: MockRule[];
  chaosRules?: ChaosRule[];
  stepMode?: boolean;
  modelKey?: string;
  pinFile?: string;
  strictPins?: boolean;
  authToken?: string;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
  otlpEndpoint?: string;
  walPath?: string;
  policyRules?: PolicyRule[];
}

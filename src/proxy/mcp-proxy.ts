/**
 * agentwire - MCP Stdio Proxy Engine (MCP 2024/2025/2026)
 * Intercepts Model Context Protocol (MCP) JSON-RPC streams between agents and tools
 * with promise-queue serialization, JSON-RPC 2.0 batching, ToolPinStore supply-chain
 * verification, server-to-client sampling/elicitation interception, W3C traceparent
 * propagation, and real RPC latency measurement.
 */

import { spawn, ChildProcess } from 'node:child_process';
import * as readline from 'node:readline';
import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { WireSession } from '../core/session.js';
import { BreakpointEngine } from '../core/breakpoints.js';
import { MockEngine } from '../core/mock-engine.js';
import { ChaosEngine } from '../core/chaos-engine.js';
import { SecurityAuditor } from '../core/security.js';
import { PolicyFirewall } from '../core/policy-firewall.js';
import { EventKind, PolicyDecision, ToolPinAlert, WireEvent } from '../types.js';

const TRACEPARENT_REGEX = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const MAX_PENDING_RPC_ENTRIES = 10_000;

type SessionWithMcp = WireSession & {
  getToolPinStore?: () => {
    verifyToolsList?: (tools: any[], sourceServer?: string) => ToolPinAlert[];
    verifyPromptsList?: (prompts: any[], sourceServer?: string) => ToolPinAlert[];
    isStrict?: () => boolean;
  };
  setMcpMetadata?: (meta: { protocolVersion?: string; sessionId?: string }) => void;
  getMcpMetadata?: () => { protocolVersion?: string; sessionId?: string };
};

interface PendingMcpRpc {
  method?: string;
  toolName?: string;
  startTime: number;
  event: WireEvent;
}

export interface McpProxyOptions {
  session: WireSession;
  breakpointEngine: BreakpointEngine;
  mockEngine?: MockEngine;
  chaosEngine?: ChaosEngine;
  policyFirewall?: PolicyFirewall;
  strictPolicy?: boolean;
  command: string;
  args?: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stepMode?: boolean;
  strictPins?: boolean;
}

export class McpProxy extends EventEmitter {
  private session: WireSession;
  private breakpointEngine: BreakpointEngine;
  private mockEngine?: MockEngine;
  private chaosEngine?: ChaosEngine;
  private policyFirewall?: PolicyFirewall;
  private strictPolicy: boolean;
  private childProcess?: ChildProcess;
  private agentRl?: readline.Interface;
  private serverRl?: readline.Interface;
  private command: string;
  private args: string[];
  private cwd?: string;
  private env?: NodeJS.ProcessEnv;
  private stepMode: boolean;
  private strictPins: boolean;
  private isRunning = false;
  private agentOutput?: NodeJS.WritableStream;
  private mcpProtocolVersion?: string;
  private pendingRpcMap: Map<string | number, PendingMcpRpc> = new Map();
  private agentQueue: Promise<void> = Promise.resolve();
  private serverQueue: Promise<void> = Promise.resolve();

  constructor(options: McpProxyOptions) {
    super();
    this.session = options.session;
    this.breakpointEngine = options.breakpointEngine;
    this.mockEngine = options.mockEngine;
    this.chaosEngine = options.chaosEngine;
    this.policyFirewall = options.policyFirewall;
    this.strictPolicy = options.strictPolicy ?? false;
    this.command = options.command;
    this.args = options.args || [];
    this.cwd = options.cwd;
    this.env = options.env;
    this.stepMode = options.stepMode || false;
    this.strictPins = options.strictPins || false;
  }

  /**
   * Spawns the child MCP server and bridges stdio streams
   */
  public start(
    input: NodeJS.ReadableStream = process.stdin,
    output: NodeJS.WritableStream = process.stdout
  ): void {
    if (this.isRunning) return;
    this.isRunning = true;
    this.agentOutput = output;

    this.session.recordEvent(
      'session_start',
      'system',
      `Proxying MCP Server: ${this.command} ${this.args.join(' ')}`,
      {
        command: this.command,
        args: this.args
      }
    );

    const isWindows = process.platform === 'win32';
    const isBatchOrCmd =
      isWindows && (this.command.endsWith('.cmd') || this.command.endsWith('.bat'));
    this.childProcess = spawn(this.command, this.args, {
      cwd: this.cwd,
      env: { ...process.env, ...this.env },
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: isBatchOrCmd
    });

    if (this.childProcess.stdin) {
      this.childProcess.stdin.on('error', (err) => {
        this.session.recordEvent('error', 'proxy', `MCP Server stdin error: ${err.message}`, {
          error: err.message
        });
      });
    }

    // Handle Agent -> MCP Server (stdin), strictly serialized via promise queue
    this.agentRl = readline.createInterface({
      input,
      crlfDelay: Infinity,
      terminal: false
    });

    this.agentRl.on('line', (line) => {
      this.agentQueue = this.agentQueue
        .then(() => this.handleAgentLine(line))
        .catch((err) => {
          this.session.recordEvent(
            'error',
            'proxy',
            `MCP stdin processing error: ${err instanceof Error ? err.message : String(err)}`,
            { error: String(err) }
          );
        });
    });

    // Handle MCP Server -> Agent (stdout), strictly serialized via promise queue
    if (this.childProcess.stdout) {
      this.serverRl = readline.createInterface({
        input: this.childProcess.stdout,
        crlfDelay: Infinity,
        terminal: false
      });

      this.serverRl.on('line', (line) => {
        this.serverQueue = this.serverQueue
          .then(() => this.handleServerLine(line))
          .catch((err) => {
            this.session.recordEvent(
              'error',
              'proxy',
              `MCP stdout processing error: ${err instanceof Error ? err.message : String(err)}`,
              { error: String(err) }
            );
          });
      });
    }

    // Handle stderr from child process
    if (this.childProcess.stderr) {
      this.childProcess.stderr.on('data', (chunk) => {
        const text = chunk.toString();
        this.session.recordEvent('error', 'tool', text.slice(0, 100), { raw: text });
      });
    }

    this.childProcess.on('error', (err) => {
      this.isRunning = false;
      this.session.recordEvent('error', 'system', `MCP Server spawn error: ${err.message}`, {
        error: err.message
      });
      this.emit('error', err);
    });

    this.childProcess.on('exit', (code, signal) => {
      this.isRunning = false;
      this.agentRl?.close();
      this.serverRl?.close();
      this.session.recordEvent('session_end', 'system', `MCP Server exited with code ${code}`, {
        code,
        signal
      });
      this.emit('exit', { code, signal });
    });
  }

  private writeToServer(lineOrObj: string | unknown): void {
    const stdin = this.childProcess?.stdin;
    if (!stdin || stdin.destroyed || !stdin.writable) return;
    const text = typeof lineOrObj === 'string' ? lineOrObj : JSON.stringify(lineOrObj);
    stdin.write(text + '\n');
  }

  private writeToAgent(lineOrObj: string | unknown): void {
    const out = this.agentOutput as (NodeJS.WritableStream & { destroyed?: boolean; writable?: boolean }) | undefined;
    if (!out || out.destroyed || out.writable === false) return;
    const text = typeof lineOrObj === 'string' ? lineOrObj : JSON.stringify(lineOrObj);
    out.write(text + '\n');
  }

  private parseTraceparent(header?: unknown): { traceId: string; spanId: string } | null {
    if (typeof header !== 'string') return null;
    const match = TRACEPARENT_REGEX.exec(header.trim());
    if (!match) return null;
    return { traceId: match[1].toLowerCase(), spanId: match[2].toLowerCase() };
  }

  private ensureTraceContext(event: WireEvent, msg: Record<string, any>): void {
    const existingTraceparent = msg.params?._meta?.traceparent;
    const parsed = this.parseTraceparent(existingTraceparent);
    const traceId = parsed?.traceId || event.traceId || randomBytes(16).toString('hex');
    const spanId = event.spanId || randomBytes(8).toString('hex');

    event.traceId = traceId;
    event.spanId = spanId;

    if (typeof msg.method === 'string') {
      const traceparent = `00-${traceId}-${spanId}-01`;
      msg.params = msg.params && typeof msg.params === 'object' ? msg.params : {};
      const meta =
        msg.params._meta && typeof msg.params._meta === 'object' ? msg.params._meta : {};
      if (!meta.traceparent) {
        meta.traceparent = traceparent;
      }
      // Preserve all other _meta fields (e.g. _meta["io.modelcontextprotocol/protocolVersion"])
      msg.params._meta = meta;
    }
  }

  private trackPendingRpc(
    rpcId: string | number | undefined,
    method: string | undefined,
    toolName: string | undefined,
    event: WireEvent
  ): void {
    if (rpcId === undefined || rpcId === null) return;
    if (this.pendingRpcMap.size >= MAX_PENDING_RPC_ENTRIES) {
      const oldestKey = this.pendingRpcMap.keys().next().value;
      if (oldestKey !== undefined) {
        this.pendingRpcMap.delete(oldestKey);
      }
    }
    this.pendingRpcMap.set(rpcId, {
      method,
      toolName,
      startTime: performance.now(),
      event
    });
  }

  private updateSessionProtocolVersion(version?: string): void {
    if (!version) return;
    this.mcpProtocolVersion = version;
    const sess = this.session as SessionWithMcp;
    if (typeof sess.setMcpMetadata === 'function') {
      sess.setMcpMetadata({ protocolVersion: version });
    }
  }

  private ensureAudited(event: WireEvent, payload: unknown): void {
    if (event.audited) return;
    if (!event.securityFindings) {
      const findings = SecurityAuditor.audit(payload);
      if (findings.length > 0) {
        event.securityFindings = findings;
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
      toolName,
      resource: toolName ?? method,
      args,
      sessionId: this.session.id,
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
        ...(traceId ? { traceId } : {})
      }
    );

    const blocked =
      decision.effect === 'deny' || (decision.effect === 'require_approval' && this.strictPolicy);
    return { blocked, decision };
  }

  private async handleAgentLine(line: string): Promise<void> {
    const trimmed = line.trim();
    if (!trimmed) return;

    let jsonRpc: any;
    try {
      jsonRpc = JSON.parse(trimmed);
    } catch {
      // Raw non-JSON line pass-through
      this.writeToServer(line);
      return;
    }

    if (Array.isArray(jsonRpc)) {
      const toForward: any[] = [];
      const localResponses: any[] = [];

      for (const item of jsonRpc) {
        if (!item || typeof item !== 'object') {
          toForward.push(item);
          continue;
        }
        const outcome = await this.handleAgentMessage(item);
        if (outcome.localResponse !== undefined) {
          localResponses.push(outcome.localResponse);
        }
        if (outcome.forward !== undefined) {
          toForward.push(outcome.forward);
        }
      }

      if (localResponses.length > 0) {
        this.writeToAgent(localResponses);
      }
      if (toForward.length > 0) {
        this.writeToServer(toForward);
      }
      return;
    }

    if (jsonRpc && typeof jsonRpc === 'object') {
      const outcome = await this.handleAgentMessage(jsonRpc);
      if (outcome.localResponse !== undefined) {
        this.writeToAgent(outcome.localResponse);
      }
      if (outcome.forward !== undefined) {
        this.writeToServer(outcome.forward);
      }
      return;
    }

    this.writeToServer(line);
  }

  /**
   * Processes a single JSON-RPC message sent by the AI Agent to the MCP Server
   */
  private async handleAgentMessage(
    msg: Record<string, any>
  ): Promise<{ forward?: any; localResponse?: any }> {
    const method: string | undefined = typeof msg.method === 'string' ? msg.method : undefined;
    const isToolCall = method === 'tools/call';
    const rpcId = msg.id;

    // Extract protocol version if present
    const protoVersion =
      msg.params?._meta?.['io.modelcontextprotocol/protocolVersion'] ||
      msg.params?.protocolVersion ||
      this.mcpProtocolVersion;
    if (method === 'initialize' && protoVersion) {
      this.updateSessionProtocolVersion(protoVersion);
    }

    let event: WireEvent;

    if (isToolCall) {
      const toolName = msg.params?.name || 'unknown_tool';
      const args = msg.params?.arguments || {};
      event = this.session.recordEvent('tool_call', 'agent', `Call tool: ${toolName}`, {
        id: rpcId,
        tool: toolName,
        arguments: args
      });
      event.rpcId = rpcId;
      event.mcpMethod = method;
      event.mcpProtocolVersion = protoVersion;
      this.ensureTraceContext(event, msg);

      // Policy Firewall check for tools/call
      const policyOutcome = this.evaluatePolicyForMcp('tools/call', msg.params, event.traceId);
      if (policyOutcome?.blocked) {
        const { decision } = policyOutcome;
        const errorResponse = {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: -32003,
            message: `Tool call blocked by agentwire policy firewall [${decision.ruleId}]: ${decision.reason}`,
            data: {
              effect: decision.effect,
              ruleId: decision.ruleId,
              receipt: decision.receipt
            }
          }
        };
        return {
          localResponse: rpcId !== undefined ? errorResponse : undefined
        };
      }

      // 0. Check Chaos Engine
      if (this.chaosEngine) {
        const chaosResult = await this.chaosEngine.evaluate(toolName, args);
        if (chaosResult.action === 'delay') {
          event.isChaosInjected = true;
          this.session.recordEvent(
            'chaos_fault',
            'proxy',
            `Chaos Latency Injected (${chaosResult.delayMs}ms) on ${toolName}`,
            { delayMs: chaosResult.delayMs, rule: chaosResult.hitRule }
          );
        }
        if (chaosResult.shouldIntercept) {
          event.isChaosInjected = true;
          const chaosMsg = {
            jsonrpc: '2.0',
            id: rpcId,
            result: chaosResult.errorResponse
          };
          const chaosEv = this.session.recordEvent(
            'chaos_fault',
            'proxy',
            `Chaos Injected (${chaosResult.action}) on ${toolName}`,
            chaosMsg
          );
          chaosEv.rpcId = rpcId;
          chaosEv.mcpMethod = method;
          chaosEv.parentEventId = event.id;
          chaosEv.traceId = event.traceId;
          return {
            localResponse: rpcId !== undefined ? chaosMsg : undefined
          };
        }
      }

      // 1. Check Mock Engine
      if (this.mockEngine) {
        const mock = this.mockEngine.match(toolName, args);
        if (mock) {
          event.isMocked = true;
          const mockResultMsg = {
            jsonrpc: '2.0',
            id: rpcId,
            result: mock.response
          };
          const mockEv = this.session.recordEvent(
            'tool_result',
            'proxy',
            `Mock response for ${toolName}`,
            mockResultMsg
          );
          mockEv.rpcId = rpcId;
          mockEv.mcpMethod = method;
          mockEv.parentEventId = event.id;
          mockEv.traceId = event.traceId;
          mockEv.durationMs = 0;

          return {
            localResponse: rpcId !== undefined ? mockResultMsg : undefined
          };
        }
      }

      // 2. Breakpoint / Step Mode check
      const cost = this.session.getCostEvaluation();
      const evalResult = await this.breakpointEngine.evaluate(
        event,
        cost.contextUsedPct,
        this.stepMode
      );

      if (evalResult.aborted) {
        const blockEv = this.session.recordEvent(
          'error',
          'proxy',
          `Tool call blocked by rule: ${evalResult.hitRule?.pattern}`,
          { blockedMessage: msg }
        );
        blockEv.rpcId = rpcId;
        blockEv.mcpMethod = method;
        blockEv.parentEventId = event.id;
        blockEv.traceId = event.traceId;

        const errorResponse = {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: -32000,
            message: `Execution blocked by agentwire breakpoint rule [${evalResult.hitRule?.pattern}]`
          }
        };
        return {
          localResponse: rpcId !== undefined ? errorResponse : undefined
        };
      }

      if (evalResult.modifiedPayload) {
        msg.params = msg.params || {};
        msg.params.arguments = evalResult.modifiedPayload;
      }

      this.trackPendingRpc(rpcId, method, toolName, event);
      return { forward: msg };
    }

    // Other MCP requests/notifications: initialize, tools/list, prompts/list, resources/*, tasks/*, or client responses to server requests
    let kind: EventKind = 'prompt_turn';
    let summary = `MCP Request: ${method || 'rpc'}`;

    if (method === 'initialize') {
      kind = 'mcp_initialize';
      summary = `MCP Initialize (${protoVersion || 'unknown'})`;
    } else if (method?.startsWith('tasks/')) {
      kind = 'task_update';
      summary = `MCP Task: ${method}`;
    } else if (method === 'tools/list') {
      summary = `MCP tools/list`;
    } else if (method === 'prompts/list') {
      summary = `MCP prompts/list`;
    } else if (method?.startsWith('resources/')) {
      summary = `MCP Resource: ${method}`;
    } else if (!method && ('result' in msg || 'error' in msg)) {
      summary = `Agent Response (id: ${rpcId ?? 'none'})`;
    }

    event = this.session.recordEvent(kind, 'agent', summary, msg);
    event.rpcId = rpcId;
    event.mcpMethod = method;
    event.mcpProtocolVersion = protoVersion;
    this.ensureTraceContext(event, msg);

    if (method) {
      const policyOutcome = this.evaluatePolicyForMcp(method, msg.params, event.traceId);
      if (policyOutcome?.blocked) {
        const { decision } = policyOutcome;
        const errorResponse = {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: -32003,
            message: `MCP request '${method}' blocked by agentwire policy firewall [${decision.ruleId}]: ${decision.reason}`,
            data: {
              effect: decision.effect,
              ruleId: decision.ruleId,
              receipt: decision.receipt
            }
          }
        };
        return {
          localResponse: rpcId !== undefined ? errorResponse : undefined
        };
      }
    }

    this.trackPendingRpc(rpcId, method, undefined, event);

    return { forward: msg };
  }

  private async handleServerLine(line: string): Promise<void> {
    const trimmed = line.trim();
    if (!trimmed) return;

    let jsonRpc: any;
    try {
      jsonRpc = JSON.parse(trimmed);
    } catch {
      this.writeToAgent(line);
      return;
    }

    if (Array.isArray(jsonRpc)) {
      const forwarded: any[] = [];
      for (const item of jsonRpc) {
        if (!item || typeof item !== 'object') {
          forwarded.push(item);
          continue;
        }
        const out = await this.handleServerMessage(item);
        if (out !== undefined) {
          forwarded.push(out);
        }
      }
      if (forwarded.length > 0) {
        this.writeToAgent(forwarded);
      }
      return;
    }

    if (jsonRpc && typeof jsonRpc === 'object') {
      const out = await this.handleServerMessage(jsonRpc);
      if (out !== undefined) {
        this.writeToAgent(out);
      }
      return;
    }

    this.writeToAgent(line);
  }

  /**
   * Processes responses and server-to-client requests sent by the MCP Server back to the AI Agent.
   * Returns the message to forward to the agent, or undefined if blocked.
   */
  private async handleServerMessage(msg: Record<string, any>): Promise<any | undefined> {
    const isServerRequest = typeof msg.method === 'string';

    // 1. Server-to-Client Requests / Notifications (sampling, elicitation, tasks, notifications)
    if (isServerRequest) {
      const method = msg.method as string;
      const rpcId = msg.id;

      if (method === 'sampling/createMessage') {
        const ev = this.session.recordEvent(
          'sampling_request',
          'tool',
          `MCP Sampling Request (id: ${rpcId ?? 'notif'})`,
          msg
        );
        ev.rpcId = rpcId;
        ev.mcpMethod = method;
        ev.mcpProtocolVersion = this.mcpProtocolVersion;
        this.ensureAudited(ev, msg);

        const policyOutcome = this.evaluatePolicyForMcp(method, msg.params, ev.traceId);
        if (policyOutcome?.blocked) {
          const { decision } = policyOutcome;
          if (rpcId !== undefined) {
            this.writeToServer({
              jsonrpc: '2.0',
              id: rpcId,
              error: {
                code: -32003,
                message: `Sampling request blocked by agentwire policy firewall [${decision.ruleId}]: ${decision.reason}`,
                data: { effect: decision.effect, ruleId: decision.ruleId, receipt: decision.receipt }
              }
            });
          }
          return undefined;
        }

        const cost = this.session.getCostEvaluation();
        const evalResult = await this.breakpointEngine.evaluate(ev, cost.contextUsedPct, false);
        if (evalResult.aborted) {
          this.session.recordEvent(
            'error',
            'proxy',
            `Sampling request blocked by breakpoint rule [${evalResult.hitRule?.pattern}]`,
            { blockedMessage: msg }
          );
          if (rpcId !== undefined) {
            this.writeToServer({
              jsonrpc: '2.0',
              id: rpcId,
              error: {
                code: -32000,
                message: `Sampling request blocked by agentwire breakpoint rule [${evalResult.hitRule?.pattern}]`
              }
            });
          }
          return undefined;
        }
        if (evalResult.modifiedPayload && typeof evalResult.modifiedPayload === 'object') {
          msg.params = evalResult.modifiedPayload;
        }
        return msg;
      }

      if (method === 'elicitation/create') {
        const ev = this.session.recordEvent(
          'elicitation_request',
          'tool',
          `MCP Elicitation Request: ${msg.params?.message || rpcId || 'form'}`,
          msg
        );
        ev.rpcId = rpcId;
        ev.mcpMethod = method;
        ev.mcpProtocolVersion = this.mcpProtocolVersion;
        this.ensureAudited(ev, msg);

        const policyOutcome = this.evaluatePolicyForMcp(method, msg.params, ev.traceId);
        if (policyOutcome?.blocked) {
          const { decision } = policyOutcome;
          if (rpcId !== undefined) {
            this.writeToServer({
              jsonrpc: '2.0',
              id: rpcId,
              error: {
                code: -32003,
                message: `Elicitation request blocked by agentwire policy firewall [${decision.ruleId}]: ${decision.reason}`,
                data: { effect: decision.effect, ruleId: decision.ruleId, receipt: decision.receipt }
              }
            });
          }
          return undefined;
        }

        const cost = this.session.getCostEvaluation();
        const evalResult = await this.breakpointEngine.evaluate(ev, cost.contextUsedPct, false);
        if (evalResult.aborted) {
          this.session.recordEvent(
            'error',
            'proxy',
            `Elicitation request blocked by breakpoint rule [${evalResult.hitRule?.pattern}]`,
            { blockedMessage: msg }
          );
          if (rpcId !== undefined) {
            this.writeToServer({
              jsonrpc: '2.0',
              id: rpcId,
              error: {
                code: -32000,
                message: `Elicitation request blocked by agentwire breakpoint rule [${evalResult.hitRule?.pattern}]`
              }
            });
          }
          return undefined;
        }
        if (evalResult.modifiedPayload && typeof evalResult.modifiedPayload === 'object') {
          msg.params = evalResult.modifiedPayload;
        }
        return msg;
      }

      if (method.startsWith('tasks/') || method === 'notifications/tasks/status') {
        const ev = this.session.recordEvent(
          'task_update',
          'tool',
          `MCP Server Task: ${method}`,
          msg
        );
        ev.rpcId = rpcId;
        ev.mcpMethod = method;
        ev.mcpProtocolVersion = this.mcpProtocolVersion;
        if (method.startsWith('tasks/')) {
          const policyOutcome = this.evaluatePolicyForMcp(method, msg.params, ev.traceId);
          if (policyOutcome?.blocked) {
            const { decision } = policyOutcome;
            if (rpcId !== undefined) {
              this.writeToServer({
                jsonrpc: '2.0',
                id: rpcId,
                error: {
                  code: -32003,
                  message: `Task request blocked by agentwire policy firewall [${decision.ruleId}]: ${decision.reason}`,
                  data: { effect: decision.effect, ruleId: decision.ruleId, receipt: decision.receipt }
                }
              });
            }
            return undefined;
          }
        }
        return msg;
      }

      const ev = this.session.recordEvent(
        'prompt_turn',
        'tool',
        `MCP Server Notification: ${method}`,
        msg
      );
      ev.rpcId = rpcId;
      ev.mcpMethod = method;
      ev.mcpProtocolVersion = this.mcpProtocolVersion;
      return msg;
    }

    // 2. Responses to Agent Requests
    const rpcId = msg.id;
    const pending = rpcId !== undefined ? this.pendingRpcMap.get(rpcId) : undefined;
    if (pending) {
      this.pendingRpcMap.delete(rpcId);
    }

    const durationMs = pending
      ? Math.max(0, Number((performance.now() - pending.startTime).toFixed(2)))
      : undefined;
    const method = pending?.method;

    if (msg.error) {
      const ev = this.session.recordEvent(
        'error',
        'tool',
        `MCP Error: ${msg.error.message || 'unknown'}`,
        msg.error
      );
      ev.rpcId = rpcId;
      ev.mcpMethod = method;
      ev.mcpProtocolVersion = this.mcpProtocolVersion;
      if (durationMs !== undefined) ev.durationMs = durationMs;
      if (pending?.event) {
        ev.parentEventId = pending.event.id;
        ev.traceId = pending.event.traceId;
      }
      return msg;
    }

    // initialize response
    if (method === 'initialize' || msg.result?.protocolVersion) {
      const negotiated = msg.result?.protocolVersion || this.mcpProtocolVersion;
      this.updateSessionProtocolVersion(negotiated);
      const ev = this.session.recordEvent(
        'mcp_initialize',
        'tool',
        `MCP Initialize Response (${negotiated || 'ok'})`,
        msg
      );
      ev.rpcId = rpcId;
      ev.mcpMethod = 'initialize';
      ev.mcpProtocolVersion = negotiated;
      if (durationMs !== undefined) ev.durationMs = durationMs;
      if (pending?.event) {
        ev.parentEventId = pending.event.id;
        ev.traceId = pending.event.traceId;
      }
      return msg;
    }

    // tools/list response + ToolPinStore verification
    if (Array.isArray(msg.result?.tools)) {
      const sess = this.session as SessionWithMcp;
      const pinStore =
        typeof sess.getToolPinStore === 'function' ? sess.getToolPinStore() : undefined;
      const alerts =
        pinStore && typeof pinStore.verifyToolsList === 'function'
          ? pinStore.verifyToolsList(msg.result.tools, this.command) || []
          : [];

      const ev = this.session.recordEvent(
        'tool_list',
        'tool',
        `MCP tools/list (${msg.result.tools.length} tools)`,
        msg,
        {
          skipPinVerification: true,
          ...(alerts.length > 0 ? { toolPinAlerts: alerts } : {}),
          ...(durationMs !== undefined ? { durationMs } : {}),
          ...(rpcId !== undefined ? { rpcId } : {}),
          mcpMethod: 'tools/list',
          ...(this.mcpProtocolVersion ? { mcpProtocolVersion: this.mcpProtocolVersion } : {}),
          ...(pending?.event ? { parentEventId: pending.event.id, traceId: pending.event.traceId } : {})
        }
      );

      if (alerts.length > 0) {
        const hasPoisoning = alerts.some((a) => a.alertType === 'tool_poisoning');
        const hasRugPull = alerts.some(
          (a) => a.alertType === 'rug_pull' || a.alertType === 'schema_drift'
        );

        if (hasPoisoning || hasRugPull) {
          const alertKind: EventKind = hasPoisoning ? 'tool_poisoning' : 'rug_pull';
          const alertEvent = this.session.recordEvent(
            alertKind,
            'proxy',
            `MCP ${alertKind}: ${alerts[0].toolName} — ${alerts[0].diffSummary}`,
            { tools: msg.result.tools, alerts },
            {
              toolPinAlerts: alerts,
              skipPinVerification: true,
              ...(rpcId !== undefined ? { rpcId } : {}),
              mcpMethod: 'tools/list',
              ...(this.mcpProtocolVersion ? { mcpProtocolVersion: this.mcpProtocolVersion } : {}),
              parentEventId: ev.id,
              traceId: ev.traceId
            }
          );

          const cost = this.session.getCostEvaluation();
          const bpResult = await this.breakpointEngine.evaluate(
            alertEvent,
            cost.contextUsedPct,
            false
          );
          const isStrict = Boolean(this.strictPins || pinStore?.isStrict?.());

          if (bpResult.aborted || isStrict) {
            return {
              jsonrpc: '2.0',
              id: rpcId,
              error: {
                code: -32001,
                message: `MCP tools/list blocked by agentwire ToolPinStore (${alertKind}: ${alerts[0].toolName})`,
                data: { alerts }
              }
            };
          }
        }
      }
      return msg;
    }

    // prompts/list response + ToolPinStore prompt verification
    if (Array.isArray(msg.result?.prompts)) {
      const ev = this.session.recordEvent(
        'tool_result',
        'tool',
        `MCP prompts/list (${msg.result.prompts.length} prompts)`,
        msg
      );
      ev.rpcId = rpcId;
      ev.mcpMethod = 'prompts/list';
      ev.mcpProtocolVersion = this.mcpProtocolVersion;
      if (durationMs !== undefined) ev.durationMs = durationMs;
      if (pending?.event) {
        ev.parentEventId = pending.event.id;
        ev.traceId = pending.event.traceId;
      }

      const sess = this.session as SessionWithMcp;
      const pinStore =
        typeof sess.getToolPinStore === 'function' ? sess.getToolPinStore() : undefined;
      if (pinStore && typeof pinStore.verifyPromptsList === 'function') {
        const alerts = pinStore.verifyPromptsList(msg.result.prompts, this.command) || [];
        if (alerts.length > 0) {
          ev.toolPinAlerts = alerts;
          const severe = alerts.some(
            (a) =>
              a.alertType === 'tool_poisoning' ||
              a.alertType === 'rug_pull' ||
              a.alertType === 'schema_drift'
          );
          if (severe && (this.strictPins || pinStore.isStrict?.())) {
            return {
              jsonrpc: '2.0',
              id: rpcId,
              error: {
                code: -32001,
                message: `MCP prompts/list blocked by agentwire ToolPinStore`,
                data: { alerts }
              }
            };
          }
        }
      }
      return msg;
    }

    // resources/* responses
    if (
      method?.startsWith('resources/') ||
      msg.result?.contents !== undefined ||
      msg.result?.resources !== undefined ||
      msg.result?.resourceTemplates !== undefined
    ) {
      const ev = this.session.recordEvent(
        'tool_result',
        'tool',
        `MCP ${method || 'resources'} response (id: ${rpcId ?? 'none'})`,
        msg
      );
      ev.rpcId = rpcId;
      ev.mcpMethod = method;
      ev.mcpProtocolVersion = this.mcpProtocolVersion;
      if (durationMs !== undefined) ev.durationMs = durationMs;
      if (pending?.event) {
        ev.parentEventId = pending.event.id;
        ev.traceId = pending.event.traceId;
      }
      return msg;
    }

    // tasks/* responses
    if (
      method?.startsWith('tasks/') ||
      msg.result?.task !== undefined ||
      msg.result?.tasks !== undefined
    ) {
      const ev = this.session.recordEvent(
        'task_update',
        'tool',
        `MCP Task Update (${method || 'tasks'})`,
        msg
      );
      ev.rpcId = rpcId;
      ev.mcpMethod = method;
      ev.mcpProtocolVersion = this.mcpProtocolVersion;
      if (durationMs !== undefined) ev.durationMs = durationMs;
      if (pending?.event) {
        ev.parentEventId = pending.event.id;
        ev.traceId = pending.event.traceId;
      }
      return msg;
    }

    // Standard tools/call or generic result
    if (msg.result !== undefined) {
      const hasContent = Array.isArray(msg.result?.content);
      const summary = hasContent
        ? `Tool output (${msg.result.content.length} blocks)`
        : `MCP Response (id: ${rpcId})`;

      const ev = this.session.recordEvent('tool_result', 'tool', summary, msg);
      ev.rpcId = rpcId;
      ev.mcpMethod = method;
      ev.mcpProtocolVersion = this.mcpProtocolVersion;
      if (durationMs !== undefined) ev.durationMs = durationMs;
      if (pending?.event) {
        ev.parentEventId = pending.event.id;
        ev.traceId = pending.event.traceId;
      }
      return msg;
    }

    return msg;
  }

  /**
   * Enables or disables step-through mode on the fly
   */
  public setStepMode(enabled: boolean): void {
    this.stepMode = enabled;
  }

  /**
   * Terminates the proxy and child server
   */
  public stop(): void {
    this.isRunning = false;
    this.agentRl?.close();
    this.serverRl?.close();
    if (this.childProcess && !this.childProcess.killed) {
      this.childProcess.kill();
    }
  }

  /**
   * Releases all readline interfaces, pending RPC state, and child process handles
   */
  public dispose(): void {
    this.stop();
    this.pendingRpcMap.clear();
    this.agentRl = undefined;
    this.serverRl = undefined;
    this.agentOutput = undefined;
  }
}

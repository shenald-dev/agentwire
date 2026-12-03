/**
 * agentwire - Breakpoints Engine
 * Evaluates execution rules, pauses agent trajectories, and allows payload mutation
 */

import { EventEmitter } from 'node:events';
import { randomUUID } from 'node:crypto';
import { BreakpointRule, BreakpointHit, WireEvent } from '../types.js';
import { SafeRegexCache, SecurityAuditor } from './security.js';

export interface PendingPause {
  hitId: string;
  rule: BreakpointRule;
  event: WireEvent;
  resolve: (action: { action: 'continue' | 'modify' | 'abort'; payload?: any }) => void;
  createdAt: number;
  timeoutHandle?: ReturnType<typeof setTimeout>;
}

export class BreakpointEngine extends EventEmitter {
  private rules: Map<string, BreakpointRule> = new Map();
  private pendingPauses: Map<string, PendingPause> = new Map();
  private regexCache = new SafeRegexCache(256, 512);
  private pauseTimeoutMs: number;

  constructor(initialRules: BreakpointRule[] = [], pauseTimeoutMs = 300_000) {
    super();
    this.pauseTimeoutMs = pauseTimeoutMs;
    for (const rule of initialRules) {
      this.addRule(rule);
    }
  }

  /**
   * Registers a new breakpoint rule
   */
  public addRule(rule: BreakpointRule): void {
    const id = rule.id || `bp_${randomUUID().slice(0, 6)}`;
    this.rules.set(id, { ...rule, id });
  }

  /**
   * Removes a rule by its ID
   */
  public removeRule(id: string): boolean {
    return this.rules.delete(id);
  }

  /**
   * Toggles a rule enabled/disabled
   */
  public toggleRule(id: string, enabled?: boolean): boolean {
    const rule = this.rules.get(id);
    if (!rule) return false;
    rule.enabled = enabled !== undefined ? enabled : !rule.enabled;
    return true;
  }

  /**
   * Returns all active breakpoint rules
   */
  public getRules(): BreakpointRule[] {
    return Array.from(this.rules.values());
  }

  /**
   * Evaluates an incoming event against all enabled rules.
   * If a rule matches and action is 'pause' (or stepMode is enabled), returns a Promise that pauses execution.
   */
  public async evaluate(
    event: WireEvent,
    contextUsedPct = 0,
    stepMode = false
  ): Promise<{
    shouldPause: boolean;
    modifiedPayload?: any;
    aborted?: boolean;
    hitRule?: BreakpointRule;
  }> {
    for (const rule of this.rules.values()) {
      if (!rule.enabled) continue;

      let matched = false;

      switch (rule.type) {
        case 'tool_name': {
          const toolName = event.payload?.name || event.payload?.tool;
          if (toolName && toolName.toLowerCase() === rule.pattern.toLowerCase()) {
            matched = true;
          }
          break;
        }

        case 'tool_arg_regex': {
          const argsStr = SecurityAuditor.safeStringify(event.payload?.args || event.payload?.arguments || event.payload || {});
          if (this.regexCache.test(rule.pattern, argsStr, 'i')) {
            matched = true;
          }
          break;
        }

        case 'token_threshold': {
          const threshold = parseInt(rule.pattern, 10);
          if (!isNaN(threshold) && event.metrics.totalEstimatedTokens >= threshold) {
            matched = true;
          }
          break;
        }

        case 'context_budget_pct': {
          const thresholdPct = parseFloat(rule.pattern);
          if (!isNaN(thresholdPct) && contextUsedPct >= thresholdPct) {
            matched = true;
          }
          break;
        }

        case 'error_status': {
          if (
            event.kind === 'error' ||
            event.payload?.isError === true ||
            event.payload?.error !== undefined ||
            /error|exception|failed/i.test(event.summary)
          ) {
            matched = true;
          }
          break;
        }

        case 'secret_leak': {
          if (event.securityFindings?.some((f) => f.category === 'secret_leak')) {
            matched = true;
          }
          break;
        }

        case 'path_traversal': {
          if (event.securityFindings?.some((f) => f.category === 'path_traversal')) {
            matched = true;
          }
          break;
        }

        case 'prompt_injection': {
          if (event.securityFindings?.some((f) => f.category === 'prompt_injection')) {
            matched = true;
          }
          break;
        }

        case 'ssrf_attempt': {
          if (event.securityFindings?.some((f) => f.category === 'ssrf_attempt')) {
            matched = true;
          }
          break;
        }

        case 'infinite_loop': {
          if (event.loopAlert !== undefined && event.loopAlert !== null) {
            matched = true;
          }
          break;
        }

        case 'tool_poisoning': {
          if (
            event.kind === 'tool_poisoning' ||
            event.toolPinAlerts?.some((a) => a.alertType === 'tool_poisoning') ||
            event.securityFindings?.some((f) => /poison/i.test(f.matchedPattern) || /poison/i.test(f.description))
          ) {
            matched = true;
          }
          break;
        }

        case 'rug_pull': {
          if (
            event.kind === 'rug_pull' ||
            event.toolPinAlerts?.some((a) => a.alertType === 'rug_pull')
          ) {
            matched = true;
          }
          break;
        }

        case 'elicitation_harvest': {
          if (
            event.securityFindings?.some((f) => f.category === 'elicitation_harvest') ||
            (event.kind === 'elicitation_request' &&
              !event.audited &&
              SecurityAuditor.audit(event.payload).some((f) => f.category === 'elicitation_harvest'))
          ) {
            matched = true;
          }
          break;
        }

        case 'kv_cache_break': {
          if (
            event.kind === 'kv_cache_break' ||
            (event.kvCacheAnalysis !== undefined &&
              event.kvCacheAnalysis.breakCause !== 'first_turn' &&
              event.kvCacheAnalysis.breakCause !== 'clean_extension')
          ) {
            matched = true;
          }
          break;
        }

        case 'custom_filter': {
          const fullStr = SecurityAuditor.safeStringify(event);
          if (this.regexCache.test(rule.pattern, fullStr, 'i')) {
            matched = true;
          }
          break;
        }
      }

      if (matched) {
        if (rule.action === 'block') {
          return { shouldPause: false, aborted: true, hitRule: rule };
        }

        if (rule.action === 'alert') {
          this.emit('alert', { rule, event });
          continue;
        }

        if (rule.action === 'pause') {
          return this.pauseOnRule(rule, event);
        }
      }
    }

    if (stepMode) {
      const toolName = event.payload?.name || event.payload?.tool || 'tool_call';
      const stepRule: BreakpointRule = {
        id: 'step_mode',
        enabled: true,
        type: 'tool_name',
        pattern: String(toolName),
        action: 'pause',
        description: 'Step-through mode pause'
      };
      return this.pauseOnRule(stepRule, event);
    }

    return { shouldPause: false };
  }

  /**
   * Holds execution for a matching pause rule until resume() is called or timeout/dispose occurs
   */
  private async pauseOnRule(
    rule: BreakpointRule,
    event: WireEvent
  ): Promise<{
    shouldPause: boolean;
    modifiedPayload?: any;
    aborted?: boolean;
    hitRule: BreakpointRule;
  }> {
    const hitId = `hit_${randomUUID().slice(0, 6)}`;
    event.paused = true;

    const hit: BreakpointHit = {
      breakpointId: rule.id,
      event,
      matchedPattern: rule.pattern,
      pausedAt: Date.now()
    };

    this.emit('hit', hit);

    const outcome = await new Promise<{ action: 'continue' | 'modify' | 'abort'; payload?: any }>(
      (resolve) => {
        const pending: PendingPause = {
          hitId,
          rule,
          event,
          resolve,
          createdAt: Date.now()
        };

        if (this.pauseTimeoutMs > 0) {
          const timer = setTimeout(() => {
            if (!this.pendingPauses.has(hitId)) return;
            this.pendingPauses.delete(hitId);
            event.paused = false;
            this.emit('timeout', { hitId, rule, event });
            resolve({ action: 'abort' });
          }, this.pauseTimeoutMs);
          if (typeof timer.unref === 'function') {
            timer.unref();
          }
          pending.timeoutHandle = timer;
        }

        this.pendingPauses.set(hitId, pending);
      }
    );

    event.paused = false;

    if (outcome.action === 'abort') {
      return { shouldPause: true, aborted: true, hitRule: rule };
    }

    if (outcome.action === 'modify') {
      return {
        shouldPause: true,
        modifiedPayload: outcome.payload,
        hitRule: rule
      };
    }

    return { shouldPause: true, hitRule: rule };
  }

  /**
   * Resumes a paused execution
   */
  public resume(
    hitId: string,
    action: 'continue' | 'modify' | 'abort' = 'continue',
    modifiedPayload?: any
  ): boolean {
    const pending = this.pendingPauses.get(hitId);
    if (!pending) return false;

    if (pending.timeoutHandle) {
      clearTimeout(pending.timeoutHandle);
    }
    this.pendingPauses.delete(hitId);
    pending.resolve({ action, payload: modifiedPayload });
    this.emit('resumed', { hitId, action, modifiedPayload });
    return true;
  }

  /**
   * Resumes the first pending pause (useful for simple CLI controllers)
   */
  public resumeNext(
    action: 'continue' | 'modify' | 'abort' = 'continue',
    modifiedPayload?: any
  ): boolean {
    const firstKey = this.pendingPauses.keys().next().value;
    if (!firstKey) return false;
    return this.resume(firstKey, action, modifiedPayload);
  }

  /**
   * Returns currently pending pauses
   */
  public getPendingPauses(): PendingPause[] {
    return Array.from(this.pendingPauses.values());
  }

  /**
   * Aborts all pending pauses, clears timers and caches, and detaches listeners
   */
  public dispose(): void {
    for (const pending of this.pendingPauses.values()) {
      if (pending.timeoutHandle) {
        clearTimeout(pending.timeoutHandle);
      }
      pending.event.paused = false;
      pending.resolve({ action: 'abort' });
    }
    this.pendingPauses.clear();
    this.regexCache.clear();
    this.emit('disposed');
    this.removeAllListeners();
  }
}

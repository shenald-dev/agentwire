/**
 * agentwire - Advanced Loop & Oscillation Detector
 * Identifies repetitive tool calls, cyclical agent hallucinations, error thrashing,
 * fuzzy/parametric loops, and infinite loops
 */

import { createHash } from 'node:crypto';
import { GoalDriftReport, WireEvent } from '../types.js';

const STOP_WORDS = new Set([
  'the', 'a', 'an', 'is', 'are', 'to', 'of', 'and', 'in', 'on', 'for', 'with',
  'this', 'that', 'it', 'be', 'as', 'at', 'by', 'from', 'or', 'not', 'but',
  'can', 'will', 'do', 'did', 'have', 'has', 'had', 'was', 'were', 'you', 'me',
  'my', 'we', 'our', 'please', 'using', 'use'
]);

function extractTokens(text: string): string[] {
  const raw = text.toLowerCase().match(/[a-z0-9_]{2,}/g) || [];
  return raw.filter((tok) => !STOP_WORDS.has(tok));
}

function buildNgramVector(text: string): { vector: Map<string, number>; topics: string[] } {
  const unigrams = extractTokens(text);
  const vector = new Map<string, number>();
  const topicCounts = new Map<string, number>();

  for (let i = 0; i < unigrams.length; i++) {
    const u = unigrams[i];
    vector.set(u, (vector.get(u) || 0) + 1);
    topicCounts.set(u, (topicCounts.get(u) || 0) + 1);
    if (i + 1 < unigrams.length) {
      const bigram = `${u}_${unigrams[i + 1]}`;
      vector.set(bigram, (vector.get(bigram) || 0) + 1.25);
    }
  }

  const topics = Array.from(topicCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([tok]) => tok);

  return { vector, topics };
}

function cosineSimilarity(a: Map<string, number>, b: Map<string, number>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (const val of a.values()) normA += val * val;
  for (const val of b.values()) normB += val * val;

  const [smaller, larger] = a.size <= b.size ? [a, b] : [b, a];
  for (const [key, val] of smaller.entries()) {
    const other = larger.get(key);
    if (other !== undefined) {
      dot += val * other;
    }
  }

  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom === 0 ? 0 : Math.min(1, Math.max(0, dot / denom));
}

function extractEventText(event: WireEvent): string {
  const parts: string[] = [];
  if (event.summary) parts.push(event.summary);
  const p = event.payload;
  if (typeof p === 'string') {
    parts.push(p);
  } else if (p && typeof p === 'object') {
    if (typeof p.prompt === 'string') parts.push(p.prompt);
    if (typeof p.text === 'string') parts.push(p.text);
    if (typeof p.input === 'string') parts.push(p.input);
    if (typeof p.tool === 'string') parts.push(p.tool);
    if (typeof p.name === 'string') parts.push(p.name);
    const args = p.arguments ?? p.args;
    if (args && typeof args === 'object') {
      parts.push(JSON.stringify(LoopDetector.canonicalize(args)));
    }
    if (Array.isArray(p.messages)) {
      const last = p.messages[p.messages.length - 1];
      if (last && typeof last.content === 'string') {
        parts.push(last.content);
      }
    }
  }
  return parts.join(' ').trim();
}

export interface LoopAlert {
  type: 'identical_repeat' | 'cyclical_oscillation' | 'error_thrashing' | 'fuzzy_repeat' | 'parametric_loop';
  toolName: string;
  repeatCount: number;
  message: string;
  cycleSequence?: string[];
  cyclePeriod?: number;
  similarity?: number;
}

interface HistoryEntry {
  hash: string;
  toolName: string;
  argsStr: string;
  kvPairs: Set<string>;
  paramKeys: Set<string>;
  numericParams: Map<string, number>;
  isError?: boolean;
}

export class LoopDetector {
  private history: HistoryEntry[] = [];
  private maxHistory: number;
  private repeatThreshold: number;
  private consecutiveErrors = 0;
  private baselineGoalText: string | null = null;
  private baselineVector: Map<string, number> | null = null;
  private baselineTopics: string[] = [];
  private ralphLoopRisk = 0;
  private recentTrajectoryTexts: string[] = [];

  constructor(repeatThreshold = 3, maxHistory = 30) {
    this.repeatThreshold = repeatThreshold;
    this.maxHistory = maxHistory;
  }

  public static canonicalize(obj: any, seen = new WeakSet<object>()): any {
    if (obj === null || typeof obj !== 'object') return obj;
    if (obj instanceof Date || obj instanceof RegExp || (typeof Buffer !== 'undefined' && Buffer.isBuffer(obj))) {
      return obj;
    }
    if (seen.has(obj)) return '[Circular]';
    seen.add(obj);
    try {
      if (Array.isArray(obj)) {
        return obj.map((item) => LoopDetector.canonicalize(item, seen));
      }
      const sorted: Record<string, any> = {};
      for (const key of Object.keys(obj).sort()) {
        sorted[key] = LoopDetector.canonicalize(obj[key], seen);
      }
      return sorted;
    } finally {
      seen.delete(obj);
    }
  }

  private static extractFeatures(
    canonicalArgs: any
  ): { kvPairs: Set<string>; paramKeys: Set<string>; numericParams: Map<string, number> } {
    const kvPairs = new Set<string>();
    const paramKeys = new Set<string>();
    const numericParams = new Map<string, number>();

    const walk = (val: any, prefix: string): void => {
      if (val === null || val === undefined || typeof val !== 'object') {
        const key = prefix || '$';
        paramKeys.add(key);
        kvPairs.add(`${key}=${JSON.stringify(val)}`);
        if (typeof val === 'number' && Number.isFinite(val)) {
          numericParams.set(key, val);
        } else if (typeof val === 'string' && /^-?\d+(?:\.\d+)?$/.test(val.trim())) {
          const parsed = Number(val.trim());
          if (Number.isFinite(parsed)) {
            numericParams.set(key, parsed);
          }
        }
        return;
      }

      if (val instanceof Date) {
        const key = prefix || '$';
        paramKeys.add(key);
        kvPairs.add(`${key}=${val.toISOString()}`);
        return;
      }

      if (val instanceof RegExp || (typeof Buffer !== 'undefined' && Buffer.isBuffer(val))) {
        const key = prefix || '$';
        paramKeys.add(key);
        kvPairs.add(`${key}=${String(val)}`);
        return;
      }

      if (Array.isArray(val)) {
        if (val.length === 0 && prefix) {
          paramKeys.add(prefix);
          kvPairs.add(`${prefix}=[]`);
          return;
        }
        for (let i = 0; i < val.length; i++) {
          walk(val[i], `${prefix}[${i}]`);
        }
        return;
      }

      const keys = Object.keys(val);
      if (keys.length === 0 && prefix) {
        paramKeys.add(prefix);
        kvPairs.add(`${prefix}={}`);
        return;
      }
      for (const k of keys) {
        const nextPrefix = prefix ? `${prefix}.${k}` : k;
        walk(val[k], nextPrefix);
      }
    };

    walk(canonicalArgs, '');
    return { kvPairs, paramKeys, numericParams };
  }

  private static jaccardSimilarity(a: Set<string>, b: Set<string>): number {
    if (a.size === 0 && b.size === 0) return 1;
    if (a.size === 0 || b.size === 0) return 0;
    let intersection = 0;
    const [smaller, larger] = a.size <= b.size ? [a, b] : [b, a];
    for (const item of smaller) {
      if (larger.has(item)) intersection++;
    }
    const union = a.size + b.size - intersection;
    return union === 0 ? 1 : intersection / union;
  }

  /**
   * Evaluates an incoming tool call event and returns an alert if an infinite loop or cycle is detected
   */
  public evaluate(event: WireEvent): LoopAlert | null {
    if (event.kind === 'prompt_turn') {
      const text = extractEventText(event);
      if (text) {
        if (this.baselineGoalText === null && (event.source === 'user' || this.recentTrajectoryTexts.length === 0)) {
          this.setBaselineGoal(text);
        } else {
          this.recordTrajectoryText(text, false);
        }
      }
      return null;
    }

    if (event.kind !== 'tool_call') {
      if (event.kind === 'error') {
        this.consecutiveErrors++;
        if (this.consecutiveErrors >= 3) {
          return {
            type: 'error_thrashing',
            toolName: 'system_error',
            repeatCount: this.consecutiveErrors,
            message: `Agent is error thrashing: ${this.consecutiveErrors} consecutive errors occurred`
          };
        }
      } else if (event.kind === 'tool_result' && (event.payload?.isError || event.payload?.error)) {
        this.consecutiveErrors++;
        if (this.consecutiveErrors >= 3) {
          return {
            type: 'error_thrashing',
            toolName: event.summary || 'tool_error',
            repeatCount: this.consecutiveErrors,
            message: `Agent is in error thrashing loop: ${this.consecutiveErrors} consecutive tool results failed`
          };
        }
      } else if (event.kind === 'tool_result' && !event.payload?.isError && !event.payload?.error) {
        this.consecutiveErrors = 0;
      }
      return null;
    }

    const toolName = event.payload?.tool || event.payload?.name || 'unknown';
    const args = event.payload?.arguments || event.payload?.args || {};
    const canonicalArgs = LoopDetector.canonicalize(args);
    const argsStr = JSON.stringify(canonicalArgs);
    const hash = createHash('sha256').update(`${toolName}:${argsStr}`).digest('hex').slice(0, 12);
    const { kvPairs, paramKeys, numericParams } = LoopDetector.extractFeatures(canonicalArgs);
    const toolText = extractEventText(event);

    this.history.push({ hash, toolName, argsStr, kvPairs, paramKeys, numericParams });
    if (this.history.length > this.maxHistory) {
      this.history.shift();
    }

    // Check 1: Identical consecutive tool calls (period 1)
    let consecutiveCount = 0;
    for (let i = this.history.length - 1; i >= 0; i--) {
      if (this.history[i].hash === hash) {
        consecutiveCount++;
      } else {
        break;
      }
    }

    if (consecutiveCount >= this.repeatThreshold) {
      this.recordTrajectoryText(toolText, true);
      return {
        type: 'identical_repeat',
        toolName,
        repeatCount: consecutiveCount,
        cyclePeriod: 1,
        message: `Agent is in a loop: called '${toolName}' with identical arguments ${consecutiveCount} consecutive times`
      };
    }

    // Check 2: Multi-Period cyclical oscillations (period 2, 3, 4)
    const len = this.history.length;
    const h = this.history;

    // Check period 2: (A -> B -> A -> B -> A -> B)
    if (len >= 6) {
      if (
        h[len - 1].hash === h[len - 3].hash &&
        h[len - 3].hash === h[len - 5].hash &&
        h[len - 2].hash === h[len - 4].hash &&
        h[len - 4].hash === h[len - 6].hash &&
        h[len - 1].hash !== h[len - 2].hash
      ) {
        return {
          type: 'cyclical_oscillation',
          toolName,
          repeatCount: 3,
          cyclePeriod: 2,
          cycleSequence: [h[len - 2].toolName, h[len - 1].toolName],
          message: `Agent is oscillating between tools: [${h[len - 2].toolName} ⇄ ${h[len - 1].toolName}] repeatedly`
        };
      }
    }

    // Check period 3: (A -> B -> C -> A -> B -> C)
    if (len >= 6) {
      const p = 3;
      if (
        h[len - 1].hash === h[len - 1 - p].hash &&
        h[len - 2].hash === h[len - 2 - p].hash &&
        h[len - 3].hash === h[len - 3 - p].hash &&
        (h[len - 1].hash !== h[len - 2].hash || h[len - 2].hash !== h[len - 3].hash)
      ) {
        const seq = [h[len - 3].toolName, h[len - 2].toolName, h[len - 1].toolName];
        return {
          type: 'cyclical_oscillation',
          toolName,
          repeatCount: 2,
          cyclePeriod: 3,
          cycleSequence: seq,
          message: `Agent is oscillating in a 3-step cycle: [${seq.join(' ➔ ')}]`
        };
      }
    }

    // Check period 4: (A -> B -> C -> D -> A -> B -> C -> D)
    if (len >= 8) {
      const p = 4;
      const distinctHashes = new Set([h[len - 1].hash, h[len - 2].hash, h[len - 3].hash, h[len - 4].hash]);
      if (
        distinctHashes.size > 1 &&
        h[len - 1].hash === h[len - 1 - p].hash &&
        h[len - 2].hash === h[len - 2 - p].hash &&
        h[len - 3].hash === h[len - 3 - p].hash &&
        h[len - 4].hash === h[len - 4 - p].hash
      ) {
        const seq = [h[len - 4].toolName, h[len - 3].toolName, h[len - 2].toolName, h[len - 1].toolName];
        return {
          type: 'cyclical_oscillation',
          toolName,
          repeatCount: 2,
          cyclePeriod: 4,
          cycleSequence: seq,
          message: `Agent is oscillating in a 4-step cycle: [${seq.join(' ➔ ')}]`
        };
      }
    }

    // Check 3: Fuzzy / Parametric loops across consecutive calls to the same tool
    let sameToolCount = 0;
    for (let i = len - 1; i >= 0; i--) {
      if (h[i].toolName === toolName) {
        sameToolCount++;
      } else {
        break;
      }
    }

    if (sameToolCount >= this.repeatThreshold) {
      const fuzzyWindow = h.slice(len - this.repeatThreshold);
      let minSimilarity = 1;
      let allSimilar = true;
      for (let i = 1; i < fuzzyWindow.length; i++) {
        const sim = LoopDetector.jaccardSimilarity(fuzzyWindow[i - 1].kvPairs, fuzzyWindow[i].kvPairs);
        if (sim < 0.75) {
          allSimilar = false;
          break;
        }
        if (sim < minSimilarity) minSimilarity = sim;
      }

      if (allSimilar) {
        return {
          type: 'fuzzy_repeat',
          toolName,
          repeatCount: sameToolCount,
          cyclePeriod: 1,
          similarity: Number(minSimilarity.toFixed(3)),
          message: `Agent is in a fuzzy loop: called '${toolName}' ${sameToolCount} consecutive times with >=75% argument similarity`
        };
      }
    }

    const monoThreshold = Math.max(3, this.repeatThreshold);
    if (sameToolCount >= monoThreshold) {
      const monoWindow = h.slice(len - monoThreshold);
      const baseKeys = monoWindow[0].paramKeys;
      const keysCompatible = monoWindow.every(
        (entry) => LoopDetector.jaccardSimilarity(baseKeys, entry.paramKeys) >= 0.5
      );

      if (keysCompatible) {
        for (const [paramKey] of monoWindow[0].numericParams.entries()) {
          const vals: number[] = [];
          let presentInAll = true;
          for (const entry of monoWindow) {
            const v = entry.numericParams.get(paramKey);
            if (v === undefined) {
              presentInAll = false;
              break;
            }
            vals.push(v);
          }
          if (!presentInAll) continue;

          let strictlyInc = true;
          let strictlyDec = true;
          for (let i = 1; i < vals.length; i++) {
            if (vals[i] <= vals[i - 1]) strictlyInc = false;
            if (vals[i] >= vals[i - 1]) strictlyDec = false;
          }

          if (strictlyInc || strictlyDec) {
            return {
              type: 'parametric_loop',
              toolName,
              repeatCount: sameToolCount,
              cyclePeriod: 1,
              message: `Agent is in a parametric loop: '${toolName}' parameter '${paramKey}' progressed monotonically (${vals.join(' -> ')}) across ${sameToolCount} consecutive calls`
            };
          }
        }
      }
    }

    this.recordTrajectoryText(toolText, false);
    return null;
  }

  public setBaselineGoal(prompt: string): void {
    this.baselineGoalText = prompt;
    const { vector, topics } = buildNgramVector(prompt);
    this.baselineVector = vector;
    this.baselineTopics = topics;
  }

  private recordTrajectoryText(text: string, hasLoopAlert: boolean): void {
    if (!text) return;
    this.recentTrajectoryTexts.push(text);
    if (this.recentTrajectoryTexts.length > 6) {
      this.recentTrajectoryTexts.shift();
    }
    if (this.baselineVector) {
      const { vector } = buildNgramVector(text);
      const sim = cosineSimilarity(this.baselineVector, vector);
      const driftDelta = (1 - sim) * 0.25 + (hasLoopAlert ? 0.3 : 0);
      this.ralphLoopRisk = Math.min(1, Number((this.ralphLoopRisk * 0.75 + driftDelta).toFixed(4)));
    }
  }

  /**
   * Evaluates Semantic Goal-Drift & "Ralph Loop" trajectory risk using token/bigram
   * cosine similarity against the initial user prompt + a decaying risk accumulator.
   */
  public evaluateGoalDrift(events?: WireEvent[]): GoalDriftReport {
    if (events && events.length > 0) {
      let baselineEvent: WireEvent | undefined = events.find(
        (e) => e.kind === 'prompt_turn' && e.source === 'user'
      );
      if (!baselineEvent) {
        baselineEvent = events.find((e) => e.kind === 'prompt_turn');
      }
      if (!baselineEvent) {
        return {
          score: 0,
          drifted: false,
          baselineTopics: [],
          currentTopics: [],
          turnSimilarity: 1,
          ralphLoopRisk: 0
        };
      }

      const baseText = extractEventText(baselineEvent);
      const base = buildNgramVector(baseText);
      const baselineIdx = events.indexOf(baselineEvent);
      const trajectoryTexts: string[] = [];
      let risk = 0;

      for (let i = baselineIdx + 1; i < events.length; i++) {
        const ev = events[i];
        if (ev.kind !== 'prompt_turn' && ev.kind !== 'tool_call') continue;
        const text = extractEventText(ev);
        if (!text) continue;
        trajectoryTexts.push(text);
        if (trajectoryTexts.length > 6) trajectoryTexts.shift();

        const curr = buildNgramVector(text);
        const sim = cosineSimilarity(base.vector, curr.vector);
        const loopBoost = ev.loopAlert ? 0.3 : 0;
        risk = Math.min(1, risk * 0.75 + (1 - sim) * 0.25 + loopBoost);
      }

      if (trajectoryTexts.length === 0) {
        return {
          score: 0,
          drifted: false,
          baselineTopics: base.topics,
          currentTopics: base.topics,
          turnSimilarity: 1,
          ralphLoopRisk: 0
        };
      }

      const combinedCurrent = buildNgramVector(trajectoryTexts.join(' '));
      const turnSimilarity = Number(cosineSimilarity(base.vector, combinedCurrent.vector).toFixed(4));
      const ralphLoopRisk = Number(risk.toFixed(4));
      const score = Number(Math.min(1, Math.max(0, 0.55 * (1 - turnSimilarity) + 0.45 * ralphLoopRisk)).toFixed(4));
      const drifted = score >= 0.65;

      return {
        score,
        drifted,
        baselineTopics: base.topics,
        currentTopics: combinedCurrent.topics,
        turnSimilarity,
        ralphLoopRisk,
        ...(drifted
          ? {
              reason: `Goal drift detected (score=${score}, similarity=${turnSimilarity}, ralphRisk=${ralphLoopRisk})`
            }
          : {})
      };
    }

    if (!this.baselineVector || this.recentTrajectoryTexts.length === 0) {
      return {
        score: 0,
        drifted: false,
        baselineTopics: [...this.baselineTopics],
        currentTopics: [...this.baselineTopics],
        turnSimilarity: 1,
        ralphLoopRisk: Number(this.ralphLoopRisk.toFixed(4))
      };
    }

    const combinedCurrent = buildNgramVector(this.recentTrajectoryTexts.join(' '));
    const turnSimilarity = Number(
      cosineSimilarity(this.baselineVector, combinedCurrent.vector).toFixed(4)
    );
    const ralphLoopRisk = Number(this.ralphLoopRisk.toFixed(4));
    const score = Number(
      Math.min(1, Math.max(0, 0.55 * (1 - turnSimilarity) + 0.45 * ralphLoopRisk)).toFixed(4)
    );
    const drifted = score >= 0.65;

    return {
      score,
      drifted,
      baselineTopics: [...this.baselineTopics],
      currentTopics: combinedCurrent.topics,
      turnSimilarity,
      ralphLoopRisk,
      ...(drifted
        ? {
            reason: `Goal drift detected (score=${score}, similarity=${turnSimilarity}, ralphRisk=${ralphLoopRisk})`
          }
        : {})
    };
  }

  /**
   * Clears tracking history (e.g. after user resumes or branches)
   */
  public reset(): void {
    this.history = [];
    this.consecutiveErrors = 0;
    this.baselineGoalText = null;
    this.baselineVector = null;
    this.baselineTopics = [];
    this.ralphLoopRisk = 0;
    this.recentTrajectoryTexts = [];
  }
}

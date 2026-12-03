/**
 * agentwire - KV-Cache & Prompt-Prefix Attribution Analyzer
 * Canonicalizes multi-turn LLM prompt payloads, computes prefix-match hit ratios,
 * pinpoints exact break offsets/causes, and estimates wasted tokens and cost.
 */

import { KvCacheAnalysis } from '../types.js';
import { getModelPricing } from '../utils/cost.js';
import {
  canonicalizePromptText,
  commonPrefixLength,
  estimateTextTokens,
  estimateTokensFromChars
} from '../utils/tokens.js';

interface CanonicalPromptParts {
  systemText: string;
  toolsText: string;
  messagesText: string;
  fullText: string;
  rawTools?: unknown[];
  model?: string;
}

const TIMESTAMP_OR_NONCE_REGEX =
  /(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)?|\b\d{2}:\d{2}:\d{2}\b|\b1[6-9]\d{8,11}\b|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?:nonce|request_id|req_id|trace_id|session_id|timestamp|ts)\s*[:=]\s*["']?[a-zA-Z0-9_.:-]+)/gi;

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function normalizeVolatileTokens(text: string): string {
  return text.replace(TIMESTAMP_OR_NONCE_REGEX, '<VOLATILE>');
}

function sortKeysDeep(value: unknown, seen = new WeakSet<object>()): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value as object)) return '[Circular]';
  seen.add(value as object);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => sortKeysDeep(item, seen));
    }
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      sorted[key] = sortKeysDeep(obj[key], seen);
    }
    return sorted;
  } finally {
    seen.delete(value as object);
  }
}

function extractCanonicalPrompt(payload: unknown): CanonicalPromptParts | null {
  if (payload === null || payload === undefined) return null;

  if (typeof payload === 'string') {
    const trimmed = payload.trim();
    if (!trimmed) return null;
    return {
      systemText: '',
      toolsText: '',
      messagesText: payload,
      fullText: `[MESSAGES]\n${payload}`
    };
  }

  if (!isPlainObject(payload)) return null;

  // Unwrap nested request envelope if present
  const source: Record<string, unknown> = isPlainObject(payload.request)
    ? payload.request
    : isPlainObject(payload.params)
      ? payload.params
      : payload;

  const model = typeof source.model === 'string' ? source.model : typeof payload.model === 'string' ? payload.model : undefined;

  const explicitSystem =
    source.system ?? source.systemInstruction ?? source.system_instruction ?? source.instructions;
  const rawTools = Array.isArray(source.tools)
    ? source.tools
    : Array.isArray(source.functions)
      ? source.functions
      : undefined;

  const rawMessages = Array.isArray(source.messages)
    ? source.messages
    : Array.isArray(source.contents)
      ? source.contents
      : Array.isArray(source.input)
        ? source.input
        : undefined;

  const scalarPrompt =
    typeof source.prompt === 'string'
      ? source.prompt
      : typeof source.input === 'string'
        ? source.input
        : typeof source.text === 'string'
          ? source.text
          : undefined;

  if (
    explicitSystem === undefined &&
    rawTools === undefined &&
    rawMessages === undefined &&
    scalarPrompt === undefined
  ) {
    return null;
  }

  // Separate leading system/developer messages if explicitSystem is not provided
  const systemItems: unknown[] = [];
  if (explicitSystem !== undefined) {
    systemItems.push(explicitSystem);
  }

  const nonSystemMessages: unknown[] = [];
  if (rawMessages) {
    for (const msg of rawMessages) {
      if (
        explicitSystem === undefined &&
        nonSystemMessages.length === 0 &&
        isPlainObject(msg) &&
        (msg.role === 'system' || msg.role === 'developer')
      ) {
        systemItems.push(msg);
      } else {
        nonSystemMessages.push(msg);
      }
    }
  }

  const systemText =
    systemItems.length === 0
      ? ''
      : systemItems.length === 1
        ? canonicalizePromptText(
            typeof systemItems[0] === 'string' ? systemItems[0] : sortKeysDeep(systemItems[0])
          )
        : systemItems
            .map((item) =>
              canonicalizePromptText(typeof item === 'string' ? item : sortKeysDeep(item))
            )
            .join('\n');

  // Serialize tools item-by-item so order drift is preserved in toolsText
  const toolsText = rawTools
    ? rawTools.map((t) => canonicalizePromptText(sortKeysDeep(t))).join('\n')
    : '';

  // Serialize messages line-by-line so clean appends match 100% of the prior prefix
  const messagesText = rawMessages
    ? nonSystemMessages.map((m) => canonicalizePromptText(sortKeysDeep(m))).join('\n')
    : scalarPrompt ?? '';

  const sections: string[] = [];
  if (systemText) sections.push(`[SYSTEM]\n${systemText}`);
  if (toolsText) sections.push(`[TOOLS]\n${toolsText}`);
  if (messagesText) sections.push(`[MESSAGES]\n${messagesText}`);

  const fullText = sections.join('\n');
  if (!fullText) return null;

  return {
    systemText,
    toolsText,
    messagesText,
    fullText,
    rawTools,
    model
  };
}

function sameToolsUnordered(a?: unknown[], b?: unknown[]): boolean {
  if (!a || !b || a.length !== b.length) return false;
  const serializedA = a.map((item) => canonicalizePromptText(sortKeysDeep(item))).sort();
  const serializedB = b.map((item) => canonicalizePromptText(sortKeysDeep(item))).sort();
  for (let i = 0; i < serializedA.length; i++) {
    if (serializedA[i] !== serializedB[i]) return false;
  }
  return true;
}

export class KvCacheAnalyzer {
  private model: string;
  private history: KvCacheAnalysis[] = [];
  private previousParts: CanonicalPromptParts | null = null;

  constructor(model = 'default') {
    this.model = model || 'default';
  }

  public setModel(model: string): void {
    this.model = model || 'default';
  }

  public analyzeTurn(payload: unknown): KvCacheAnalysis | undefined {
    const curr = extractCanonicalPrompt(payload);
    if (!curr) return undefined;

    const turnIndex = this.history.length;
    const totalPromptTokensEst = estimateTextTokens(curr.fullText);

    if (!this.previousParts) {
      const analysis: KvCacheAnalysis = {
        turnIndex,
        prefixMatchChars: 0,
        prefixMatchTokensEst: 0,
        totalPromptTokensEst,
        cacheHitRatio: 0,
        breakCause: 'first_turn',
        wastedTokensEst: 0,
        wastedCostUsdEst: 0
      };
      this.previousParts = curr;
      this.history.push(analysis);
      return analysis;
    }

    const prev = this.previousParts;
    const prefixMatchChars = commonPrefixLength(prev.fullText, curr.fullText);
    const prevTokensEst = estimateTextTokens(prev.fullText);
    const isCodeOrJson = /[{}\[\]:,"'<>=\+\-\*\/;()]/.test(curr.fullText.slice(0, 512));
    const prefixMatchTokensEst = Math.min(
      prevTokensEst,
      totalPromptTokensEst,
      estimateTokensFromChars(prefixMatchChars, isCodeOrJson)
    );
    const cacheHitRatio =
      totalPromptTokensEst > 0
        ? Number(Math.min(1, prefixMatchTokensEst / totalPromptTokensEst).toFixed(4))
        : 0;

    let breakCause: KvCacheAnalysis['breakCause'];
    let breakOffsetChars: number | undefined;
    let breakSnippet: string | undefined;
    let wastedTokensEst = 0;
    let wastedCostUsdEst = 0;

    if (prefixMatchChars === prev.fullText.length) {
      breakCause = 'clean_extension';
    } else {
      breakOffsetChars = prefixMatchChars;
      const snippetStart = Math.max(0, prefixMatchChars - 16);
      const snippetEnd = Math.min(curr.fullText.length, prefixMatchChars + 64);
      breakSnippet = curr.fullText.slice(snippetStart, snippetEnd);

      const prevSlice = prev.fullText.slice(
        Math.max(0, prefixMatchChars - 24),
        Math.min(prev.fullText.length, prefixMatchChars + 64)
      );
      const currSlice = curr.fullText.slice(
        Math.max(0, prefixMatchChars - 24),
        Math.min(curr.fullText.length, prefixMatchChars + 64)
      );

      const volatileNormalizedMatches =
        normalizeVolatileTokens(prevSlice) === normalizeVolatileTokens(currSlice) ||
        (prev.systemText !== curr.systemText &&
          normalizeVolatileTokens(prev.systemText) === normalizeVolatileTokens(curr.systemText));

      if (volatileNormalizedMatches) {
        breakCause = 'timestamp_or_nonce_drift';
      } else if (prev.systemText !== curr.systemText) {
        breakCause = 'system_prompt_mutation';
      } else if (
        prev.toolsText !== curr.toolsText ||
        sameToolsUnordered(prev.rawTools, curr.rawTools)
      ) {
        breakCause = 'tool_order_drift';
      } else {
        breakCause = 'history_rewrite';
      }

      const expectedCacheableTokens = Math.min(prevTokensEst, totalPromptTokensEst);
      wastedTokensEst = Math.max(0, expectedCacheableTokens - prefixMatchTokensEst);

      const effectiveModel = this.model !== 'default' ? this.model : curr.model || this.model;
      const pricing = getModelPricing(effectiveModel);
      const cacheReadRate =
        pricing.cacheReadPer1M ?? pricing.cacheReadPerMillion ?? pricing.promptPerMillion * 0.25;
      const perTokenLoss = Math.max(0, (pricing.promptPerMillion - cacheReadRate) / 1_000_000);
      wastedCostUsdEst = Number((wastedTokensEst * perTokenLoss).toFixed(6));
    }

    const analysis: KvCacheAnalysis = {
      turnIndex,
      prefixMatchChars,
      prefixMatchTokensEst,
      totalPromptTokensEst,
      cacheHitRatio,
      ...(breakOffsetChars !== undefined ? { breakOffsetChars } : {}),
      breakCause,
      ...(breakSnippet !== undefined ? { breakSnippet } : {}),
      wastedTokensEst,
      wastedCostUsdEst
    };

    this.previousParts = curr;
    this.history.push(analysis);
    return analysis;
  }

  public getHistory(): KvCacheAnalysis[] {
    return [...this.history];
  }

  public getTotalWastedCostUsd(): number {
    const sum = this.history.reduce((acc, item) => acc + item.wastedCostUsdEst, 0);
    return Number(sum.toFixed(6));
  }

  public reset(): void {
    this.history = [];
    this.previousParts = null;
  }
}

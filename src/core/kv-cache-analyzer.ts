/**
 * agentwire - KV-Cache & Prompt-Prefix Attribution Analyzer
 * Canonicalizes multi-turn LLM prompt payloads using an incremental prefix hash tree,
 * computes prefix-match hit ratios, pinpoints exact break offsets/causes,
 * and estimates wasted tokens and cost.
 */

import { createHash } from 'node:crypto';
import { KvCacheAnalysis } from '../types.js';
import { getModelPricing } from '../utils/cost.js';
import {
  canonicalizePromptText,
  commonPrefixLength,
  estimateTextTokens,
  estimateTokensFromChars
} from '../utils/tokens.js';

interface PrefixChunk {
  text: string;
  hash: string;
  rawSignature?: string;
}

interface CanonicalPromptParts {
  systemText: string;
  toolsText: string;
  messagesText: string;
  fullText: string;
  chunks: PrefixChunk[];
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

function hashText(text: string): string {
  return createHash('sha256').update(text).digest('hex').slice(0, 16);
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

function makeHeaderChunk(label: string): PrefixChunk {
  return { text: label, hash: hashText(label) };
}

function computePrefixMatchFromChunks(prevChunks: PrefixChunk[], currChunks: PrefixChunk[]): number {
  const minLen = Math.min(prevChunks.length, currChunks.length);
  let matchedChars = 0;

  for (let i = 0; i < minLen; i++) {
    const p = prevChunks[i];
    const c = currChunks[i];
    const sep = i > 0 ? 1 : 0; // '\n' separator between chunks

    if (p.hash === c.hash && p.text === c.text) {
      matchedChars += sep + c.text.length;
    } else {
      matchedChars += sep + commonPrefixLength(p.text, c.text);
      return matchedChars;
    }
  }

  return matchedChars;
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
  private readonly objectChunkCache = new WeakMap<object, PrefixChunk>();
  private readonly headerChunks = {
    system: makeHeaderChunk('[SYSTEM]'),
    tools: makeHeaderChunk('[TOOLS]'),
    messages: makeHeaderChunk('[MESSAGES]')
  };

  constructor(model = 'default') {
    this.model = model || 'default';
  }

  public setModel(model: string): void {
    this.model = model || 'default';
  }

  private canonicalizeItemChunk(item: unknown, prevChunk?: PrefixChunk): PrefixChunk {
    if (typeof item === 'string') {
      if (prevChunk && prevChunk.rawSignature === item) {
        return prevChunk;
      }
      const text = canonicalizePromptText(item);
      return {
        text,
        hash: hashText(text),
        rawSignature: item
      };
    }

    if (typeof item === 'object' && item !== null) {
      const cached = this.objectChunkCache.get(item);
      if (cached) return cached;

      // Fast path for re-parsed JSON objects: compare native C++ JSON.stringify against prior chunk
      let rawSignature: string | undefined;
      try {
        rawSignature = JSON.stringify(item);
        if (prevChunk && prevChunk.rawSignature === rawSignature) {
          this.objectChunkCache.set(item, prevChunk);
          return prevChunk;
        }
      } catch {
        rawSignature = undefined;
      }

      const text = canonicalizePromptText(sortKeysDeep(item));
      const chunk: PrefixChunk = {
        text,
        hash: hashText(text),
        ...(rawSignature !== undefined ? { rawSignature } : {})
      };
      this.objectChunkCache.set(item, chunk);
      return chunk;
    }

    const text = canonicalizePromptText(item);
    return { text, hash: hashText(text) };
  }

  private extractCanonicalPrompt(payload: unknown): CanonicalPromptParts | null {
    if (payload === null || payload === undefined) return null;

    if (typeof payload === 'string') {
      const trimmed = payload.trim();
      if (!trimmed) return null;
      const msgChunk: PrefixChunk = { text: payload, hash: hashText(payload), rawSignature: payload };
      return {
        systemText: '',
        toolsText: '',
        messagesText: payload,
        fullText: `[MESSAGES]\n${payload}`,
        chunks: [this.headerChunks.messages, msgChunk]
      };
    }

    if (!isPlainObject(payload)) return null;

    const source: Record<string, unknown> = isPlainObject(payload.request)
      ? payload.request
      : isPlainObject(payload.params)
        ? payload.params
        : payload;

    const model =
      typeof source.model === 'string'
        ? source.model
        : typeof payload.model === 'string'
          ? payload.model
          : undefined;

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

    const prevChunks = this.previousParts?.chunks || [];
    const chunks: PrefixChunk[] = [];
    let prevCursor = 0;

    // 1. System section
    const systemTexts: string[] = [];
    if (systemItems.length > 0) {
      chunks.push(this.headerChunks.system);
      if (prevChunks[prevCursor]?.hash === this.headerChunks.system.hash) {
        prevCursor++;
      }
      for (const item of systemItems) {
        const chunk = this.canonicalizeItemChunk(item, prevChunks[prevCursor]);
        chunks.push(chunk);
        systemTexts.push(chunk.text);
        prevCursor++;
      }
    }
    const systemText = systemTexts.join('\n');

    // 2. Tools section
    const toolTexts: string[] = [];
    if (rawTools && rawTools.length > 0) {
      chunks.push(this.headerChunks.tools);
      if (prevChunks[prevCursor]?.hash === this.headerChunks.tools.hash) {
        prevCursor++;
      }
      for (const tool of rawTools) {
        const chunk = this.canonicalizeItemChunk(tool, prevChunks[prevCursor]);
        chunks.push(chunk);
        toolTexts.push(chunk.text);
        prevCursor++;
      }
    }
    const toolsText = toolTexts.join('\n');

    // 3. Messages section
    const messageTexts: string[] = [];
    if (rawMessages && nonSystemMessages.length > 0) {
      chunks.push(this.headerChunks.messages);
      if (prevChunks[prevCursor]?.hash === this.headerChunks.messages.hash) {
        prevCursor++;
      }
      for (const msg of nonSystemMessages) {
        const chunk = this.canonicalizeItemChunk(msg, prevChunks[prevCursor]);
        chunks.push(chunk);
        messageTexts.push(chunk.text);
        prevCursor++;
      }
    } else if (!rawMessages && scalarPrompt && scalarPrompt.length > 0) {
      chunks.push(this.headerChunks.messages);
      const scalarChunk: PrefixChunk = {
        text: scalarPrompt,
        hash: hashText(scalarPrompt),
        rawSignature: scalarPrompt
      };
      chunks.push(scalarChunk);
      messageTexts.push(scalarPrompt);
    }
    const messagesText = messageTexts.join('\n');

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
      chunks,
      rawTools,
      model
    };
  }

  public analyzeTurn(payload: unknown): KvCacheAnalysis | undefined {
    const curr = this.extractCanonicalPrompt(payload);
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
    const prefixMatchChars = computePrefixMatchFromChunks(prev.chunks, curr.chunks);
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

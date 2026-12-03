/**
 * agentwire - Token Estimation, Usage Extraction & Prefix Waterfall Engine
 */

import { UsageMetrics, WireTokenMetrics } from '../types.js';

const CODE_OR_JSON_REGEX = /[{}\[\]:,"'<>=\+\-\*\/;()]/;

/**
 * Fast token estimator for raw strings.
 * Samples the leading slice for syntax classification so large prompts run in O(1) time.
 */
export function estimateTextTokens(text: string): number {
  if (!text || text.length === 0) return 0;

  const sample = text.length > 512 ? text.slice(0, 512) : text;
  const isCodeOrJson = CODE_OR_JSON_REGEX.test(sample);
  const ratio = isCodeOrJson ? 3.3 : 3.8;

  return Math.max(1, Math.ceil(text.length / ratio));
}

/**
 * Instant O(1) token estimate from a character count.
 */
export function estimateTokensFromChars(charCount: number, isCodeOrJson = true): number {
  if (charCount <= 0) return 0;
  const ratio = isCodeOrJson ? 3.3 : 3.8;
  return Math.max(1, Math.ceil(charCount / ratio));
}

/**
 * Estimates token count for text or structured payloads using standard heuristics
 * (approx. 3.3 chars/token for code/JSON, 3.8 chars/token for English prose).
 */
export function estimateTokens(content: unknown): number {
  if (content === null || content === undefined) return 0;

  let text: string;
  if (typeof content === 'string') {
    text = content;
  } else if (typeof content === 'object') {
    try {
      text = JSON.stringify(content);
    } catch {
      text = String(content);
    }
  } else {
    text = String(content);
  }

  if (text.length === 0) return 0;

  // Code, punctuation, and structural characters tend to have a higher token-to-char ratio (~3.3 chars/token)
  // General English prose has ~3.8 chars/token
  const isCodeOrJson = CODE_OR_JSON_REGEX.test(text.length > 512 ? text.slice(0, 512) : text);
  const ratio = isCodeOrJson ? 3.3 : 3.8;

  const rawEstimate = Math.ceil(text.length / ratio);
  return Math.max(1, rawEstimate);
}

/**
 * Deterministically converts a prompt or message payload into canonical text
 * for fast KV-cache prefix matching.
 */
export function canonicalizePromptText(content: unknown): string {
  if (content === null || content === undefined) return '';
  if (typeof content === 'string') return content;
  if (typeof content === 'object') {
    try {
      return JSON.stringify(content);
    } catch {
      return String(content);
    }
  }
  return String(content);
}

/**
 * Computes the exact shared character prefix length between two strings.
 */
export function commonPrefixLength(a: string, b: string): number {
  const limit = Math.min(a.length, b.length);
  let i = 0;
  while (i < limit && a.charCodeAt(i) === b.charCodeAt(i)) {
    i++;
  }
  return i;
}

/**
 * Computes both the character prefix length and estimated shared prefix tokens
 * between two serialized prompts.
 */
export function estimateCommonPrefixTokens(
  a: string,
  b: string
): { prefixChars: number; prefixTokens: number } {
  const prefixChars = commonPrefixLength(a, b);
  if (prefixChars === 0) {
    return { prefixChars: 0, prefixTokens: 0 };
  }
  const sample = a.slice(0, Math.min(prefixChars, 512));
  const isCodeOrJson = CODE_OR_JSON_REGEX.test(sample);
  return {
    prefixChars,
    prefixTokens: estimateTokensFromChars(prefixChars, isCodeOrJson)
  };
}

function toFiniteNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}

function isPlainRecord(value: unknown): value is Record<string, any> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Extracts normalized token usage metrics from OpenAI, Anthropic, or Gemini
 * response payloads (including cached and reasoning tokens). Returns null when
 * no recognizable usage metadata is present.
 */
export function extractUsageMetrics(payload: unknown): UsageMetrics | null {
  if (!isPlainRecord(payload)) return null;

  // Locate Gemini usageMetadata (camelCase or snake_case)
  const geminiUsage =
    (isPlainRecord(payload.usageMetadata) && payload.usageMetadata) ||
    (isPlainRecord(payload.usage_metadata) && payload.usage_metadata) ||
    (isPlainRecord(payload.response) &&
      ((isPlainRecord(payload.response.usageMetadata) && payload.response.usageMetadata) ||
        (isPlainRecord(payload.response.usage_metadata) && payload.response.usage_metadata))) ||
    (isPlainRecord(payload.result) &&
      ((isPlainRecord(payload.result.usageMetadata) && payload.result.usageMetadata) ||
        (isPlainRecord(payload.result.usage_metadata) && payload.result.usage_metadata))) ||
    (toFiniteNumber(payload.promptTokenCount ?? payload.prompt_token_count) !== undefined
      ? payload
      : null);

  if (geminiUsage) {
    const promptTokens =
      toFiniteNumber(geminiUsage.promptTokenCount ?? geminiUsage.prompt_token_count) ?? 0;
    const candidatesTokens =
      toFiniteNumber(geminiUsage.candidatesTokenCount ?? geminiUsage.candidates_token_count) ?? 0;
    const thoughtsTokens =
      toFiniteNumber(geminiUsage.thoughtsTokenCount ?? geminiUsage.thoughts_token_count) ?? 0;
    const cachedTokens =
      toFiniteNumber(geminiUsage.cachedContentTokenCount ?? geminiUsage.cached_content_token_count) ??
      0;
    const explicitTotal = toFiniteNumber(
      geminiUsage.totalTokenCount ?? geminiUsage.total_token_count
    );

    const completionTokens = candidatesTokens + thoughtsTokens;
    const totalTokens = explicitTotal ?? promptTokens + completionTokens;

    return {
      provider: 'gemini',
      promptTokens,
      completionTokens,
      totalTokens,
      ...(cachedTokens > 0 ? { cachedTokens } : {}),
      ...(thoughtsTokens > 0 ? { reasoningTokens: thoughtsTokens } : {})
    };
  }

  // Locate OpenAI / Anthropic / normalized usage object
  const usage =
    (isPlainRecord(payload.usage) && payload.usage) ||
    (isPlainRecord(payload.message) && isPlainRecord(payload.message.usage) && payload.message.usage) ||
    (isPlainRecord(payload.response) && isPlainRecord(payload.response.usage) && payload.response.usage) ||
    (isPlainRecord(payload.result) && isPlainRecord(payload.result.usage) && payload.result.usage) ||
    payload;

  if (!isPlainRecord(usage)) return null;

  // Anthropic Messages API (identified by cache_*_input_tokens or input_tokens without *_tokens_details)
  const hasAnthropicCacheFields =
    toFiniteNumber(usage.cache_read_input_tokens) !== undefined ||
    toFiniteNumber(usage.cache_creation_input_tokens) !== undefined;
  const hasOpenAiInputDetails = isPlainRecord(usage.input_tokens_details);

  if (
    hasAnthropicCacheFields ||
    (toFiniteNumber(usage.input_tokens) !== undefined &&
      toFiniteNumber(usage.output_tokens) !== undefined &&
      !hasOpenAiInputDetails &&
      toFiniteNumber(usage.prompt_tokens) === undefined)
  ) {
    const baseInput = toFiniteNumber(usage.input_tokens) ?? 0;
    const cacheRead = toFiniteNumber(usage.cache_read_input_tokens) ?? 0;
    const cacheWrite = toFiniteNumber(usage.cache_creation_input_tokens) ?? 0;
    const outputTokens = toFiniteNumber(usage.output_tokens) ?? 0;
    const promptTokens = baseInput + cacheRead + cacheWrite;
    const explicitTotal = toFiniteNumber(usage.total_tokens);

    return {
      provider: 'anthropic',
      promptTokens,
      completionTokens: outputTokens,
      totalTokens: explicitTotal ?? promptTokens + outputTokens,
      ...(cacheRead > 0 ? { cachedTokens: cacheRead } : {}),
      ...(cacheWrite > 0 ? { cacheWriteTokens: cacheWrite } : {})
    };
  }

  // OpenAI Chat Completions & Responses API
  const openAiPrompt = toFiniteNumber(usage.prompt_tokens ?? usage.input_tokens);
  const openAiCompletion = toFiniteNumber(usage.completion_tokens ?? usage.output_tokens);

  if (openAiPrompt !== undefined || openAiCompletion !== undefined) {
    const promptTokens = openAiPrompt ?? 0;
    const completionTokens = openAiCompletion ?? 0;
    const promptDetails = isPlainRecord(usage.prompt_tokens_details)
      ? usage.prompt_tokens_details
      : isPlainRecord(usage.input_tokens_details)
        ? usage.input_tokens_details
        : undefined;
    const completionDetails = isPlainRecord(usage.completion_tokens_details)
      ? usage.completion_tokens_details
      : isPlainRecord(usage.output_tokens_details)
        ? usage.output_tokens_details
        : undefined;

    const cachedTokens = toFiniteNumber(promptDetails?.cached_tokens);
    const reasoningTokens = toFiniteNumber(completionDetails?.reasoning_tokens);
    const totalTokens = toFiniteNumber(usage.total_tokens) ?? promptTokens + completionTokens;

    return {
      provider: 'openai',
      promptTokens,
      completionTokens,
      totalTokens,
      ...(cachedTokens !== undefined && cachedTokens > 0 ? { cachedTokens } : {}),
      ...(reasoningTokens !== undefined && reasoningTokens > 0 ? { reasoningTokens } : {})
    };
  }

  // Pre-normalized camelCase UsageMetrics
  const normPrompt = toFiniteNumber(usage.promptTokens);
  const normCompletion = toFiniteNumber(usage.completionTokens);
  if (normPrompt !== undefined || normCompletion !== undefined) {
    const promptTokens = normPrompt ?? 0;
    const completionTokens = normCompletion ?? 0;
    const cachedTokens = toFiniteNumber(usage.cachedTokens ?? usage.cacheReadTokens);
    const cacheWriteTokens = toFiniteNumber(usage.cacheWriteTokens);
    const reasoningTokens = toFiniteNumber(usage.reasoningTokens);
    const totalTokens = toFiniteNumber(usage.totalTokens) ?? promptTokens + completionTokens;

    return {
      provider: typeof usage.provider === 'string' ? usage.provider : 'unknown',
      promptTokens,
      completionTokens,
      totalTokens,
      ...(cachedTokens !== undefined && cachedTokens > 0 ? { cachedTokens } : {}),
      ...(cacheWriteTokens !== undefined && cacheWriteTokens > 0 ? { cacheWriteTokens } : {}),
      ...(reasoningTokens !== undefined && reasoningTokens > 0 ? { reasoningTokens } : {})
    };
  }

  return null;
}

/**
 * Computes granular token distribution for an event payload.
 * Prefers exact provider usage metadata when present, falling back to heuristics.
 */
export function computeEventMetrics(
  kind: string,
  payload: any,
  totalSessionTokens = 0
): WireTokenMetrics {
  const usage = extractUsageMetrics(payload);
  const payloadTokens = estimateTokens(payload);

  let promptTokens = 0;
  let completionTokens = 0;
  let toolCallTokens = 0;
  let toolResultTokens = 0;

  switch (kind) {
    case 'prompt_turn':
      if (usage && (usage.promptTokens > 0 || usage.completionTokens > 0)) {
        promptTokens = usage.promptTokens;
        completionTokens = usage.completionTokens;
      } else {
        promptTokens = payloadTokens;
      }
      break;
    case 'tool_call':
      toolCallTokens = payloadTokens;
      break;
    case 'tool_result':
      toolResultTokens = payloadTokens;
      break;
    default:
      if (usage && (usage.promptTokens > 0 || usage.completionTokens > 0)) {
        promptTokens = usage.promptTokens;
        completionTokens = usage.completionTokens;
      } else {
        completionTokens = payloadTokens;
      }
      break;
  }

  const turnTokens = promptTokens + completionTokens + toolCallTokens + toolResultTokens;
  const newTotal = totalSessionTokens + turnTokens;
  const turnPercentage = newTotal > 0 ? Number(((turnTokens / newTotal) * 100).toFixed(1)) : 100;

  return {
    totalEstimatedTokens: turnTokens,
    promptTokens,
    completionTokens,
    toolCallTokens,
    toolResultTokens,
    turnPercentage,
    ...(usage?.cachedTokens ? { cacheReadTokens: usage.cachedTokens } : {}),
    ...(usage?.cacheWriteTokens ? { cacheWriteTokens: usage.cacheWriteTokens } : {}),
    ...(usage?.reasoningTokens ? { reasoningTokens: usage.reasoningTokens } : {})
  };
}

/**
 * Formats a number of tokens into a human-readable badge (e.g., "1.4k tk")
 */
export function formatTokenCount(count: number): string {
  if (count >= 1_000_000) {
    return `${(count / 1_000_000).toFixed(1)}M tk`;
  }
  if (count >= 1000) {
    return `${(count / 1000).toFixed(1)}k tk`;
  }
  return `${count} tk`;
}

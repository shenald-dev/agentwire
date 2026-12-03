/**
 * agentwire - Token Valuation, Cost Estimation & Context Health
 * Comprehensive pricing calculation across Anthropic, OpenAI, Google Gemini, DeepSeek, xAI, and Meta models
 * with prompt caching, KV-cache savings, and reasoning token support.
 */

export interface ModelPricing {
  key?: string;
  provider?: 'anthropic' | 'openai' | 'google' | 'deepseek' | 'meta' | 'xai' | 'other';
  name: string;
  promptPerMillion: number;
  completionPerMillion: number;
  contextWindow: number;
  cacheReadPerMillion?: number;
  cacheReadPer1M?: number;
  cacheWritePerMillion?: number;
  cacheWritePer1M?: number;
}

export interface SupportedModelInfo extends ModelPricing {
  key: string;
  cacheReadPer1M: number;
}

export const KNOWN_MODELS: Record<string, ModelPricing> = {
  // Anthropic Claude 4.x & 3.x
  'claude-opus-4-6': {
    provider: 'anthropic',
    name: 'Claude Opus 4.6',
    promptPerMillion: 5.0,
    completionPerMillion: 25.0,
    cacheReadPerMillion: 0.50,
    cacheWritePerMillion: 6.25,
    contextWindow: 1_000_000
  },
  'claude-sonnet-4-6': {
    provider: 'anthropic',
    name: 'Claude Sonnet 4.6',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.30,
    cacheWritePerMillion: 3.75,
    contextWindow: 1_000_000
  },
  'claude-opus-4-5': {
    provider: 'anthropic',
    name: 'Claude Opus 4.5',
    promptPerMillion: 5.0,
    completionPerMillion: 25.0,
    cacheReadPerMillion: 0.50,
    cacheWritePerMillion: 6.25,
    contextWindow: 200_000
  },
  'claude-sonnet-4-5': {
    provider: 'anthropic',
    name: 'Claude Sonnet 4.5',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.30,
    cacheWritePerMillion: 3.75,
    contextWindow: 200_000
  },
  'claude-haiku-4-5': {
    provider: 'anthropic',
    name: 'Claude Haiku 4.5',
    promptPerMillion: 1.0,
    completionPerMillion: 5.0,
    cacheReadPerMillion: 0.10,
    cacheWritePerMillion: 1.25,
    contextWindow: 200_000
  },
  'claude-opus-4': {
    provider: 'anthropic',
    name: 'Claude Opus 4',
    promptPerMillion: 15.0,
    completionPerMillion: 75.0,
    cacheReadPerMillion: 1.50,
    cacheWritePerMillion: 18.75,
    contextWindow: 200_000
  },
  'claude-sonnet-4': {
    provider: 'anthropic',
    name: 'Claude Sonnet 4',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.30,
    cacheWritePerMillion: 3.75,
    contextWindow: 200_000
  },
  'claude-3.7-sonnet': {
    provider: 'anthropic',
    name: 'Claude 3.7 Sonnet',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.30,
    contextWindow: 200_000
  },
  'claude-3.5-sonnet': {
    provider: 'anthropic',
    name: 'Claude 3.5 Sonnet',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.30,
    contextWindow: 200_000
  },
  'claude-3.5-haiku': {
    provider: 'anthropic',
    name: 'Claude 3.5 Haiku',
    promptPerMillion: 0.80,
    completionPerMillion: 4.0,
    cacheReadPerMillion: 0.08,
    contextWindow: 200_000
  },
  'claude-3-opus': {
    provider: 'anthropic',
    name: 'Claude 3 Opus',
    promptPerMillion: 15.0,
    completionPerMillion: 75.0,
    cacheReadPerMillion: 1.50,
    contextWindow: 200_000
  },

  // OpenAI GPT-5, GPT-4.1, GPT-4o & o-series
  'gpt-5': {
    provider: 'openai',
    name: 'GPT-5',
    promptPerMillion: 1.25,
    completionPerMillion: 10.0,
    cacheReadPerMillion: 0.125,
    contextWindow: 400_000
  },
  'gpt-5-mini': {
    provider: 'openai',
    name: 'GPT-5 Mini',
    promptPerMillion: 0.25,
    completionPerMillion: 2.0,
    cacheReadPerMillion: 0.025,
    contextWindow: 400_000
  },
  'gpt-5-nano': {
    provider: 'openai',
    name: 'GPT-5 Nano',
    promptPerMillion: 0.05,
    completionPerMillion: 0.40,
    cacheReadPerMillion: 0.005,
    contextWindow: 400_000
  },
  'gpt-4.1': {
    provider: 'openai',
    name: 'GPT-4.1',
    promptPerMillion: 2.0,
    completionPerMillion: 8.0,
    cacheReadPerMillion: 0.50,
    contextWindow: 1_000_000
  },
  'gpt-4.1-mini': {
    provider: 'openai',
    name: 'GPT-4.1 Mini',
    promptPerMillion: 0.40,
    completionPerMillion: 1.60,
    cacheReadPerMillion: 0.10,
    contextWindow: 1_000_000
  },
  'gpt-4.1-nano': {
    provider: 'openai',
    name: 'GPT-4.1 Nano',
    promptPerMillion: 0.10,
    completionPerMillion: 0.40,
    cacheReadPerMillion: 0.025,
    contextWindow: 1_000_000
  },
  'gpt-4o': {
    provider: 'openai',
    name: 'GPT-4o',
    promptPerMillion: 2.5,
    completionPerMillion: 10.0,
    cacheReadPerMillion: 1.25,
    contextWindow: 128_000
  },
  'gpt-4o-mini': {
    provider: 'openai',
    name: 'GPT-4o Mini',
    promptPerMillion: 0.15,
    completionPerMillion: 0.6,
    cacheReadPerMillion: 0.075,
    contextWindow: 128_000
  },
  'gpt-4.5-preview': {
    provider: 'openai',
    name: 'GPT-4.5 Preview',
    promptPerMillion: 75.0,
    completionPerMillion: 150.0,
    cacheReadPerMillion: 37.5,
    contextWindow: 128_000
  },
  o3: {
    provider: 'openai',
    name: 'OpenAI o3',
    promptPerMillion: 2.0,
    completionPerMillion: 8.0,
    cacheReadPerMillion: 0.50,
    contextWindow: 200_000
  },
  'o4-mini': {
    provider: 'openai',
    name: 'OpenAI o4-mini',
    promptPerMillion: 1.10,
    completionPerMillion: 4.40,
    cacheReadPerMillion: 0.275,
    contextWindow: 200_000
  },
  o1: {
    provider: 'openai',
    name: 'OpenAI o1',
    promptPerMillion: 15.0,
    completionPerMillion: 60.0,
    cacheReadPerMillion: 7.5,
    contextWindow: 200_000
  },
  'o1-mini': {
    provider: 'openai',
    name: 'OpenAI o1-mini',
    promptPerMillion: 1.10,
    completionPerMillion: 4.40,
    cacheReadPerMillion: 0.55,
    contextWindow: 128_000
  },
  'o3-mini': {
    provider: 'openai',
    name: 'OpenAI o3-mini',
    promptPerMillion: 1.10,
    completionPerMillion: 4.40,
    cacheReadPerMillion: 0.55,
    contextWindow: 200_000
  },

  // Google Gemini 2.5, 2.0 & 1.5
  'gemini-2.5-pro': {
    provider: 'google',
    name: 'Gemini 2.5 Pro',
    promptPerMillion: 1.25,
    completionPerMillion: 10.0,
    cacheReadPerMillion: 0.3125,
    contextWindow: 1_000_000
  },
  'gemini-2.5-flash': {
    provider: 'google',
    name: 'Gemini 2.5 Flash',
    promptPerMillion: 0.30,
    completionPerMillion: 2.50,
    cacheReadPerMillion: 0.075,
    contextWindow: 1_000_000
  },
  'gemini-2.5-flash-lite': {
    provider: 'google',
    name: 'Gemini 2.5 Flash-Lite',
    promptPerMillion: 0.10,
    completionPerMillion: 0.40,
    cacheReadPerMillion: 0.025,
    contextWindow: 1_000_000
  },
  'gemini-2.0-flash': {
    provider: 'google',
    name: 'Gemini 2.0 Flash',
    promptPerMillion: 0.10,
    completionPerMillion: 0.40,
    cacheReadPerMillion: 0.025,
    contextWindow: 1_000_000
  },
  'gemini-2.0-pro': {
    provider: 'google',
    name: 'Gemini 2.0 Pro',
    promptPerMillion: 1.25,
    completionPerMillion: 5.0,
    cacheReadPerMillion: 0.3125,
    contextWindow: 2_000_000
  },
  'gemini-1.5-pro': {
    provider: 'google',
    name: 'Gemini 1.5 Pro',
    promptPerMillion: 3.5,
    completionPerMillion: 10.5,
    contextWindow: 1_000_000
  },
  'gemini-1.5-flash': {
    provider: 'google',
    name: 'Gemini 1.5 Flash',
    promptPerMillion: 0.075,
    completionPerMillion: 0.30,
    contextWindow: 1_000_000
  },

  // DeepSeek, xAI & Meta
  'deepseek-v3.2': {
    provider: 'deepseek',
    name: 'DeepSeek-V3.2',
    promptPerMillion: 0.28,
    completionPerMillion: 0.42,
    cacheReadPerMillion: 0.028,
    contextWindow: 128_000
  },
  'deepseek-chat': {
    provider: 'deepseek',
    name: 'DeepSeek-V3',
    promptPerMillion: 0.27,
    completionPerMillion: 1.10,
    cacheReadPerMillion: 0.07,
    contextWindow: 64_000
  },
  'deepseek-reasoner': {
    provider: 'deepseek',
    name: 'DeepSeek-R1',
    promptPerMillion: 0.55,
    completionPerMillion: 2.19,
    cacheReadPerMillion: 0.14,
    contextWindow: 64_000
  },
  'grok-3': {
    provider: 'xai',
    name: 'Grok 3',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.75,
    contextWindow: 131_072
  },
  'llama-4-maverick': {
    provider: 'meta',
    name: 'Llama 4 Maverick',
    promptPerMillion: 0.20,
    completionPerMillion: 0.60,
    contextWindow: 1_000_000
  },
  'llama-3.3-70b': {
    provider: 'meta',
    name: 'Llama 3.3 70B',
    promptPerMillion: 0.59,
    completionPerMillion: 0.79,
    contextWindow: 128_000
  },

  default: {
    provider: 'other',
    name: 'Standard LLM Benchmark',
    promptPerMillion: 3.0,
    completionPerMillion: 15.0,
    cacheReadPerMillion: 0.75,
    contextWindow: 128_000
  }
};

export interface CostEvaluation {
  modelName: string;
  estimatedCostUsd: number;
  formattedCost: string;
  contextWindow: number;
  contextUsedPct: number;
  remainingTokens: number;
  contextHealth: 'healthy' | 'warning' | 'critical';
  cacheSavingsUsd?: number;
  kvCacheSavingsUsd?: number;
}

const KNOWN_MODEL_KEYS_BY_LENGTH = Object.keys(KNOWN_MODELS)
  .filter((k) => k !== 'default')
  .sort((a, b) => b.length - a.length);

function enrichPricing(key: string, pricing: ModelPricing): SupportedModelInfo {
  const cacheRead =
    pricing.cacheReadPerMillion ??
    pricing.cacheReadPer1M ??
    Number((pricing.promptPerMillion * 0.25).toFixed(4));
  const cacheWrite = pricing.cacheWritePerMillion ?? pricing.cacheWritePer1M;

  return {
    ...pricing,
    key,
    cacheReadPerMillion: pricing.cacheReadPerMillion ?? cacheRead,
    cacheReadPer1M: cacheRead,
    ...(cacheWrite !== undefined ? { cacheWritePer1M: cacheWrite } : {})
  };
}

/**
 * Resolves pricing metadata for a model key (supporting exact matches,
 * Claude dot/dash normalization, and dated model ID prefixes).
 */
export function getModelPricing(modelKey = 'default'): SupportedModelInfo {
  const normalized = (modelKey || 'default').trim().toLowerCase();

  if (KNOWN_MODELS[normalized]) {
    return enrichPricing(normalized, KNOWN_MODELS[normalized]);
  }

  // Normalize Claude dot/dash variants (e.g. claude-3-5-sonnet -> claude-3.5-sonnet)
  const dotVariant = normalized.replace(/-(\d)-(\d)/g, '-$1.$2');
  if (KNOWN_MODELS[dotVariant]) {
    return enrichPricing(dotVariant, KNOWN_MODELS[dotVariant]);
  }

  // Match longest known model prefix for dated snapshots (e.g. gpt-4o-2024-11-20)
  for (const key of KNOWN_MODEL_KEYS_BY_LENGTH) {
    if (
      normalized.startsWith(`${key}-`) ||
      dotVariant.startsWith(`${key}-`) ||
      normalized.startsWith(`${key}:`)
    ) {
      return enrichPricing(key, KNOWN_MODELS[key]);
    }
  }

  return enrichPricing('default', KNOWN_MODELS.default);
}

/**
 * Lists all supported model definitions with context windows and cache-read pricing.
 */
export function listSupportedModels(): SupportedModelInfo[] {
  return Object.entries(KNOWN_MODELS)
    .filter(([key]) => key !== 'default')
    .map(([key, pricing]) => enrichPricing(key, pricing));
}

/**
 * Calculates financial cost and context window exhaustion percentage
 */
export function calculateSessionCost(
  metrics: {
    promptTokens?: number;
    completionTokens?: number;
    totalEstimatedTokens: number;
    cacheReadTokens?: number;
    cacheWriteTokens?: number;
    reasoningTokens?: number;
  },
  modelKey = 'default'
): CostEvaluation {
  const model = getModelPricing(modelKey);

  const cacheReadCount = metrics.cacheReadTokens || 0;
  const cacheWriteCount = metrics.cacheWriteTokens || 0;
  const regularPromptCount =
    metrics.promptTokens !== undefined
      ? Math.max(0, metrics.promptTokens - cacheReadCount - cacheWriteCount)
      : Math.round(metrics.totalEstimatedTokens * 0.7);

  const completionCount =
    metrics.completionTokens !== undefined
      ? metrics.completionTokens
      : metrics.totalEstimatedTokens - regularPromptCount - cacheReadCount - cacheWriteCount;

  // Standard prompt cost
  const promptCost = (regularPromptCount / 1_000_000) * model.promptPerMillion;

  // Cache read discount cost
  const cacheRate =
    model.cacheReadPerMillion !== undefined
      ? model.cacheReadPerMillion
      : model.promptPerMillion * 0.2;
  const cacheCost = (cacheReadCount / 1_000_000) * cacheRate;

  // Cache write cost (if applicable)
  const cacheWriteRate =
    model.cacheWritePerMillion !== undefined
      ? model.cacheWritePerMillion
      : model.promptPerMillion * 1.25;
  const cacheWriteCost = (cacheWriteCount / 1_000_000) * cacheWriteRate;

  // Completion cost (including reasoning tokens)
  const completionCost = (Math.max(0, completionCount) / 1_000_000) * model.completionPerMillion;

  const totalCost = promptCost + cacheCost + cacheWriteCost + completionCost;

  // Calculate savings from prompt / KV cache
  const fullPricePromptCost = (cacheReadCount / 1_000_000) * model.promptPerMillion;
  const cacheSavings = Math.max(0, fullPricePromptCost - cacheCost);
  const roundedSavings = Number(cacheSavings.toFixed(5));

  const contextUsedPct = Math.min(100, (metrics.totalEstimatedTokens / model.contextWindow) * 100);
  const remainingTokens = Math.max(0, model.contextWindow - metrics.totalEstimatedTokens);

  let contextHealth: 'healthy' | 'warning' | 'critical' = 'healthy';
  if (contextUsedPct >= 90) {
    contextHealth = 'critical';
  } else if (contextUsedPct >= 70) {
    contextHealth = 'warning';
  }

  return {
    modelName: model.name,
    estimatedCostUsd: Number(totalCost.toFixed(5)),
    formattedCost: formatUsd(totalCost),
    contextWindow: model.contextWindow,
    contextUsedPct: Number(contextUsedPct.toFixed(1)),
    remainingTokens,
    contextHealth,
    cacheSavingsUsd: cacheSavings > 0 ? roundedSavings : undefined,
    kvCacheSavingsUsd: roundedSavings
  };
}

/**
 * Formats a raw USD number into human-readable currency
 */
export function formatUsd(amount: number): string {
  if (amount < 0.001) {
    return `$${amount.toFixed(4)}`;
  }
  if (amount < 0.01) {
    return `$${amount.toFixed(3)}`;
  }
  return `$${amount.toFixed(2)}`;
}

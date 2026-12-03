/**
 * agentwire - Policy-as-Code Runtime Firewall & OAuth 2.1 Auditor
 * Zero-dependency Cedar/OPA-inspired runtime policy engine with tamper-evident
 * cryptographic receipt chains, OAuth 2.1 / RFC 9728 / RFC 8707 auditing, and
 * built-in MCP Zero-Trust rulepacks.
 */

import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, normalize, relative, resolve } from 'node:path';
import {
  PolicyArgGuard,
  PolicyContext,
  PolicyDecision,
  PolicyEffect,
  PolicyReceipt,
  PolicyRule
} from '../types.js';

export type {
  PolicyArgGuard,
  PolicyContext,
  PolicyDecision,
  PolicyEffect,
  PolicyReceipt,
  PolicyRule
};

export type PolicyRulepackName = 'strict-zero-trust' | 'mcp-standard';

export interface PolicyFirewallOptions {
  rules?: PolicyRule[];
  defaultEffect?: PolicyEffect;
  hmacSecret?: string;
  rulepack?: PolicyRulepackName;
  allowedRuleBaseDir?: string;
}

export interface ReceiptChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  brokenAtIndex?: number;
  reason?: string;
}

export interface AuthAuditFinding {
  code:
    | 'missing_bearer_token'
    | 'query_token_forbidden'
    | 'insecure_transport'
    | 'invalid_resource_indicator'
    | 'audience_mismatch'
    | 'token_expired'
    | 'pkce_s256_required'
    | 'invalid_resource_metadata'
    | 'principal_continuity_violation';
  severity: 'critical' | 'high' | 'medium';
  message: string;
  rfc?: string;
}

export interface AuthAuditOptions {
  taskId?: string;
  principal?: string;
  expectedAudience?: string;
  authFlowParams?: Record<string, string | undefined>;
}

export interface AuthAuditResult {
  compliant: boolean;
  principal?: string;
  tokenPresent: boolean;
  audienceValid: boolean;
  pkceValid: boolean;
  principalContinuityValid: boolean;
  findings: AuthAuditFinding[];
}

const GENESIS_HASH = '0'.repeat(64);
const MAX_RECEIPTS = 10_000;

const PATH_TRAVERSAL_PATTERNS: RegExp[] = [
  /(?:^|[\\/])\.\.(?:[\\/]|$)/,
  /%2e%2e(?:%2f|%5c|\/|\\|$)/i,
  /\0/,
  /\/etc\/(?:passwd|shadow|sudoers|hosts)\b/i,
  /(?:~|\/home\/[^/]+|\/root)\/\.ssh\b/i,
  /\.aws\/credentials\b/i,
  /(?:^|[\\/])\.env(?:\.[a-z0-9_-]+)?$/i,
  /[a-z]:\\windows\\system32/i
];

const SSRF_PATTERNS: RegExp[] = [
  /^https?:\/\/(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\]|::1)(?::\d+)?(?:[/?#]|$)/i,
  /^https?:\/\/169\.254\.169\.254(?::\d+)?(?:[/?#]|$)/i,
  /^https?:\/\/metadata\.google\.internal(?::\d+)?(?:[/?#]|$)/i,
  /^https?:\/\/(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:[/?#]|$)/i,
  /^(?:file|gopher|dict|ftp|ldap):\/\//i
];

const COMMAND_INJECTION_PATTERNS: RegExp[] = [
  /[;&|`]\s*(?:sh|bash|zsh|cmd|powershell|pwsh|curl|wget|nc|ncat|python|node|perl|ruby)\b/i,
  /\$\([^)]+\)/,
  /`[^`]+`/,
  /(?:^|\s)(?:rm\s+-rf\s+\/|mkfs\.|dd\s+if=|chmod\s+777\s+\/)/i,
  /\|\s*(?:sh|bash|zsh)\b/i,
  /powershell(?:\.exe)?\s+[^\n]*-(?:enc|encodedcommand)\b/i
];

const EFFECT_PRECEDENCE: Record<PolicyEffect, number> = {
  deny: 3,
  require_approval: 2,
  allow: 1
};

const BUILTIN_RULEPACKS: Record<PolicyRulepackName, { defaultEffect: PolicyEffect; rules: PolicyRule[] }> = {
  'strict-zero-trust': {
    defaultEffect: 'deny',
    rules: [
      {
        id: 'zt-deny-path-traversal',
        enabled: true,
        effect: 'deny',
        actions: ['tools/call', 'resources/*'],
        argGuards: [{ check: 'path_traversal' }],
        priority: 100,
        description: 'Block path traversal and sensitive credential path access'
      },
      {
        id: 'zt-deny-ssrf',
        enabled: true,
        effect: 'deny',
        actions: ['tools/call', 'resources/*'],
        argGuards: [{ check: 'ssrf' }],
        priority: 100,
        description: 'Block SSRF attempts targeting loopback, private networks, or cloud metadata'
      },
      {
        id: 'zt-deny-command-injection',
        enabled: true,
        effect: 'deny',
        actions: ['tools/call'],
        argGuards: [{ check: 'command_injection' }],
        priority: 100,
        description: 'Block shell command injection payloads in tool arguments'
      },
      {
        id: 'zt-approve-sampling-elicitation',
        enabled: true,
        effect: 'require_approval',
        actions: ['sampling/createMessage', 'elicitation/create'],
        priority: 80,
        description: 'Require explicit approval for server-initiated sampling or elicitation'
      },
      {
        id: 'zt-approve-high-cost',
        enabled: true,
        effect: 'require_approval',
        actions: ['*'],
        maxCostUsd: 1.0,
        priority: 70,
        description: 'Require approval when estimated operation cost exceeds $1.00'
      },
      {
        id: 'zt-allow-readonly-discovery',
        enabled: true,
        effect: 'allow',
        actions: ['tools/list', 'resources/list', 'resources/read', 'prompts/list', 'tasks/get', 'tasks/list'],
        priority: 50,
        description: 'Allow standard read-only MCP discovery and task status queries'
      }
    ]
  },
  'mcp-standard': {
    defaultEffect: 'allow',
    rules: [
      {
        id: 'std-deny-path-traversal',
        enabled: true,
        effect: 'deny',
        actions: ['tools/call', 'resources/*'],
        argGuards: [{ check: 'path_traversal' }],
        priority: 100,
        description: 'Block path traversal in tool calls and resource reads'
      },
      {
        id: 'std-deny-ssrf',
        enabled: true,
        effect: 'deny',
        actions: ['tools/call', 'resources/*'],
        argGuards: [{ check: 'ssrf' }],
        priority: 100,
        description: 'Block SSRF targeting internal or metadata endpoints'
      },
      {
        id: 'std-deny-command-injection',
        enabled: true,
        effect: 'deny',
        actions: ['tools/call'],
        argGuards: [{ check: 'command_injection' }],
        priority: 100,
        description: 'Block shell command injection in tool arguments'
      },
      {
        id: 'std-approve-elicitation',
        enabled: true,
        effect: 'require_approval',
        actions: ['elicitation/create', 'sampling/createMessage'],
        priority: 80,
        description: 'Require approval for MCP elicitation and sampling requests'
      },
      {
        id: 'std-deny-excessive-cost',
        enabled: true,
        effect: 'deny',
        actions: ['*'],
        maxCostUsd: 5.0,
        priority: 75,
        description: 'Deny operations exceeding $5.00 budget cap'
      }
    ]
  }
};

function canonicalize(value: unknown, seen = new WeakSet<object>()): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) return String(value);
    return value;
  }
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalize(item, seen));
    }
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        sorted[key] = canonicalize(v, seen);
      }
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function matchesPatternList(value: string, patterns: string[]): boolean {
  for (const pat of patterns) {
    if (pat === '*' || pat === value) return true;
    if (globToRegExp(pat).test(value)) return true;
  }
  return false;
}

function computeDecisionHash(fields: {
  receiptId: string;
  timestamp: number;
  prevReceiptHash: string;
  ruleId: string;
  effect: PolicyEffect;
  reason: string;
  action: string;
  principal?: string;
  resource?: string;
}): string {
  const payload = JSON.stringify(canonicalize(fields));
  return createHash('sha256').update(payload).digest('hex');
}

function computeHmac(decisionHash: string, secret: string): string {
  return createHmac('sha256', secret).update(decisionHash).digest('hex');
}

function extractFieldValues(args: Record<string, unknown> | undefined, field?: string): unknown[] {
  if (!args) return [];
  if (field) {
    const parts = field.split('.');
    let current: unknown = args;
    for (const part of parts) {
      if (!current || typeof current !== 'object' || !(part in (current as Record<string, unknown>))) {
        return [];
      }
      current = (current as Record<string, unknown>)[part];
    }
    return current === undefined ? [] : [current];
  }

  const collected: unknown[] = [];
  const seen = new WeakSet<object>();
  const walk = (val: unknown): void => {
    if (val === null || val === undefined) return;
    if (typeof val === 'string' || typeof val === 'number') {
      collected.push(val);
      return;
    }
    if (typeof val !== 'object') return;
    if (seen.has(val)) return;
    seen.add(val);
    if (Array.isArray(val)) {
      for (const item of val) walk(item);
    } else {
      for (const v of Object.values(val as Record<string, unknown>)) walk(v);
    }
  };
  walk(args);
  return collected;
}

function checkArgGuardViolation(guard: PolicyArgGuard, args: Record<string, unknown> | undefined): string | null {
  const values = extractFieldValues(args, guard.field);
  for (const val of values) {
    if (guard.check === 'numeric_bounds') {
      if (typeof val === 'number') {
        if (!Number.isFinite(val)) {
          return `Non-finite numeric value${guard.field ? ` in '${guard.field}'` : ''}`;
        }
        if (typeof guard.min === 'number' && val < guard.min) {
          return `Value ${val} below minimum ${guard.min}${guard.field ? ` in '${guard.field}'` : ''}`;
        }
        if (typeof guard.max === 'number' && val > guard.max) {
          return `Value ${val} exceeds maximum ${guard.max}${guard.field ? ` in '${guard.field}'` : ''}`;
        }
      }
      continue;
    }

    if (typeof val !== 'string' || val.length === 0) continue;

    if (guard.check === 'path_traversal') {
      if (PATH_TRAVERSAL_PATTERNS.some((re) => re.test(val))) {
        return `Path traversal or sensitive path detected${guard.field ? ` in '${guard.field}'` : ''}`;
      }
    } else if (guard.check === 'ssrf') {
      if (SSRF_PATTERNS.some((re) => re.test(val))) {
        return `SSRF target detected${guard.field ? ` in '${guard.field}'` : ''}`;
      }
    } else if (guard.check === 'command_injection') {
      if (COMMAND_INJECTION_PATTERNS.some((re) => re.test(val))) {
        return `Command injection pattern detected${guard.field ? ` in '${guard.field}'` : ''}`;
      }
    } else if (guard.check === 'regex' && guard.pattern) {
      try {
        const re = new RegExp(guard.pattern, 'i');
        if (re.test(val)) {
          return `Argument matched forbidden pattern '${guard.pattern}'${guard.field ? ` in '${guard.field}'` : ''}`;
        }
      } catch {
        // Ignore invalid user-supplied regex
      }
    }
  }
  return null;
}

function getHeader(
  headers: Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  const lower = name.toLowerCase();
  for (const [key, val] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) {
      if (Array.isArray(val)) return val[0];
      return val;
    }
  }
  return undefined;
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(padded, 'base64').toString('utf-8');
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function isLocalhostUrl(url: URL): boolean {
  const host = url.hostname.toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
}

function parseScalar(raw: string): unknown {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map((item) => parseScalar(item));
  }
  return trimmed;
}

/**
 * Lightweight zero-dependency parser for YAML-like policy rule files.
 */
function parseYamlLikeRules(content: string): PolicyRule[] {
  const lines = content.split(/\r?\n/);
  const rules: Array<Record<string, unknown>> = [];
  let currentRule: Record<string, unknown> | null = null;
  let currentListKey: string | null = null;

  for (const rawLine of lines) {
    const commentIdx = rawLine.indexOf('#');
    const line = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).replace(/\s+$/, '');
    if (!line.trim()) continue;
    if (line.trim() === 'rules:' || line.trim() === '---') continue;

    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();

    if (trimmed.startsWith('- ') && indent <= 4 && !trimmed.slice(2).trim().startsWith('{')) {
      const rest = trimmed.slice(2).trim();
      if (rest.includes(':')) {
        currentRule = {};
        rules.push(currentRule);
        currentListKey = null;
        const colonIdx = rest.indexOf(':');
        const k = rest.slice(0, colonIdx).trim();
        const v = rest.slice(colonIdx + 1).trim();
        if (v) {
          currentRule[k] = parseScalar(v);
        } else {
          currentRule[k] = [];
          currentListKey = k;
        }
        continue;
      }
    }

    if (!currentRule) continue;

    if (trimmed.startsWith('- ') && currentListKey) {
      const itemText = trimmed.slice(2).trim();
      const targetList = currentRule[currentListKey];
      if (Array.isArray(targetList)) {
        if (itemText.includes(':')) {
          const obj: Record<string, unknown> = {};
          const parts = itemText.split(',');
          for (const p of parts) {
            const cIdx = p.indexOf(':');
            if (cIdx > 0) {
              obj[p.slice(0, cIdx).trim()] = parseScalar(p.slice(cIdx + 1));
            }
          }
          targetList.push(obj);
        } else {
          targetList.push(parseScalar(itemText));
        }
      }
      continue;
    }

    const colonIdx = trimmed.indexOf(':');
    if (colonIdx > 0) {
      const key = trimmed.slice(0, colonIdx).trim();
      const val = trimmed.slice(colonIdx + 1).trim();
      if (!val) {
        currentRule[key] = [];
        currentListKey = key;
      } else {
        currentRule[key] = parseScalar(val);
        currentListKey = null;
      }
    }
  }

  return rules as unknown as PolicyRule[];
}

export class PolicyFirewall {
  private rules: PolicyRule[] = [];
  private defaultEffect: PolicyEffect;
  private readonly hmacSecret?: string;
  private readonly allowedRuleBaseDir?: string;
  private receipts: PolicyReceipt[] = [];
  private lastReceiptHash: string = GENESIS_HASH;
  private taskPrincipals: Map<string, string> = new Map();

  constructor(options: PolicyFirewallOptions = {}) {
    this.defaultEffect = options.defaultEffect ?? 'allow';
    this.hmacSecret = options.hmacSecret;
    this.allowedRuleBaseDir = options.allowedRuleBaseDir;

    if (options.rulepack) {
      this.loadRulepack(options.rulepack);
    }
    if (options.rules && options.rules.length > 0) {
      this.setRules([...this.rules, ...options.rules]);
    }
  }

  public static getBuiltinRulepack(name: PolicyRulepackName): {
    defaultEffect: PolicyEffect;
    rules: PolicyRule[];
  } {
    const pack = BUILTIN_RULEPACKS[name];
    return {
      defaultEffect: pack.defaultEffect,
      rules: pack.rules.map((r) => ({
        ...r,
        actions: [...r.actions],
        principals: r.principals ? [...r.principals] : undefined,
        argGuards: r.argGuards ? r.argGuards.map((g) => ({ ...g })) : undefined
      }))
    };
  }

  public loadRulepack(name: PolicyRulepackName): void {
    const pack = PolicyFirewall.getBuiltinRulepack(name);
    this.defaultEffect = pack.defaultEffect;
    this.setRules(pack.rules);
  }

  public setDefaultEffect(effect: PolicyEffect): void {
    this.defaultEffect = effect;
  }

  public getDefaultEffect(): PolicyEffect {
    return this.defaultEffect;
  }

  public setRules(rules: PolicyRule[]): void {
    this.rules = rules.map((r) => ({ ...r }));
  }

  public addRule(rule: PolicyRule): void {
    this.rules = [...this.rules.filter((r) => r.id !== rule.id), { ...rule }];
  }

  public removeRule(ruleId: string): boolean {
    const prevLen = this.rules.length;
    this.rules = this.rules.filter((r) => r.id !== ruleId);
    return this.rules.length < prevLen;
  }

  public getRules(): PolicyRule[] {
    return this.rules.map((r) => ({ ...r }));
  }

  public getReceipts(): PolicyReceipt[] {
    return [...this.receipts];
  }

  /**
   * Loads policy rules from a JSON or YAML-like file with path safety checks.
   */
  public loadRulesFromFile(filePath: string, options?: { append?: boolean }): PolicyRule[] {
    if (!filePath || typeof filePath !== 'string' || filePath.includes('\0')) {
      throw new Error('Invalid policy rule file path');
    }

    const normalized = normalize(filePath);
    const resolved = isAbsolute(normalized) ? normalized : resolve(process.cwd(), normalized);

    if (this.allowedRuleBaseDir) {
      const base = resolve(this.allowedRuleBaseDir);
      const rel = relative(base, resolved);
      if (rel.startsWith('..') || isAbsolute(rel)) {
        throw new Error(`Policy file path '${filePath}' escapes allowed base directory`);
      }
    } else if (filePath.includes('..')) {
      throw new Error(`Relative traversal segments ('..') are not permitted in policy file path: '${filePath}'`);
    }

    if (!existsSync(resolved)) {
      throw new Error(`Policy rule file not found: ${resolved}`);
    }
    const stat = statSync(resolved);
    if (!stat.isFile()) {
      throw new Error(`Policy rule path is not a regular file: ${resolved}`);
    }

    const raw = readFileSync(resolved, 'utf-8').trim();
    if (!raw) {
      return [];
    }

    let parsed: unknown;
    if (resolved.endsWith('.json') || raw.startsWith('{') || raw.startsWith('[')) {
      parsed = JSON.parse(raw);
    } else {
      parsed = parseYamlLikeRules(raw);
    }

    const rawList = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).rules)
        ? ((parsed as Record<string, unknown>).rules as unknown[])
        : [];

    const validRules: PolicyRule[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== 'object') continue;
      const candidate = item as Partial<PolicyRule>;
      if (
        typeof candidate.id === 'string' &&
        (candidate.effect === 'allow' || candidate.effect === 'deny' || candidate.effect === 'require_approval') &&
        Array.isArray(candidate.actions)
      ) {
        validRules.push(candidate as PolicyRule);
      }
    }

    if (options?.append) {
      this.setRules([...this.rules, ...validRules]);
    } else {
      this.setRules(validRules);
    }
    return validRules;
  }

  /**
   * Evaluates a PolicyContext against configured rules and returns a PolicyDecision
   * backed by a tamper-evident cryptographic PolicyReceipt.
   */
  public evaluate(ctx: PolicyContext): PolicyDecision {
    const activeRules = this.rules
      .filter((r) => r.enabled !== false)
      .sort((a, b) => {
        const prioDiff = (b.priority ?? 0) - (a.priority ?? 0);
        if (prioDiff !== 0) return prioDiff;
        return EFFECT_PRECEDENCE[b.effect] - EFFECT_PRECEDENCE[a.effect];
      });

    let matchedRule: PolicyRule | undefined;
    let matchedReason = '';

    for (const rule of activeRules) {
      const matchResult = this.matchRule(rule, ctx);
      if (matchResult.matched) {
        matchedRule = rule;
        matchedReason = matchResult.reason;
        break;
      }
    }

    const effect: PolicyEffect = matchedRule ? matchedRule.effect : this.defaultEffect;
    const ruleId = matchedRule ? matchedRule.id : 'default';
    const reason = matchedRule
      ? matchedReason
      : `No explicit rule matched action '${ctx.action}'; applied default effect '${this.defaultEffect}'`;

    const receipt = this.issueReceipt({
      ruleId,
      effect,
      reason,
      action: ctx.action,
      principal: ctx.principal,
      resource: ctx.resource ?? ctx.toolName
    });

    return {
      allowed: effect === 'allow',
      effect,
      ruleId,
      reason,
      receipt,
      requiresApproval: effect === 'require_approval'
    };
  }

  private matchRule(rule: PolicyRule, ctx: PolicyContext): { matched: boolean; reason: string } {
    if (!matchesPatternList(ctx.action, rule.actions)) {
      return { matched: false, reason: '' };
    }

    if (rule.principals && rule.principals.length > 0) {
      if (!ctx.principal || !matchesPatternList(ctx.principal, rule.principals)) {
        return { matched: false, reason: '' };
      }
    }

    const targetResource = ctx.resource ?? ctx.toolName ?? '';
    if (rule.resourcePattern) {
      if (!targetResource || !globToRegExp(rule.resourcePattern).test(targetResource)) {
        return { matched: false, reason: '' };
      }
    }

    if (typeof rule.maxCostUsd === 'number') {
      const cost = typeof ctx.estimatedCostUsd === 'number' ? ctx.estimatedCostUsd : 0;
      if (rule.effect === 'allow') {
        if (cost > rule.maxCostUsd) {
          return { matched: false, reason: '' };
        }
      } else {
        if (cost <= rule.maxCostUsd) {
          return { matched: false, reason: '' };
        }
        return {
          matched: true,
          reason:
            rule.description ||
            `Estimated cost $${cost.toFixed(4)} exceeds limit $${rule.maxCostUsd.toFixed(4)} (rule '${rule.id}')`
        };
      }
    }

    if (rule.argGuards && rule.argGuards.length > 0) {
      const violations: string[] = [];
      for (const guard of rule.argGuards) {
        const violation = checkArgGuardViolation(guard, ctx.args);
        if (violation) {
          violations.push(violation);
        }
      }

      if (rule.effect === 'allow') {
        if (violations.length > 0) {
          return { matched: false, reason: '' };
        }
      } else {
        if (violations.length === 0) {
          return { matched: false, reason: '' };
        }
        return {
          matched: true,
          reason: `${rule.description ? `${rule.description}: ` : ''}${violations[0]}`
        };
      }
    }

    return {
      matched: true,
      reason: rule.description || `Matched policy rule '${rule.id}' (${rule.effect})`
    };
  }

  private issueReceipt(fields: {
    ruleId: string;
    effect: PolicyEffect;
    reason: string;
    action: string;
    principal?: string;
    resource?: string;
  }): PolicyReceipt {
    const receiptId = `rcpt_${randomUUID()}`;
    const timestamp = Date.now();
    const prevReceiptHash = this.lastReceiptHash;
    const decisionHash = computeDecisionHash({
      receiptId,
      timestamp,
      prevReceiptHash,
      ruleId: fields.ruleId,
      effect: fields.effect,
      reason: fields.reason,
      action: fields.action,
      principal: fields.principal,
      resource: fields.resource
    });

    const receipt: PolicyReceipt = {
      receiptId,
      timestamp,
      decisionHash,
      prevReceiptHash,
      ...(this.hmacSecret ? { hmac: computeHmac(decisionHash, this.hmacSecret) } : {}),
      ruleId: fields.ruleId,
      effect: fields.effect,
      reason: fields.reason,
      action: fields.action,
      ...(fields.principal !== undefined ? { principal: fields.principal } : {}),
      ...(fields.resource !== undefined ? { resource: fields.resource } : {})
    };

    this.lastReceiptHash = decisionHash;
    this.receipts.push(receipt);
    if (this.receipts.length > MAX_RECEIPTS) {
      this.receipts.splice(0, this.receipts.length - MAX_RECEIPTS);
    }

    return receipt;
  }

  public verifyReceiptChain(receipts?: PolicyReceipt[]): ReceiptChainVerificationResult {
    return PolicyFirewall.verifyReceiptChain(receipts ?? this.receipts, this.hmacSecret);
  }

  /**
   * Verifies hash-chain continuity, decisionHash integrity, and optional HMAC signatures
   * across an ordered sequence of PolicyReceipts.
   */
  public static verifyReceiptChain(
    receipts: PolicyReceipt[],
    hmacSecret?: string
  ): ReceiptChainVerificationResult {
    if (!Array.isArray(receipts) || receipts.length === 0) {
      return { valid: true, checkedCount: 0 };
    }

    let expectedPrevHash = receipts[0].prevReceiptHash === GENESIS_HASH ? GENESIS_HASH : receipts[0].prevReceiptHash;

    for (let i = 0; i < receipts.length; i++) {
      const r = receipts[i];
      if (r.prevReceiptHash !== expectedPrevHash) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtIndex: i,
          reason: `Receipt ${i} (${r.receiptId}) prevReceiptHash mismatch`
        };
      }

      const recomputed = computeDecisionHash({
        receiptId: r.receiptId,
        timestamp: r.timestamp,
        prevReceiptHash: r.prevReceiptHash,
        ruleId: r.ruleId,
        effect: r.effect,
        reason: r.reason,
        action: r.action,
        principal: r.principal,
        resource: r.resource
      });

      if (recomputed !== r.decisionHash) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtIndex: i,
          reason: `Receipt ${i} (${r.receiptId}) decisionHash tampered`
        };
      }

      if (hmacSecret) {
        if (!r.hmac) {
          return {
            valid: false,
            checkedCount: i,
            brokenAtIndex: i,
            reason: `Receipt ${i} (${r.receiptId}) missing required HMAC`
          };
        }
        const expectedHmac = computeHmac(r.decisionHash, hmacSecret);
        const actualBuf = Buffer.from(r.hmac, 'hex');
        const expectedBuf = Buffer.from(expectedHmac, 'hex');
        if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
          return {
            valid: false,
            checkedCount: i,
            brokenAtIndex: i,
            reason: `Receipt ${i} (${r.receiptId}) HMAC verification failed`
          };
        }
      }

      expectedPrevHash = r.decisionHash;
    }

    return { valid: true, checkedCount: receipts.length };
  }

  /**
   * OAuth 2.1 / RFC 9728 (Protected Resource Metadata) / RFC 8707 (Resource Indicators) Auditor.
   * Validates Bearer token presence, resource/audience binding, PKCE S256, and task principal continuity.
   */
  public auditAuthContext(
    headers: Record<string, string | string[] | undefined>,
    targetUrl: string,
    method = 'POST',
    options: AuthAuditOptions = {}
  ): AuthAuditResult {
    const findings: AuthAuditFinding[] = [];
    let tokenPresent = false;
    let audienceValid = true;
    let pkceValid = true;
    let principalContinuityValid = true;
    let resolvedPrincipal = options.principal ?? getHeader(headers, 'x-agent-principal');

    let parsedTarget: URL | null = null;
    try {
      parsedTarget = new URL(targetUrl);
      if (parsedTarget.protocol !== 'https:' && !isLocalhostUrl(parsedTarget)) {
        findings.push({
          code: 'insecure_transport',
          severity: 'high',
          message: `OAuth 2.1 requires HTTPS for non-loopback target '${targetUrl}'`,
          rfc: 'OAuth 2.1 Section 1.5'
        });
      }
      if (parsedTarget.searchParams.has('access_token')) {
        findings.push({
          code: 'query_token_forbidden',
          severity: 'critical',
          message: 'Bearer token must not be transmitted in URI query parameters',
          rfc: 'OAuth 2.1 Section 5.1.2'
        });
      }
    } catch {
      findings.push({
        code: 'invalid_resource_indicator',
        severity: 'medium',
        message: `Target URL '${targetUrl}' is not a valid absolute URI`,
        rfc: 'RFC 8707'
      });
    }

    // 1. Bearer token presence & JWT claim inspection
    const authHeader = getHeader(headers, 'authorization');
    const bearerMatch = authHeader ? /^Bearer\s+([^\s]+)$/i.exec(authHeader.trim()) : null;
    if (!bearerMatch || !bearerMatch[1]) {
      findings.push({
        code: 'missing_bearer_token',
        severity: 'critical',
        message: 'Missing or malformed Authorization: Bearer <token> header',
        rfc: 'OAuth 2.1 Section 5'
      });
    } else {
      tokenPresent = true;
      const jwtClaims = decodeJwtPayload(bearerMatch[1]);
      if (jwtClaims) {
        if (!resolvedPrincipal) {
          const sub = jwtClaims.sub ?? jwtClaims.client_id;
          if (typeof sub === 'string' && sub.trim()) {
            resolvedPrincipal = sub.trim();
          }
        }

        if (typeof jwtClaims.exp === 'number' && jwtClaims.exp * 1000 < Date.now()) {
          audienceValid = false;
          findings.push({
            code: 'token_expired',
            severity: 'high',
            message: 'Bearer JWT token is expired (exp claim in the past)',
            rfc: 'OAuth 2.1'
          });
        }

        const expectedAud = options.expectedAudience ?? (parsedTarget ? parsedTarget.origin : undefined);
        const tokenAud = jwtClaims.aud ?? jwtClaims.resource;
        if (expectedAud && tokenAud !== undefined) {
          const audList = Array.isArray(tokenAud) ? tokenAud.map(String) : [String(tokenAud)];
          const audMatches = audList.some(
            (a) => a === expectedAud || a === targetUrl || (parsedTarget && a.startsWith(parsedTarget.origin))
          );
          if (!audMatches) {
            audienceValid = false;
            findings.push({
              code: 'audience_mismatch',
              severity: 'critical',
              message: `Token audience [${audList.join(', ')}] does not match target resource '${expectedAud}'`,
              rfc: 'RFC 8707'
            });
          }
        }
      }
    }

    // 2. RFC 8707 resource parameter check
    const resourceParam = options.authFlowParams?.resource;
    if (resourceParam !== undefined) {
      try {
        const resUrl = new URL(resourceParam);
        if (resUrl.hash) {
          audienceValid = false;
          findings.push({
            code: 'invalid_resource_indicator',
            severity: 'high',
            message: 'RFC 8707 resource indicator must not contain a fragment component',
            rfc: 'RFC 8707 Section 2'
          });
        } else if (options.expectedAudience && !resourceParam.startsWith(options.expectedAudience)) {
          audienceValid = false;
          findings.push({
            code: 'audience_mismatch',
            severity: 'critical',
            message: `RFC 8707 resource parameter '${resourceParam}' does not match expected audience '${options.expectedAudience}'`,
            rfc: 'RFC 8707'
          });
        }
      } catch {
        audienceValid = false;
        findings.push({
          code: 'invalid_resource_indicator',
          severity: 'high',
          message: `RFC 8707 resource parameter '${resourceParam}' is not a valid absolute URI`,
          rfc: 'RFC 8707 Section 2'
        });
      }
    }

    // 3. RFC 9728 Protected Resource Metadata header check (when present)
    const wwwAuth = getHeader(headers, 'www-authenticate');
    if (wwwAuth) {
      const metaMatch = /resource_metadata="([^"]+)"/i.exec(wwwAuth);
      if (metaMatch) {
        try {
          const metaUrl = new URL(metaMatch[1]);
          if (metaUrl.protocol !== 'https:' && !isLocalhostUrl(metaUrl)) {
            findings.push({
              code: 'invalid_resource_metadata',
              severity: 'high',
              message: 'RFC 9728 resource_metadata URL must use HTTPS',
              rfc: 'RFC 9728 Section 5.1'
            });
          }
        } catch {
          findings.push({
            code: 'invalid_resource_metadata',
            severity: 'medium',
            message: 'Malformed resource_metadata URI in WWW-Authenticate header',
            rfc: 'RFC 9728 Section 5.1'
          });
        }
      }
    }

    // 4. OAuth 2.1 PKCE S256 check
    if (options.authFlowParams) {
      const { code_challenge, code_challenge_method, grant_type } = options.authFlowParams;
      if (
        code_challenge !== undefined ||
        code_challenge_method !== undefined ||
        grant_type === 'authorization_code'
      ) {
        if (code_challenge_method !== 'S256') {
          pkceValid = false;
          findings.push({
            code: 'pkce_s256_required',
            severity: 'critical',
            message: `OAuth 2.1 requires PKCE code_challenge_method='S256' (got '${code_challenge_method ?? 'none'}')`,
            rfc: 'OAuth 2.1 Section 4.1.1'
          });
        }
      }
    }

    // 5. Principal continuity for tasks/*
    const isTaskMethod = method.startsWith('tasks/') || Boolean(options.taskId);
    if (isTaskMethod && options.taskId) {
      const existingPrincipal = this.taskPrincipals.get(options.taskId);
      if (!resolvedPrincipal) {
        principalContinuityValid = false;
        findings.push({
          code: 'principal_continuity_violation',
          severity: 'high',
          message: `Task '${options.taskId}' accessed without an identifiable principal`,
          rfc: 'MCP Tasks Authorization'
        });
      } else if (!existingPrincipal) {
        this.taskPrincipals.set(options.taskId, resolvedPrincipal);
      } else if (existingPrincipal !== resolvedPrincipal) {
        principalContinuityValid = false;
        findings.push({
          code: 'principal_continuity_violation',
          severity: 'critical',
          message: `Principal continuity violation for task '${options.taskId}': expected '${existingPrincipal}', got '${resolvedPrincipal}'`,
          rfc: 'MCP Tasks Authorization'
        });
      }
    }

    return {
      compliant: findings.length === 0,
      principal: resolvedPrincipal,
      tokenPresent,
      audienceValid,
      pkceValid,
      principalContinuityValid,
      findings
    };
  }
}

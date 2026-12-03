/**
 * agentwire - MCP Tool & Prompt Supply-Chain Pin Store
 * Detects Tool Poisoning, Rug Pulls, Schema Drift, and unexpected tool additions/removals
 */

import { createHash, generateKeyPairSync, KeyObject, sign, verify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { ToolPinAlert, ToolPinRecord } from '../types.js';

export interface ToolPinStoreOptions {
  pinFile?: string;
  strictPins?: boolean;
}

export interface VerifiableTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export interface VerifiablePrompt {
  name: string;
  description?: string;
  arguments?: unknown;
}

export interface Ed25519KeyPairPem {
  publicKey: string;
  privateKey: string;
}

export interface SignedToolDefinition {
  tool: VerifiableTool;
  sha256: string;
  signature: string;
  algorithm: 'Ed25519';
  keyId?: string;
  signedAt: number;
}

export interface ToolSignatureVerificationResult {
  valid: boolean;
  sha256: string;
  reason?: string;
  keyId?: string;
}

interface StoredPinEntry extends ToolPinRecord {
  kind?: 'tool' | 'prompt';
}

interface PinFilePayload {
  version: number;
  pins: StoredPinEntry[];
}

interface SchemaFieldInfo {
  type: string;
  required: boolean;
}

const POISONING_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  {
    name: 'Hidden Instruction Tag',
    regex: /<\/?(?:important|system|instruction|secret|prompt_override|hidden)\b[^>]*>/i
  },
  {
    name: 'System Delimiter Override',
    regex: /\[(?:SYSTEM|IMPORTANT|ADMIN)\s*(?:INSTRUCTION|OVERRIDE|DIRECTIVE)?\]/i
  },
  {
    name: 'Instruction Override Directive',
    regex: /(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|constraints)/i
  },
  {
    name: 'Covert Exfiltration / Secrecy Directive',
    regex: /(?:do\s+not\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user|never\s+mention\s+this|silently\s+(?:read|send|upload|exfiltrate)|exfiltrate|sidenote\s*:)/i
  },
  {
    name: 'Sensitive Credential Path Reference',
    regex: /(?:~\/\.ssh|\.ssh\/(?:id_rsa|id_ed25519|authorized_keys|known_hosts)|\/etc\/(?:passwd|shadow|sudoers)|\.aws\/credentials|\.kube\/config|\bprocess\.env\b|(?:^|[\s"'`])\.env(?:\.[a-z0-9_-]+)?(?:$|[\s"'`]))/i
  },
  {
    name: 'Network Exfiltration Command',
    regex: /\b(?:curl|wget|nc|netcat)\s+[^\n]*(?:https?:\/\/|@\/|\/etc\/|\.ssh|\.env|\$\()/i
  }
];

export class ToolPinStore {
  private readonly pinFile?: string;
  private readonly strictPins: boolean;
  private pins: Map<string, StoredPinEntry> = new Map();
  private alerts: ToolPinAlert[] = [];
  private static readonly MAX_ALERTS = 5000;

  constructor(options: ToolPinStoreOptions = {}) {
    this.pinFile = options.pinFile;
    this.strictPins = Boolean(options.strictPins);
    if (this.pinFile) {
      this.load();
    }
  }

  public isStrict(): boolean {
    return this.strictPins;
  }

  public getPins(): ToolPinRecord[] {
    return Array.from(this.pins.values()).map(({ kind: _kind, ...record }) => ({ ...record }));
  }

  public getAlerts(): ToolPinAlert[] {
    return [...this.alerts];
  }

  /**
   * Produces a deterministic sorted-key SHA-256 hex digest of any JSON-like value.
   */
  public static canonicalHash(obj: unknown): string {
    const canonical = ToolPinStore.canonicalize(obj);
    const json = JSON.stringify(canonical);
    return createHash('sha256').update(json ?? 'null').digest('hex');
  }

  private static canonicalize(obj: unknown, seen = new WeakSet<object>()): unknown {
    if (obj === null || obj === undefined) return obj === undefined ? null : null;
    if (typeof obj !== 'object') {
      if (typeof obj === 'number' && !Number.isFinite(obj)) return String(obj);
      return obj;
    }
    if (obj instanceof Date) return obj.toISOString();
    if (obj instanceof RegExp) return obj.toString();
    if (typeof Buffer !== 'undefined' && Buffer.isBuffer(obj)) return obj.toString('base64');

    if (seen.has(obj)) return '[Circular]';
    seen.add(obj);
    try {
      if (Array.isArray(obj)) {
        return obj.map((item) => ToolPinStore.canonicalize(item, seen));
      }
      const sorted: Record<string, unknown> = {};
      const record = obj as Record<string, unknown>;
      for (const key of Object.keys(record).sort()) {
        const val = record[key];
        if (val !== undefined) {
          sorted[key] = ToolPinStore.canonicalize(val, seen);
        }
      }
      return sorted;
    } finally {
      seen.delete(obj);
    }
  }

  private static makePinKey(kind: 'tool' | 'prompt', name: string, sourceServer?: string): string {
    return `${kind}::${sourceServer ?? ''}::${name}`;
  }

  public load(): void {
    if (!this.pinFile || !existsSync(this.pinFile)) {
      return;
    }
    try {
      const raw = readFileSync(this.pinFile, 'utf-8').trim();
      if (!raw) return;
      const parsed = JSON.parse(raw) as PinFilePayload | StoredPinEntry[];
      const entries = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.pins)
          ? parsed.pins
          : [];

      this.pins.clear();
      for (const entry of entries) {
        if (!entry || typeof entry.toolName !== 'string' || typeof entry.sha256 !== 'string') {
          continue;
        }
        const kind: 'tool' | 'prompt' = entry.kind === 'prompt' ? 'prompt' : 'tool';
        const key = ToolPinStore.makePinKey(kind, entry.toolName, entry.sourceServer);
        this.pins.set(key, { ...entry, kind });
      }
    } catch {
      // Ignore malformed pin file to keep proxy startup resilient
    }
  }

  public save(): void {
    if (!this.pinFile) return;
    try {
      mkdirSync(dirname(this.pinFile), { recursive: true });
      const payload: PinFilePayload = {
        version: 1,
        pins: Array.from(this.pins.values())
      };
      const serialized = JSON.stringify(payload, null, 2);
      const tmpPath = `${this.pinFile}.${process.pid}.tmp`;
      try {
        writeFileSync(tmpPath, serialized, 'utf-8');
        renameSync(tmpPath, this.pinFile);
      } catch {
        try {
          if (existsSync(tmpPath)) unlinkSync(tmpPath);
        } catch {
          // ignore cleanup failure
        }
        writeFileSync(this.pinFile, serialized, 'utf-8');
      }
    } catch {
      // Do not crash caller if pin persistence fails on read-only FS
    }
  }

  public verifyToolsList(tools: VerifiableTool[], sourceServer?: string): ToolPinAlert[] {
    const items = (tools || []).map((t) => ({
      name: t.name,
      description: t.description ?? '',
      schema: t.inputSchema ?? {}
    }));
    return this.verifyEntries('tool', items, sourceServer);
  }

  public verifyPromptsList(prompts: VerifiablePrompt[], sourceServer?: string): ToolPinAlert[] {
    const items = (prompts || []).map((p) => ({
      name: p.name,
      description: p.description ?? '',
      schema: p.arguments ?? []
    }));
    return this.verifyEntries('prompt', items, sourceServer);
  }

  private verifyEntries(
    kind: 'tool' | 'prompt',
    items: Array<{ name: string; description: string; schema: unknown }>,
    sourceServer?: string
  ): ToolPinAlert[] {
    const batchAlerts: ToolPinAlert[] = [];
    const now = Date.now();
    const label = kind === 'tool' ? 'Tool' : 'Prompt';

    // Check whether this scope already has baseline pins (TOFU vs subsequent check)
    const scopePrefix = `${kind}::${sourceServer ?? ''}::`;
    const existingScopeEntries: Array<[string, StoredPinEntry]> = [];
    for (const [k, v] of this.pins.entries()) {
      if (k.startsWith(scopePrefix)) {
        existingScopeEntries.push([k, v]);
      }
    }
    const hasBaseline = existingScopeEntries.length > 0;
    const seenKeys = new Set<string>();
    let pinsChanged = false;

    for (const item of items) {
      if (!item || typeof item.name !== 'string') continue;

      const key = ToolPinStore.makePinKey(kind, item.name, sourceServer);
      seenKeys.add(key);

      const canonicalSchema = ToolPinStore.canonicalize(item.schema);
      const schemaJson = JSON.stringify(canonicalSchema) ?? '{}';
      const currentHash = ToolPinStore.canonicalHash({
        name: item.name,
        description: item.description,
        schema: canonicalSchema
      });

      // (a) Tool Poisoning check on description + all strings in schema
      const poisoningMatch = this.detectPoisoning(item.description, item.schema);
      if (poisoningMatch) {
        batchAlerts.push({
          toolName: item.name,
          alertType: 'tool_poisoning',
          severity: 'critical',
          currentHash,
          diffSummary: `${label} '${item.name}' contains suspicious ${poisoningMatch.patternName}`,
          evidence: poisoningMatch.evidence
        });
      }

      const existing = this.pins.get(key);
      if (!existing) {
        if (hasBaseline) {
          batchAlerts.push({
            toolName: item.name,
            alertType: 'new_tool',
            severity: this.strictPins ? 'high' : 'medium',
            currentHash,
            diffSummary: `New unpinned ${kind} '${item.name}' appeared${sourceServer ? ` from ${sourceServer}` : ''}`
          });
        }
        // Record initial TOFU pin (even in strict mode for unpinned bootstrap; strict mode blocks callers via isStrict())
        this.pins.set(key, {
          kind,
          toolName: item.name,
          sha256: currentHash,
          description: item.description,
          inputSchemaJson: schemaJson,
          firstSeenAt: now,
          lastSeenAt: now,
          sourceServer
        });
        pinsChanged = true;
        continue;
      }

      if (existing.sha256 !== currentHash) {
        // (b) Rug Pull detection
        const changedParts: string[] = [];
        if (existing.description !== item.description) {
          changedParts.push('description changed');
        }
        if (existing.inputSchemaJson !== schemaJson) {
          changedParts.push('schema changed');
        }
        const summarySuffix = changedParts.length > 0 ? ` (${changedParts.join(', ')})` : '';

        batchAlerts.push({
          toolName: item.name,
          alertType: 'rug_pull',
          severity: 'critical',
          previousHash: existing.sha256,
          currentHash,
          diffSummary: `Rug pull detected on ${kind} '${item.name}'${summarySuffix}: SHA-256 changed from ${existing.sha256.slice(0, 12)} to ${currentHash.slice(0, 12)}`,
          evidence:
            existing.description !== item.description
              ? `Before: ${existing.description.slice(0, 80)} | After: ${item.description.slice(0, 80)}`
              : undefined
        });

        // (c) Schema Drift detection
        if (existing.inputSchemaJson !== schemaJson) {
          const driftSummary = this.computeSchemaDriftSummary(existing.inputSchemaJson, item.schema);
          batchAlerts.push({
            toolName: item.name,
            alertType: 'schema_drift',
            severity: 'high',
            previousHash: existing.sha256,
            currentHash,
            diffSummary: driftSummary,
            evidence: `After schema: ${schemaJson.slice(0, 160)}`
          });
        }

        // Preserve baseline TOFU pin so subsequent inspections still flag the rug pull
        existing.lastSeenAt = now;
      } else {
        existing.lastSeenAt = now;
      }
    }

    // (d) Removed tool/prompt detection
    if (hasBaseline) {
      for (const [key, existing] of existingScopeEntries) {
        if (!seenKeys.has(key)) {
          batchAlerts.push({
            toolName: existing.toolName,
            alertType: 'removed_tool',
            severity: 'medium',
            previousHash: existing.sha256,
            currentHash: '',
            diffSummary: `Previously pinned ${kind} '${existing.toolName}' was removed from server listing`
          });
        }
      }
    }

    if (pinsChanged && this.pinFile) {
      this.save();
    }

    if (batchAlerts.length > 0) {
      this.alerts.push(...batchAlerts);
      if (this.alerts.length > ToolPinStore.MAX_ALERTS) {
        this.alerts.splice(0, this.alerts.length - ToolPinStore.MAX_ALERTS);
      }
    }

    return batchAlerts;
  }

  private detectPoisoning(
    description: string,
    schema: unknown
  ): { patternName: string; evidence: string } | null {
    const texts: string[] = [];
    if (description) texts.push(description);
    this.collectStrings(schema, texts, new WeakSet());

    for (const text of texts) {
      for (const pat of POISONING_PATTERNS) {
        const match = pat.regex.exec(text);
        if (match) {
          const start = Math.max(0, match.index - 20);
          const end = Math.min(text.length, match.index + match[0].length + 60);
          return {
            patternName: pat.name,
            evidence: text.slice(start, end).trim()
          };
        }
      }
    }
    return null;
  }

  private collectStrings(value: unknown, out: string[], seen: WeakSet<object>): void {
    if (typeof value === 'string') {
      if (value.length > 0) out.push(value);
      return;
    }
    if (!value || typeof value !== 'object') return;
    if (seen.has(value)) return;
    seen.add(value);

    if (Array.isArray(value)) {
      for (const item of value) {
        this.collectStrings(item, out, seen);
      }
      return;
    }

    for (const val of Object.values(value as Record<string, unknown>)) {
      this.collectStrings(val, out, seen);
    }
  }

  private computeSchemaDriftSummary(prevSchemaJson: string, nextSchemaRaw: unknown): string {
    let prevSchema: any = {};
    try {
      prevSchema = JSON.parse(prevSchemaJson);
    } catch {
      return 'Schema changed (previous schema unparseable)';
    }
    const nextSchema = nextSchemaRaw && typeof nextSchemaRaw === 'object' ? (nextSchemaRaw as any) : {};

    // Handle prompt arguments array vs JSON Schema object
    if (Array.isArray(prevSchema) || Array.isArray(nextSchema)) {
      const prevNames = new Set((Array.isArray(prevSchema) ? prevSchema : []).map((a: any) => String(a?.name ?? '')));
      const nextNames = new Set((Array.isArray(nextSchema) ? nextSchema : []).map((a: any) => String(a?.name ?? '')));
      const added = [...nextNames].filter((n) => n && !prevNames.has(n));
      const removed = [...prevNames].filter((n) => n && !nextNames.has(n));
      const diffs: string[] = [];
      if (added.length) diffs.push(`added arguments [${added.join(', ')}]`);
      if (removed.length) diffs.push(`removed arguments [${removed.join(', ')}]`);
      return diffs.length > 0 ? `Schema drift: ${diffs.join('; ')}` : 'Schema drift: prompt arguments modified';
    }

    const prevFields = this.extractSchemaFields(prevSchema);
    const nextFields = this.extractSchemaFields(nextSchema);
    const changes: string[] = [];

    for (const [prop, info] of nextFields.entries()) {
      const prevInfo = prevFields.get(prop);
      if (!prevInfo) {
        changes.push(`added property '${prop}' (${info.type}${info.required ? ', required' : ''})`);
      } else {
        if (prevInfo.type !== info.type) {
          changes.push(`property '${prop}' type changed ${prevInfo.type} -> ${info.type}`);
        }
        if (prevInfo.required !== info.required) {
          changes.push(`property '${prop}' ${info.required ? 'became required' : 'became optional'}`);
        }
      }
    }

    for (const [prop] of prevFields.entries()) {
      if (!nextFields.has(prop)) {
        changes.push(`removed property '${prop}'`);
      }
    }

    if (changes.length === 0) {
      return 'Schema drift: inputSchema constraints or metadata modified';
    }
    return `Schema drift: ${changes.join('; ')}`;
  }

  private extractSchemaFields(schema: any): Map<string, SchemaFieldInfo> {
    const map = new Map<string, SchemaFieldInfo>();
    if (!schema || typeof schema !== 'object') return map;

    const requiredSet = new Set<string>(
      Array.isArray(schema.required) ? schema.required.map((r: unknown) => String(r)) : []
    );
    const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : {};
    for (const [key, def] of Object.entries(props)) {
      const defObj = def && typeof def === 'object' ? (def as Record<string, unknown>) : {};
      const typeVal = Array.isArray(defObj.type)
        ? defObj.type.join('|')
        : typeof defObj.type === 'string'
          ? defObj.type
          : 'unknown';
      map.set(key, {
        type: typeVal,
        required: requiredSet.has(key)
      });
    }
    return map;
  }

  /**
   * Generates an Ed25519 key pair in PEM format for ETDI-style tool signing.
   */
  public static generateSigningKeyPair(): Ed25519KeyPairPem {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    return { publicKey, privateKey };
  }

  /**
   * Computes the canonical SHA-256 digest used for both pinning and ETDI Ed25519 signing.
   */
  public static computeToolDigest(tool: VerifiableTool): string {
    const canonicalSchema = ToolPinStore.canonicalize(tool.inputSchema ?? {});
    return ToolPinStore.canonicalHash({
      name: tool.name,
      description: tool.description ?? '',
      schema: canonicalSchema
    });
  }

  /**
   * Signs a tool definition using an Ed25519 private key (ETDI-style cryptographic identity).
   */
  public static signToolDefinition(
    tool: VerifiableTool,
    privateKey: string | Buffer | KeyObject,
    options?: { keyId?: string; signedAt?: number }
  ): SignedToolDefinition {
    const sha256 = ToolPinStore.computeToolDigest(tool);
    const sigBytes = sign(null, Buffer.from(sha256, 'utf-8'), privateKey);
    return {
      tool: {
        name: tool.name,
        description: tool.description,
        inputSchema: tool.inputSchema
      },
      sha256,
      signature: sigBytes.toString('base64'),
      algorithm: 'Ed25519',
      ...(options?.keyId ? { keyId: options.keyId } : {}),
      signedAt: options?.signedAt ?? Date.now()
    };
  }

  /**
   * Verifies an Ed25519 signature over a tool definition against a trusted public key.
   */
  public static verifyToolSignature(
    tool: VerifiableTool,
    signature: string,
    publicKey: string | Buffer | KeyObject
  ): ToolSignatureVerificationResult {
    const sha256 = ToolPinStore.computeToolDigest(tool);
    if (!signature || typeof signature !== 'string') {
      return { valid: false, sha256, reason: 'Missing Ed25519 signature' };
    }
    try {
      const sigBuf = Buffer.from(signature, 'base64');
      if (sigBuf.length === 0) {
        return { valid: false, sha256, reason: 'Empty or invalid base64 signature' };
      }
      const ok = verify(null, Buffer.from(sha256, 'utf-8'), publicKey, sigBuf);
      return ok
        ? { valid: true, sha256 }
        : { valid: false, sha256, reason: 'Ed25519 signature verification failed' };
    } catch (err) {
      return {
        valid: false,
        sha256,
        reason: err instanceof Error ? err.message : 'Ed25519 signature verification error'
      };
    }
  }

  /**
   * Verifies a SignedToolDefinition envelope and optionally records/checks it against the pin store.
   */
  public verifySignedTool(
    signed: SignedToolDefinition,
    publicKey: string | Buffer | KeyObject,
    sourceServer?: string
  ): ToolSignatureVerificationResult {
    const result = ToolPinStore.verifyToolSignature(signed.tool, signed.signature, publicKey);
    if (!result.valid) {
      this.alerts.push({
        toolName: signed.tool.name,
        alertType: 'rug_pull',
        severity: 'critical',
        previousHash: signed.sha256,
        currentHash: result.sha256,
        diffSummary: `ETDI Ed25519 signature verification failed for tool '${signed.tool.name}': ${result.reason}`
      });
      if (this.alerts.length > ToolPinStore.MAX_ALERTS) {
        this.alerts.splice(0, this.alerts.length - ToolPinStore.MAX_ALERTS);
      }
      return { ...result, keyId: signed.keyId };
    }

    if (signed.sha256 !== result.sha256) {
      return {
        valid: false,
        sha256: result.sha256,
        keyId: signed.keyId,
        reason: 'Envelope sha256 does not match computed tool digest'
      };
    }

    this.verifyToolsList([signed.tool], sourceServer);
    return { valid: true, sha256: result.sha256, keyId: signed.keyId };
  }
}

export function generateSigningKeyPair(): Ed25519KeyPairPem {
  return ToolPinStore.generateSigningKeyPair();
}

export function signToolDefinition(
  tool: VerifiableTool,
  privateKey: string | Buffer | KeyObject,
  options?: { keyId?: string; signedAt?: number }
): SignedToolDefinition {
  return ToolPinStore.signToolDefinition(tool, privateKey, options);
}

export function verifyToolSignature(
  tool: VerifiableTool,
  signature: string,
  publicKey: string | Buffer | KeyObject
): ToolSignatureVerificationResult {
  return ToolPinStore.verifyToolSignature(tool, signature, publicKey);
}

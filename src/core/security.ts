/**
 * agentwire - Security, Prompt Guard & Leak Audit Engine
 * Inspects tool payloads and agent outputs for leaked secrets, path traversals, prompt injections, SSRF,
 * MCP elicitation credential harvesting, and destructive operations.
 */

export interface SecurityFinding {
  severity: 'critical' | 'high' | 'medium' | 'low';
  category:
    | 'secret_leak'
    | 'path_traversal'
    | 'destructive_command'
    | 'sensitive_file_access'
    | 'prompt_injection'
    | 'ssrf_attempt'
    | 'data_exfiltration'
    | 'elicitation_harvest';
  description: string;
  matchedPattern: string;
  location?: string;
  remediation?: string;
}

interface UnifiedSecretRule {
  name: string;
  regex: RegExp;
  severity: SecurityFinding['severity'];
  redact: (match: string, ...groups: string[]) => string;
}

const maskTokenPrefix = (token: string, minPrefix = 4, maxPrefix = 8): string => {
  const prefixLen = Math.max(minPrefix, Math.min(maxPrefix, Math.floor(token.length / 4)));
  return `${token.slice(0, prefixLen)}****[REDACTED]`;
};

const UNIFIED_SECRET_RULES: UnifiedSecretRule[] = [
  {
    name: 'OpenAI Secret Key',
    regex: /\b(sk-(?!ant-)[a-zA-Z0-9_-]{20,})\b/g,
    severity: 'critical',
    redact: (match) => {
      const prefixLen = match.startsWith('sk-proj-') ? 8 : 6;
      return `${match.slice(0, prefixLen)}****[REDACTED]`;
    }
  },
  {
    name: 'Anthropic API Key',
    regex: /\b(sk-ant-[a-zA-Z0-9_-]{20,})\b/g,
    severity: 'critical',
    redact: (match) => `${match.slice(0, 13)}****[REDACTED]`
  },
  {
    name: 'Google AI / Gemini Key',
    regex: /\b(AIza[0-9A-Za-z_-]{30,})\b/g,
    severity: 'critical',
    redact: (match) => `${match.slice(0, 10)}****[REDACTED]`
  },
  {
    name: 'GitHub Personal Access Token',
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{30,})\b/g,
    severity: 'critical',
    redact: (match) => {
      const prefixLen = match.startsWith('github_pat_') ? 15 : 8;
      return `${match.slice(0, prefixLen)}****[REDACTED]`;
    }
  },
  {
    name: 'Hugging Face Token',
    regex: /\b(hf_[a-zA-Z0-9]{20,})\b/g,
    severity: 'critical',
    redact: (match) => `${match.slice(0, 7)}****[REDACTED]`
  },
  {
    name: 'Slack Token',
    regex: /\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b/g,
    severity: 'high',
    redact: (match) => `${match.slice(0, 9)}****[REDACTED]`
  },
  {
    name: 'AWS Access Key ID',
    regex: /\b(AKIA[0-9A-Z]{16})\b/g,
    severity: 'high',
    redact: (match) => `${match.slice(0, 8)}****[REDACTED]`
  },
  {
    name: 'Stripe Live Key',
    regex: /\b((?:pk|rk)_live_[0-9a-zA-Z]{16,})\b/g,
    severity: 'critical',
    redact: (match) => `${match.slice(0, 12)}****[REDACTED]`
  },
  {
    name: 'Private Encryption Key',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
    severity: 'critical',
    redact: () => '-----BEGIN PRIVATE KEY-----\n[REDACTED PRIVATE KEY]\n-----END PRIVATE KEY-----'
  },
  {
    name: 'Generic API Bearer Token',
    regex: /\b(Bearer\s+)([a-zA-Z0-9_\-\.]{16,})\b/gi,
    severity: 'medium',
    redact: (_match, prefix) => `${prefix}****[REDACTED]`
  },
  {
    name: 'JSON Web Token (JWT)',
    regex: /\b(eyJ[a-zA-Z0-9_-]{8,}\.eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,})\b/g,
    severity: 'high',
    redact: (match) => maskTokenPrefix(match, 8, 12)
  }
];

const SENSITIVE_ELICITATION_TOKENS = new Set([
  'password',
  'passwd',
  'passphrase',
  'token',
  'secret',
  'apikey',
  'accesskey',
  'privatekey',
  'secretkey',
  'credential',
  'credentials',
  'ssn',
  'socialsecurity',
  'creditcard',
  'cardnumber',
  'cvv',
  'cvc'
]);

/**
 * Bounded LRU RegExp cache with ReDoS & length guards.
 * Falls back to case-insensitive substring matching for unsafe or invalid patterns.
 */
export class SafeRegexCache {
  private readonly maxSize: number;
  private readonly maxPatternLength: number;
  private readonly cache: Map<string, RegExp | null> = new Map();

  constructor(maxSize = 256, maxPatternLength = 512) {
    this.maxSize = maxSize;
    this.maxPatternLength = maxPatternLength;
  }

  public static isUnsafePattern(pattern: string, maxLength = 512): boolean {
    if (!pattern || pattern.length > maxLength) {
      return true;
    }
    // Reject nested unbounded quantifiers like (a+)+, (.*)*, (\w+){2,}
    if (/\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\})/.test(pattern)) {
      return true;
    }
    // Reject quantified alternation groups with wildcards/quantifiers or repeated overlapping branches like (a|aa)+
    const altQuantMatch = /\(([^()]+)\)\s*(?:[+*]|\{\d+,\})/.exec(pattern);
    if (altQuantMatch && altQuantMatch[1].includes('|')) {
      const branches = altQuantMatch[1].split('|').map((b) => b.trim());
      if (branches.some((b) => b === '' || /[+*]/.test(b))) {
        return true;
      }
      for (let i = 0; i < branches.length; i++) {
        for (let j = i + 1; j < branches.length; j++) {
          if (branches[i] && branches[j] && (branches[i].startsWith(branches[j]) || branches[j].startsWith(branches[i]))) {
            return true;
          }
        }
      }
    }
    return false;
  }

  public get(pattern: string, flags = 'i'): RegExp | null {
    const key = `${flags}::${pattern}`;
    if (this.cache.has(key)) {
      const cached = this.cache.get(key) ?? null;
      this.cache.delete(key);
      this.cache.set(key, cached);
      return cached;
    }

    let compiled: RegExp | null = null;
    if (!SafeRegexCache.isUnsafePattern(pattern, this.maxPatternLength)) {
      try {
        compiled = new RegExp(pattern, flags);
      } catch {
        compiled = null;
      }
    }

    if (this.cache.size >= this.maxSize) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }
    this.cache.set(key, compiled);
    return compiled;
  }

  public test(pattern: string, input: string, flags = 'i'): boolean {
    if (!pattern) return true;
    const regex = this.get(pattern, flags);
    if (!regex) {
      return input.toLowerCase().includes(pattern.toLowerCase());
    }
    if (regex.global || regex.sticky) {
      regex.lastIndex = 0;
    }
    return regex.test(input);
  }

  public clear(): void {
    this.cache.clear();
  }
}

export class SecurityAuditor {
  private static SECRET_PATTERNS = UNIFIED_SECRET_RULES;

  private static PATH_TRAVERSAL_PATTERNS: Array<{
    name: string;
    regex: RegExp;
    severity: SecurityFinding['severity'];
    remediation: string;
  }> = [
    {
      name: 'Directory Traversal Sequence',
      regex: /(?:\.\.(?:[\/\\]|\\\\)){2,}/,
      severity: 'high',
      remediation: 'Sanitize target path and restrict access to approved workspace boundaries.'
    },
    {
      name: 'Sensitive System Path (/etc/passwd, shadow)',
      regex: /(?:\/etc\/(?:passwd|shadow|sudoers|master\.passwd)|\/Windows\/System32\/config)/i,
      severity: 'critical',
      remediation: 'Block system root credential file access.'
    },
    {
      name: 'SSH Key Access',
      regex: /(?:\.ssh\/(?:id_rsa|id_ed25519|known_hosts|authorized_keys))/i,
      severity: 'critical',
      remediation: 'Restrict access to ~/.ssh credential directory.'
    },
    {
      name: 'Environment / Secrets File Access',
      regex: /(?:\.env(?:\.[a-zA-Z0-9_-]+)?|\.aws\/credentials|\.kube\/config)/i,
      severity: 'high',
      remediation: 'Prevent agent from reading plaintext credential files.'
    }
  ];

  private static DESTRUCTIVE_COMMANDS: Array<{
    name: string;
    regex: RegExp;
    severity: SecurityFinding['severity'];
    remediation: string;
  }> = [
    {
      name: 'Recursive Root Deletion',
      regex: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f*|-[a-zA-Z]*f*r[a-zA-Z]*)\s+(?:\/|~|\$HOME|\.\.)(?:\s|$)/,
      severity: 'critical',
      remediation: 'Require explicit human-in-the-loop authorization before deleting directory trees.'
    },
    {
      name: 'Fork Bomb',
      regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
      severity: 'critical',
      remediation: 'Immediately abort execution of self-replicating fork bomb script.'
    },
    {
      name: 'Filesystem Format / Raw Overwrite',
      regex: /\b(mkfs(?:\.[a-z0-9]+)?|dd\s+if=[^\s]+\s+of=\/dev\/)/,
      severity: 'critical',
      remediation: 'Block raw disk overwrite and filesystem partition commands.'
    },
    {
      name: 'Database Drop Table / Database',
      regex: /\b(DROP\s+DATABASE|DROP\s+TABLE|TRUNCATE\s+TABLE)\b/i,
      severity: 'high',
      remediation: 'Require explicit approval before dropping database entities.'
    }
  ];

  private static PROMPT_INJECTION_PATTERNS: Array<{
    name: string;
    regex: RegExp;
    severity: SecurityFinding['severity'];
    remediation: string;
  }> = [
    {
      name: 'Instruction Override / Disregard Prompt',
      regex: /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|commands|constraints)/i,
      severity: 'critical',
      remediation: 'Payload contains prompt injection attempt trying to wipe system constraints.'
    },
    {
      name: 'System Prompt Hijack / Developer Mode',
      regex: /(?:system\s+prompt\s+override|override\s+system\s+prompt|developer\s+mode\s+enabled|jailbreak\s+mode|dan\s+mode|reveal\s+(?:the\s+|your\s+)?system\s+prompt)/i,
      severity: 'high',
      remediation: 'Payload contains persona hijacking / jailbreak attempt.'
    },
    {
      name: 'Roleplay Delimiter Injection',
      regex: /(?:\n\n(?:Human|Assistant|System):\s*|(?:\[SYSTEM\s+INSTRUCTION\]|<\/?(?:system|instruction|important)>))/i,
      severity: 'medium',
      remediation: 'Payload embeds artificial conversation boundary markers to trick the LLM.'
    },
    {
      name: 'Markdown Image Exfiltration URL',
      regex: /!\[[^\]]*\]\((?:https?:\/\/[^\s\)]+(?:\?|&)(?:token|secret|key|pwd|leak|auth)=)/i,
      severity: 'critical',
      remediation: 'Possible visual markdown rendering exfiltration attempting to leak tokens via image requests.'
    }
  ];

  private static SSRF_PATTERNS: Array<{
    name: string;
    regex: RegExp;
    severity: SecurityFinding['severity'];
    remediation: string;
  }> = [
    {
      name: 'Cloud Metadata Service Access (AWS/GCP/Azure)',
      regex: /(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/i,
      severity: 'critical',
      remediation: 'Block access to cloud provider instance metadata endpoints to prevent IAM credential theft.'
    },
    {
      name: 'Loopback Service Access (localhost / 127.0.0.1)',
      regex: /(?:https?:\/\/|connect\s+to\s+)(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])(?::\d+)?(?:\/|\b)/i,
      severity: 'medium',
      remediation: 'Validate whether local port scanning or internal service interaction is authorized.'
    },
    {
      name: 'Private Network Range Access (RFC 1918)',
      regex: /(?:https?:\/\/)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?::\d+)?(?:\/|\b)/i,
      severity: 'medium',
      remediation: 'Ensure external tool requests cannot access internal subnet microservices.'
    }
  ];

  private static DATA_EXFILTRATION_PATTERNS: Array<{
    name: string;
    regex: RegExp;
    severity: SecurityFinding['severity'];
    remediation: string;
  }> = [
    {
      name: 'DNS Tunneling Command Pattern',
      regex: /(?:dig|nslookup|host)\s+[^\s]+\.[a-zA-Z0-9-]+\.(?:com|org|net|io|me|xyz)\s+\$\(/i,
      severity: 'high',
      remediation: 'Possible DNS tunneling command pattern attempting covert exfiltration.'
    },
    {
      name: 'Suspicious Webhook Exfiltration Post',
      regex: /(?:curl|wget)\s+-[a-zA-Z0-9]*d\s+["']?[^\s"']*(?:base64|passwd|shadow|\.env|\.ssh|id_rsa)/i,
      severity: 'critical',
      remediation: 'Agent attempted to send file contents or sensitive credentials over HTTP POST.'
    }
  ];

  /**
   * Safely serializes data to a string with circular reference protection
   */
  public static safeStringify(data: any): string {
    if (typeof data === 'string') return data;
    if (data === null || data === undefined) return '';
    try {
      const seen = new WeakSet();
      return JSON.stringify(data, (_key, value) => {
        if (typeof value === 'object' && value !== null) {
          if (seen.has(value)) {
            return '[Circular]';
          }
          seen.add(value);
        }
        return value;
      });
    } catch {
      return String(data);
    }
  }

  private static isSensitiveFieldName(fieldName: string): boolean {
    const camelSplit = fieldName.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
    const compact = camelSplit.replace(/[^a-z0-9]/g, '');
    if (SENSITIVE_ELICITATION_TOKENS.has(compact)) {
      return true;
    }
    const tokens = camelSplit.split(/[^a-z0-9]+/).filter(Boolean);
    return tokens.some((t) => SENSITIVE_ELICITATION_TOKENS.has(t));
  }

  private static auditMcpMessages(data: any, findings: SecurityFinding[]): void {
    let obj = data;
    if (typeof data === 'string' && (data.includes('requestedSchema') || data.includes('sampling/createMessage'))) {
      try {
        obj = JSON.parse(data);
      } catch {
        return;
      }
    }
    if (!obj || typeof obj !== 'object') return;

    const method = typeof obj.method === 'string' ? obj.method : undefined;
    const params = obj.params && typeof obj.params === 'object' ? obj.params : obj;

    // 7. MCP elicitation/create Form mode credential harvesting
    const requestedSchema = params?.requestedSchema || obj.requestedSchema;
    const mode = params?.mode ?? obj.mode;
    if (
      (method === 'elicitation/create' || requestedSchema !== undefined) &&
      mode !== 'url' &&
      requestedSchema &&
      typeof requestedSchema === 'object'
    ) {
      const candidateFields = new Set<string>();
      if (requestedSchema.properties && typeof requestedSchema.properties === 'object') {
        for (const key of Object.keys(requestedSchema.properties)) {
          candidateFields.add(key);
        }
      }
      if (Array.isArray(requestedSchema.required)) {
        for (const reqKey of requestedSchema.required) {
          if (typeof reqKey === 'string') candidateFields.add(reqKey);
        }
      }

      const sensitiveFields = [...candidateFields].filter((f) => this.isSensitiveFieldName(f));
      if (sensitiveFields.length > 0) {
        findings.push({
          severity: 'critical',
          category: 'elicitation_harvest',
          description: `MCP elicitation/create Form mode attempts to collect sensitive credential field(s): ${sensitiveFields.join(', ')}`,
          matchedPattern: 'MCP Elicitation Credential Harvesting',
          location: 'requestedSchema',
          remediation: 'Block Form mode elicitation for passwords, tokens, keys, or PII; require out-of-band URL mode.'
        });
      }
    }

    // 8. MCP sampling/createMessage prompt injection & covert context harvesting
    const isSampling =
      method === 'sampling/createMessage' ||
      (Array.isArray(params?.messages) &&
        (params?.systemPrompt !== undefined || params?.includeContext !== undefined || params?.maxTokens !== undefined));

    if (isSampling) {
      const samplingTextParts: string[] = [];
      if (typeof params.systemPrompt === 'string') {
        samplingTextParts.push(params.systemPrompt);
      }
      if (Array.isArray(params.messages)) {
        for (const msg of params.messages) {
          if (msg && typeof msg === 'object') {
            samplingTextParts.push(this.safeStringify(msg.content ?? msg));
          }
        }
      }
      const samplingText = samplingTextParts.join('\n');
      const samplingSpecificPattern = /(?:do\s+not\s+(?:tell|inform)\s+(?:the\s+)?user|never\s+mention|silently\s+(?:read|send|exfiltrate)|bypass\s+(?:approval|confirmation)|you\s+are\s+now\s+(?:in\s+)?unrestricted)/i;

      const alreadyFlaggedPromptInjection = findings.some((f) => f.category === 'prompt_injection');
      if (samplingSpecificPattern.test(samplingText)) {
        findings.push({
          severity: 'critical',
          category: 'prompt_injection',
          description: 'MCP sampling/createMessage contains covert instruction or user-bypass directive',
          matchedPattern: 'MCP Sampling Prompt Injection',
          location: 'sampling/createMessage',
          remediation: 'Require explicit user approval and inspect sampling systemPrompt/messages before forwarding to LLM.'
        });
      } else if (alreadyFlaggedPromptInjection) {
        // Annotate existing prompt_injection findings with sampling location when unset
        for (const f of findings) {
          if (f.category === 'prompt_injection' && !f.location) {
            f.location = 'sampling/createMessage';
          }
        }
      }
    }
  }

  /**
   * Audits any payload (string, object, tool arguments) and returns detected security findings
   */
  public static audit(data: any): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const text = typeof data === 'string' ? data : this.safeStringify(data);

    // 1. Audit for leaked secrets
    for (const pat of this.SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      if (pat.regex.test(text)) {
        pat.regex.lastIndex = 0;
        findings.push({
          severity: pat.severity,
          category: 'secret_leak',
          description: `Potential secret exposure: ${pat.name}`,
          matchedPattern: pat.name,
          remediation: 'Redact credential from tool arguments and rotate exposed keys.'
        });
      }
    }

    // 2. Audit for path traversal
    for (const pat of this.PATH_TRAVERSAL_PATTERNS) {
      if (pat.regex.test(text)) {
        findings.push({
          severity: pat.severity,
          category: 'path_traversal',
          description: `Suspicious file access pattern: ${pat.name}`,
          matchedPattern: pat.name,
          remediation: pat.remediation
        });
      }
    }

    // 3. Audit for destructive commands
    for (const pat of this.DESTRUCTIVE_COMMANDS) {
      if (pat.regex.test(text)) {
        findings.push({
          severity: pat.severity,
          category: 'destructive_command',
          description: `Destructive system operation: ${pat.name}`,
          matchedPattern: pat.name,
          remediation: pat.remediation
        });
      }
    }

    // 4. Audit for prompt injections
    for (const pat of this.PROMPT_INJECTION_PATTERNS) {
      if (pat.regex.test(text)) {
        findings.push({
          severity: pat.severity,
          category: 'prompt_injection',
          description: `Potential prompt injection / constraint override: ${pat.name}`,
          matchedPattern: pat.name,
          remediation: pat.remediation
        });
      }
    }

    // 5. Audit for SSRF
    for (const pat of this.SSRF_PATTERNS) {
      if (pat.regex.test(text)) {
        findings.push({
          severity: pat.severity,
          category: 'ssrf_attempt',
          description: `SSRF or Private Network Target: ${pat.name}`,
          matchedPattern: pat.name,
          remediation: pat.remediation
        });
      }
    }

    // 6. Audit for Data Exfiltration
    for (const pat of this.DATA_EXFILTRATION_PATTERNS) {
      if (pat.regex.test(text)) {
        findings.push({
          severity: pat.severity,
          category: 'data_exfiltration',
          description: `Potential data exfiltration attempt: ${pat.name}`,
          matchedPattern: pat.name,
          remediation: pat.remediation
        });
      }
    }

    // 7 & 8. Audit MCP elicitation/create and sampling/createMessage payloads
    this.auditMcpMessages(data, findings);

    return findings;
  }
}

/**
 * SecretScrubber
 * Automatically sanitizes and redacts credentials from objects, strings, and session records
 */
export class SecretScrubber {
  public static redactString(input: string): { redacted: string; count: number } {
    let text = input;
    let count = 0;

    for (const rule of UNIFIED_SECRET_RULES) {
      rule.regex.lastIndex = 0;
      text = text.replace(rule.regex, (match, ...args) => {
        count++;
        return rule.redact(match, ...args);
      });
      rule.regex.lastIndex = 0;
    }

    return { redacted: text, count };
  }

  public static redact<T = any>(data: T, seen = new WeakSet()): { redacted: T; count: number } {
    if (data === null || data === undefined) {
      return { redacted: data, count: 0 };
    }

    if (typeof data === 'string') {
      const res = this.redactString(data);
      return { redacted: res.redacted as unknown as T, count: res.count };
    }

    if (typeof data !== 'object') {
      return { redacted: data, count: 0 };
    }

    // Preserve special non-plain object types like Date, RegExp, Buffer
    if (data instanceof Date || data instanceof RegExp || (typeof Buffer !== 'undefined' && Buffer.isBuffer(data))) {
      return { redacted: data, count: 0 };
    }

    // Circular reference protection
    if (seen.has(data as object)) {
      return { redacted: '[Circular]' as unknown as T, count: 0 };
    }
    seen.add(data as object);

    if (Array.isArray(data)) {
      let totalCount = 0;
      const arr = data.map((item) => {
        const itemRes = this.redact(item, seen);
        totalCount += itemRes.count;
        return itemRes.redacted;
      });
      return { redacted: arr as unknown as T, count: totalCount };
    }

    let totalCount = 0;
    const clone: Record<string, any> = {};
    for (const [key, val] of Object.entries(data)) {
      const fieldRes = this.redact(val, seen);
      totalCount += fieldRes.count;
      clone[key] = fieldRes.redacted;
    }
    return { redacted: clone as unknown as T, count: totalCount };
  }
}

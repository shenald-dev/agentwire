/**
 * agentwire - Flight Recorder (Copy-on-Write Branching & Append-Only JSONL WAL)
 * Provides O(1) CoW time-travel branching and secret-scrubbed async Write-Ahead Logging.
 */

import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import {
  FlightRecorderStats,
  PolicyReceipt,
  TimeTravelBranch,
  WalEntry,
  WireEvent
} from '../types.js';
import { SecretScrubber } from './security.js';

export interface CowBranchNode {
  id: string;
  name: string;
  parentBranchId?: string;
  forkIndex: number;
  deltaEvents: WireEvent[];
  createdAt: number;
}

/**
 * Validates that a WAL file path does not contain null bytes or path traversal segments.
 */
export function validateSafeWalPath(walPath: string, baseDir?: string): string {
  if (typeof walPath !== 'string' || walPath.trim().length === 0) {
    throw new Error('WAL path must be a non-empty string');
  }
  if (walPath.includes('\0')) {
    throw new Error('WAL path contains invalid null byte');
  }

  const segments = walPath.split(/[\\/]+/);
  if (segments.includes('..')) {
    throw new Error(`Unsafe WAL path (path traversal rejected): ${walPath}`);
  }

  const resolved = path.resolve(baseDir || process.cwd(), walPath);
  if (baseDir) {
    const resolvedBase = path.resolve(baseDir);
    const rel = path.relative(resolvedBase, resolved);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new Error(`Unsafe WAL path escapes base directory: ${walPath}`);
    }
  }

  return resolved;
}

/**
 * Copy-on-Write Branch Manager.
 * Stores only delta events per branch and materializes full trajectories on demand in O(N).
 */
export class CowBranchManager {
  private branches: Map<string, CowBranchNode> = new Map();
  private branchOrder: string[] = [];

  constructor(createdAt = Date.now()) {
    this.initMain(createdAt);
  }

  public initMain(createdAt = Date.now()): CowBranchNode {
    const existing = this.branches.get('main');
    if (existing) return existing;

    const mainNode: CowBranchNode = {
      id: 'main',
      name: 'Main trajectory',
      forkIndex: 0,
      deltaEvents: [],
      createdAt
    };
    this.branches.set('main', mainNode);
    this.branchOrder.push('main');
    return mainNode;
  }

  public hasBranch(branchId: string): boolean {
    return this.branches.has(branchId);
  }

  public getBranch(branchId: string): CowBranchNode | undefined {
    return this.branches.get(branchId);
  }

  public getAllBranches(): CowBranchNode[] {
    return this.branchOrder
      .map((id) => this.branches.get(id))
      .filter((b): b is CowBranchNode => b !== undefined);
  }

  public appendEvent(branchId: string, event: WireEvent): void {
    let node = this.branches.get(branchId);
    if (!node) {
      node = this.initMain(event.timestamp || Date.now());
    }
    node.deltaEvents.push(event);
  }

  public fork(
    parentBranchId: string,
    forkIndex: number,
    name: string,
    branchId?: string
  ): CowBranchNode {
    if (!this.branches.has(parentBranchId)) {
      throw new Error(`Parent branch not found: ${parentBranchId}`);
    }
    if (forkIndex < 0) {
      throw new Error(`Invalid forkIndex: ${forkIndex}`);
    }

    const id = branchId || `branch_${randomUUID().slice(0, 6)}`;
    const node: CowBranchNode = {
      id,
      name,
      parentBranchId,
      forkIndex,
      deltaEvents: [],
      createdAt: Date.now()
    };
    this.branches.set(id, node);
    this.branchOrder.push(id);
    return node;
  }

  /**
   * Materializes the full event array for a branch by walking its parent chain in O(N).
   */
  public materialize(branchId: string): WireEvent[] {
    const segments: Array<{ events: WireEvent[]; count: number }> = [];
    let currId: string | undefined = branchId;
    let needed = Infinity;

    while (currId && needed > 0) {
      const node = this.branches.get(currId);
      if (!node) break;

      if (!node.parentBranchId) {
        const count = Math.min(needed, node.deltaEvents.length);
        if (count > 0) {
          segments.push({ events: node.deltaEvents, count });
        }
        break;
      }

      const inheritedCapacity = Math.max(0, node.forkIndex + 1);
      const fromParent = Math.min(needed, inheritedCapacity);
      const fromDelta = Math.min(needed - fromParent, node.deltaEvents.length);
      if (fromDelta > 0) {
        segments.push({ events: node.deltaEvents, count: fromDelta });
      }
      needed = fromParent;
      currId = node.parentBranchId;
    }

    const result: WireEvent[] = [];
    for (let i = segments.length - 1; i >= 0; i--) {
      const seg = segments[i];
      for (let j = 0; j < seg.count; j++) {
        result.push(seg.events[j]);
      }
    }
    return result;
  }

  /**
   * Converts a CoW branch node into a backward-compatible TimeTravelBranch with a lazy eventsSnapshot getter.
   */
  public toTimeTravelBranch(branchId: string, eagerSnapshot = false): TimeTravelBranch | undefined {
    const node = this.branches.get(branchId);
    if (!node) return undefined;

    const branch: TimeTravelBranch = {
      branchId: node.id,
      parentStepIndex: node.forkIndex,
      createdAt: node.createdAt,
      description: node.name,
      ...(node.parentBranchId ? { parentBranchId: node.parentBranchId } : {}),
      forkIndex: node.forkIndex,
      deltaEvents: node.deltaEvents
    };

    if (eagerSnapshot) {
      branch.eventsSnapshot = this.materialize(node.id);
    } else {
      Object.defineProperty(branch, 'eventsSnapshot', {
        enumerable: true,
        configurable: true,
        get: () => this.materialize(node.id)
      });
    }

    return branch;
  }

  /**
   * Rehydrates CoW branches from serialized TimeTravelBranch records.
   */
  public loadFromSerialized(branches: TimeTravelBranch[], activeEvents: WireEvent[], activeBranchId: string): void {
    this.branches.clear();
    this.branchOrder = [];

    if (!branches || branches.length === 0) {
      const main = this.initMain();
      main.deltaEvents = [...activeEvents];
      return;
    }

    for (const b of branches) {
      const delta = b.deltaEvents
        ? [...b.deltaEvents]
        : b.eventsSnapshot
          ? b.parentBranchId
            ? b.eventsSnapshot.slice(b.parentStepIndex + 1)
            : [...b.eventsSnapshot]
          : [];
      const node: CowBranchNode = {
        id: b.branchId,
        name: b.description || b.branchId,
        ...(b.parentBranchId ? { parentBranchId: b.parentBranchId } : {}),
        forkIndex: b.forkIndex ?? b.parentStepIndex ?? 0,
        deltaEvents: delta,
        createdAt: b.createdAt || Date.now()
      };
      this.branches.set(node.id, node);
      this.branchOrder.push(node.id);
    }

    if (!this.branches.has('main')) {
      this.initMain();
    }
    if (activeBranchId && !this.branches.has(activeBranchId)) {
      const fallback = this.initMain();
      fallback.deltaEvents = [...activeEvents];
    }
  }

  public getTotalDeltaEvents(): number {
    let total = 0;
    for (const node of this.branches.values()) {
      total += node.deltaEvents.length;
    }
    return total;
  }
}

/**
 * Append-only JSONL Write-Ahead Log & Flight Recorder.
 */
export class FlightRecorder {
  public readonly branchManager: CowBranchManager;
  private readonly walPath?: string;
  private readonly sessionId: string;
  private seq = 0;
  private pendingLines: string[] = [];
  private activeFlush: Promise<void> | null = null;
  private flushScheduled = false;
  private dirEnsured = false;
  private walEntriesWritten = 0;
  private walBytesWritten = 0;

  constructor(options: { sessionId: string; walPath?: string; baseDir?: string; createdAt?: number }) {
    this.sessionId = options.sessionId;
    this.branchManager = new CowBranchManager(options.createdAt);
    if (options.walPath) {
      this.walPath = validateSafeWalPath(options.walPath, options.baseDir);
    }
  }

  private enqueueEntry(entry: Omit<WalEntry, 'seq' | 'checksum'>): void {
    if (!this.walPath) return;

    const { redacted } = SecretScrubber.redact(entry);
    const seq = ++this.seq;
    const payloadWithoutChecksum: Omit<WalEntry, 'checksum'> = {
      ...redacted,
      seq
    };
    const serializedBody = JSON.stringify(payloadWithoutChecksum);
    const checksum = createHash('sha256').update(serializedBody).digest('hex').slice(0, 16);
    const fullEntry: WalEntry = {
      ...payloadWithoutChecksum,
      checksum
    };

    this.pendingLines.push(`${JSON.stringify(fullEntry)}\n`);
    this.scheduleFlush();
  }

  private scheduleFlush(): void {
    if (this.flushScheduled || !this.walPath) return;
    this.flushScheduled = true;
    queueMicrotask(() => {
      this.flushScheduled = false;
      void this.flush();
    });
  }

  public appendEvent(event: WireEvent, branchId: string): void {
    this.enqueueEntry({
      timestamp: event.timestamp || Date.now(),
      sessionId: this.sessionId,
      branchId,
      type: 'event',
      event
    });
  }

  public appendBranch(branch: TimeTravelBranch, branchId: string): void {
    const cleanBranch: TimeTravelBranch = {
      branchId: branch.branchId,
      parentStepIndex: branch.parentStepIndex,
      createdAt: branch.createdAt,
      description: branch.description,
      ...(branch.parentBranchId ? { parentBranchId: branch.parentBranchId } : {}),
      ...(branch.forkIndex !== undefined ? { forkIndex: branch.forkIndex } : {})
    };
    this.enqueueEntry({
      timestamp: branch.createdAt || Date.now(),
      sessionId: this.sessionId,
      branchId,
      type: 'branch',
      branch: cleanBranch
    });
  }

  public appendReceipt(receipt: PolicyReceipt, branchId: string): void {
    this.enqueueEntry({
      timestamp: receipt.timestamp || Date.now(),
      sessionId: this.sessionId,
      branchId,
      type: 'policy_receipt',
      receipt
    });
  }

  public async flush(): Promise<void> {
    if (!this.walPath) return;

    if (this.activeFlush) {
      await this.activeFlush;
      if (this.pendingLines.length === 0) return;
    }

    const doFlush = async (): Promise<void> => {
      while (this.pendingLines.length > 0) {
        const batch = this.pendingLines.splice(0, this.pendingLines.length);
        const data = batch.join('');
        if (!this.dirEnsured) {
          await fs.mkdir(path.dirname(this.walPath!), { recursive: true });
          this.dirEnsured = true;
        }
        await fs.appendFile(this.walPath!, data, 'utf8');
        this.walEntriesWritten += batch.length;
        this.walBytesWritten += Buffer.byteLength(data, 'utf8');
      }
    };

    this.activeFlush = doFlush();
    try {
      await this.activeFlush;
    } finally {
      this.activeFlush = null;
    }
  }

  public static async loadFromWal(walPath: string, baseDir?: string): Promise<WalEntry[]> {
    const safePath = validateSafeWalPath(walPath, baseDir);
    let raw: string;
    try {
      raw = await fs.readFile(safePath, 'utf8');
    } catch (err: unknown) {
      if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT') {
        return [];
      }
      throw err;
    }

    const entries: WalEntry[] = [];
    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as WalEntry;
        if (parsed && typeof parsed === 'object' && typeof parsed.type === 'string') {
          entries.push(parsed);
        }
      } catch {
        // Ignore truncated or malformed trailing WAL line
      }
    }
    return entries;
  }

  public getStats(activeBranchId: string, materializedEvents: number): FlightRecorderStats {
    return {
      branchCount: this.branchManager.getAllBranches().length,
      activeBranchId,
      totalDeltaEvents: this.branchManager.getTotalDeltaEvents(),
      materializedEvents,
      ...(this.walPath ? { walPath: this.walPath } : {}),
      walEntriesWritten: this.walEntriesWritten,
      walBytesWritten: this.walBytesWritten,
      pendingWalWrites: this.pendingLines.length
    };
  }
}

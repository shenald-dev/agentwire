/**
 * agentwire - HTTP Archive (HAR 1.2) Exporter
 * Enables importing AI agent trajectories directly into Chrome DevTools, Proxyman, or Charles Proxy
 */

import { SerializedSession, WireEvent } from '../types.js';

interface IndexedResult {
  index: number;
  event: WireEvent;
}

interface QueueBucket {
  head: number;
  items: IndexedResult[];
}

function getRpcKey(ev: WireEvent): string | undefined {
  const raw = ev.rpcId ?? ev.payload?.id ?? ev.metadata?.rpcId;
  return raw !== undefined && raw !== null ? String(raw) : undefined;
}

function getToolNameFromEvent(ev: WireEvent): string | undefined {
  const raw = ev.payload?.tool || ev.payload?.name || ev.payload?.params?.name || ev.metadata?.toolName;
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
}

function dequeueNextResult(
  bucket: QueueBucket | undefined,
  minIndex: number,
  usedResultIndices: Set<number>
): WireEvent | undefined {
  if (!bucket) return undefined;
  while (bucket.head < bucket.items.length) {
    const candidate = bucket.items[bucket.head];
    if (usedResultIndices.has(candidate.index) || candidate.index <= minIndex) {
      bucket.head++;
      continue;
    }
    bucket.head++;
    usedResultIndices.add(candidate.index);
    return candidate.event;
  }
  return undefined;
}

export function exportToHar(session: SerializedSession): any {
  const events = session.events || [];
  const entries: any[] = [];

  // Pass 1: Index tool_result events in O(n) by rpcId, toolName FIFO, and unnamed FIFO fallback
  const resultsByRpcId = new Map<string, QueueBucket>();
  const resultsByToolName = new Map<string, QueueBucket>();
  const unnamedResults: QueueBucket = { head: 0, items: [] };
  const usedResultIndices = new Set<number>();

  const pushBucket = (map: Map<string, QueueBucket>, key: string, item: IndexedResult) => {
    let bucket = map.get(key);
    if (!bucket) {
      bucket = { head: 0, items: [] };
      map.set(key, bucket);
    }
    bucket.items.push(item);
  };

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev.kind !== 'tool_result') continue;

    const item: IndexedResult = { index: i, event: ev };
    const rpcKey = getRpcKey(ev);
    if (rpcKey !== undefined) {
      pushBucket(resultsByRpcId, rpcKey, item);
      continue;
    }

    const toolName = getToolNameFromEvent(ev);
    if (toolName) {
      pushBucket(resultsByToolName, toolName, item);
    } else {
      unnamedResults.items.push(item);
    }
  }

  // Pass 2: Pair each tool_call in O(1) amortized time
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev.kind === 'tool_call') {
      const toolName = getToolNameFromEvent(ev) || 'mcp_tool';
      const rpcKey = getRpcKey(ev);

      const nextResult =
        (rpcKey !== undefined ? dequeueNextResult(resultsByRpcId.get(rpcKey), i, usedResultIndices) : undefined) ||
        dequeueNextResult(resultsByToolName.get(toolName), i, usedResultIndices) ||
        dequeueNextResult(unnamedResults, i, usedResultIndices);

      const durationMs =
        typeof ev.durationMs === 'number' && Number.isFinite(ev.durationMs) && ev.durationMs >= 0
          ? ev.durationMs
          : typeof nextResult?.durationMs === 'number' &&
              Number.isFinite(nextResult.durationMs) &&
              nextResult.durationMs >= 0
            ? nextResult.durationMs
            : 50;

      const reqBody = JSON.stringify(ev.payload || {}, null, 2);
      const resBody = nextResult ? JSON.stringify(nextResult.payload || {}, null, 2) : '{}';

      entries.push({
        startedDateTime: new Date(ev.timestamp).toISOString(),
        time: durationMs,
        request: {
          method: 'POST',
          url: `mcp://agentwire/tools/${toolName}`,
          httpVersion: 'HTTP/1.1',
          headers: [
            { name: 'Content-Type', value: 'application/json' },
            { name: 'X-Agentwire-Step', value: String(ev.stepIndex) }
          ],
          queryString: [],
          cookies: [],
          headersSize: -1,
          bodySize: Buffer.byteLength(reqBody),
          postData: {
            mimeType: 'application/json',
            text: reqBody
          }
        },
        response: {
          status: 200,
          statusText: 'OK',
          httpVersion: 'HTTP/1.1',
          headers: [
            { name: 'Content-Type', value: 'application/json' }
          ],
          cookies: [],
          content: {
            size: Buffer.byteLength(resBody),
            mimeType: 'application/json',
            text: resBody
          },
          redirectURL: '',
          headersSize: -1,
          bodySize: Buffer.byteLength(resBody)
        },
        cache: {},
        timings: {
          send: 0,
          wait: durationMs,
          receive: 0
        }
      });
    }
  }

  return {
    log: {
      version: '1.2',
      creator: {
        name: 'agentwire',
        version: '0.2.0'
      },
      pages: [
        {
          startedDateTime: new Date(session.createdAt).toISOString(),
          id: session.sessionId,
          title: session.agentName || 'AI Agent MCP Session',
          pageTimings: {
            onContentLoad: -1,
            onLoad: -1
          }
        }
      ],
      entries
    }
  };
}

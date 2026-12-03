/**
 * agentwire - O(n) Causal Execution DAG Analyzer
 * Builds a hash-indexed causal graph linking RPC pairs, tool provenance,
 * error cascades, time-travel branch forks, and temporal transitions.
 */

import { CausalEdge, CausalGraph, WireEvent } from '../types.js';

function extractToolName(event: WireEvent): string | undefined {
  const payload = event.payload;
  if (!payload || typeof payload !== 'object') return undefined;
  const name =
    payload.tool ??
    payload.name ??
    payload.toolName ??
    payload.params?.name ??
    payload.function?.name;
  return typeof name === 'string' && name.length > 0 ? name : undefined;
}

function isErrorOrFaultEvent(event: WireEvent): boolean {
  if (
    event.kind === 'error' ||
    event.kind === 'chaos_fault' ||
    event.kind === 'tool_poisoning' ||
    event.kind === 'rug_pull' ||
    event.kind === 'prompt_injection' ||
    event.kind === 'ssrf_alert'
  ) {
    return true;
  }
  if (event.kind === 'tool_result' && (event.payload?.isError || event.payload?.error)) {
    return true;
  }
  if (event.loopAlert) {
    return true;
  }
  return false;
}

function isRootCauseCandidate(event: WireEvent): boolean {
  if (isErrorOrFaultEvent(event)) return true;
  if (event.securityFindings && event.securityFindings.length > 0) return true;
  if (event.toolPinAlerts && event.toolPinAlerts.length > 0) return true;
  if (
    event.kvCacheAnalysis &&
    event.kvCacheAnalysis.breakCause !== 'first_turn' &&
    event.kvCacheAnalysis.breakCause !== 'clean_extension' &&
    event.kvCacheAnalysis.wastedTokensEst > 0
  ) {
    return true;
  }
  return false;
}

export class CausalDagAnalyzer {
  public build(events: WireEvent[]): CausalGraph {
    const n = events.length;
    if (n === 0) {
      return {
        edges: [],
        criticalPathIds: [],
        criticalPathMs: 0,
        rootCauses: []
      };
    }

    const edges: CausalEdge[] = [];
    const indexById = new Map<string, number>();
    for (let i = 0; i < n; i++) {
      indexById.set(events[i].id, i);
    }

    // Adjacency list over node indices [0..n-1] for O(V + E) graph algorithms
    const adj: Array<Array<{ to: number; weight: number }>> = Array.from({ length: n }, () => []);

    const pushEdge = (
      fromIdx: number,
      toIdx: number,
      relation: CausalEdge['relation'],
      latencyMs?: number
    ) => {
      if (fromIdx < 0 || toIdx <= fromIdx || toIdx >= n) return;
      const cleanLatency =
        latencyMs !== undefined && Number.isFinite(latencyMs) ? Math.max(0, latencyMs) : undefined;
      edges.push({
        fromEventId: events[fromIdx].id,
        toEventId: events[toIdx].id,
        relation,
        ...(cleanLatency !== undefined ? { latencyMs: cleanLatency } : {})
      });
      adj[fromIdx].push({ to: toIdx, weight: cleanLatency ?? 0 });
    };

    // O(n) hash indexes
    const lastIndexByBranch = new Map<string, number>();
    const pendingRpcById = new Map<string, number>();
    const pendingToolFifoByName = new Map<string, number[]>();
    const pendingToolFifoAll: number[] = [];
    const pairedRequestIndices = new Set<number>();

    const latestToolListByName = new Map<string, number>();
    let latestToolListIdx = -1;
    let activeErrorIdx = -1;

    for (let i = 0; i < n; i++) {
      const ev = events[i];
      const branchKey = ev.branchId || 'main';

      // 1. branch_fork (parentEventId across branch boundary or explicit fork)
      const parentIdx = ev.parentEventId ? indexById.get(ev.parentEventId) : undefined;
      if (parentIdx !== undefined && parentIdx < i) {
        const parentBranch = events[parentIdx].branchId || 'main';
        if (parentBranch !== branchKey || ev.metadata?.isBranchFork) {
          pushEdge(
            parentIdx,
            i,
            'branch_fork',
            Math.max(0, (ev.timestamp || 0) - (events[parentIdx].timestamp || 0))
          );
        }
      }

      // 2. temporal_next within the same branch
      const prevBranchIdx = lastIndexByBranch.get(branchKey);
      if (prevBranchIdx !== undefined) {
        pushEdge(
          prevBranchIdx,
          i,
          'temporal_next',
          Math.max(0, (ev.timestamp || 0) - (events[prevBranchIdx].timestamp || 0))
        );
      }
      lastIndexByBranch.set(branchKey, i);

      // 3. tool_provenance: track tool_list definitions -> tool_call
      if (ev.kind === 'tool_list') {
        latestToolListIdx = i;
        const tools = ev.payload?.tools;
        if (Array.isArray(tools)) {
          for (const t of tools) {
            if (t && typeof t.name === 'string') {
              latestToolListByName.set(t.name, i);
            }
          }
        }
      } else if (ev.kind === 'tool_call') {
        const toolName = extractToolName(ev);
        const provenanceIdx =
          (toolName ? latestToolListByName.get(toolName) : undefined) ??
          (latestToolListIdx >= 0 ? latestToolListIdx : undefined);
        if (provenanceIdx !== undefined) {
          pushEdge(
            provenanceIdx,
            i,
            'tool_provenance',
            Math.max(0, (ev.timestamp || 0) - (events[provenanceIdx].timestamp || 0))
          );
        }

        // Index pending request for rpc_pair
        if (ev.rpcId !== undefined) {
          pendingRpcById.set(String(ev.rpcId), i);
        }
        if (toolName) {
          let queue = pendingToolFifoByName.get(toolName);
          if (!queue) {
            queue = [];
            pendingToolFifoByName.set(toolName, queue);
          }
          queue.push(i);
        }
        pendingToolFifoAll.push(i);
      } else if (ev.kind === 'sampling_request' || ev.kind === 'elicitation_request') {
        if (ev.rpcId !== undefined) {
          pendingRpcById.set(String(ev.rpcId), i);
        }
      }

      // 4. rpc_pair matching for tool_result or RPC error responses
      if (ev.kind === 'tool_result' || (ev.kind === 'error' && ev.rpcId !== undefined)) {
        let reqIdx: number | undefined;
        if (ev.rpcId !== undefined) {
          const key = String(ev.rpcId);
          reqIdx = pendingRpcById.get(key);
          if (reqIdx !== undefined) {
            pendingRpcById.delete(key);
          }
        }

        if (reqIdx === undefined && ev.kind === 'tool_result') {
          const toolName = extractToolName(ev);
          if (toolName) {
            const queue = pendingToolFifoByName.get(toolName);
            while (queue && queue.length > 0) {
              const candidate = queue.shift()!;
              if (!pairedRequestIndices.has(candidate)) {
                reqIdx = candidate;
                break;
              }
            }
          }
          if (reqIdx === undefined) {
            while (pendingToolFifoAll.length > 0) {
              const candidate = pendingToolFifoAll.shift()!;
              if (!pairedRequestIndices.has(candidate)) {
                reqIdx = candidate;
                break;
              }
            }
          }
        }

        if (reqIdx !== undefined && reqIdx < i) {
          pairedRequestIndices.add(reqIdx);
          const latencyMs =
            ev.durationMs !== undefined
              ? ev.durationMs
              : Math.max(0, (ev.timestamp || 0) - (events[reqIdx].timestamp || 0));
          pushEdge(reqIdx, i, 'rpc_pair', latencyMs);
        }
      }

      // 5. caused_error: link prior active error -> subsequent retry, recovery, or abort
      if (activeErrorIdx >= 0 && activeErrorIdx < i) {
        const isRetryOrRecoveryOrAbort =
          ev.kind === 'tool_call' ||
          ev.kind === 'tool_result' ||
          ev.kind === 'prompt_turn' ||
          ev.kind === 'breakpoint_hit' ||
          ev.kind === 'session_end' ||
          ev.kind === 'error';

        if (isRetryOrRecoveryOrAbort) {
          pushEdge(
            activeErrorIdx,
            i,
            'caused_error',
            Math.max(0, (ev.timestamp || 0) - (events[activeErrorIdx].timestamp || 0))
          );

          // Clear active error on successful recovery or session abort/end
          const recovered =
            (ev.kind === 'tool_result' && !ev.payload?.isError && !ev.payload?.error) ||
            ev.kind === 'session_end';
          if (recovered) {
            activeErrorIdx = -1;
          }
        }
      }

      if (isErrorOrFaultEvent(ev)) {
        activeErrorIdx = i;
      }
    }

    // 6. Critical Path DP in O(V + E) (topological order is 0..n-1)
    const dist = new Float64Array(n);
    const hopLen = new Int32Array(n);
    const prevNode = new Int32Array(n).fill(-1);

    for (let i = 0; i < n; i++) {
      hopLen[i] = 1;
    }

    let bestEnd = 0;
    for (let u = 0; u < n; u++) {
      for (const edge of adj[u]) {
        const candDist = dist[u] + edge.weight;
        const candHops = hopLen[u] + 1;
        if (
          candDist > dist[edge.to] ||
          (candDist === dist[edge.to] && candHops > hopLen[edge.to])
        ) {
          dist[edge.to] = candDist;
          hopLen[edge.to] = candHops;
          prevNode[edge.to] = u;
        }
      }
      if (
        dist[u] > dist[bestEnd] ||
        (dist[u] === dist[bestEnd] && hopLen[u] > hopLen[bestEnd])
      ) {
        bestEnd = u;
      }
    }

    const criticalPathIds: string[] = [];
    let cur = bestEnd;
    while (cur !== -1) {
      criticalPathIds.push(events[cur].id);
      cur = prevNode[cur];
    }
    criticalPathIds.reverse();

    let criticalPathMs = dist[bestEnd];
    if (criticalPathMs === 0 && n === 1 && events[0].durationMs !== undefined) {
      criticalPathMs = Math.max(0, events[0].durationMs);
    }

    // 7. Root Causes ranked by downstream impactedCount
    const candidateIndices: number[] = [];
    for (let i = 0; i < n; i++) {
      if (isRootCauseCandidate(events[i])) {
        candidateIndices.push(i);
      }
    }

    const rootCauses: Array<{ eventId: string; summary: string; impactedCount: number }> = [];
    if (candidateIndices.length > 0) {
      // Bound exact BFS count to keep worst-case strictly O(n) even on adversarial 5k-error traces
      const maxExactBfs = 50;
      const bfsCandidates = candidateIndices.slice(0, maxExactBfs);
      const visited = new Int32Array(n);
      const queue = new Int32Array(n);
      let stamp = 0;

      for (const startIdx of bfsCandidates) {
        stamp++;
        let head = 0;
        let tail = 0;
        let count = 0;

        visited[startIdx] = stamp;
        queue[tail++] = startIdx;

        while (head < tail) {
          const u = queue[head++];
          for (const edge of adj[u]) {
            if (visited[edge.to] !== stamp) {
              visited[edge.to] = stamp;
              queue[tail++] = edge.to;
              count++;
            }
          }
        }

        rootCauses.push({
          eventId: events[startIdx].id,
          summary: events[startIdx].summary,
          impactedCount: count
        });
      }

      rootCauses.sort((a, b) => b.impactedCount - a.impactedCount);
      if (rootCauses.length > 20) {
        rootCauses.length = 20;
      }
    }

    return {
      edges,
      criticalPathIds,
      criticalPathMs: Number(criticalPathMs.toFixed(2)),
      rootCauses
    };
  }
}

export function buildCausalGraph(events: WireEvent[]): CausalGraph {
  return new CausalDagAnalyzer().build(events);
}

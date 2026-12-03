/**
 * agentwire - Terminal Dashboard Renderer
 */

import pc from 'picocolors';
import {
  CausalGraph,
  KvCacheAnalysis,
  ReplayReport,
  ToolPinAlert,
  ToolPinRecord,
  TrajectoryEvaluation,
  WireEvent
} from '../types.js';
import { DiffResult } from '../core/diff-engine.js';

export function renderTerminalEvent(event: WireEvent): void {
  const time = new Date(event.timestamp).toLocaleTimeString();
  const step = pc.dim(`[#${event.stepIndex}]`);
  const tokens = pc.cyan(`(${event.metrics.totalEstimatedTokens} tk)`);

  let kindBadge = '';
  switch (event.kind) {
    case 'tool_call':
      kindBadge = pc.bold(pc.cyan('⚡ TOOL_CALL'));
      break;
    case 'tool_result':
      kindBadge = pc.bold(pc.green('✔ RESULT   '));
      break;
    case 'prompt_turn':
      kindBadge = pc.bold(pc.magenta('💬 TURN     '));
      break;
    case 'breakpoint_hit':
      kindBadge = pc.bold(pc.yellow('⏸ PAUSE    '));
      break;
    case 'chaos_fault':
      kindBadge = pc.bold(pc.red('🔥 CHAOS    '));
      break;
    case 'tool_list':
      kindBadge = pc.bold(pc.blue('🧰 TOOLS    '));
      break;
    case 'tool_poisoning':
    case 'rug_pull':
      kindBadge = pc.bold(pc.red('🛡 PIN_ALERT'));
      break;
    case 'elicitation_request':
      kindBadge = pc.bold(pc.yellow('📝 ELICIT   '));
      break;
    case 'sampling_request':
      kindBadge = pc.bold(pc.magenta('🧠 SAMPLING '));
      break;
    case 'kv_cache_break':
      kindBadge = pc.bold(pc.yellow('💸 KV_BREAK '));
      break;
    case 'mcp_initialize':
      kindBadge = pc.bold(pc.cyan('🤝 MCP_INIT '));
      break;
    case 'task_update':
      kindBadge = pc.bold(pc.blue('⏳ TASK     '));
      break;
    case 'replay_result':
      kindBadge = pc.bold(pc.cyan('🔁 REPLAY   '));
      break;
    case 'error':
      kindBadge = pc.bold(pc.red('✖ ERROR    '));
      break;
    default:
      kindBadge = pc.dim('• EVENT    ');
      break;
  }

  const summary = event.summary.length > 55 ? `${event.summary.slice(0, 52)}...` : event.summary;
  console.log(`${pc.dim(time)} ${step} ${kindBadge} ${summary.padEnd(56)} ${tokens}`);

  if (event.paused) {
    console.log(
      pc.yellow(`   └── ⏸ BREAKPOINT HIT: Execution held by agentwire. Open Web UI to resume or edit payload.`)
    );
  }

  if (event.securityFindings && event.securityFindings.length > 0) {
    for (const f of event.securityFindings) {
      console.log(
        pc.red(`   ⚠️  SECURITY ALERT [${f.severity.toUpperCase()}]: ${f.description} (${f.matchedPattern})`)
      );
    }
  }

  if (event.toolPinAlerts && event.toolPinAlerts.length > 0) {
    for (const alert of event.toolPinAlerts) {
      const color = alert.severity === 'critical' || alert.severity === 'high' ? pc.red : pc.yellow;
      console.log(
        color(`   🛡  PIN ALERT [${alert.alertType.toUpperCase()}]: ${alert.toolName} — ${alert.diffSummary}`)
      );
    }
  }

  if (
    event.kvCacheAnalysis &&
    event.kvCacheAnalysis.breakCause !== 'first_turn' &&
    event.kvCacheAnalysis.breakCause !== 'clean_extension'
  ) {
    const kv = event.kvCacheAnalysis;
    console.log(
      pc.yellow(
        `   💸 KV-CACHE BREAK [${kv.breakCause}]: hit=${Math.round(kv.cacheHitRatio * 100)}% | wasted=${kv.wastedTokensEst} tk ($${kv.wastedCostUsdEst.toFixed(4)})`
      )
    );
  }

  if (event.loopAlert) {
    console.log(pc.yellow(`   🔄 LOOP DETECTED: ${event.loopAlert.message}`));
  }
}

export function renderDiffSummary(diff: DiffResult): void {
  console.log(pc.bold(pc.cyan(`\n=== 🔍 agentwire Trajectory Diff Analysis ===\n`)));
  console.log(`Session A (${diff.sessionA.id}): ${diff.sessionA.eventCount} steps | ~${diff.sessionA.totalTokens.toLocaleString()} tokens | ${diff.errorsA} errors`);
  console.log(`Session B (${diff.sessionB.id}): ${diff.sessionB.eventCount} steps | ~${diff.sessionB.totalTokens.toLocaleString()} tokens | ${diff.errorsB} errors`);

  const sign = diff.tokensDiff > 0 ? '+' : '';
  const tokenColor = diff.tokensDiff <= 0 ? pc.green : pc.yellow;
  console.log(`Token Delta: ${tokenColor(`${sign}${diff.tokensDiff.toLocaleString()} tokens (${sign}${diff.tokensPctChange}%)`)}`);

  console.log(`Identical Prefix: ${diff.identicalPrefixSteps} steps shared before deviation.`);

  if (diff.divergenceStepIndex !== null) {
    console.log(pc.yellow(`\n⚠️ Divergence Point Identified at Step #${diff.divergenceStepIndex}:`));
    console.log(pc.dim(`  Reason: ${diff.divergenceReason}`));
    if (diff.divergingEventA) {
      console.log(pc.red(`  Session A: [${diff.divergingEventA.kind}] ${diff.divergingEventA.summary}`));
    }
    if (diff.divergingEventB) {
      console.log(pc.green(`  Session B: [${diff.divergingEventB.kind}] ${diff.divergingEventB.summary}`));
    }
  } else {
    console.log(pc.green(`\n✔ Trajectories are structurally identical.`));
  }
  console.log();
}

export function renderEvaluationSummary(evaluation: TrajectoryEvaluation): void {
  const gradeColor = evaluation.overallScore >= 80 ? pc.green : evaluation.overallScore >= 60 ? pc.yellow : pc.red;

  console.log(pc.bold(pc.cyan(`\n=== 📊 agentwire Trajectory Evaluation & SLA Scorecard ===\n`)));
  console.log(`Overall Quality Score: ${gradeColor(pc.bold(`${evaluation.overallScore}/100`))} (Grade: ${gradeColor(evaluation.grade)})`);
  console.log();
  console.log(`  🛡️  Safety & Integrity : ${evaluation.dimensions.safety}/100`);
  console.log(`  ⚡  Efficiency & Tokens : ${evaluation.dimensions.efficiency}/100`);
  console.log(`  🔄  Reliability & Recovery : ${evaluation.dimensions.reliability}/100`);
  console.log(`  ⏱️  Speed & Latency     : ${evaluation.dimensions.speed}/100`);
  console.log();
  console.log(pc.dim(`Metrics: ${evaluation.metrics.totalSteps} steps | ${evaluation.metrics.toolCalls} tool calls | ${evaluation.metrics.securityFindingsCount} security alerts | ${evaluation.metrics.loopCount} loops | ${evaluation.metrics.errorRatePct}% error rate`));
  console.log();

  if (evaluation.recommendations.length > 0) {
    console.log(pc.bold('Recommendations:'));
    for (const rec of evaluation.recommendations) {
      console.log(`  ${pc.cyan('•')} ${rec}`);
    }
    console.log();
  }
}

export function renderToolPinsSummary(pins: ToolPinRecord[], alerts: ToolPinAlert[]): void {
  console.log(pc.bold(pc.cyan(`\n=== 🛡 agentwire MCP Tool-Pin Supply-Chain Audit ===\n`)));
  console.log(`Pinned Definitions: ${pc.bold(String(pins.length))} | Supply-Chain Alerts: ${alerts.length > 0 ? pc.red(pc.bold(String(alerts.length))) : pc.green('0')}\n`);

  if (pins.length > 0) {
    console.log(pc.bold('Pinned Tools / Prompts:'));
    for (const pin of pins) {
      const serverSuffix = pin.sourceServer ? pc.dim(` (${pin.sourceServer})`) : '';
      console.log(`  ${pc.cyan('•')} ${pc.bold(pin.toolName)}${serverSuffix} — sha256:${pc.dim(pin.sha256.slice(0, 16))}`);
    }
    console.log();
  }

  if (alerts.length > 0) {
    console.log(pc.bold(pc.red('Alerts:')));
    for (const alert of alerts) {
      const sevColor = alert.severity === 'critical' || alert.severity === 'high' ? pc.red : pc.yellow;
      console.log(`  ${sevColor(`[${alert.severity.toUpperCase()}]`)} ${pc.bold(alert.alertType)} on ${pc.bold(alert.toolName)}: ${alert.diffSummary}`);
      if (alert.evidence) {
        console.log(pc.dim(`    Evidence: ${alert.evidence}`));
      }
    }
    console.log();
  } else {
    console.log(pc.green('✔ No rug-pull, poisoning, or schema-drift alerts detected.\n'));
  }
}

export function renderKvCacheSummary(analyses: KvCacheAnalysis[], totalWastedCostUsd?: number): void {
  console.log(pc.bold(pc.cyan(`\n=== 💸 agentwire KV-Cache Prefix Attribution ===\n`)));
  if (analyses.length === 0) {
    console.log(pc.dim('No prompt turns recorded for KV-cache analysis.\n'));
    return;
  }

  const totalWasted =
    totalWastedCostUsd ??
    Number(analyses.reduce((sum, item) => sum + (item.wastedCostUsdEst || 0), 0).toFixed(6));
  const totalWastedTokens = analyses.reduce((sum, item) => sum + (item.wastedTokensEst || 0), 0);
  const avgHitPct = Math.round(
    (analyses.reduce((sum, item) => sum + (item.cacheHitRatio || 0), 0) / analyses.length) * 100
  );

  console.log(
    `Turns Analyzed: ${pc.bold(String(analyses.length))} | Avg Prefix Hit: ${pc.cyan(`${avgHitPct}%`)} | Wasted Tokens: ${pc.yellow(totalWastedTokens.toLocaleString())} | Wasted Cost: ${totalWasted > 0 ? pc.red(`$${totalWasted.toFixed(5)}`) : pc.green('$0.00000')}\n`
  );

  for (const turn of analyses) {
    const hitPct = Math.round(turn.cacheHitRatio * 100);
    const isBreak = turn.breakCause !== 'first_turn' && turn.breakCause !== 'clean_extension';
    const causeText = isBreak ? pc.yellow(turn.breakCause) : pc.green(turn.breakCause);
    const offsetText = turn.breakOffsetChars !== undefined ? pc.dim(` @char ${turn.breakOffsetChars}`) : '';
    console.log(
      `  Turn #${turn.turnIndex}: hit=${hitPct}% (${turn.prefixMatchTokensEst}/${turn.totalPromptTokensEst} tk) | ${causeText}${offsetText}`
    );
  }
  console.log();
}

export function renderCausalDagSummary(graph: CausalGraph): void {
  console.log(pc.bold(pc.cyan(`\n=== 🕸 agentwire Causal Execution DAG ===\n`)));
  console.log(
    `Edges: ${pc.bold(String(graph.edges.length))} | Critical Path: ${pc.bold(String(graph.criticalPathIds.length))} steps (${pc.cyan(`${graph.criticalPathMs} ms`)}) | Root Causes: ${graph.rootCauses.length > 0 ? pc.red(String(graph.rootCauses.length)) : pc.green('0')}\n`
  );

  if (graph.criticalPathIds.length > 0) {
    console.log(pc.bold('Critical Path:'));
    console.log(`  ${graph.criticalPathIds.join(pc.dim(' -> '))}\n`);
  }

  if (graph.rootCauses.length > 0) {
    console.log(pc.bold('Top Root Causes:'));
    for (const rc of graph.rootCauses) {
      console.log(`  ${pc.red('•')} ${pc.bold(rc.eventId)} (impacted=${rc.impactedCount}): ${rc.summary}`);
    }
    console.log();
  } else {
    console.log(pc.green('✔ No error or fault root causes identified.\n'));
  }
}

export function renderReplayReport(report: ReplayReport): void {
  console.log(pc.bold(pc.cyan(`\n=== 🔁 agentwire Shadow-Replay Report ===\n`)));
  console.log(`Target: ${pc.bold(report.target)}`);
  console.log(
    `Steps: ${report.totalSteps} | Matched: ${pc.green(String(report.matched))} | Drifted: ${report.drifted > 0 ? pc.yellow(String(report.drifted)) : pc.green('0')} | Errors: ${report.errors > 0 ? pc.red(String(report.errors)) : pc.green('0')} | p50 Delta: ${report.p50LatencyDeltaMs >= 0 ? '+' : ''}${report.p50LatencyDeltaMs} ms\n`
  );

  for (const step of report.results) {
    let badge = pc.green('MATCH');
    if (step.status === 'schema_drift' || step.status === 'value_diff') {
      badge = pc.yellow(step.status.toUpperCase());
    } else if (step.status === 'error' || step.status === 'timeout') {
      badge = pc.red(step.status.toUpperCase());
    }
    console.log(
      `  [#${step.stepIndex}] ${pc.bold(step.toolName)} [${badge}] baseline=${step.baselineDurationMs}ms replay=${step.replayDurationMs}ms`
    );
    if (step.diffSummary) {
      console.log(pc.dim(`      ${step.diffSummary}`));
    }
  }
  console.log();
}

export function renderBanner(version = '1.0.0', port?: number): void {
  console.log(`
${pc.cyan('  █████╗  ██████╗ ███████╗███╗   ██╗████████╗██╗    ██╗██╗██████╗ ███████╗')}
${pc.cyan(' ██╔══██╗██╔════╝ ██╔════╝████╗  ██║╚══██╔══╝██║    ██║██║██╔══██╗██╔════╝')}
${pc.cyan(' ███████║██║  ███╗█████╗  ██╔██╗ ██║   ██║   ██║ █╗ ██║██║██████╔╝█████╗  ')}
${pc.cyan(' ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║   ██║   ██║███╗██║██║██╔══██╗██╔══╝  ')}
${pc.cyan(' ██║  ██║╚██████╔╝███████╗██║ ╚████║   ██║   ╚███╔███╔╝██║██║  ██║███████╗')}
${pc.cyan(' ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝    ╚══╝╚══╝ ╚═╝╚═╝  ╚═╝╚══════╝')}
  ${pc.bold('The Wireshark & Live Time-Travel Debugger for AI Agents & MCP Workflows')} ${pc.dim(`v${version}`)}
`);

  if (port) {
    console.log(pc.green(`  🌐 DevTools Web Dashboard: ${pc.bold(`http://localhost:${port}`)}`));
    console.log(pc.dim(`  Ready to intercept, inspect, and debug agent traffic.\n`));
  }
}

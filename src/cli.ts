/**
 * agentwire - CLI Controller
 * Complete command suite for AI Agent observability, debugging, chaos injection,
 * supply-chain tool pinning, shadow replay, OTLP export, and self-debugging MCP.
 */

import { Command } from 'commander';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import pc from 'picocolors';
import { WireSession } from './core/session.js';
import { BreakpointEngine } from './core/breakpoints.js';
import { MockEngine } from './core/mock-engine.js';
import { ChaosEngine } from './core/chaos-engine.js';
import { McpProxy } from './proxy/mcp-proxy.js';
import { HttpProxy } from './proxy/http-proxy.js';
import { WebServer } from './server/web-server.js';
import { AgentwireMcpServer } from './server/mcp-server.js';
import {
  renderBanner,
  renderCausalDagSummary,
  renderDiffSummary,
  renderEvaluationSummary,
  renderReplayReport,
  renderTerminalEvent,
  renderToolPinsSummary
} from './cli/ui-terminal.js';
import { TrajectoryDiff } from './core/diff-engine.js';
import { TrajectoryEvaluator } from './core/eval-engine.js';
import { TestGenerator } from './generators/reproduction-generator.js';
import { ReplayEngine } from './core/replay-engine.js';
import { buildCausalGraph } from './core/causal-dag.js';
import { ToolPinStore, VerifiablePrompt, VerifiableTool } from './core/tool-pin-store.js';
import { exportToMarkdown } from './exporters/markdown.js';
import { exportToHar } from './exporters/har.js';
import { exportToOtlpJson, pushOtlpTraces } from './exporters/otlp.js';
import { SecretScrubber } from './core/security.js';
import { PolicyFirewall, PolicyRulepackName } from './core/policy-firewall.js';
import { validateSafeWalPath } from './core/flight-recorder.js';
import { SerializedSession, ToolPinAlert } from './types.js';

function loadMockFile(mockFile: string | undefined, mockEngine: MockEngine, session: WireSession): void {
  if (!mockFile || !fs.existsSync(mockFile)) return;
  try {
    const rawMocks = JSON.parse(fs.readFileSync(mockFile, 'utf-8'));
    if (Array.isArray(rawMocks)) {
      for (const m of rawMocks) mockEngine.addMock(m);
      session.setMocks(rawMocks);
    }
  } catch {
    // Ignore invalid mock file
  }
}

function loadChaosOptions(
  options: { chaosFile?: string; chaosDelay?: string; chaosRate?: string },
  chaosEngine: ChaosEngine,
  session: WireSession
): void {
  if (options.chaosFile && fs.existsSync(options.chaosFile)) {
    try {
      const rawChaos = JSON.parse(fs.readFileSync(options.chaosFile, 'utf-8'));
      if (Array.isArray(rawChaos)) {
        for (const c of rawChaos) chaosEngine.addRule(c);
        session.setChaosRules(rawChaos);
      }
    } catch {
      // Ignore invalid chaos file
    }
  }

  if (options.chaosDelay) {
    const delayMs = parseInt(options.chaosDelay, 10);
    if (Number.isFinite(delayMs) && delayMs >= 0) {
      chaosEngine.addRule({
        id: 'cli_chaos_delay',
        enabled: true,
        action: 'delay',
        delayMs,
        description: 'CLI-configured latency injection'
      });
    }
  }

  if (options.chaosRate) {
    const probability = parseFloat(options.chaosRate);
    if (Number.isFinite(probability) && probability >= 0) {
      chaosEngine.addRule({
        id: 'cli_chaos_fault',
        enabled: true,
        action: 'error',
        probability,
        description: 'CLI-configured error rate simulation'
      });
    }
  }
}

async function finalizeSessionOutputs(
  session: WireSession,
  options: { export?: string; otlpEndpoint?: string }
): Promise<void> {
  await session.flushWal();
  if (options.export) {
    fs.writeFileSync(options.export, JSON.stringify(session.exportJson(), null, 2), 'utf-8');
    console.log(pc.green(`\nSession saved to ${options.export}`));
  }
  if (options.otlpEndpoint) {
    const res = await pushOtlpTraces(options.otlpEndpoint, session);
    if (res.ok) {
      console.log(pc.green(`✔ Pushed OTLP traces to ${options.otlpEndpoint} (HTTP ${res.status})`));
    } else {
      console.error(pc.yellow(`⚠ Failed to push OTLP traces to ${options.otlpEndpoint} (status=${res.status})`));
    }
  }
}

function createPolicyFirewall(policyArg?: string): {
  policyFirewall?: PolicyFirewall;
  strictPolicy: boolean;
} {
  if (!policyArg) {
    return { policyFirewall: undefined, strictPolicy: false };
  }
  const normalized = policyArg.trim();
  if (normalized === 'strict-zero-trust' || normalized === 'mcp-standard') {
    const policyFirewall = new PolicyFirewall({
      rulepack: normalized as PolicyRulepackName
    });
    return {
      policyFirewall,
      strictPolicy: normalized === 'strict-zero-trust'
    };
  }
  const policyFirewall = new PolicyFirewall();
  policyFirewall.loadRulesFromFile(normalized);
  return {
    policyFirewall,
    strictPolicy: policyFirewall.getDefaultEffect() === 'deny'
  };
}

function resolveWalPath(walArg?: string): string | undefined {
  if (!walArg) return undefined;
  return validateSafeWalPath(walArg);
}

function readSessionFileOrExit(filePath: string): SerializedSession {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    console.error(pc.red(`Error: File not found: ${filePath}`));
    process.exit(1);
  }
  return JSON.parse(fs.readFileSync(resolved, 'utf-8')) as SerializedSession;
}

export async function runCli(argv = process.argv): Promise<void> {
  let cliVersion = '2.0.0';
  try {
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
      if (pkg.version) cliVersion = pkg.version;
    }
  } catch {
    // Default fallback
  }

  const program = new Command();

  program
    .name('agentwire')
    .description('The Wireshark & Live Time-Travel Debugger for AI Agents & MCP Workflows')
    .version(cliVersion);

  // Command 1: agentwire mcp <command...>
  program
    .command('mcp')
    .description('Proxy and wiretap a Model Context Protocol (MCP) server over stdio')
    .argument('<command...>', 'The MCP server command and arguments to spawn')
    .option('-p, --port <number>', 'Port for the DevTools Web Dashboard', '4400')
    .option('--host <host>', 'Bind host for the DevTools Web Dashboard', '127.0.0.1')
    .option('--auth-token <token>', 'Require Bearer / X-Agentwire-Token on mutation API routes')
    .option('--no-ui', 'Disable automatic web dashboard startup')
    .option('-e, --export <path>', 'Export session JSON on exit')
    .option('--step', 'Step-through mode: pause execution on every tool call')
    .option('--model <name>', 'Target model for cost calculation (e.g. claude-sonnet-4-6, gpt-4o)', 'default')
    .option('--mock-file <path>', 'JSON file containing virtual mock tool rules')
    .option('--chaos-file <path>', 'JSON file containing chaos / fault injection rules')
    .option('--chaos-delay <ms>', 'Artificial latency injected into tool calls in ms')
    .option('--chaos-rate <rate>', 'Simulated failure rate (0.0 to 1.0)')
    .option('--pin-file <path>', 'JSON file to persist and verify MCP tool/prompt SHA-256 pins')
    .option('--strict-pins', 'Block/quarantine tool calls when rug-pull or poisoning alerts trigger')
    .option('--policy <file|preset>', 'Policy firewall preset (strict-zero-trust, mcp-standard) or JSON/YAML rule file')
    .option('--record-wal <path>', 'Append-only JSONL Write-Ahead Log (WAL) path for FlightRecorder')
    .option('--otlp-endpoint <url>', 'Push OTLP/JSON traces to an OpenTelemetry HTTP endpoint on exit')
    .action(async (commandArgs: string[], options) => {
      const port = parseInt(options.port, 10);
      const strictPins = Boolean(options.strictPins);
      const { policyFirewall, strictPolicy } = createPolicyFirewall(options.policy);
      const walPath = resolveWalPath(options.recordWal);
      const session = new WireSession(`MCP: ${commandArgs.join(' ')}`, undefined, {
        pinFile: options.pinFile,
        strictPins,
        walPath
      });
      if (policyFirewall) {
        session.setPolicyEvaluator((ctx) => policyFirewall.evaluate(ctx));
      }
      session.modelKey = options.model;

      const breakpointEngine = new BreakpointEngine([
        {
          id: 'bp_destructive',
          enabled: true,
          type: 'tool_arg_regex',
          pattern: 'rm\\s+-rf|drop\\s+table|delete\\s+from',
          action: 'pause',
          description: 'Pause on potentially destructive shell commands'
        },
        {
          id: 'bp_security_leaks',
          enabled: true,
          type: 'secret_leak',
          pattern: 'secret_leak',
          action: 'alert',
          description: 'Alert on detected secret/credential exposure'
        },
        {
          id: 'bp_loop_guard',
          enabled: true,
          type: 'infinite_loop',
          pattern: 'loop',
          action: 'pause',
          description: 'Pause when identical tool call loop is detected'
        }
      ]);

      const mockEngine = new MockEngine();
      loadMockFile(options.mockFile, mockEngine, session);

      const chaosEngine = new ChaosEngine();
      loadChaosOptions(options, chaosEngine, session);

      let webServer: WebServer | undefined;
      if (options.ui) {
        webServer = new WebServer({
          session,
          breakpointEngine,
          mockEngine,
          chaosEngine,
          policyFirewall,
          port,
          host: options.host,
          authToken: options.authToken
        });
        const actualPort = await webServer.start();
        renderBanner(cliVersion, actualPort);
      } else {
        renderBanner(cliVersion);
      }

      session.on('event', (ev) => {
        renderTerminalEvent(ev);
      });

      const [cmd, ...args] = commandArgs;
      const proxy = new McpProxy({
        session,
        breakpointEngine,
        mockEngine,
        chaosEngine,
        policyFirewall,
        strictPolicy,
        command: cmd,
        args,
        stepMode: Boolean(options.step),
        strictPins
      });

      let shuttingDown = false;
      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        await finalizeSessionOutputs(session, options);
        proxy.stop();
        if (webServer) {
          await webServer.stop();
        }
        process.exit(0);
      };

      proxy.on('exit', () => {
        void shutdown();
      });
      process.once('SIGINT', () => {
        void shutdown();
      });
      process.once('SIGTERM', () => {
        void shutdown();
      });

      proxy.start();
    });

  // Command 2: agentwire proxy (HTTP / SSE / Streamable HTTP proxy)
  program
    .command('proxy')
    .description('Wiretap an HTTP / SSE / Streamable HTTP MCP server or REST API endpoint')
    .requiredOption('-t, --target <url>', 'Target MCP HTTP/SSE server URL')
    .option('-p, --port <number>', 'Listen port for the HTTP proxy wiretap', '4401')
    .option('--ui-port <number>', 'Port for the DevTools Web Dashboard', '4400')
    .option('--host <host>', 'Bind host for HTTP proxy and DevTools Web Dashboard', '127.0.0.1')
    .option('--auth-token <token>', 'Require Bearer / X-Agentwire-Token on WebServer mutation API routes')
    .option('--no-ui', 'Disable DevTools web dashboard')
    .option('-e, --export <path>', 'Export session JSON on exit')
    .option('--model <name>', 'Target model for cost calculation (e.g. claude-sonnet-4-6, gpt-4o)', 'default')
    .option('--mock-file <path>', 'JSON file containing virtual mock tool rules')
    .option('--chaos-file <path>', 'JSON file containing chaos / fault injection rules')
    .option('--chaos-delay <ms>', 'Artificial latency injected into requests in ms')
    .option('--chaos-rate <rate>', 'Simulated failure rate (0.0 to 1.0)')
    .option('--pin-file <path>', 'JSON file to persist and verify MCP tool/prompt SHA-256 pins')
    .option('--strict-pins', 'Block tool calls when rug-pull or poisoning alerts trigger')
    .option('--policy <file|preset>', 'Policy firewall preset (strict-zero-trust, mcp-standard) or JSON/YAML rule file')
    .option('--record-wal <path>', 'Append-only JSONL Write-Ahead Log (WAL) path for FlightRecorder')
    .option('--otlp-endpoint <url>', 'Push OTLP/JSON traces to an OpenTelemetry HTTP endpoint on exit')
    .option('--max-body-bytes <bytes>', 'Maximum HTTP request body size in bytes')
    .option('--upstream-timeout-ms <ms>', 'Upstream HTTP request timeout in milliseconds')
    .action(async (options) => {
      const listenPort = parseInt(options.port, 10);
      const uiPort = parseInt(options.uiPort, 10);
      const strictPins = Boolean(options.strictPins);
      const { policyFirewall, strictPolicy } = createPolicyFirewall(options.policy);
      const walPath = resolveWalPath(options.recordWal);
      const maxBodyBytes = options.maxBodyBytes ? parseInt(options.maxBodyBytes, 10) : undefined;
      const upstreamTimeoutMs = options.upstreamTimeoutMs
        ? parseInt(options.upstreamTimeoutMs, 10)
        : undefined;

      const session = new WireSession(`HTTP Proxy: ${options.target}`, undefined, {
        pinFile: options.pinFile,
        strictPins,
        walPath
      });
      if (policyFirewall) {
        session.setPolicyEvaluator((ctx) => policyFirewall.evaluate(ctx));
      }
      session.modelKey = options.model;

      const breakpointEngine = new BreakpointEngine();
      const mockEngine = new MockEngine();
      loadMockFile(options.mockFile, mockEngine, session);

      const chaosEngine = new ChaosEngine();
      loadChaosOptions(options, chaosEngine, session);

      let webServer: WebServer | undefined;
      if (options.ui) {
        webServer = new WebServer({
          session,
          breakpointEngine,
          mockEngine,
          chaosEngine,
          policyFirewall,
          port: uiPort,
          host: options.host,
          authToken: options.authToken,
          maxBodyBytes
        });
        const actualUiPort = await webServer.start();
        renderBanner(cliVersion, actualUiPort);
      } else {
        renderBanner(cliVersion);
      }

      session.on('event', (ev) => {
        renderTerminalEvent(ev);
      });

      const httpProxy = new HttpProxy({
        session,
        breakpointEngine,
        mockEngine,
        chaosEngine,
        policyFirewall,
        strictPolicy,
        targetUrl: options.target,
        listenPort,
        host: options.host,
        maxBodyBytes,
        upstreamTimeoutMs,
        strictPins
      });

      const actualProxyPort = await httpProxy.start();
      console.log(
        pc.cyan(`\n⚡ HTTP Proxy wiretap listening on http://${options.host}:${actualProxyPort}`)
      );
      console.log(pc.dim(`Forwarding all agent requests to ${options.target}\n`));

      let shuttingDown = false;
      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        await finalizeSessionOutputs(session, options);
        await httpProxy.stop();
        if (webServer) {
          await webServer.stop();
        }
        process.exit(0);
      };

      process.once('SIGINT', () => {
        void shutdown();
      });
      process.once('SIGTERM', () => {
        void shutdown();
      });
    });

  // Command 3: agentwire diff <fileA> <fileB>
  program
    .command('diff')
    .description('Compare two session recording files to pinpoint divergence, token drift, and errors')
    .argument('<fileA>', 'First session file (.agentwire.json)')
    .argument('<fileB>', 'Second session file (.agentwire.json)')
    .action(async (fileA: string, fileB: string) => {
      const sessionA = readSessionFileOrExit(fileA);
      const sessionB = readSessionFileOrExit(fileB);

      const diff = TrajectoryDiff.compare(sessionA, sessionB);
      renderDiffSummary(diff);
    });

  // Command 4: agentwire report <file>
  program
    .command('report')
    .description('Generate a diagnostic Markdown, HAR, or OTLP/JSON audit report from a session file')
    .argument('<file>', 'Session recording file (.agentwire.json)')
    .option('-o, --output <path>', 'Output file path')
    .option('--format <format>', 'Output format (markdown, har, otlp)', 'markdown')
    .option('--har <path>', 'Export as HTTP Archive (HAR 1.2) file')
    .option('--model <name>', 'Pricing model (e.g. gpt-4o, claude-sonnet-4-6)', 'default')
    .option('--redact', 'Sanitize and redact credentials and secret tokens in report')
    .action(async (file: string, options) => {
      let sessionData = readSessionFileOrExit(file);
      if (options.redact) {
        sessionData = SecretScrubber.redact(sessionData).redacted;
      }

      if (options.har) {
        const har = exportToHar(sessionData);
        fs.writeFileSync(options.har, JSON.stringify(har, null, 2), 'utf-8');
        console.log(pc.green(`✔ Exported HAR archive to ${options.har}`));
      }

      const format = String(options.format || 'markdown').toLowerCase();
      if (format === 'otlp') {
        const otlp = exportToOtlpJson(sessionData, { redact: Boolean(options.redact) });
        const serialized = JSON.stringify(otlp, null, 2);
        if (options.output) {
          fs.writeFileSync(options.output, serialized, 'utf-8');
          console.log(pc.green(`✔ Exported OpenTelemetry OTLP/JSON trace to ${options.output}`));
        } else {
          console.log(serialized);
        }
        return;
      }

      if (format === 'har') {
        const har = exportToHar(sessionData);
        const serialized = JSON.stringify(har, null, 2);
        if (options.output) {
          fs.writeFileSync(options.output, serialized, 'utf-8');
          console.log(pc.green(`✔ Exported HAR archive to ${options.output}`));
        } else if (!options.har) {
          console.log(serialized);
        }
        return;
      }

      const md = exportToMarkdown(sessionData, options.model);
      if (options.output) {
        fs.writeFileSync(options.output, md, 'utf-8');
        console.log(pc.green(`✔ Exported diagnostic Markdown report to ${options.output}`));
      } else if (!options.har) {
        console.log(md);
      }
    });

  // Command 5: agentwire eval <file>
  program
    .command('eval')
    .description('Evaluate an agent trajectory quality score (Safety, Efficiency, Reliability, Speed)')
    .argument('<file>', 'Session recording file (.agentwire.json)')
    .option('--threshold <score>', 'Minimum passing quality score for CI/CD gates (0-100)', '75')
    .option('--json', 'Output evaluation results as raw JSON')
    .action(async (file: string, options) => {
      if (!fs.existsSync(file)) {
        console.error(pc.red(`Error: File not found: ${file}`));
        process.exit(1);
      }

      try {
        const sessionData = JSON.parse(fs.readFileSync(file, 'utf-8'));
        const evaluation = TrajectoryEvaluator.evaluate(sessionData);

        if (options.json) {
          console.log(JSON.stringify(evaluation, null, 2));
        } else {
          renderEvaluationSummary(evaluation);
        }

        const threshold = parseInt(options.threshold, 10);
        if (evaluation.overallScore < threshold) {
          if (!options.json) {
            console.error(pc.red(`✖ Quality score ${evaluation.overallScore} is below threshold ${threshold}`));
          }
          process.exit(1);
        } else if (!options.json) {
          console.log(pc.green(`✔ Trajectory passed SLA threshold (Score: ${evaluation.overallScore} >= ${threshold})`));
        }
      } catch (err: any) {
        console.error(pc.red(`Failed to evaluate session: ${err.message}`));
        process.exit(1);
      }
    });

  // Command 6: agentwire export-test <file>
  program
    .command('export-test')
    .description('Generate a standalone offline regression test script reproducing a recorded agent session')
    .argument('<file>', 'Session recording file (.agentwire.json)')
    .requiredOption('-o, --output <path>', 'Output test script path (e.g. tests/reproduced-agent.test.js)')
    .option('--runner <runner>', 'Test runner framework (node-test or jest)', 'node-test')
    .option('--name <title>', 'Test description title')
    .action(async (file: string, options) => {
      try {
        const sessionData = readSessionFileOrExit(file);
        const testCode = TestGenerator.generate(sessionData, {
          runner: options.runner,
          testName: options.name
        });

        fs.writeFileSync(options.output, testCode, 'utf-8');
        console.log(pc.green(`✔ Generated deterministic reproduction test in ${options.output}`));
      } catch (err: any) {
        console.error(pc.red(`Failed to generate test: ${err.message}`));
        process.exit(1);
      }
    });

  // Command 7: agentwire ui
  program
    .command('ui')
    .description('Start the standalone DevTools Web Dashboard')
    .option('-p, --port <number>', 'Port for the web dashboard', '4400')
    .option('--host <host>', 'Bind host for the web dashboard', '127.0.0.1')
    .option('--auth-token <token>', 'Require Bearer / X-Agentwire-Token on mutation API routes')
    .option('--pin-file <path>', 'JSON file to persist and verify MCP tool/prompt SHA-256 pins')
    .option('--strict-pins', 'Enable strict supply-chain pin mode')
    .option('--policy <file|preset>', 'Policy firewall preset (strict-zero-trust, mcp-standard) or JSON/YAML rule file')
    .option('--record-wal <path>', 'Append-only JSONL Write-Ahead Log (WAL) path for FlightRecorder')
    .option('--otlp-endpoint <url>', 'Push OTLP/JSON traces to an OpenTelemetry HTTP endpoint on exit')
    .action(async (options) => {
      const port = parseInt(options.port, 10);
      const { policyFirewall } = createPolicyFirewall(options.policy);
      const walPath = resolveWalPath(options.recordWal);
      const session = new WireSession('Standalone Dashboard', undefined, {
        pinFile: options.pinFile,
        strictPins: Boolean(options.strictPins),
        walPath
      });
      if (policyFirewall) {
        session.setPolicyEvaluator((ctx) => policyFirewall.evaluate(ctx));
      }
      const breakpointEngine = new BreakpointEngine();
      const chaosEngine = new ChaosEngine();
      const webServer = new WebServer({
        session,
        breakpointEngine,
        chaosEngine,
        policyFirewall,
        port,
        host: options.host,
        authToken: options.authToken
      });
      const actualPort = await webServer.start();
      renderBanner(cliVersion, actualPort);

      console.log(pc.cyan(`\nDashboard is running at http://${options.host}:${actualPort}`));
      console.log(pc.dim(`Press Ctrl+C to stop.`));

      let shuttingDown = false;
      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        await finalizeSessionOutputs(session, { otlpEndpoint: options.otlpEndpoint });
        await webServer.stop();
        process.exit(0);
      };

      process.once('SIGINT', () => {
        void shutdown();
      });
      process.once('SIGTERM', () => {
        void shutdown();
      });
    });

  // Command 8: agentwire inspect <file>
  program
    .command('inspect')
    .description('Inspect and time-travel replay a recorded agentwire session file')
    .argument('<file>', 'Path to the .agentwire.json session file')
    .option('-p, --port <number>', 'Port for the web dashboard', '4400')
    .option('--host <host>', 'Bind host for the web dashboard', '127.0.0.1')
    .option('--auth-token <token>', 'Require Bearer / X-Agentwire-Token on mutation API routes')
    .option('--redact', 'Sanitize and redact credentials in imported session')
    .action(async (filePath: string, options) => {
      const port = parseInt(options.port, 10);
      const resolvedPath = path.resolve(filePath);

      if (!fs.existsSync(resolvedPath)) {
        console.error(pc.red(`Error: File not found: ${resolvedPath}`));
        process.exit(1);
      }

      try {
        const raw = fs.readFileSync(resolvedPath, 'utf-8');
        let sessionData = JSON.parse(raw);
        if (options.redact) {
          sessionData = SecretScrubber.redact(sessionData).redacted;
        }
        const session = WireSession.importJson(sessionData);
        const breakpointEngine = new BreakpointEngine(session.getBreakpoints());
        const chaosEngine = new ChaosEngine(session.getChaosRules());

        const webServer = new WebServer({
          session,
          breakpointEngine,
          chaosEngine,
          port,
          host: options.host,
          authToken: options.authToken
        });
        const actualPort = await webServer.start();
        renderBanner(cliVersion, actualPort);

        console.log(pc.cyan(`\nReplaying session '${session.id}' (${session.getEvents().length} events)`));
        console.log(pc.green(`Inspect in DevTools: ${pc.bold(`http://${options.host}:${actualPort}`)}`));
        console.log(pc.dim(`Press Ctrl+C to stop.`));
      } catch (err: any) {
        console.error(pc.red(`Failed to parse session file: ${err.message}`));
        process.exit(1);
      }
    });

  // Command 9: agentwire replay <sessionFile> <target>
  program
    .command('replay')
    .description('Shadow-replay recorded MCP tool calls against a stdio command or Streamable HTTP endpoint')
    .argument('<sessionFile>', 'Session recording file (.agentwire.json)')
    .argument('<target>', 'Stdio MCP command string or HTTP/Streamable MCP URL')
    .option('--mode <mode>', 'Replay transport mode (auto, stdio, http)', 'auto')
    .option('--strict-schema', 'Fail on unexpected keys in replay output', true)
    .option('--no-strict-schema', 'Allow extra keys in replay output')
    .option('--timeout <ms>', 'Per-request timeout in milliseconds', '10000')
    .option('--json', 'Output replay report as raw JSON')
    .action(async (sessionFile: string, target: string, options) => {
      const sessionData = readSessionFileOrExit(sessionFile);
      const timeoutMs = parseInt(options.timeout, 10);
      const mode = (options.mode || 'auto') as 'auto' | 'stdio' | 'http';
      const engine = new ReplayEngine({ timeoutMs });

      const report = await engine.replay(sessionData, target, {
        mode,
        strictSchema: options.strictSchema !== false,
        timeoutMs
      });

      if (options.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        renderReplayReport(report);
      }
    });

  // Command 10: agentwire serve-mcp [sessionFile]
  program
    .command('serve-mcp')
    .description('Start the agentwire Self-Debugging MCP Server over stdio (JSON-RPC 2.0)')
    .argument('[sessionFile]', 'Optional .agentwire.json session file to pre-load')
    .action(async (sessionFile?: string) => {
      if (sessionFile && !fs.existsSync(path.resolve(sessionFile))) {
        console.error(pc.red(`Error: File not found: ${sessionFile}`));
        process.exit(1);
      }
      const mcpServer = new AgentwireMcpServer(sessionFile);
      mcpServer.start();
    });

  // Command 11: agentwire dag <sessionFile>
  program
    .command('dag')
    .description('Analyze and display the Causal Execution DAG & critical path for a session')
    .argument('<sessionFile>', 'Session recording file (.agentwire.json)')
    .option('--json', 'Output causal DAG as raw JSON')
    .action(async (sessionFile: string, options) => {
      const sessionData = readSessionFileOrExit(sessionFile);
      const graph = buildCausalGraph(sessionData.events || []);

      if (options.json) {
        console.log(JSON.stringify(graph, null, 2));
      } else {
        renderCausalDagSummary(graph);
      }
    });

  // Command 12: agentwire pins <sessionFile>
  program
    .command('pins')
    .description('Audit MCP tool/prompt SHA-256 pins and rug-pull/poisoning alerts in a session')
    .argument('<sessionFile>', 'Session recording file (.agentwire.json)')
    .option('--json', 'Output tool pins and alerts as raw JSON')
    .action(async (sessionFile: string, options) => {
      const sessionData = readSessionFileOrExit(sessionFile);
      const events = sessionData.events || [];
      const store = new ToolPinStore();
      const replayedAlerts: ToolPinAlert[] = [];
      const recordedAlerts = events.flatMap((ev) => ev.toolPinAlerts || []);

      for (const ev of events) {
        const sourceServer =
          typeof ev.metadata?.sourceServer === 'string'
            ? ev.metadata.sourceServer
            : sessionData.agentName;
        if (ev.kind === 'tool_list' && Array.isArray(ev.payload?.tools)) {
          replayedAlerts.push(
            ...store.verifyToolsList(ev.payload.tools as VerifiableTool[], sourceServer)
          );
        } else if (ev.mcpMethod === 'prompts/list' && Array.isArray(ev.payload?.prompts)) {
          replayedAlerts.push(
            ...store.verifyPromptsList(ev.payload.prompts as VerifiablePrompt[], sourceServer)
          );
        }
      }

      const pins = store.getPins();
      const alerts = recordedAlerts.length > 0 ? recordedAlerts : replayedAlerts;

      if (options.json) {
        console.log(JSON.stringify({ pins, alerts }, null, 2));
      } else {
        renderToolPinsSummary(pins, alerts);
      }
    });

  await program.parseAsync(argv);
}

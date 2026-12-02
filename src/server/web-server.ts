/**
 * agentwire - DevTools Web Server
 * Real-time SSE streaming, session introspection, breakpoint & mock controls,
 * chaos injection studio, trajectory evaluation, and export formats.
 */

import * as http from 'node:http';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WireSession } from '../core/session.js';
import { BreakpointEngine } from '../core/breakpoints.js';
import { MockEngine } from '../core/mock-engine.js';
import { ChaosEngine } from '../core/chaos-engine.js';
import { exportToMarkdown } from '../exporters/markdown.js';
import { exportToHar } from '../exporters/har.js';
import { TrajectoryDiff } from '../core/diff-engine.js';
import { TrajectoryEvaluator } from '../core/eval-engine.js';
import { TestGenerator } from '../generators/reproduction-generator.js';
import { WireEvent } from '../types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface WebServerOptions {
  session: WireSession;
  breakpointEngine: BreakpointEngine;
  mockEngine?: MockEngine;
  chaosEngine?: ChaosEngine;
  port?: number;
  publicDir?: string;
}

export class WebServer {
  private server?: http.Server;
  private session: WireSession;
  private breakpointEngine: BreakpointEngine;
  private mockEngine: MockEngine;
  private chaosEngine: ChaosEngine;
  private port: number;
  private publicDir: string;
  private sseClients: Set<http.ServerResponse> = new Set();

  constructor(options: WebServerOptions) {
    this.session = options.session;
    this.breakpointEngine = options.breakpointEngine;
    this.mockEngine = options.mockEngine || new MockEngine();
    this.chaosEngine = options.chaosEngine || new ChaosEngine();
    this.port = options.port || 4400;
    this.publicDir = options.publicDir || path.resolve(__dirname, '../../public');

    // Subscribe to session events and broadcast via SSE
    this.session.on('event', (event: WireEvent) => {
      this.broadcastSse({ type: 'event', data: event, cost: this.session.getCostEvaluation() });
    });

    this.session.on('security', (event: WireEvent) => {
      this.broadcastSse({ type: 'security_alert', data: event });
    });

    this.breakpointEngine.on('hit', (hit) => {
      this.broadcastSse({ type: 'breakpoint_hit', data: hit });
    });

    this.breakpointEngine.on('resumed', (data) => {
      this.broadcastSse({ type: 'breakpoint_resumed', data });
    });

    this.breakpointEngine.on('alert', (alert) => {
      this.broadcastSse({ type: 'breakpoint_alert', data: alert });
    });

    this.chaosEngine.on('fault_injected', (fault) => {
      this.broadcastSse({ type: 'chaos_fault', data: fault });
    });

    this.chaosEngine.on('delay_injected', (data) => {
      this.broadcastSse({ type: 'chaos_delay', data });
    });
  }

  /**
   * Starts the DevTools HTTP server
   */
  public start(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        this.handleRequest(req, res);
      });

      this.server.on('error', (err) => {
        reject(err);
      });

      this.server.listen(this.port, () => {
        const address = this.server?.address();
        const actualPort = typeof address === 'object' && address ? address.port : this.port;
        resolve(actualPort);
      });
    });
  }

  /**
   * Stops the server
   */
  public stop(): Promise<void> {
    return new Promise((resolve) => {
      for (const client of this.sseClients) {
        client.end();
      }
      this.sseClients.clear();

      if (this.server) {
        this.server.close(() => resolve());
      } else {
        resolve();
      }
    });
  }

  /**
   * Internal HTTP router
   */
  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    let url: URL;
    try {
      url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('400 Bad Request');
      return;
    }
    const pathname = url.pathname;
    const method = req.method?.toUpperCase();

    // Enable CORS
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // API Routes
    if (pathname === '/api/events' && method === 'GET') {
      this.handleSseStream(req, res);
      return;
    }

    if (pathname === '/api/session' && method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.session.exportJson()));
      return;
    }

    if (pathname === '/api/eval' && method === 'GET') {
      const evaluation = TrajectoryEvaluator.evaluate(this.session.exportJson());
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(evaluation));
      return;
    }

    if (pathname === '/api/redact' && method === 'POST') {
      const sanitized = this.session.exportJson({ redact: true });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(sanitized));
      return;
    }

    if (pathname === '/api/breakpoints' && method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.breakpointEngine.getRules()));
      return;
    }

    if (pathname === '/api/breakpoints' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        this.breakpointEngine.addRule(data);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, rules: this.breakpointEngine.getRules() }));
      });
      return;
    }

    if (pathname === '/api/breakpoints' && method === 'DELETE') {
      this.readJsonBody(req, (data) => {
        const ok = this.breakpointEngine.removeRule(data.id);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok, rules: this.breakpointEngine.getRules() }));
      });
      return;
    }

    if (pathname === '/api/breakpoints/toggle' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        const ok = this.breakpointEngine.toggleRule(data.id, data.enabled);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok, rules: this.breakpointEngine.getRules() }));
      });
      return;
    }

    // Mock API
    if (pathname === '/api/mocks' && method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.mockEngine.getMocks()));
      return;
    }

    if (pathname === '/api/mocks' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        this.mockEngine.addMock(data);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, mocks: this.mockEngine.getMocks() }));
      });
      return;
    }

    if (pathname === '/api/mocks' && method === 'DELETE') {
      this.readJsonBody(req, (data) => {
        const ok = this.mockEngine.removeMock(data.id);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok, mocks: this.mockEngine.getMocks() }));
      });
      return;
    }

    // Chaos API
    if (pathname === '/api/chaos' && method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.chaosEngine.getRules()));
      return;
    }

    if (pathname === '/api/chaos' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        this.chaosEngine.addRule(data);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, chaosRules: this.chaosEngine.getRules() }));
      });
      return;
    }

    if (pathname === '/api/chaos' && method === 'DELETE') {
      this.readJsonBody(req, (data) => {
        const ok = this.chaosEngine.removeRule(data.id);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok, chaosRules: this.chaosEngine.getRules() }));
      });
      return;
    }

    if (pathname === '/api/chaos/toggle' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        const ok = this.chaosEngine.toggleRule(data.id, data.enabled);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok, chaosRules: this.chaosEngine.getRules() }));
      });
      return;
    }

    if (pathname === '/api/resume' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        const { hitId, action, payload } = data;
        let success = false;
        if (hitId) {
          success = this.breakpointEngine.resume(hitId, action || 'continue', payload);
        } else {
          success = this.breakpointEngine.resumeNext(action || 'continue', payload);
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: success }));
      });
      return;
    }

    if (pathname === '/api/branch' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        const { stepIndex, description } = data;
        try {
          const branch = this.session.branchFromStep(Number(stepIndex), description);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, branch, session: this.session.exportJson() }));
        } catch (err: any) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: err.message }));
        }
      });
      return;
    }

    if (pathname === '/api/diff' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        const otherSession = data.session || data;
        const diff = TrajectoryDiff.compare(this.session.exportJson(), otherSession);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(diff));
      });
      return;
    }

    // Export formats
    if (pathname === '/api/export/markdown' && method === 'GET') {
      const model = url.searchParams.get('model') || this.session.modelKey;
      const md = exportToMarkdown(this.session.exportJson(), model);
      res.writeHead(200, {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': `attachment; filename="agentwire-${this.session.id}.md"`
      });
      res.end(md);
      return;
    }

    if (pathname === '/api/export/har' && method === 'GET') {
      const har = exportToHar(this.session.exportJson());
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="agentwire-${this.session.id}.har"`
      });
      res.end(JSON.stringify(har, null, 2));
      return;
    }

    if (pathname === '/api/export/test' && method === 'POST') {
      this.readJsonBody(req, (data) => {
        const testScript = TestGenerator.generate(this.session.exportJson(), {
          runner: data.runner || 'node-test',
          testName: data.testName
        });
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(testScript);
      });
      return;
    }

    // Static Assets with Path Traversal Protection
    let decodedPathname: string;
    try {
      decodedPathname = decodeURIComponent(pathname);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('400 Bad Request');
      return;
    }
    const safePathname = decodedPathname === '/' ? 'index.html' : decodedPathname.replace(/^\/+/, '');
    const resolvedPublicDir = path.resolve(this.publicDir);
    const resolvedFilePath = path.resolve(resolvedPublicDir, safePathname);
    const relativePath = path.relative(resolvedPublicDir, resolvedFilePath);

    if (relativePath === '' || relativePath.startsWith('..') || path.isAbsolute(relativePath)) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('403 Forbidden');
      return;
    }

    if (fs.existsSync(resolvedFilePath) && fs.statSync(resolvedFilePath).isFile()) {
      const ext = path.extname(resolvedFilePath);
      const mimeTypes: Record<string, string> = {
        '.html': 'text/html',
        '.css': 'text/css',
        '.js': 'application/javascript',
        '.json': 'application/json',
        '.svg': 'image/svg+xml'
      };
      res.writeHead(200, { 'Content-Type': mimeTypes[ext] || 'text/plain' });
      fs.createReadStream(resolvedFilePath).pipe(res);
    } else {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('404 Not Found');
    }
  }

  /**
   * SSE Stream Handler
   */
  private handleSseStream(req: http.IncomingMessage, res: http.ServerResponse): void {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });

    res.write(`data: ${JSON.stringify({ type: 'init', session: this.session.exportJson() })}\n\n`);

    this.sseClients.add(res);

    req.on('close', () => {
      this.sseClients.delete(res);
    });
  }

  /**
   * Broadcasts a JSON message to all connected SSE clients
   */
  private broadcastSse(data: any): void {
    const payload = `data: ${JSON.stringify(data)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(payload);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  private readJsonBody(req: http.IncomingMessage, callback: (data: any) => void): void {
    let body = '';
    req.on('error', () => callback({}));
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      try {
        const json = body ? JSON.parse(body) : {};
        callback(json);
      } catch {
        callback({});
      }
    });
  }
}

/**
 * QNX-PULSE — Zero-Dependency Local Host Studio & Analysis API Server
 * Default port: 4175 (override via PORT env var or --port <num>).
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeMkifs } from '../analyzers/mkifsAnalyzer.js';
import { analyzeTelemetry, generateAuditMarkdown } from '../analyzers/traceAnalyzer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..', '..');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.build': 'text/plain; charset=utf-8',
  '.secpol': 'text/plain; charset=utf-8',
  '.c': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

function readBody(req, maxBytes = 5 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

export function createServer() {
  return http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = decodeURIComponent(reqUrl.pathname);

      if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(res, 200, { ok: true, service: 'qnx-pulse', version: '1.0.0' });
      }

      if (pathname === '/api/analyze/mkifs' && req.method === 'POST') {
        const raw = await readBody(req);
        const body = JSON.parse(raw || '{}');
        const result = analyzeMkifs(body.content || '', { filename: body.filename || 'qnx8_qemu_x86_64.build' });
        return sendJson(res, 200, result);
      }

      if (pathname === '/api/analyze/telemetry' && req.method === 'POST') {
        const raw = await readBody(req);
        const body = JSON.parse(raw || '{}');
        const result = analyzeTelemetry({
          traceText: body.traceText || '',
          pidinText: body.pidinText || '',
          slog2Text: body.slog2Text || '',
          wcetUs: body.wcetUs ?? 500
        });
        const markdown = generateAuditMarkdown({ telemetryResult: result, targetName: body.targetName || 'QNX 8.0 Target' });
        return sendJson(res, 200, { ...result, markdown });
      }

      // Static file serving with strict root confinement
      const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const fullPath = path.resolve(ROOT_DIR, relPath);
      if (!fullPath.startsWith(ROOT_DIR + path.sep) && fullPath !== ROOT_DIR) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Forbidden');
      }

      if (!fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not Found');
      }

      const ext = path.extname(fullPath).toLowerCase();
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      const data = fs.readFileSync(fullPath);
      res.writeHead(200, {
        'Content-Type': mime,
        'Cache-Control': 'no-cache'
      });
      res.end(data);
    } catch (err) {
      sendJson(res, 500, { error: err.message || 'Internal Server Error' });
    }
  });
}

function getPort() {
  const argv = process.argv.slice(2);
  const idx = argv.indexOf('--port');
  if (idx !== -1 && argv[idx + 1]) {
    const p = Number(argv[idx + 1]);
    if (Number.isInteger(p) && p > 0) return p;
  }
  if (process.env.PORT) {
    const p = Number(process.env.PORT);
    if (Number.isInteger(p) && p > 0) return p;
  }
  return 4175;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = getPort();
  const host = process.env.HOST || '127.0.0.1';
  const server = createServer();
  server.listen(port, host, () => {
    console.log(`[qnx-pulse] QNX 8.0 Host Developer Studio listening on http://${host}:${port}`);
  });
}

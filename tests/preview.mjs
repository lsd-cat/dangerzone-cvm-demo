// Serve web/ on http://localhost:PORT and forward the enclave API to UPSTREAM,
// so the page can be tried against any running enclave (localhost is a secure context).
// Sends the WEBCAT CSP from webcat.config.json on every response, like the enclave.
// Run: node tests/preview.mjs http://IP:8080 [port]
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { readFileSync } from 'node:fs';
const csp = JSON.parse(readFileSync(new URL('../webcat.config.json', import.meta.url))).default_csp;
const [upstream, port = '8099'] = process.argv.slice(2);
const root = process.env.WEB_ROOT ?? new URL('../web/', import.meta.url).pathname; // WEB_ROOT: serve another copy of the page
const types = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.css': 'text/css', '.svg': 'image/svg+xml' };
http.createServer(async (req, res) => {
  res.setHeader('content-security-policy', csp);
  const path = req.url.split('?')[0];
  if (['/attestation', '/convert', '/.well-known/webcat/bundle.json'].includes(path)) {
    try {
      const body = req.method === 'GET' ? undefined : Buffer.concat(await Array.fromAsync(req));
      const r = await fetch(upstream + path, { method: req.method, body });
      res.writeHead(r.status, { 'content-type': r.headers.get('content-type') ?? 'application/octet-stream' });
      return res.end(Buffer.from(await r.arrayBuffer()));
    } catch (e) { return res.writeHead(502).end(String(e)); }
  }
  const file = normalize(join(root, path === '/' ? 'index.html' : path));
  if (!file.startsWith(root)) return res.writeHead(403).end();
  let data;
  try { data = await readFile(file); } catch { return res.writeHead(404).end(); } // read first, then send headers
  res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' }).end(data);
}).listen(+port, '127.0.0.1', () => console.log(`http://localhost:${port}`));

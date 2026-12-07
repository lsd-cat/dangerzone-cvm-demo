// Serve web/ on http://localhost:PORT and forward the enclave API to UPSTREAM,
// so the page can be tried against any running enclave (localhost is a secure context).
// Run: node tests/preview.mjs http://IP:8080 [port]
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
const [upstream, port = '8099'] = process.argv.slice(2);
const root = new URL('../web/', import.meta.url).pathname;
const types = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json' };
http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  if (path === '/attestation' || path === '/convert') {
    const body = req.method === 'GET' ? undefined : Buffer.concat(await Array.fromAsync(req));
    const r = await fetch(upstream + path, { method: req.method, body });
    res.writeHead(r.status, { 'content-type': r.headers.get('content-type') ?? 'application/octet-stream' });
    return res.end(Buffer.from(await r.arrayBuffer()));
  }
  const file = normalize(join(root, path === '/' ? 'index.html' : path));
  if (!file.startsWith(root)) return res.writeHead(403).end();
  try { res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' }).end(await readFile(file)); }
  catch { res.writeHead(404).end(); }
}).listen(+port, '127.0.0.1', () => console.log(`http://localhost:${port}`));

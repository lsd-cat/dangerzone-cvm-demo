// Serves the explorer on http://localhost:PORT and proxies /attestation from the
// enclave (it sends no CORS headers). Run: node tools/attestation-explorer/serve.mjs [https://dz.nym.re] [8095]
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, normalize, extname } from 'node:path';
const [upstream = 'https://dz.nym.re', port = '8095'] = process.argv.slice(2);
const here = new URL('.', import.meta.url).pathname, web = new URL('../../web/', import.meta.url).pathname;
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  if (path === '/attestation') {
    try {
      const r = await fetch(upstream + '/attestation');
      return res.writeHead(r.status, { 'content-type': 'application/json' }).end(Buffer.from(await r.arrayBuffer()));
    } catch (e) { return res.writeHead(502).end(String(e)); }
  }
  const [root, rel] = path.startsWith('/snpverify/') || path === '/explain.js' ? [web, path] : [here, path === '/' ? 'index.html' : path];
  const file = normalize(join(root, rel));
  if (!file.startsWith(root)) return res.writeHead(403).end();
  let body;
  try { body = await readFile(file); } catch { return res.writeHead(404).end(); } // read first, then send headers
  res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' }).end(body);
}).listen(+port, '127.0.0.1', () => console.log(`http://localhost:${port}  (attestation from ${upstream})`));

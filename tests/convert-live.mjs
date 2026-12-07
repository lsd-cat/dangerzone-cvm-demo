// End-to-end: web/hpke.js + web/pdf.js against a running enclave's /convert.
// Run: node tests/convert-live.mjs http://IP:8080 in.pdf out.pdf
import { readFileSync, writeFileSync } from 'node:fs';
import { seal, open, generateKeyPair, cat } from '../web/hpke.js';
import { pixelsToPdf } from '../web/pdf.js';
const [base, inp, out] = process.argv.slice(2);
const te = new TextEncoder();
const att = await (await fetch(base + '/attestation')).json();
const pk = Uint8Array.from(Buffer.from(att.public_key_b64, 'base64'));
const reply = await generateKeyPair();
const name = te.encode('test.pdf');
const { envelope, enc } = await seal(pk, te.encode('dz-snp-enclave/v2/request'), new Uint8Array(0), cat(reply.publicKey, [name.length], name, readFileSync(inp)));
const t0 = Date.now();
const res = await fetch(base + '/convert', { method: 'PUT', body: envelope });
const body = new Uint8Array(await res.arrayBuffer());
if (!res.ok) throw new Error(`HTTP ${res.status}: ${new TextDecoder().decode(body)}`);
const pixels = await open(reply, te.encode('dz-snp-enclave/v2/response'), enc, body);
writeFileSync(out, Buffer.from(await pixelsToPdf(pixels).arrayBuffer()));
console.log(`ok: ${envelope.length} B up, ${body.length} B down, ${(Date.now() - t0) / 1000}s, pages=${(pixels[0] << 8) | pixels[1]}`);

// RFC 9180 vectors for our suite (mode 0, KEM 0x20, KDF 1, AEAD 2) against web/hpke.js.
// Run: node tests/hpke.test.mjs <path to hpke crate test-vectors/origrfc-*.json>
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { open, seal, generateKeyPair } from '../web/hpke.js';
const hx = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const vs = JSON.parse(readFileSync(process.argv[2])).filter((v) => v.mode === 0 && v.kem_id === 0x20 && v.kdf_id === 1 && v.aead_id === 2);
assert.ok(vs.length > 0);
for (const v of vs) {
  const sk = await crypto.subtle.importKey('pkcs8', new Uint8Array([...hx('302e020100300506032b656e04220420'), ...hx(v.skRm)]), { name: 'X25519' }, false, ['deriveBits']);
  const e = v.encryptions[0]; // seq 0 = single shot
  const pt = await open({ privateKey: sk, publicKey: hx(v.pkRm) }, hx(v.info), hx(e.aad), new Uint8Array([2, ...hx(v.enc), ...hx(e.ct)]));
  assert.deepStrictEqual(pt, hx(e.pt));
}
const kp = await generateKeyPair();
const { envelope } = await seal(kp.publicKey, new Uint8Array([1]), new Uint8Array([2]), new Uint8Array([3, 4]));
assert.deepStrictEqual(await open(kp, new Uint8Array([1]), new Uint8Array([2]), envelope), new Uint8Array([3, 4]));
console.log(`hpke ok (${vs.length} RFC vectors + roundtrip)`);

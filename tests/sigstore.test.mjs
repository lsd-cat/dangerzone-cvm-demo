// Checks web/sigstore.js against web/dz-image.json and the live Rekor log.
// Run: node tests/sigstore.test.mjs   (needs network)
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { verifyImageSignature, verifyLiveEntry } from '../web/sigstore.js';
const img = JSON.parse(readFileSync(new URL('./fixtures/dz-image.json', import.meta.url)));
const allOk = (r) => Object.values(r).filter((x) => typeof x === 'object').every((x) => x.ok);

const good = await verifyImageSignature(img);
console.log(good);
assert.ok(allOk(good));
// Tampering with the digest or the signature must fail.
assert.ok(!allOk(await verifyImageSignature({ ...img, digest: img.digest.replace(/.$/, '0') })));
const sig = Buffer.from(img.signature, 'base64'); sig[sig.length - 1] ^= 1;
assert.ok(!allOk(await verifyImageSignature({ ...img, signature: sig.toString('base64') })));

const live = await verifyLiveEntry(img);
console.log(live);
assert.ok(allOk(live));
console.log('sigstore ok');

// Verify the Dangerzone image's cosign signature and its Rekor (v1) log entry.
// Trust roots are pinned below: FPF's cosign key and the rekor.sigstore.dev key.
import { pemToDer, fromBase64, hex, equal } from './snpverify/index.js';

export const DZ_COSIGN_PUB = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3CUlnwh825Z5wQAJV6TekEi6bCK2
YvAg7A+aeerM5hvc4CCCJFBae5AjnsjGHv4V/3xzssck6e51W+b0jU4qVw==
-----END PUBLIC KEY-----`;
export const REKOR_PUB = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----`;
export const REKOR_URL = 'https://rekor.sigstore.dev';

const te = new TextEncoder(), td = new TextDecoder();
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));

// ASN.1 DER ECDSA signature -> raw r||s (WebCrypto's format).
function derToRaw(der, n = 32) {
  let i = 2; if (der[1] & 0x80) i += der[1] & 0x7f;
  const int = () => { if (der[i++] !== 2) throw new Error('bad ECDSA signature'); const len = der[i++]; let v = der.slice(i, i + len); i += len; while (v.length > n && v[0] === 0) v = v.slice(1); if (v.length > n) throw new Error('bad ECDSA signature'); const o = new Uint8Array(n); o.set(v, n - v.length); return o; };
  const r = int(), s = int(); const o = new Uint8Array(2 * n); o.set(r); o.set(s, n); return o;
}
async function ecdsaVerify(pubPem, sigDer, data) {
  const key = await crypto.subtle.importKey('spki', pemToDer(pubPem)[0], { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(sigDer), data);
}

/** Checks on the image record (attestation.dangerzone_image); each returns {ok, detail}. */
export async function verifyImageSignature(img) {
  const payload = fromBase64(img.payload_b64);
  const p = JSON.parse(td.decode(payload));
  const out = {};
  out.payload = { ok: p.critical.image['docker-manifest-digest'] === img.digest && p.critical.identity['docker-reference'] === img.image && p.critical.type === 'cosign container image signature',
    detail: `signs ${p.critical.identity['docker-reference']}@${p.critical.image['docker-manifest-digest']}` };
  out.signature = { ok: await ecdsaVerify(DZ_COSIGN_PUB, fromBase64(img.signature), payload),
    detail: `ECDSA P-256 by FPF key sha256:${hex(await sha256(pemToDer(DZ_COSIGN_PUB)[0])).slice(0, 16)}…` };

  // Rekor bundle: the entry body must be this signature over this payload by this key,
  // and the Signed Entry Timestamp must be Rekor's signature over the canonical entry.
  const b = img.bundle, e = b.Payload;
  const body = JSON.parse(td.decode(fromBase64(e.body)));
  const bodyKey = pemToDer(td.decode(fromBase64(body.spec.signature.publicKey.content)))[0];
  out.entry = { ok: body.kind === 'hashedrekord' && body.spec.data.hash.value === hex(await sha256(payload))
      && body.spec.signature.content === img.signature && equal(bodyKey, pemToDer(DZ_COSIGN_PUB)[0]),
    detail: `hashedrekord: sha256(payload), signature and key match` };
  const canonical = JSON.stringify({ body: e.body, integratedTime: e.integratedTime, logID: e.logID, logIndex: e.logIndex });
  out.set = { ok: await ecdsaVerify(REKOR_PUB, fromBase64(b.SignedEntryTimestamp), te.encode(canonical))
      && e.logID === hex(await sha256(pemToDer(REKOR_PUB)[0])),
    detail: `Rekor promised inclusion at ${new Date(e.integratedTime * 1000).toISOString()}` };
  return out;
}

// RFC 9162 §2.1.3.2 inclusion proof check (BigInt: indexes exceed 2^31).
async function inclusionRoot(index, size, leafHash, proof) {
  let fn = BigInt(index), sn = BigInt(size) - 1n, r = leafHash;
  for (const p of proof) {
    if (sn === 0n) throw new Error('proof too long');
    if ((fn & 1n) === 1n || fn === sn) {
      r = await sha256(new Uint8Array([1, ...p, ...r]));
      if ((fn & 1n) === 0n) while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else r = await sha256(new Uint8Array([1, ...r, ...p]));
    fn >>= 1n; sn >>= 1n;
  }
  if (sn !== 0n) throw new Error('proof too short');
  return r;
}

/** Fetch the entry from the live log and check it is included in a signed tree head. */
export async function verifyLiveEntry(img) {
  const e = img.bundle.Payload;
  const res = await fetch(`${REKOR_URL}/api/v1/log/entries?logIndex=${e.logIndex}`);
  if (!res.ok) throw new Error(`Rekor HTTP ${res.status}`);
  const [[uuid, live]] = Object.entries(await res.json());
  const out = {};
  out.same = { ok: live.body === e.body && live.integratedTime === e.integratedTime, detail: `entry ${uuid.slice(-16)}…` };
  const pr = live.verification.inclusionProof;
  const root = await inclusionRoot(pr.logIndex, pr.treeSize, await sha256(new Uint8Array([0, ...fromBase64(live.body)])), pr.hashes.map(fromBase64FromHex));
  out.inclusion = { ok: hex(root) === pr.rootHash, detail: `leaf ${pr.logIndex} of ${pr.treeSize} in its shard` };
  // Checkpoint (signed note): "<origin>\n<size>\n<b64 root>\n[...]\n\n— <name> <b64(keyhint4 || sig)>\n"
  const [note, sigs] = pr.checkpoint.split('\n\n');
  const [, size, rootB64] = note.split('\n');
  const sigLine = sigs.split('\n').find((l) => l.startsWith('— rekor.sigstore.dev '));
  const raw = fromBase64(sigLine.split(' ').pop());
  out.checkpoint = { ok: size === String(pr.treeSize) && hex(fromBase64(rootB64)) === pr.rootHash
      && await ecdsaVerify(REKOR_PUB, raw.slice(4), te.encode(note + '\n')),
    detail: `tree head signed by rekor.sigstore.dev, size ${size}` };
  out.uuid = uuid;
  return out;
}
const fromBase64FromHex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));

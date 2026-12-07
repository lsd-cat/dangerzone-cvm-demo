// RFC 9180 HPKE, base mode, single shot, on WebCrypto:
// DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM. Same suite and
// envelope as agent/dz-common: [1B version=2][32B enc][ciphertext].
const te = new TextEncoder();
const subtle = crypto.subtle;
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const i2osp = (n, len) => { const o = new Uint8Array(len); for (let i = len - 1; i >= 0; i--, n >>= 8) o[i] = n & 0xff; return o; };

const KEM_ID = i2osp(0x0020, 2), KDF_ID = i2osp(0x0001, 2), AEAD_ID = i2osp(0x0002, 2);
const KEM_SUITE = cat(te.encode('KEM'), KEM_ID);
const HPKE_SUITE = cat(te.encode('HPKE'), KEM_ID, KDF_ID, AEAD_ID);
export const WIRE_VERSION = 2;

async function hmac(key, data) {
  // An empty HMAC key equals 32 zero bytes (RFC 2104 pads keys with zeros);
  // some browsers refuse zero-length HMAC keys.
  const k = await subtle.importKey('raw', key.length ? key : new Uint8Array(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}
const extract = (salt, ikm) => hmac(salt, ikm);
async function expand(prk, info, len) {
  let t = new Uint8Array(0), out = new Uint8Array(0);
  for (let i = 1; out.length < len; i++) { t = await hmac(prk, cat(t, info, [i])); out = cat(out, t); }
  return out.slice(0, len);
}
const labeledExtract = (suite, salt, label, ikm) => extract(salt, cat(te.encode('HPKE-v1'), suite, te.encode(label), ikm));
const labeledExpand = (suite, prk, label, info, len) => expand(prk, cat(i2osp(len, 2), te.encode('HPKE-v1'), suite, te.encode(label), info), len);

const importPub = (raw) => subtle.importKey('raw', raw, { name: 'X25519' }, false, []);
const dh = async (sk, pkRaw) => new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: await importPub(pkRaw) }, sk, 256));
const empty = new Uint8Array(0);

async function sharedSecret(dhOut, enc, pkR) {
  const prk = await labeledExtract(KEM_SUITE, empty, 'eae_prk', dhOut);
  return labeledExpand(KEM_SUITE, prk, 'shared_secret', cat(enc, pkR), 32);
}
async function keySchedule(ss, info) {
  const ctx = cat([0], await labeledExtract(HPKE_SUITE, empty, 'psk_id_hash', empty), await labeledExtract(HPKE_SUITE, empty, 'info_hash', info));
  const secret = await labeledExtract(HPKE_SUITE, ss, 'secret', empty);
  const key = await labeledExpand(HPKE_SUITE, secret, 'key', ctx, 32);
  const nonce = await labeledExpand(HPKE_SUITE, secret, 'base_nonce', ctx, 12);
  return { key: await subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']), nonce };
}

export async function generateKeyPair() {
  const kp = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return { privateKey: kp.privateKey, publicKey: new Uint8Array(await subtle.exportKey('raw', kp.publicKey)) };
}

/** Seal to pkR; returns { envelope, enc }. */
export async function seal(pkR, info, aad, pt) {
  const eph = await generateKeyPair();
  const enc = eph.publicKey;
  const { key, nonce } = await keySchedule(await sharedSecret(await dh(eph.privateKey, pkR), enc, pkR), info);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, pt));
  return { envelope: cat([WIRE_VERSION], enc, ct), enc };
}

/** Open an envelope sealed to our key pair { privateKey, publicKey }. */
export async function open(kp, info, aad, envelope) {
  if (envelope.length < 1 + 32 + 16 || envelope[0] !== WIRE_VERSION) throw new Error('bad envelope');
  const enc = envelope.slice(1, 33);
  const { key, nonce } = await keySchedule(await sharedSecret(await dh(kp.privateKey, enc), enc, kp.publicKey), info);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, envelope.slice(33)));
}

export { cat };

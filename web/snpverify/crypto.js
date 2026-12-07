// Crypto provider interface and the WebCrypto implementation.
import { copy as buf } from "./bytes.js";
/** Default provider: WebCrypto (browsers, Node >= 20, Deno, Bun). */
export const webCrypto = {
    async verifyRsaPss(spki, msg, sig, saltLength) {
        const subtle = globalThis.crypto.subtle;
        let key;
        try {
            key = await subtle.importKey('spki', buf(spki), { name: 'RSA-PSS', hash: 'SHA-384' }, false, ['verify']);
        }
        catch {
            return false;
        }
        if (key.algorithm.modulusLength < 4096)
            return false;
        return subtle.verify({ name: 'RSA-PSS', saltLength }, key, buf(sig), buf(msg));
    },
    async verifyEcdsaP384(spki, msg, r, s) {
        const subtle = globalThis.crypto.subtle;
        let key;
        try {
            key = await subtle.importKey('spki', buf(spki), { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
        }
        catch {
            return false;
        }
        const sig = new Uint8Array(96);
        sig.set(r, 0);
        sig.set(s, 48);
        return subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, sig, buf(msg));
    },
    async sha256(data) { return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', buf(data))); },
};

//! Wire format and HPKE suite shared by the enclave agent and the client.
//!
//! Suite (RFC 9180): DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM
//! (AES-GCM for AES-NI/VAES hardware acceleration on EPYC).
//!
//! Binding scheme: the enclave puts
//!     REPORT_DATA = SHA-512(REPORT_DATA_CONTEXT || hpke_public_key || image_digest)
//! into the SEV-SNP attestation report (image_digest: the 32 raw bytes of the
//! FPF-signed Dangerzone image digest loaded at boot). The launch measurement
//! pins the code and the image policy (FPF key, Rekor floor); REPORT_DATA pins
//! this boot's key and which signed image it actually runs.
//!
//! Document transport is raw binary (no base64):
//!   envelope  = [1B WIRE_VERSION][32B encapped key][ciphertext ...]
//!   request plaintext  = [32B reply_pubkey][1B fname_len][fname][doc ...]
//!   response plaintext = compressed pixel stream (framing in serve.rs)
//! The response is sealed to reply_pubkey with AAD = the request's encapped
//! key, so a response provably answers exactly that request.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub type Kem = X25519HkdfSha256;
pub type Kdf = HkdfSha256;
pub type Aead = AesGcm256;
pub type PublicKey = <Kem as KemTrait>::PublicKey;
pub type PrivateKey = <Kem as KemTrait>::PrivateKey;

pub const PROTOCOL_VERSION: &str = "dz-snp-enclave/v3";
pub const INFO_REQUEST: &[u8] = b"dz-snp-enclave/v2/request";
pub const INFO_RESPONSE: &[u8] = b"dz-snp-enclave/v2/response";
pub const REPORT_DATA_CONTEXT: &[u8] = b"dz-snp-enclave/v3/report-data";
pub const HPKE_SUITE: &str = "DHKEM(X25519,HKDF-SHA256)+HKDF-SHA256+AES-256-GCM";

pub const WIRE_VERSION: u8 = 2;
pub const ENC_LEN: usize = 32; // X25519 encapsulated key
pub const PK_LEN: usize = 32;

/// 64-byte REPORT_DATA binding the HPKE public key and the loaded image digest.
pub fn report_data(pk_bytes: &[u8], image_digest: &[u8; 32]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(REPORT_DATA_CONTEXT);
    h.update(pk_bytes);
    h.update(image_digest);
    h.finalize().into()
}

/// "sha256:<64 hex>" -> 32 bytes.
pub fn parse_digest(d: &str) -> Result<[u8; 32]> {
    let h = d.strip_prefix("sha256:").context("digest must be sha256:<hex>")?;
    anyhow::ensure!(h.len() == 64, "digest must be 64 hex digits");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).context("digest hex")?;
    }
    Ok(out)
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CertEntry {
    /// "ARK" | "ASK" | "VCEK" | "VLEK" | "CRL" | "OTHER"
    pub kind: String,
    pub der_b64: String,
}

/// GET /attestation response (JSON: small, human-debuggable).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AttestationResponse {
    pub protocol: String,
    /// "prod" | "debug" | "insecure-no-snp"
    pub variant: String,
    pub hpke_suite: String,
    pub public_key_b64: String,
    /// Raw SEV-SNP attestation report bytes (empty in insecure-no-snp mode).
    pub report_b64: String,
    /// Certificates the hypervisor supplied via SNP_GET_EXT_REPORT (may be
    /// empty; the client can fetch the VCEK chain from AMD KDS instead).
    pub certs: Vec<CertEntry>,
    pub report_data_scheme: String,
    /// FPF-signed Dangerzone image digest this boot loaded ("sha256:<hex>").
    pub image_digest: String,
}

pub fn b64(data: &[u8]) -> String {
    B64.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s.trim()).context("invalid base64")
}

pub fn gen_keypair() -> (PrivateKey, PublicKey) {
    Kem::gen_keypair()
}

pub fn pubkey_bytes(pk: &PublicKey) -> Vec<u8> {
    pk.to_bytes().to_vec()
}

/// Single-shot HPKE seal into a binary envelope: version || enc || ct.
pub fn seal(recipient_pk: &[u8], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let pk = PublicKey::from_bytes(recipient_pk)
        .map_err(|e| anyhow!("bad recipient public key: {e}"))?;
    let (enc, ct) =
        hpke::single_shot_seal::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info, plaintext, aad)
            .map_err(|e| anyhow!("hpke seal failed: {e}"))?;
    let enc_bytes = enc.to_bytes();
    let mut out = Vec::with_capacity(1 + ENC_LEN + ct.len());
    out.push(WIRE_VERSION);
    out.extend_from_slice(&enc_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Split a binary envelope into (encapped_key, ciphertext).
pub fn parse_envelope(data: &[u8]) -> Result<(&[u8], &[u8])> {
    if data.len() < 1 + ENC_LEN + 16 {
        bail!("envelope too short");
    }
    if data[0] != WIRE_VERSION {
        bail!("unsupported wire version {}", data[0]);
    }
    Ok((&data[1..1 + ENC_LEN], &data[1 + ENC_LEN..]))
}

/// Open a binary envelope produced by [`seal`].
pub fn open(sk: &PrivateKey, info: &[u8], aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
    let (enc_bytes, ct) = parse_envelope(envelope)?;
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc_bytes)
        .map_err(|e| anyhow!("bad encapsulated key: {e}"))?;
    hpke::single_shot_open::<Aead, Kdf, Kem>(&OpModeR::Base, sk, &enc, info, ct, aad)
        .map_err(|e| anyhow!("hpke open failed: {e}"))
}

/// Request plaintext framing: reply_pubkey || fname_len || fname || doc.
pub fn encode_request(reply_pk: &[u8], filename: &str, doc: &[u8]) -> Result<Vec<u8>> {
    if reply_pk.len() != PK_LEN {
        bail!("reply pubkey must be {PK_LEN} bytes");
    }
    let fname = filename.as_bytes();
    if fname.len() > 255 {
        bail!("filename too long");
    }
    let mut out = Vec::with_capacity(PK_LEN + 1 + fname.len() + doc.len());
    out.extend_from_slice(reply_pk);
    out.push(fname.len() as u8);
    out.extend_from_slice(fname);
    out.extend_from_slice(doc);
    Ok(out)
}

/// Inverse of [`encode_request`]: (reply_pubkey, filename, document).
pub fn decode_request(pt: &[u8]) -> Result<(&[u8], String, &[u8])> {
    if pt.len() < PK_LEN + 1 {
        bail!("request plaintext too short");
    }
    let reply_pk = &pt[..PK_LEN];
    let fname_len = pt[PK_LEN] as usize;
    let doc_off = PK_LEN + 1 + fname_len;
    if pt.len() < doc_off {
        bail!("request plaintext truncated");
    }
    let filename = String::from_utf8_lossy(&pt[PK_LEN + 1..doc_off]).into_owned();
    Ok((reply_pk, filename, &pt[doc_off..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let (sk, pk) = gen_keypair();
        let env = seal(&pubkey_bytes(&pk), INFO_REQUEST, b"aad", b"hello enclave").unwrap();
        assert_eq!(env[0], WIRE_VERSION);
        let pt = open(&sk, INFO_REQUEST, b"aad", &env).unwrap();
        assert_eq!(pt, b"hello enclave");
    }

    #[test]
    fn wrong_aad_fails() {
        let (sk, pk) = gen_keypair();
        let env = seal(&pubkey_bytes(&pk), INFO_REQUEST, b"aad", b"hello").unwrap();
        assert!(open(&sk, INFO_REQUEST, b"other", &env).is_err());
    }

    #[test]
    fn request_framing_roundtrip() {
        let (_, pk) = gen_keypair();
        let pkb = pubkey_bytes(&pk);
        let enc = encode_request(&pkb, "contract.docx", b"DOCBYTES").unwrap();
        let (rpk, name, doc) = decode_request(&enc).unwrap();
        assert_eq!(rpk, &pkb[..]);
        assert_eq!(name, "contract.docx");
        assert_eq!(doc, b"DOCBYTES");
    }

    #[test]
    fn report_data_binds_key_and_image() {
        let d = parse_digest("sha256:b83d6a231526f0c68d234131b559644876e0bd0602fee825f5e07baee156cfa2").unwrap();
        assert_eq!(d[0], 0xb8);
        assert_eq!(report_data(b"pk", &d), report_data(b"pk", &d));
        assert_ne!(report_data(b"pk", &d), report_data(b"pk", &[0; 32]));
        assert_ne!(report_data(b"pk", &d), report_data(b"pq", &d));
        assert!(parse_digest("sha256:zz").is_err());
    }

    #[test]
    fn bad_envelope_rejected() {
        assert!(parse_envelope(&[9u8; 64]).is_err()); // wrong version
        assert!(parse_envelope(&[2u8; 10]).is_err()); // too short
    }
}

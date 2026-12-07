//! Adapted from snpshim. Verification of a cosign container-image signature made with a known key, together with its
//! Rekor bundle (keyed form). This is what `cosign verify-blob --key --bundle` checks
//! with a pinned Rekor key: the ECDSA P-256 signature over the simple-signing payload, that the
//! payload names the image digest, the signed entry timestamp over the bundle's canonical JSON,
//! and that the logged entry is this very signature over this very payload. A log-index floor
//! fixed in the measured image gives rollback protection the way Dangerzone's own updater does.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub struct Keys {
    cosign: VerifyingKey,
    rekor: VerifyingKey,
    /// Rekor's log id is the SHA-256 of its public key in SPKI DER form.
    rekor_log_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub log_index: u64,
    pub integrated_time: u64,
}

#[derive(Deserialize)]
struct Bundle {
    #[serde(rename = "SignedEntryTimestamp")]
    set: String,
    #[serde(rename = "Payload")]
    payload: BundlePayload,
}

#[derive(Deserialize)]
struct BundlePayload {
    body: String,
    #[serde(rename = "integratedTime")]
    integrated_time: u64,
    #[serde(rename = "logIndex")]
    log_index: u64,
    #[serde(rename = "logID")]
    log_id: String,
}

impl Keys {
    pub fn from_pem(cosign_pem: &str, rekor_pem: &str) -> Result<Self, String> {
        let cosign = VerifyingKey::from_public_key_pem(cosign_pem).map_err(|e| format!("cosign key: {e}"))?;
        let rekor = VerifyingKey::from_public_key_pem(rekor_pem).map_err(|e| format!("rekor key: {e}"))?;
        let der = rekor.to_public_key_der().map_err(|e| e.to_string())?;
        let rekor_log_id = Sha256::digest(der.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
        Ok(Self { cosign, rekor, rekor_log_id })
    }

    /// Verify one signature layer of the `sha256-<digest>.sig` manifest for `image_digest`.
    pub fn verify(
        &self,
        image_digest: &str,
        payload: &[u8],
        signature_b64: &str,
        bundle_json: &str,
        min_log_index: u64,
    ) -> Result<Verified, String> {
        // 1. The signature over the payload, by the image signer's key.
        let sig_der = B64.decode(signature_b64).map_err(|e| format!("signature: {e}"))?;
        let sig = Signature::from_der(&sig_der).map_err(|e| format!("signature: {e}"))?;
        self.cosign.verify(payload, &sig).map_err(|_| "signature does not verify".to_string())?;

        // 2. The payload names this image.
        let p: serde_json::Value = serde_json::from_slice(payload).map_err(|e| format!("payload: {e}"))?;
        if p["critical"]["type"] != "cosign container image signature" {
            return Err("payload is not a cosign image signature".into());
        }
        if p["critical"]["image"]["docker-manifest-digest"] != image_digest {
            return Err("payload signs a different image digest".into());
        }

        // 3. The signed entry timestamp over the bundle payload, by Rekor's key.
        let b: Bundle = serde_json::from_str(bundle_json).map_err(|e| format!("bundle: {e}"))?;
        if b.payload.log_id != self.rekor_log_id {
            return Err("bundle is from a different log".into());
        }
        let canonical = serde_json::to_string(&serde_json::json!({
            "body": b.payload.body,
            "integratedTime": b.payload.integrated_time,
            "logID": b.payload.log_id,
            "logIndex": b.payload.log_index,
        }))
        .map_err(|e| e.to_string())?;
        let set = Signature::from_der(&B64.decode(&b.set).map_err(|e| format!("bundle set: {e}"))?)
            .map_err(|e| format!("bundle set: {e}"))?;
        self.rekor.verify(canonical.as_bytes(), &set).map_err(|_| "bundle timestamp does not verify".to_string())?;

        // 4. The logged entry is this signature over this payload by this key.
        let body: serde_json::Value =
            serde_json::from_slice(&B64.decode(&b.payload.body).map_err(|e| format!("bundle body: {e}"))?)
                .map_err(|e| format!("bundle body: {e}"))?;
        if body["kind"] != "hashedrekord" {
            return Err("logged entry is not a hashedrekord".into());
        }
        let spec = &body["spec"];
        if spec["data"]["hash"]["algorithm"] != "sha256"
            || spec["data"]["hash"]["value"] != Sha256::digest(payload).iter().map(|b| format!("{b:02x}")).collect::<String>()
        {
            return Err("logged entry hashes a different payload".into());
        }
        let logged_sig = spec["signature"]["content"].as_str().and_then(|s| B64.decode(s).ok());
        if logged_sig.as_deref() != Some(&sig_der[..]) {
            return Err("logged entry carries a different signature".into());
        }
        let logged_key = spec["signature"]["publicKey"]["content"]
            .as_str()
            .and_then(|s| B64.decode(s).ok())
            .and_then(|pem| String::from_utf8(pem).ok())
            .and_then(|pem| VerifyingKey::from_public_key_pem(&pem).ok());
        if logged_key.as_ref() != Some(&self.cosign) {
            return Err("logged entry names a different signing key".into());
        }

        // 5. Rollback floor.
        if b.payload.log_index < min_log_index {
            return Err(format!("log index {} is below the floor {min_log_index}", b.payload.log_index));
        }
        Ok(Verified { log_index: b.payload.log_index, integrated_time: b.payload.integrated_time })
    }
}

#[cfg(test)]
mod tests {
    use super::Keys;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dangerzone/");

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{DIR}{name}")).unwrap()
    }

    #[test]
    fn verifies_a_real_dangerzone_signature_and_rejects_changes() {
        let keys = Keys::from_pem(&fixture("cosign.pub"), &fixture("rekor.pub")).unwrap();
        let s: serde_json::Value = serde_json::from_str(&fixture("signature.json")).unwrap();
        let payload = std::fs::read(format!("{DIR}payload.json")).unwrap();
        let digest = s["image_digest"].as_str().unwrap();
        let sig = s["signature"].as_str().unwrap();
        let bundle = s["bundle"].as_str().unwrap();

        let v = keys.verify(digest, &payload, sig, bundle, 0).unwrap();
        assert_eq!(v.log_index, 1_393_451_733);
        assert!(keys.verify(digest, &payload, sig, bundle, v.log_index).is_ok(), "floor at the index passes");
        assert!(keys.verify(digest, &payload, sig, bundle, v.log_index + 1).is_err(), "floor above fails");

        let other = digest.replace('f', "0");
        assert!(keys.verify(&other, &payload, sig, bundle, 0).is_err(), "payload bound to its digest");
        let mut tampered = payload.clone();
        tampered[20] ^= 1;
        assert!(keys.verify(digest, &tampered, sig, bundle, 0).is_err());
        let forged_bundle = bundle.replacen("logIndex\":1393451733", "logIndex\":1393451734", 1);
        assert!(keys.verify(digest, &payload, sig, &forged_bundle, 0).is_err(), "bundle timestamp covers the index");
        let wrong_rekor = Keys::from_pem(&fixture("cosign.pub"), &fixture("cosign.pub")).unwrap();
        assert!(wrong_rekor.verify(digest, &payload, sig, bundle, 0).is_err(), "log id pins the rekor key");
    }
}

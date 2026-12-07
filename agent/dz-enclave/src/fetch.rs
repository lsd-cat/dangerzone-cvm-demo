//! `dz-enclave fetch <root>`: run by stage 1. Resolves the Dangerzone image tag
//! on FPF's registry, accepts it only if FPF's cosign key signed that digest and
//! Rekor promised the entry at or above the log-index floor (rollback guard),
//! then streams the amd64 layers into <root>. The policy (registry, tag, keys,
//! floor) is in the measured initramfs; which digest was loaded is recorded in
//! <root>/etc/dz-image.json and bound into REPORT_DATA by `serve`.

use crate::{cosign, oci, sys};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::path::Path;

pub const IMAGE_RECORD: &str = "/etc/dz-image.json";

pub fn run(root: &Path) -> Result<()> {
    let policy: serde_json::Value = serde_json::from_slice(&std::fs::read("/etc/dz/policy.json")?)?;
    let image = policy["image"].as_str().ok_or_else(|| anyhow!("policy.image"))?;
    let tag = policy["tag"].as_str().ok_or_else(|| anyhow!("policy.tag"))?;
    let floor = policy["min_log_index"].as_u64().ok_or_else(|| anyhow!("policy.min_log_index"))?;
    let keys = cosign::Keys::from_pem(
        &std::fs::read_to_string("/etc/dz/fpf-cosign.pub")?,
        &std::fs::read_to_string("/etc/dz/rekor.pub")?,
    )
    .map_err(|e| anyhow!(e))?;
    sys::write_resolv_conf()?;

    let mut reg = oci::Registry::new(image)?;
    let (digest, index) = reg.resolve(tag).with_context(|| format!("resolve {image}:{tag}"))?;
    let sig = reg.signature(&digest)?;
    let v = keys
        .verify(&digest, &sig.payload, &sig.signature_b64, &sig.bundle_json, floor)
        .map_err(|e| anyhow!("{image}@{digest}: {e}"))?;
    let payload: serde_json::Value = serde_json::from_slice(&sig.payload)?;
    if payload["critical"]["identity"]["docker-reference"] != image {
        bail!("signature is for {}, not {image}", payload["critical"]["identity"]["docker-reference"]);
    }
    sys::log_remote(&format!("fetch: {image}:{tag} = {digest}, FPF-signed, Rekor index {}", v.log_index));

    let (platform_digest, manifest) = reg.platform(&digest, &index, "linux", "amd64")?;
    std::fs::create_dir_all(root)?;
    reg.unpack(&manifest, root)?;
    sys::log_remote(&format!("fetch: unpacked {platform_digest}"));

    let record = serde_json::json!({
        "image": image,
        "tag": tag,
        "digest": digest,
        "platform_digest": platform_digest,
        "payload_b64": B64.encode(&sig.payload),
        "signature": sig.signature_b64,
        "bundle": serde_json::from_str::<serde_json::Value>(&sig.bundle_json)?,
        "min_log_index": floor,
    });
    let dest = root.join(IMAGE_RECORD.trim_start_matches('/'));
    std::fs::create_dir_all(dest.parent().unwrap())?;
    std::fs::write(dest, serde_json::to_vec_pretty(&record)?)?;
    Ok(())
}

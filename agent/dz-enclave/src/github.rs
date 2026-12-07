//! Provenance fetched from GitHub at boot and served as-is:
//!  - the Sigstore attestation the release workflow made for this VM's launch
//!    measurement (looked up by SHA-256 of the measurement in the report), and
//!  - the WEBCAT bundle of the release that attestation names.
//! Neither is trusted here: browsers verify the attestation against the
//! workflow identity, the WEBCAT extension verifies the bundle.

use anyhow::{anyhow, Context, Result};
use dz_common as dz;
use sha2::{Digest, Sha256};

fn get(url: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    ureq::get(url)
        .set("Accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(30))
        .call()
        .with_context(|| format!("GET {url}"))?
        .into_reader()
        .take(8 << 20)
        .read_to_end(&mut out)?;
    Ok(out)
}

/// Returns (attestation bundle JSON, WEBCAT bundle JSON).
pub fn fetch(repo: &str, report: &[u8]) -> Result<(String, String)> {
    anyhow::ensure!(report.len() >= 0xc0, "report too short");
    let digest: String = Sha256::digest(&report[0x90..0xc0]).iter().map(|b| format!("{b:02x}")).collect();
    let resp: serde_json::Value =
        serde_json::from_slice(&get(&format!("https://api.github.com/repos/{repo}/attestations/sha256:{digest}"))?)?;
    // Newest first; take the first that names a release.
    for a in resp["attestations"].as_array().ok_or_else(|| anyhow!("no attestations for this measurement"))? {
        // The API inlines the bundle or links a short-lived, snappy-compressed copy.
        let bundle: serde_json::Value = match (&a["bundle"], a["bundle_url"].as_str()) {
            (b, _) if b.is_object() => b.clone(),
            (_, Some(url)) => serde_json::from_slice(&snap::raw::Decoder::new().decompress_vec(&get(url)?)?)?,
            _ => continue,
        };
        let Some(payload) = bundle["dsseEnvelope"]["payload"].as_str() else { continue };
        let statement: serde_json::Value = serde_json::from_slice(&dz::unb64(payload)?)?;
        let Some(tag) = statement["predicate"]["release"].as_str() else { continue };
        anyhow::ensure!(tag.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'), "odd release tag");
        // Releases can be deleted while their attestations stay; skip those.
        let Ok(webcat) = get(&format!("https://github.com/{repo}/releases/download/{tag}/bundle.json")) else { continue };
        return Ok((bundle.to_string(), String::from_utf8(webcat)?));
    }
    Err(anyhow!("no attestation naming a release for measurement sha256:{digest}"))
}

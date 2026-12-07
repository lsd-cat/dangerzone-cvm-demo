//! AMD endorsements (VCEK, ASK, ARK, CRL) for this chip, fetched from AMD KDS
//! by the enclave and served with the report, so clients don't each hit KDS
//! (it rate-limits per client IP). Not trusted here: clients verify the chain
//! against their pinned AMD root, so whoever delivers these bytes doesn't matter.

use anyhow::{bail, Context, Result};
use dz_common as dz;

const KDS: &str = "https://kdsintf.amd.com";

/// KDS URL path for this report's VCEK, and the product name.
fn vcek_path(report: &[u8]) -> Result<(String, &'static str)> {
    anyhow::ensure!(report.len() >= 0x1e0, "report too short");
    let version = u32::from_le_bytes(report[0..4].try_into().unwrap());
    // CPUID family/model are in the report from v3 on; Onidel only has Milan before that.
    let (family, model) = if version >= 3 { (report[0x188], report[0x189]) } else { (0x19, 0x01) };
    let product = match (family, model) {
        (0x19, 0x00..=0x0f) => "Milan",
        (0x19, 0x10..=0x1f | 0xa0..=0xaf) => "Genoa",
        (0x1a, 0x00..=0x1f) => "Turin",
        _ => bail!("unknown CPU family {family:#x} model {model:#x}"),
    };
    let t = &report[0x180..0x188]; // REPORTED_TCB, little-endian bytes
    let (hwid, spl) = if product == "Turin" {
        (&report[0x1a0..0x1a8], format!("fmcSPL={}&blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}", t[0], t[1], t[2], t[3], t[7]))
    } else {
        (&report[0x1a0..0x1e0], format!("blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}", t[0], t[1], t[6], t[7]))
    };
    let hex: String = hwid.iter().map(|b| format!("{b:02x}")).collect();
    Ok((format!("/vcek/v1/{product}/{hex}?{spl}"), product))
}

fn get(path: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    ureq::get(&format!("{KDS}{path}"))
        .timeout(std::time::Duration::from_secs(30))
        .call()
        .with_context(|| format!("GET {path}"))?
        .into_reader()
        .take(1 << 20)
        .read_to_end(&mut out)?;
    Ok(out)
}

fn pem_blocks(pem: &str) -> Result<Vec<Vec<u8>>> {
    pem.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|b| {
            let body = b.split("-----END CERTIFICATE-----").next().unwrap_or("");
            dz::unb64(&body.split_whitespace().collect::<String>())
        })
        .collect()
}

pub fn fetch(report: &[u8]) -> Result<Vec<dz::CertEntry>> {
    let (vcek_path, product) = vcek_path(report)?;
    let vcek = get(&vcek_path)?;
    let chain = pem_blocks(&String::from_utf8_lossy(&get(&format!("/vcek/v1/{product}/cert_chain"))?))?;
    anyhow::ensure!(chain.len() == 2, "cert_chain has {} certs, want ASK + ARK", chain.len());
    let crl = get(&format!("/vcek/v1/{product}/crl"))?;
    let e = |kind: &str, der: &[u8]| dz::CertEntry { kind: kind.into(), der_b64: dz::b64(der) };
    Ok(vec![e("VCEK", &vcek), e("ASK", &chain[0]), e("ARK", &chain[1]), e("CRL", &crl)])
}

#[cfg(test)]
mod tests {
    #[test]
    fn milan_vcek_path() {
        let mut r = vec![0u8; 0x4a0];
        r[0] = 4; // version
        r[0x188] = 0x19;
        r[0x189] = 0x01;
        r[0x180..0x188].copy_from_slice(&[4, 0, 0, 0, 0, 0, 25, 222]);
        r[0x1a0] = 0x78;
        let (p, prod) = super::vcek_path(&r).unwrap();
        assert_eq!(prod, "Milan");
        assert!(p.starts_with("/vcek/v1/Milan/78000000"));
        assert!(p.ends_with("?blSPL=4&teeSPL=0&snpSPL=25&ucodeSPL=222"), "{p}");
    }
}

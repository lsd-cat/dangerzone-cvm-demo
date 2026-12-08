//! dz-client — verify the enclave's SEV-SNP attestation, then exchange
//! HPKE-encrypted documents with it.
//!
//! Usage:
//!   dz-client attest  --url http://HOST:8080 --measurement HEX [--product Milan]
//!   dz-client convert --url http://HOST:8080 --measurement HEX \
//!                     --in document.docx --out safe.pdf [--product Milan] [--insecure]
//!
//! Before any document leaves this machine, the client checks:
//!   1. report.REPORT_DATA == SHA-512("dz-snp-enclave/v3/report-data" || pubkey || image digest)
//!   2. report.measurement == --measurement (the published UKI launch digest)
//!   3. guest policy has debugging disabled
//!   4. the report signature chains to the AMD root (VCEK -> ASK -> ARK), from
//!      host-supplied certs or the AMD KDS.

use anyhow::{anyhow, bail, Context, Result};
use dz_common as dz;
use sev::certs::snp::{ca, Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;
use sev::parser::ByteParser;

const KDS: &str = "https://kdsintf.amd.com";

fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        bail!("usage: dz-client <attest|convert> --url URL --measurement HEX [--in F --out F] [--product Milan|Turin] [--insecure]");
    }
    let cmd = args.remove(0);

    let mut url = None;
    let mut measurement = None;
    let mut input = None;
    let mut output = None;
    let mut product = "Milan".to_string();
    let mut insecure = false;

    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--url" => url = it.next(),
            "--measurement" => measurement = it.next(),
            "--in" => input = it.next(),
            "--out" => output = it.next(),
            "--product" => product = it.next().context("--product needs a value")?,
            "--insecure" => insecure = true,
            other => bail!("unknown argument: {other}"),
        }
    }
    let url = url.context("--url is required")?;

    let att: dz::AttestationResponse = ureq::get(&format!("{url}/attestation"))
        .call()
        .context("fetching /attestation")?
        .into_json()
        .context("parsing attestation response")?;

    let pk_bytes = dz::unb64(&att.public_key_b64)?;
    println!("enclave variant:   {}", att.variant);
    println!("hpke suite:        {}", att.hpke_suite);
    println!("enclave pubkey:    {}", hex::encode(&pk_bytes));

    if insecure {
        println!("WARNING: --insecure set, SKIPPING all attestation verification");
    } else {
        verify_attestation(&att, &pk_bytes, measurement.as_deref(), &product)?;
        println!("attestation:       VERIFIED (AMD-signed, key bound, measurement ok)");
    }

    match cmd.as_str() {
        "attest" => Ok(()),
        "convert" => {
            let input = input.context("--in is required")?;
            let output = output.context("--out is required")?;
            convert(&url, &pk_bytes, &input, &output)
        }
        other => bail!("unknown command: {other}"),
    }
}

fn verify_attestation(
    att: &dz::AttestationResponse,
    pk_bytes: &[u8],
    measurement_hex: Option<&str>,
    product: &str,
) -> Result<()> {
    if att.variant == "insecure-no-snp" {
        bail!("enclave is running WITHOUT SEV-SNP attestation; refusing (use --insecure to override)");
    }
    let raw = dz::unb64(&att.report_b64)?;
    if raw.is_empty() {
        bail!("enclave returned an empty attestation report");
    }
    let report = AttestationReport::from_bytes(&raw).map_err(|e| anyhow!("parse report: {e:?}"))?;

    // 1. Key binding
    let expected = dz::report_data(pk_bytes, &dz::parse_digest(&att.image_digest)?);
    println!("dangerzone image:  {} (bound in REPORT_DATA)", att.image_digest);
    if report.report_data != expected {
        bail!("REPORT_DATA does not bind the served HPKE public key — MITM or broken enclave");
    }

    // 2. Launch measurement (the reproducible UKI digest)
    let meas = report.measurement.to_vec();
    println!("measurement:       {}", hex::encode(&meas));
    match measurement_hex {
        Some(m) => {
            let want = hex::decode(m.trim()).context("bad --measurement hex")?;
            if want != meas {
                bail!("launch measurement mismatch: enclave is NOT running the expected UKI");
            }
        }
        None => bail!("--measurement is required (pass the published UKI launch digest)"),
    }

    // 3. Policy sanity
    if report.policy.debug_allowed() {
        bail!("guest policy allows debugging — refusing");
    }

    // 4. Signature chain to the AMD root
    let (ark, ask, vcek) = gather_certs(att, &report, product)?;
    let ca_chain = ca::Chain { ark, ask };
    ca_chain.verify().map_err(|e| anyhow!("ARK/ASK chain invalid: {e}"))?;
    let chain = Chain { ca: ca_chain, vek: vcek };
    (&chain, &report)
        .verify()
        .map_err(|e| anyhow!("report signature verification failed: {e}"))?;
    Ok(())
}

fn gather_certs(
    att: &dz::AttestationResponse,
    report: &AttestationReport,
    product: &str,
) -> Result<(Certificate, Certificate, Certificate)> {
    let mut ark = None;
    let mut ask = None;
    let mut vcek = None;
    for c in att.certs.iter().filter(|c| matches!(c.kind.as_str(), "ARK" | "ASK" | "VCEK")) {
        let der = dz::unb64(&c.der_b64)?;
        let cert = Certificate::from_der(&der).map_err(|e| anyhow!("bad cert from host: {e}"))?;
        match c.kind.as_str() {
            "ARK" => ark = Some(cert),
            "ASK" => ask = Some(cert),
            "VCEK" => vcek = Some(cert),
            _ => {}
        }
    }

    if ark.is_none() || ask.is_none() {
        let pem = kds_get(&format!("{KDS}/vcek/v1/{product}/cert_chain"))?;
        let chain = ca::Chain::from_pem_bytes(&pem)
            .map_err(|e| anyhow!("parse KDS cert_chain: {e}"))?;
        ark.get_or_insert(chain.ark);
        ask.get_or_insert(chain.ask);
    }

    let vcek = match vcek {
        Some(v) => v,
        None => {
            let tcb = report.reported_tcb;
            let url = format!(
                "{KDS}/vcek/v1/{product}/{}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
                hex::encode(report.chip_id),
                tcb.bootloader,
                tcb.tee,
                tcb.snp,
                tcb.microcode
            );
            eprintln!("fetching VCEK from AMD KDS: {url}");
            let der = kds_get(&url)?;
            Certificate::from_der(&der).map_err(|e| anyhow!("bad VCEK from KDS: {e}"))?
        }
    };
    Ok((ark.unwrap(), ask.unwrap(), vcek))
}

fn kds_get(url: &str) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let resp = ureq::get(url).call().with_context(|| format!("GET {url}"))?;
    let mut buf = Vec::new();
    let reader = resp.into_reader();
    reader.take(1 << 20).read_to_end(&mut buf)?;
    Ok(buf)
}

fn convert(url: &str, enclave_pk: &[u8], input: &str, output: &str) -> Result<()> {
    use std::io::Read as _;

    let doc = std::fs::read(input).with_context(|| format!("reading {input}"))?;
    let filename = std::path::Path::new(input)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("document");

    // Ephemeral reply keypair: the sanitized PDF can only come back to us.
    let (reply_sk, reply_pk) = dz::gen_keypair();

    let plaintext = dz::encode_request(&dz::pubkey_bytes(&reply_pk), filename, &doc)?;
    let envelope = dz::seal(enclave_pk, dz::INFO_REQUEST, b"", &plaintext)?;
    let (request_enc, _) = dz::parse_envelope(&envelope)?;
    let request_enc = request_enc.to_vec();

    println!("uploading encrypted document ({} bytes plaintext)...", doc.len());
    let resp = ureq::put(&format!("{url}/convert"))
        .set("Content-Type", "application/octet-stream")
        .timeout(std::time::Duration::from_secs(30 * 60))
        .send_bytes(&envelope)
        .map_err(|e| anyhow!("convert request failed: {e}"))?;

    let mut resp_envelope = Vec::new();
    resp.into_reader()
        .take(256 * 1024 * 1024)
        .read_to_end(&mut resp_envelope)
        .context("reading response")?;

    // AAD binds the response to our exact request ciphertext.
    let stream = dz::open(&reply_sk, dz::INFO_RESPONSE, &request_enc, &resp_envelope)?;

    // The enclave returns a compressed pixel stream. Reassemble it here on the
    // trusted client, the same way the upstream Dangerzone app does.
    let pdf = pixels_to_pdf(&stream)?;
    std::fs::write(output, &pdf)?;
    println!("sanitized PDF written to {output} ({} bytes)", pdf.len());
    Ok(())
}

/// Reassemble the enclave's compressed pixel stream into a PDF (client-side).
/// Wire format:
///   [2B page count] then per page [2B width][2B height][4B zlib len][zlib(RGB)]
/// All integers big-endian; DPI is 150. One image-only PDF page per page, each
/// a FlateDecode DeviceRGB image XObject drawn full-bleed. The zlib bytes are
/// already the FlateDecode stream, so they go in as-is — no external libraries.
fn pixels_to_pdf(data: &[u8]) -> Result<Vec<u8>> {
    const DPI: f64 = 150.0;
    let rd16 = |b: &[u8], o: usize| ((b[o] as usize) << 8) | b[o + 1] as usize;
    let rd32 = |b: &[u8], o: usize| {
        ((b[o] as usize) << 24) | ((b[o + 1] as usize) << 16) | ((b[o + 2] as usize) << 8) | b[o + 3] as usize
    };

    anyhow::ensure!(data.len() >= 2, "pixel stream too short");
    let pages = rd16(data, 0);
    anyhow::ensure!((1..=10000).contains(&pages), "bad page count {pages}");

    // PDF object accumulation.
    let mut objs: Vec<Vec<u8>> = Vec::new();
    let alloc = |objs: &mut Vec<Vec<u8>>, body: Vec<u8>| {
        objs.push(body);
        objs.len() // 1-based object number
    };
    // Reserve: 1=Catalog, 2=Pages; page/content/image objs follow.
    objs.push(Vec::new()); // 1 catalog (filled later)
    objs.push(Vec::new()); // 2 pages (filled later)

    let mut page_ids = Vec::new();
    let mut off = 2;
    for p in 0..pages {
        anyhow::ensure!(off + 8 <= data.len(), "truncated header at page {p}");
        let w = rd16(data, off);
        let h = rd16(data, off + 2);
        let clen = rd32(data, off + 4);
        off += 8;
        anyhow::ensure!((1..=10000).contains(&w) && (1..=10000).contains(&h), "bad dims");
        anyhow::ensure!(off + clen <= data.len(), "truncated pixels at page {p}");
        let comp = &data[off..off + clen];
        off += clen;

        let pw = w as f64 / DPI * 72.0;
        let ph = h as f64 / DPI * 72.0;

        let mut img = format!(
            "<< /Type /XObject /Subtype /Image /Width {w} /Height {h} \
/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
            comp.len()
        )
        .into_bytes();
        img.extend_from_slice(comp);
        img.extend_from_slice(b"\nendstream");
        let img_id = alloc(&mut objs, img);

        let content = format!("q {pw:.2} 0 0 {ph:.2} 0 0 cm /Im0 Do Q").into_bytes();
        let mut cbody = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        cbody.extend_from_slice(&content);
        cbody.extend_from_slice(b"\nendstream");
        let content_id = alloc(&mut objs, cbody);

        let page = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {pw:.2} {ph:.2}] \
/Resources << /XObject << /Im0 {img_id} 0 R >> >> /Contents {content_id} 0 R >>"
        )
        .into_bytes();
        let page_id = alloc(&mut objs, page);
        page_ids.push(page_id);
    }

    // Fill catalog + pages tree.
    objs[0] = b"<< /Type /Catalog /Pages 2 0 R >>".to_vec();
    let kids = page_ids.iter().map(|id| format!("{id} 0 R")).collect::<Vec<_>>().join(" ");
    objs[1] = format!("<< /Type /Pages /Kids [{kids}] /Count {} >>", page_ids.len()).into_bytes();

    // Serialize with xref.
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n");
    let mut offsets = vec![0usize; objs.len() + 1];
    for (i, body) in objs.iter().enumerate() {
        offsets[i + 1] = out.len();
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_off = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objs.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for i in 1..=objs.len() {
        out.extend_from_slice(format!("{:010} 00000 n \n", offsets[i]).as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            objs.len() + 1,
            xref_off
        )
        .as_bytes(),
    );
    Ok(out)
}

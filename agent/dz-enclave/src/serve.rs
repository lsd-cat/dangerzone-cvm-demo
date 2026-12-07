//! Stage 2: attestation-bound HPKE endpoint that drives FPF's gVisor sandbox.
//!
//! API (behind the operator's reverse proxy):
//!   GET /             -> web client (static files from /web, in the image)
//!   GET /health       -> "ok"
//!   GET /attestation  -> report + pubkey + AMD certs + Dangerzone image record
//!                        + CI build provenance, in one JSON document
//!   PUT /convert      -> HPKE envelope in (document), HPKE envelope out
//!                        (compressed pixel stream: [2B pages] then per page
//!                        [2B w][2B h][4B zlib len][zlib(RGB)], sealed to the
//!                        reply key).
//!
//! The document is processed only inside gVisor, by the official Dangerzone
//! converter — this binary never parses it.

use anyhow::{anyhow, bail, Context, Result};
use dz_common as dz;
use std::io::Read;
use std::process::{Command, Stdio};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::{acme, endorse, github, sys};

const MAX_BODY: usize = 256 * 1024 * 1024;
const CONVERT_TIMEOUT: Duration = Duration::from_secs(20 * 60);
// Conversions queue on convert_lock; extra workers keep the page and
// /attestation responsive while requests wait their turn.
const WORKERS: usize = 16;
const WEB_DIR: &str = "/web";
const BUNDLE: &str = "/home/dangerzone/dangerzone-image";

struct State {
    sk: dz::PrivateKey,
    att: dz::AttestationResponse,
    // Filled by a background fetch from AMD KDS when the host supplied none.
    endorsements: Mutex<Vec<dz::CertEntry>>,
    convert_lock: Mutex<()>,
    // Single-use latch: the reply key of the first document this boot accepts.
    // Later requests with a different reply key are refused, so one boot serves
    // one client — a malicious document can't have the enclave reused for a
    // second victim.
    served_key: Mutex<Option<Vec<u8>>>,
    single_use: bool,
    web: HashMap<String, (Vec<u8>, &'static str)>,
    acme_tokens: acme::Tokens,
    domain: Option<String>,
    csp: Option<String>,
    // (measurement attestation, WEBCAT bundle), fetched from GitHub at boot.
    provenance: Mutex<Option<(String, String)>>,
    // /etc/dz-image.json: the signature and Rekor bundle stage 1 verified.
    image_record: String,
}

pub fn run() -> Result<()> {
    sys::mount_base(true)?;
    // gVisor needs a place to keep container state; masked from the sandbox.
    std::fs::create_dir_all("/home/dangerzone/.containers").ok();
    sys::network_up()?;

    let variant = sys::cmdline_value("dz.variant=").unwrap_or_else(|| "prod".into());
    let allow_insecure = sys::cmdline_value("dz.allow_insecure=").as_deref() == Some("1");
    // Measured knobs: dz.domain= enables HTTPS (Let's Encrypt) for the web
    // client; dz.single_use=0 lets one boot serve many clients in turn.
    let domain = sys::cmdline_value("dz.domain=");
    let acme_staging = sys::cmdline_value("dz.acme.staging=").as_deref() == Some("1");
    let single_use = sys::cmdline_value("dz.single_use=").as_deref() != Some("0");

    // Debug image: start dropbear for operator access (key baked in at build).
    if variant == "debug" && std::path::Path::new("/dzbin/dropbear-real").exists() {
        std::fs::create_dir_all("/root/.ssh").ok();
        let _ = std::fs::copy("/etc/dropbear/authorized_keys", "/root/.ssh/authorized_keys");
        let _ = Command::new("/dzbin/dropbear-real").args(["-R", "-E", "-p", "22"]).spawn();
        sys::log_remote("stage2: dropbear started");
    }

    let (sk, pk) = dz::gen_keypair();
    let pk_bytes = dz::pubkey_bytes(&pk);
    sys::log_remote("stage2: HPKE keypair generated");
    // Which FPF-signed image stage 1 verified and unpacked; bound into REPORT_DATA.
    let image_record = std::fs::read_to_string(crate::fetch::IMAGE_RECORD).context("image record from stage 1")?;
    let image_digest = serde_json::from_str::<serde_json::Value>(&image_record)?["digest"]
        .as_str()
        .ok_or_else(|| anyhow!("image record without digest"))?
        .to_string();
    let report_data = dz::report_data(&pk_bytes, &dz::parse_digest(&image_digest)?);

    let (report, certs, actual_variant) = match snp_report(report_data) {
        Ok((r, c)) => (r, c, variant),
        Err(e) if allow_insecure => {
            sys::log_remote(&format!("stage2: WARNING no SNP ({e:#}); INSECURE"));
            (Vec::new(), Vec::new(), "insecure-no-snp".to_string())
        }
        Err(e) => return Err(e.context("SNP attestation unavailable; refusing to start")),
    };

    let att = dz::AttestationResponse {
        protocol: dz::PROTOCOL_VERSION.into(),
        variant: actual_variant,
        hpke_suite: dz::HPKE_SUITE.into(),
        public_key_b64: dz::b64(&pk_bytes),
        report_b64: dz::b64(&report),
        certs,
        report_data_scheme: "SHA-512(\"dz-snp-enclave/v3/report-data\" || public_key || image_digest)".into(),
        image_digest,
    };

    let state = Arc::new(State {
        sk,
        endorsements: Mutex::new(att.certs.clone()),
        att,
        convert_lock: Mutex::new(()),
        served_key: Mutex::new(None),
        single_use,
        web: load_web(WEB_DIR),
        acme_tokens: Mutex::new(HashMap::new()),
        domain: domain.clone(),
        csp: std::fs::read("/webcat.config.json")
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|c| c["default_csp"].as_str().map(str::to_owned)),
        provenance: Mutex::new(None),
        image_record,
    });

    if let (Some(repo), false) = (sys::cmdline_value("dz.repo="), report.is_empty()) {
        let (state, report) = (Arc::clone(&state), report.clone());
        std::thread::spawn(move || loop {
            // The release may still be building when this image boots: keep asking.
            match github::fetch(&repo, &report) {
                Ok(p) => {
                    *state.provenance.lock().unwrap() = Some(p);
                    sys::log_remote("stage2: measurement attestation and WEBCAT bundle fetched");
                    break;
                }
                Err(e) => sys::log_remote(&format!("provenance: {e:#}; retrying in 2 min")),
            }
            std::thread::sleep(Duration::from_secs(120));
        });
    }

    if state.endorsements.lock().unwrap().is_empty() && !report.is_empty() {
        let state = Arc::clone(&state);
        std::thread::spawn(move || loop {
            // Refetch every 6 h so the served CRL stays current.
            let wait = match endorse::fetch(&report) {
                Ok(certs) => {
                    *state.endorsements.lock().unwrap() = certs;
                    sys::log_remote("stage2: AMD endorsements fetched from KDS");
                    6 * 3600
                }
                Err(e) => {
                    sys::log_remote(&format!("endorsements: {e:#}; retrying in 60 s"));
                    60
                }
            };
            std::thread::sleep(Duration::from_secs(wait));
        });
    }

    let mut handles = Vec::new();
    let plain = tiny_http::Server::http("0.0.0.0:8080").map_err(|e| anyhow!("bind :8080: {e}"))?;
    handles.extend(spawn_workers(plain, &state, false));
    sys::log_remote(&format!("stage2: listening on :8080 (single_use={single_use})"));

    if let Some(domain) = domain {
        // :80 answers ACME HTTP-01 and redirects everything else to HTTPS.
        let http = tiny_http::Server::http("0.0.0.0:80").map_err(|e| anyhow!("bind :80: {e}"))?;
        handles.extend(spawn_workers(http, &state, true));
        let state = Arc::clone(&state);
        handles.push(std::thread::spawn(move || {
            // Retry until DNS points here; LE allows 5 failed validations/hour.
            let (chain, key) = loop {
                match acme::obtain(&domain, acme_staging, &state.acme_tokens) {
                    Ok(c) => break c,
                    Err(e) => sys::log_remote(&format!("acme: {e:#}; retrying in 15 min")),
                }
                std::thread::sleep(Duration::from_secs(15 * 60));
            };
            let ssl = tiny_http::SslConfig { certificate: chain.into_bytes(), private_key: key.into_bytes() };
            match tiny_http::Server::https("0.0.0.0:443", ssl) {
                Ok(s) => {
                    sys::log_remote(&format!("stage2: HTTPS on :443 for {domain} (staging={acme_staging})"));
                    for h in spawn_workers(s, &state, false) {
                        let _ = h.join();
                    }
                }
                Err(e) => sys::log_remote(&format!("bind :443: {e}")),
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

fn spawn_workers(server: tiny_http::Server, state: &Arc<State>, port80: bool) -> Vec<std::thread::JoinHandle<()>> {
    let server = Arc::new(server);
    (0..WORKERS)
        .map(|_| {
            let server = Arc::clone(&server);
            let state = Arc::clone(state);
            std::thread::spawn(move || loop {
                if let Ok(req) = server.recv() {
                    handle(req, &state, port80);
                }
            })
        })
        .collect()
}

/// Read the web client into memory once; only these exact paths are served.
fn load_web(dir: &str) -> HashMap<String, (Vec<u8>, &'static str)> {
    fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut HashMap<String, (Vec<u8>, &'static str)>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(data) = std::fs::read(&p) {
                let ct = match p.extension().and_then(|x| x.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") => "text/javascript; charset=utf-8",
                    Some("css") => "text/css; charset=utf-8",
                    Some("json") => "application/json",
                    Some("svg") => "image/svg+xml",
                    _ => "application/octet-stream",
                };
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                out.insert(format!("/{rel}"), (data, ct));
            }
        }
    }
    let mut out = HashMap::new();
    walk(std::path::Path::new(dir), std::path::Path::new(dir), &mut out);
    if let Some(index) = out.get("/index.html").cloned() {
        // WEBCAT publishes fallback pages at /.well-known/webcat/hashes/<hash>.
        use base64::Engine;
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&index.0));
        out.insert(format!("/.well-known/webcat/hashes/{h}"), index.clone());
        out.insert("/".into(), index);
    }
    out
}

/// Every response carries the WEBCAT CSP (byte-for-byte the manifest's policy).
fn send<R: Read>(req: tiny_http::Request, r: tiny_http::Response<R>, state: &State) {
    let r = match &state.csp {
        Some(csp) => r.with_header(tiny_http::Header::from_bytes(&b"Content-Security-Policy"[..], csp.as_bytes()).unwrap()),
        None => r,
    };
    let _ = req.respond(r);
}

fn handle(mut req: tiny_http::Request, state: &State, port80: bool) {
    use tiny_http::{Header, Method, Response};
    let ct = |v: &str| Header::from_bytes(&b"Content-Type"[..], v.as_bytes()).unwrap();
    let json = || ct("application/json");

    // Plain :80 only serves ACME challenges and a redirect to HTTPS.
    if port80 {
        let url = req.url().to_owned();
        let token = url.strip_prefix("/.well-known/acme-challenge/");
        let auth = token.and_then(|t| state.acme_tokens.lock().unwrap().get(t).cloned());
        match (auth, &state.domain) {
            (Some(a), _) => send(req, Response::from_string(a), state),
            (None, Some(d)) => send(
                req,
                Response::empty(301)
                    .with_header(Header::from_bytes(&b"Location"[..], format!("https://{d}/").as_bytes()).unwrap()),
                state,
            ),
            (None, None) => send(req, Response::empty(404), state),
        }
        return;
    }

    let path = req.url().split('?').next().unwrap_or("").to_owned();
    let provenance = |i: usize| state.provenance.lock().unwrap().as_ref().map(|p| if i == 0 { p.0.clone() } else { p.1.clone() });
    match (req.method().clone(), path.as_str()) {
        // tiny_http drops the body for HEAD.
        (Method::Get | Method::Head, p) if state.web.contains_key(p) => {
            let (body, c) = &state.web[p];
            let r = Response::from_data(body.clone())
                .with_header(ct(c))
                .with_header(Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap());
            send(req, r, state);
        }
        (Method::Get, "/health") => send(req, Response::from_string("ok"), state),
        // Everything a verifier needs in one document: the report and HPKE key,
        // AMD's endorsements, the FPF signature record of the loaded image, and
        // CI's Sigstore attestation of this measurement (null until fetched).
        (Method::Get, "/attestation") => {
            let mut att = state.att.clone();
            att.certs = state.endorsements.lock().unwrap().clone();
            let mut doc = serde_json::to_value(&att).unwrap();
            doc["dangerzone_image"] = serde_json::from_str(&state.image_record).unwrap_or_default();
            doc["build_provenance"] = provenance(0).and_then(|b| serde_json::from_str(&b).ok()).unwrap_or_default();
            send(req, Response::from_string(doc.to_string()).with_header(json()), state);
        }
        (Method::Get, "/.well-known/webcat/bundle.json") => match provenance(1) {
            Some(b) => send(req, Response::from_string(b).with_header(json()), state),
            None => send(req, Response::from_string("not fetched yet").with_status_code(503), state),
        },
        (Method::Put | Method::Post, "/convert") => match convert(&mut req, state) {
            Ok(body) => send(req, Response::from_data(body).with_header(ct("application/octet-stream")), state),
            Err(e) => {
                sys::log_remote(&format!("convert error: {e:#}"));
                send(req, Response::from_string("{\"error\":\"conversion failed\"}").with_status_code(400).with_header(json()), state);
            }
        },
        _ => send(req, Response::from_string("not found").with_status_code(404), state),
    }
}

fn convert(req: &mut tiny_http::Request, state: &State) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body)?;
    anyhow::ensure!(body.len() <= MAX_BODY, "request too large");

    let (request_enc, _) = dz::parse_envelope(&body)?;
    let request_enc = request_enc.to_vec();
    let plaintext = dz::open(&state.sk, dz::INFO_REQUEST, b"", &body)?;
    let (reply_pk, filename, doc) = dz::decode_request(&plaintext)?;

    // Single-use latch: bind this boot to the first reply key it accepts. The
    // same key may retry; a different key is refused. Set on accept (before the
    // document is processed), so a boot that touches one document never serves
    // another client.
    if state.single_use {
        let mut served = state.served_key.lock().unwrap();
        match served.as_deref() {
            Some(k) if k == reply_pk => {}
            Some(_) => bail!("enclave is single-use and has already served a client"),
            None => *served = Some(reply_pk.to_vec()),
        }
    }

    sys::log_remote(&format!("stage2: converting '{filename}' ({} bytes)", doc.len()));

    let pixels = {
        let _guard = state.convert_lock.lock().unwrap();
        run_gvisor(doc)?
    };

    // Seal the compressed pixel stream to the client's reply key; AAD binds it
    // to this request's encapsulated key.
    dz::seal(reply_pk, dz::INFO_RESPONSE, &request_enc, &pixels)
}

/// Drive the official Dangerzone converter inside gVisor, mirroring the image's
/// own entrypoint.py invocation: document on stdin, raw pixel stream on stdout.
/// The stream is compressed one page at a time (see `compress_pages`), so the
/// enclave never holds a whole uncompressed document — the memory ceiling on a
/// small VM.
fn run_gvisor(doc: &[u8]) -> Result<Vec<u8>> {
    write_oci_config().context("writing OCI config")?;
    let _ = std::fs::remove_dir_all("/home/dangerzone/.containers");
    std::fs::create_dir_all("/home/dangerzone/.containers").ok();

    let mut child = Command::new("/usr/bin/runsc")
        .args([
            "--rootless=true",
            "--network=none",
            "--platform=systrap",
            "--directfs=false",
            // No cgroup controllers in the minimal kernel (CONFIG_CGROUPS=n);
            // runsc doesn't need them for our single sandboxed conversion.
            "--ignore-cgroups=true",
            "--root=/home/dangerzone/.containers",
            "run",
            &format!("--bundle={BUNDLE}"),
            "dangerzone",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn runsc")?;

    // Writer thread avoids a pipe deadlock on large documents.
    let mut stdin = child.stdin.take().unwrap();
    let doc = doc.to_vec();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(&doc);
    });
    let stdout = child.stdout.take().unwrap();
    let compressor = std::thread::spawn(move || compress_pages(stdout));
    let mut stderrp = child.stderr.take().unwrap();
    let errreader = std::thread::spawn(move || {
        let mut e = Vec::new();
        let _ = stderrp.read_to_end(&mut e);
        e
    });

    let deadline = Instant::now() + CONVERT_TIMEOUT;
    loop {
        match child.try_wait()? {
            Some(st) => {
                let _ = writer.join();
                let errbuf = errreader.join().unwrap();
                let compressed = compressor.join().unwrap();
                if !st.success() {
                    let tail = String::from_utf8_lossy(&errbuf);
                    let tail = tail.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
                    sys::log_remote(&format!("runsc exit {:?}: {tail}", st.code()));
                    bail!("conversion failed (exit {:?}): {tail}", st.code());
                }
                let compressed = compressed.context("reading pixel stream")?;
                anyhow::ensure!(compressed.len() > 2, "conversion produced no pixels");
                return Ok(compressed);
            }
            None if Instant::now() > deadline => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("conversion timed out");
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// Read the converter's raw pixel stream and compress each page with zlib,
/// keeping only one raw page in memory at a time.
///   in : [2B pages] then per page [2B width][2B height][width*height*3 RGB]
///   out: [2B pages] then per page [2B width][2B height][4B zlib len][zlib(RGB)]
/// All integers big-endian. The zlib bytes are what the client embeds straight
/// into the PDF, so nothing decompresses the pixels again.
fn compress_pages(mut r: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::{Error, ErrorKind, Write};

    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr)?;
    let pages = u16::from_be_bytes(hdr);

    let mut out = Vec::new();
    out.extend_from_slice(&hdr);
    let mut raw = Vec::new();
    for _ in 0..pages {
        let mut wh = [0u8; 4];
        r.read_exact(&mut wh)?;
        let w = u16::from_be_bytes([wh[0], wh[1]]) as usize;
        let h = u16::from_be_bytes([wh[2], wh[3]]) as usize;
        let n = w
            .checked_mul(h)
            .and_then(|a| a.checked_mul(3))
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "page too large"))?;
        raw.resize(n, 0);
        r.read_exact(&mut raw)?;

        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&raw)?;
        let comp = z.finish()?;

        out.extend_from_slice(&wh);
        out.extend_from_slice(&(comp.len() as u32).to_be_bytes());
        out.extend_from_slice(&comp);
    }
    Ok(out)
}

/// OCI config for the inner converter, matching entrypoint.py's masking and
/// namespace set. Written to the bundle dir runsc reads.
fn write_oci_config() -> Result<()> {
    let ro = |dest: &str| {
        serde_json::json!({"destination": dest, "type": "tmpfs", "source": "tmpfs",
            "options": ["nosuid","noexec","nodev","ro"]})
    };
    let rw = |dest: &str| {
        serde_json::json!({"destination": dest, "type": "tmpfs", "source": "tmpfs",
            "options": ["nosuid","noexec","nodev"]})
    };
    let cfg = serde_json::json!({
        "ociVersion": "1.0.0",
        "process": {
            "user": {"uid": 1000, "gid": 1000},
            "args": ["/usr/bin/python3", "-m", "dangerzone.conversion.doc_to_pixels"],
            "env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "PYTHONPATH=/opt/dangerzone", "TERM=xterm", "HOME=/home/dangerzone"
            ],
            "cwd": "/",
            "capabilities": {"bounding": [], "effective": [], "permitted": []},
            "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 4096, "soft": 4096}]
        },
        "root": {"path": "rootfs", "readonly": true},
        "hostname": "dangerzone",
        "mounts": [
            ro("/boot"), rw("/dev"), ro("/home"), ro("/media"), ro("/mnt"),
            {"destination": "/proc", "type": "proc", "source": "proc"},
            ro("/root"), rw("/run"), ro("/sbin"), ro("/srv"), ro("/sys"),
            rw("/tmp"), rw("/var"),
            rw("/home/dangerzone"),
            rw("/usr/lib/libreoffice/share/extensions/")
        ],
        "linux": {"namespaces": [
            {"type": "pid"}, {"type": "network"}, {"type": "ipc"},
            {"type": "uts"}, {"type": "mount"}
        ]}
    });
    std::fs::write(format!("{BUNDLE}/config.json"), serde_json::to_vec_pretty(&cfg)?)?;
    Ok(())
}

fn snp_report(report_data: [u8; 64]) -> Result<(Vec<u8>, Vec<dz::CertEntry>)> {
    use sev::firmware::guest::Firmware;
    let mut fw = Firmware::open().context("open /dev/sev-guest")?;
    match fw.get_ext_report(None, Some(report_data), Some(0)) {
        Ok((raw, certs)) => {
            let mut out = Vec::new();
            if let Some(certs) = certs {
                for c in certs {
                    out.push(dz::CertEntry {
                        kind: format!("{:?}", c.cert_type).to_uppercase(),
                        der_b64: dz::b64(&c.data),
                    });
                }
            }
            Ok((raw, out))
        }
        Err(_) => Ok((fw.get_report(None, Some(report_data), Some(0)).context("SNP_GET_REPORT")?, Vec::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::compress_pages;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    // Build a raw converter stream: [2B pages] then per page [2B w][2B h][RGB].
    fn raw_stream(pages: &[(usize, usize)]) -> Vec<u8> {
        let mut v = (pages.len() as u16).to_be_bytes().to_vec();
        for (i, &(w, h)) in pages.iter().enumerate() {
            v.extend_from_slice(&(w as u16).to_be_bytes());
            v.extend_from_slice(&(h as u16).to_be_bytes());
            v.extend((0..w * h * 3).map(|k| ((k + i) % 251) as u8));
        }
        v
    }

    #[test]
    fn compress_pages_roundtrip() {
        let pages = [(4usize, 3usize), (2, 2)];
        let raw = raw_stream(&pages);
        let out = compress_pages(&raw[..]).unwrap();

        let rd16 = |b: &[u8], o: usize| ((b[o] as usize) << 8) | b[o + 1] as usize;
        let rd32 =
            |b: &[u8], o: usize| ((b[o] as usize) << 24) | ((b[o + 1] as usize) << 16) | ((b[o + 2] as usize) << 8) | b[o + 3] as usize;

        assert_eq!(rd16(&out, 0), pages.len());
        let (mut off, mut roff) = (2usize, 2usize);
        for &(w, h) in &pages {
            assert_eq!((rd16(&out, off), rd16(&out, off + 2)), (w, h));
            let clen = rd32(&out, off + 4);
            off += 8;
            let mut got = Vec::new();
            ZlibDecoder::new(&out[off..off + clen]).read_to_end(&mut got).unwrap();
            off += clen;
            let n = w * h * 3;
            assert_eq!(got, &raw[roff + 4..roff + 4 + n]); // inflates back to the page's RGB
            roff += 4 + n;
        }
        assert_eq!(off, out.len());
    }
}

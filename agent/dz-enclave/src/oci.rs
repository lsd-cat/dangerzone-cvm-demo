//! Registry client for one purpose: resolve an image tag to a digest, fetch its
//! cosign signature, and stream its layers into a root directory. Anonymous
//! pulls with the distribution API's token dance; blobs are hashed while they
//! stream and unpacked on the fly, and a digest mismatch is an error.
//! Adapted from snpshim (ureq 3) to ureq 2.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

pub struct Registry {
    host: String,
    repo: String,
    agent: ureq::Agent,
    token: Option<String>,
}

pub struct Signature {
    pub payload: Vec<u8>,
    pub signature_b64: String,
    pub bundle_json: String,
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn read_limited(r: ureq::Response, limit: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    r.into_reader().take(limit).read_to_end(&mut out)?;
    Ok(out)
}

impl Registry {
    /// `image` is `host/repository`, e.g. `ghcr.io/freedomofpress/dangerzone/v1`.
    pub fn new(image: &str) -> Result<Self> {
        let (host, repo) = image.split_once('/').ok_or_else(|| anyhow!("image must be host/repository"))?;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(30))
            .timeout_read(Duration::from_secs(120))
            .build();
        Ok(Self { host: host.into(), repo: repo.into(), agent, token: None })
    }

    fn url(&self, tail: &str) -> String {
        format!("https://{}/v2/{}/{tail}", self.host, self.repo)
    }

    /// Anonymous pull token, from the challenge the registry sends.
    fn authorize(&mut self, reference: &str) -> Result<()> {
        let challenge = match self.agent.get(&self.url(&format!("manifests/{reference}"))).set("Accept", ACCEPT).call() {
            Ok(_) => return Ok(()),
            Err(ureq::Error::Status(401, r)) => r.header("www-authenticate").unwrap_or("").to_string(),
            Err(e) => return Err(e.into()),
        };
        let field = |k: &str| {
            challenge
                .split(',')
                .find_map(|p| p.trim().trim_start_matches("Bearer ").trim().strip_prefix(&format!("{k}=\"")))
                .and_then(|v| v.strip_suffix('"'))
                .map(str::to_string)
        };
        let realm = field("realm").ok_or_else(|| anyhow!("no realm in challenge"))?;
        let service = field("service").unwrap_or_default();
        let url = format!("{realm}?service={service}&scope=repository:{}:pull", self.repo);
        let v: Value = serde_json::from_slice(&read_limited(self.agent.get(&url).call()?, 1 << 20)?)?;
        let token = v["token"].as_str().or(v["access_token"].as_str()).ok_or_else(|| anyhow!("no token"))?;
        self.token = Some(token.to_string());
        Ok(())
    }

    fn get(&self, url: &str, accept: &str) -> std::result::Result<ureq::Response, ureq::Error> {
        let mut req = self.agent.get(url).set("Accept", accept);
        if let Some(t) = &self.token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        req.call()
    }

    fn manifest(&self, reference: &str) -> Result<(String, Vec<u8>)> {
        let body = read_limited(self.get(&self.url(&format!("manifests/{reference}")), ACCEPT)?, 4 << 20)?;
        let digest = format!("sha256:{}", sha256_hex(&body));
        if reference.starts_with("sha256:") && reference != digest {
            bail!("manifest {reference} has digest {digest}");
        }
        Ok((digest, body))
    }

    /// The digest a tag (or digest) resolves to, and its manifest.
    pub fn resolve(&mut self, reference: &str) -> Result<(String, Value)> {
        self.authorize(reference)?;
        let (digest, body) = self.manifest(reference)?;
        Ok((digest, serde_json::from_slice(&body).context("manifest")?))
    }

    /// For an index, the manifest of one platform; a single manifest is returned as is.
    pub fn platform(&self, digest: &str, manifest: &Value, os: &str, arch: &str) -> Result<(String, Value)> {
        let Some(list) = manifest["manifests"].as_array() else {
            return Ok((digest.to_string(), manifest.clone()));
        };
        let entry = list
            .iter()
            .find(|m| m["platform"]["os"] == os && m["platform"]["architecture"] == arch)
            .ok_or_else(|| anyhow!("no manifest for {os}/{arch}"))?;
        let d = entry["digest"].as_str().ok_or_else(|| anyhow!("manifest entry without digest"))?;
        let (d, body) = self.manifest(d)?;
        Ok((d, serde_json::from_slice(&body).context("manifest")?))
    }

    /// The cosign signature stored under the tag `sha256-<digest>.sig`.
    pub fn signature(&self, digest: &str) -> Result<Signature> {
        let tag = format!("{}.sig", digest.replace(':', "-"));
        let m: Value = match self.get(&self.url(&format!("manifests/{tag}")), ACCEPT) {
            Ok(r) => serde_json::from_slice(&read_limited(r, 4 << 20)?)?,
            Err(ureq::Error::Status(404, _)) => bail!("{digest} is not signed"),
            Err(e) => return Err(e.into()),
        };
        // shortcut: only the first signature layer is checked; FPF publishes one.
        let layer = m["layers"].get(0).ok_or_else(|| anyhow!("signature manifest without layers"))?;
        let ann = &layer["annotations"];
        let signature_b64 = ann["dev.cosignproject.cosign/signature"].as_str().ok_or_else(|| anyhow!("no signature"))?.to_string();
        let bundle_json = ann["dev.sigstore.cosign/bundle"].as_str().ok_or_else(|| anyhow!("no Rekor bundle"))?.to_string();
        let pd = layer["digest"].as_str().ok_or_else(|| anyhow!("payload without digest"))?;
        let payload = read_limited(self.get(&self.url(&format!("blobs/{pd}")), "*/*")?, 1 << 20)?;
        if format!("sha256:{}", sha256_hex(&payload)) != pd {
            bail!("signature payload digest mismatch");
        }
        Ok(Signature { payload, signature_b64, bundle_json })
    }

    /// Stream every layer of `manifest` into `root`, in order.
    pub fn unpack(&self, manifest: &Value, root: &Path) -> Result<()> {
        for l in manifest["layers"].as_array().ok_or_else(|| anyhow!("manifest without layers"))? {
            let digest = l["digest"].as_str().ok_or_else(|| anyhow!("layer without digest"))?;
            let media = l["mediaType"].as_str().unwrap_or("");
            let r = self.get(&self.url(&format!("blobs/{digest}")), "*/*")?;
            let mut hashing = Hashing { inner: r.into_reader(), hasher: Sha256::new() };
            let result = if media.ends_with("gzip") {
                unpack_layer(flate2::read::GzDecoder::new(&mut hashing), root)
            } else if media.ends_with(".tar") {
                unpack_layer(&mut hashing, root)
            } else {
                bail!("unsupported layer type {media}");
            };
            // Drain so the hash covers the whole blob even if unpacking stopped early.
            let _ = io::copy(&mut hashing, &mut io::sink());
            let got = format!("sha256:{}", hashing.hasher.finalize().iter().map(|x| format!("{x:02x}")).collect::<String>());
            result?;
            if got != digest {
                bail!("layer {digest} streamed as {got}");
            }
        }
        Ok(())
    }
}

struct Hashing<R: Read> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Unpack one layer tar onto `root`, honouring OCI whiteouts: `.wh.<name>`
/// removes `<name>`, `.wh..wh..opq` empties its directory first.
pub fn unpack_layer<R: Read>(reader: R, root: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_unpack_xattrs(false);
    archive.set_overwrite(true);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if name == ".wh..wh..opq" {
            if let Ok(rd) = fs::read_dir(safe_join(root, &parent)?) {
                for e in rd.flatten() {
                    remove_any(&e.path());
                }
            }
            continue;
        }
        if let Some(target) = name.strip_prefix(".wh.") {
            remove_any(&safe_join(root, &parent.join(target))?);
            continue;
        }
        let kind = entry.header().entry_type();
        if kind.is_block_special() || kind.is_character_special() || kind.is_fifo() {
            continue;
        }
        let dest = safe_join(root, &path)?;
        if dest.symlink_metadata().is_ok() && !(kind.is_dir() && dest.is_dir()) {
            remove_any(&dest);
        }
        entry.unpack(&dest).with_context(|| path.display().to_string())?;
    }
    Ok(())
}

/// `root` joined with a relative path that cannot escape it.
fn safe_join(root: &Path, rel: &Path) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(n) => out.push(n),
            std::path::Component::CurDir => {}
            _ => bail!("path escapes the root: {}", rel.display()),
        }
    }
    Ok(out)
}

fn remove_any(p: &Path) {
    if let Ok(m) = p.symlink_metadata() {
        let _ = if m.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) };
    }
}

#[cfg(test)]
mod tests {
    use super::unpack_layer;

    fn tar_with(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(if data.is_some() { tar::EntryType::Regular } else { tar::EntryType::Directory });
            h.set_size(data.map_or(0, |d| d.len() as u64));
            h.set_mode(0o755);
            h.set_cksum();
            b.append_data(&mut h, name, data.unwrap_or(&[])).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn layers_apply_in_order_with_whiteouts() {
        let root = std::env::temp_dir().join(format!("dz-oci-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        unpack_layer(&tar_with(&[("bin/", None), ("bin/a", Some(b"1")), ("bin/b", Some(b"2")), ("etc/", None), ("etc/x", Some(b"x"))])[..], &root).unwrap();
        unpack_layer(&tar_with(&[("bin/.wh.a", Some(b"")), ("etc/.wh..wh..opq", Some(b"")), ("etc/y", Some(b"y")), ("bin/b", Some(b"3"))])[..], &root).unwrap();
        assert!(!root.join("bin/a").exists(), "whiteout removes a file");
        assert_eq!(std::fs::read(root.join("bin/b")).unwrap(), b"3", "later layer wins");
        assert!(!root.join("etc/x").exists(), "opaque whiteout clears the directory");
        assert!(root.join("etc/y").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn paths_cannot_escape_the_root() {
        use super::safe_join;
        use std::path::{Path, PathBuf};
        let root = Path::new("/r");
        assert_eq!(safe_join(root, Path::new("a/./b")).unwrap(), PathBuf::from("/r/a/b"));
        assert!(safe_join(root, Path::new("../x")).is_err());
        assert!(safe_join(root, Path::new("a/../../x")).is_err());
        assert!(safe_join(root, Path::new("/abs")).is_err());
    }
}

# dangerzone-cvm-demo

Demo of [Dangerzone](https://github.com/freedomofpress/dangerzone) in an AMD SEV-SNP confidential VM with a browser client that verifies the VM before sending anything. Built on dz-snp-enclave:

A reproducible **Unified Kernel Image (UKI)** that runs the
[Dangerzone](https://github.com/freedomofpress/dangerzone) document sanitizer
inside an **AMD SEV-SNP** confidential VM on [Onidel](https://onidel.com). On
each boot the enclave generates an ephemeral **HPKE** key and binds its public
key into the SEV-SNP attestation report, so a client can encrypt a document *to
one specific boot of one specific measured image*.

```
client                        reverse proxy              enclave VM (SEV-SNP)
------                        -------------              --------------------
GET /attestation  ──────────────────────────────────▶  SNP report, REPORT_DATA =
◀────────────  report + HPKE pubkey + certs             SHA-512(ctx || pubkey || image digest)
verify: AMD signature, measurement, key + image binding, policy, FPF signature
HPKE-seal(document) ────────────────────────────────▶  decrypt in RAM
                                                        doc → pixels (gVisor)
◀──────────  HPKE-seal(pixel stream, to client key)     client reassembles PDF
```

## What it guarantees

- **RAM only.** The kernel has no block layer and no disk/USB/input drivers —
  only virtio-net and the SEV guest driver. `CONFIG_MODULES` is off, so nothing
  can be loaded at runtime. The build fails if a forbidden option appears (see
  `nix/kernel.nix`).
- **One key per boot.** The HPKE private key lives only in SEV-encrypted RAM.
  `REPORT_DATA = SHA-512("dz-snp-enclave/v3/report-data" || pubkey || image digest)`
  ties the key to the launch measurement, this boot, and the Dangerzone image it loaded.
- **Only FPF-signed Dangerzone.** The measurement pins a policy, not a version:
  registry, tag, FPF's cosign key, the Rekor key and a minimum Rekor log index
  (`policy/`). Dangerzone updates need no new image; rollbacks below the floor are refused.
- **Reproducible.** Pinned nixpkgs and sources and deterministic packaging, so
  anyone can recompute the launch measurement from source.

## Boot flow

1. **stage 1** — a ~8 MB UKI: kernel plus an initramfs with `dz-enclave` (and
   the exact glibc objects it links), busybox, the web client and the image policy.
   It DHCPs, then `dz-enclave fetch` resolves `ghcr.io/freedomofpress/dangerzone/v1:latest`,
   checks FPF's cosign signature, the Rekor promise and the log-index floor, and streams
   the hash-checked layers into RAM. Anything else: retry, then power off.
2. **stage 2** — `switch_root` into that rootfs with our files added. `dz-enclave serve`
   attests (binding the image digest), serves the API and the web client, and runs each
   conversion in gVisor.

Boot needs only FPF's registry; there is nothing of ours to host.

## Build

```sh
nix build .#uki-v2-prod     # shipping image (no ssh, no logging)
nix build .#uki-v2-debug    # same image + dropbear ssh + logging, for testing
nix build .#client          # dz-client verifier
nix run  .#measure -- 2 EPYC-Milan   # expected measurements (vCPU count matters)
```

## Deploy on Onidel

1. Build `uki-v2-prod`; note the measurement for your vCPU count and type
   (EPYC-Milan = Premium, EPYC-Turin = High-Frequency).
2. Panel → **Orchestration → Measured Boot Images** → upload
   `dz-enclave-v2-prod.efi`.
3. Create the VM, enable **SEV-SNP**, assign the image, boot. It DHCPs and
   serves HTTP on `:8080`; point your reverse proxy at it. Assign no disks.

The debug image is the same but adds an ssh key from `debug/authorized_keys` and
a serial console. It has a **different measurement** — never publish it as trusted.

## API (behind your reverse proxy)

- `GET /health` → `ok`
- `GET /attestation` → one JSON document with everything a verifier needs:
  `report_b64` (SEV-SNP report), `public_key_b64` + `hpke_suite`, `report_data_scheme`,
  `image_digest`, `certs` (AMD VCEK/ASK/ARK/CRL from KDS), `dangerzone_image` (FPF's
  cosign signature, payload and Rekor bundle for the loaded image, and the floor) and
  `build_provenance` (CI's Sigstore attestation of this measurement, `null` until fetched).
- `GET /.well-known/webcat/bundle.json` → WEBCAT bundle of this release (for the extension).
- `PUT /convert` → raw binary (no base64). Suite
  `DHKEM(X25519,HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM`.
  - envelope (both directions): `[1B version][32B encapped key][ciphertext]`
  - request plaintext: `[32B reply pubkey][1B name len][name][document]`
  - response: the raw pixel stream, sealed to the reply key with the request's
    encapped key as AAD.

The proxy only ever sees ciphertext.

## Client

```sh
dz-client attest  --url https://proxy.example --measurement <hex> --product Milan
dz-client convert --url https://proxy.example --measurement <hex> \
                  --in contract.docx --out contract-safe.pdf
```

`dz-client` sends nothing until it verifies, in order: the report parses and
`REPORT_DATA` binds the served pubkey; the measurement matches; guest policy
forbids debugging; and the signature chains VCEK → ASK → ARK to the AMD root.

## Web client

With `dz.domain=` on the measured cmdline (`deploy-cmdline.txt`), the enclave gets a Let's Encrypt certificate at boot (HTTP-01 on :80, key only in RAM) and serves `web/` on :443. The page:

- appraises the SEV-SNP report with [snpverify](https://github.com/lsd-cat/snpverify) (vendored in `web/snpverify/`): AMD chain to the pinned root, CRL, guest policy, VMPL 0, launch measurement (expected value from the link, `#m=<hex>`), and REPORT_DATA binding of the HPKE key. The VM fetches its VCEK/ASK/ARK/CRL from AMD KDS and serves them; the browser trusts only the AMD root.
- verifies the Dangerzone image: FPF's cosign signature over the pinned digest, the Rekor entry and its signed entry timestamp, and the live entry's inclusion proof against a signed checkpoint (`web/dz-image.json`, which the build asserts matches `nix/dzimage.nix`).
- encrypts the document with HPKE (`web/hpke.js`, RFC 9180 on WebCrypto), shows the ciphertext the network sees, decrypts the pixels and rebuilds the PDF locally.

`dz.single_use=0` lets one boot serve many clients; conversions are serialized by the enclave.

**Which build is running.** The release workflow attests (Sigstore, its own GitHub identity) every expected launch measurement and both UKIs. At boot the enclave (`dz.repo=` on the cmdline) looks up the attestation for the measurement in its own report via the GitHub API and serves it at `/measurement-attestation.json`; the page verifies it with [sigstore-browser](https://github.com/freedomofpress/sigstore-browser) (vendored, `scripts/vendor-sigstore/`) against `release.yml@refs/heads/main` and shows the commit and release. `#m=<hex>` still pins a measurement by hand.

**WEBCAT.** `webcat.config.json` and `web/.well-known/webcat/enrollment.json` (Sigstore, identity `release.yml@refs/heads/main`, Rekor v2) were made with [webcat-cli](https://github.com/freedomofpress/webcat-cli) `init`. The enclave sends `default_csp` on every response and serves the fallback copy at `/.well-known/webcat/hashes/<hash>`. CI signs the manifest of `web/` and publishes `bundle.json` with the release; the enclave fetches it at boot and serves it at `/.well-known/webcat/bundle.json`. Signatures are not baked into the image, so the measurement stays reproducible.

Tests: `node tests/hpke.test.mjs <hpke-crate>/test-vectors/origrfc-*.json`, `node tests/sigstore.test.mjs`; `tests/preview.mjs` serves `web/` with the WEBCAT CSP against any running enclave.

## Releases

`.github/workflows/release.yml` builds both UKIs on every push to `main` and publishes a release tagged `uki-<first 16 hex of the prod UKI sha256>` with the UKIs, `SHA256SUMS`, `measurements.txt` and the WEBCAT `bundle.json`. Rebuild locally and compare:

```sh
nix build .#uki-v2-prod && sha256sum result/dz-enclave-v2-prod.efi
nix run .#measure -- 4 EPYC-Milan
```

## Layout

```
kernel/     minimal kernel config fragments (base + debug)
nix/        flake + derivations: kernel, agent, UKI (stage1.nix), measure
policy/     Dangerzone image policy: registry/tag/floor, FPF cosign key, Rekor key
agent/      Rust workspace: dz-enclave (server), dz-client, dz-common (wire format)
scripts/    PID-1 init scripts, udhcpc hook, OCI image flattener
debug/      authorized_keys for the debug image's ssh
web/        browser client (served by the enclave)
tests/      node tests for the web client
```

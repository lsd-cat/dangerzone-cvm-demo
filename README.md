# dangerzone-cvm-demo

[Dangerzone](https://github.com/freedomofpress/dangerzone) in an AMD SEV-SNP confidential VM, with a browser client that verifies the VM before sending anything. Live at https://dz.nym.re.

The VM boots a small, reproducible UKI. At boot it pulls the Dangerzone image from FPF's registry and runs it only if FPF signed it. Each boot makes a fresh HPKE key and binds it, together with the Dangerzone image digest, into the SEV-SNP report. A document is encrypted in the browser to that key, converted to pixels in gVisor, and sent back encrypted to the browser, which rebuilds the PDF.

## The chain the page verifies

1. **AMD**: the report is signed by this chip's VCEK, chained to AMD's root (pinned in the page); revocation list, VMPL 0, debug off.
2. **Measurement**: the launch digest of Onidel's OVMF + this UKI + the vCPU count.
3. **CI**: the release workflow built the UKI reproducibly and signed the table of expected measurements with its GitHub identity (Sigstore, Rekor); the running release must be the latest.
4. **Dangerzone**: the UKI holds a policy (FPF's cosign key, the Rekor key, a minimum log index), not an image; the loaded image is FPF-signed and logged at or above the floor.
5. **Binding**: `REPORT_DATA = SHA-512(ctx ‖ HPKE key ‖ image digest)`.
6. **WEBCAT**: the extension checks the page itself against a manifest signed by the same workflow (Rekor v2) and enrolled for dz.nym.re.

The page shows each step ("How this is verified" opens the chain and every field decoded).

## Directories

```
agent/       Rust workspace.
  dz-enclave/  the only custom program in the VM. `fetch`: pull and verify the Dangerzone
               image (oci.rs, cosign.rs). `serve`: attest, TLS via Let's Encrypt (acme.rs),
               AMD certs (endorse.rs), CI attestation + WEBCAT bundle (github.rs), web + API,
               conversions in gVisor (serve.rs).
  dz-common/   wire format and HPKE suite shared with the client.
  dz-client/   command-line verifier and converter.
nix/         how the UKI is built: kernel.nix (minimal kernel, no modules, no disks),
             agent.nix (the Rust binaries), stage1.nix (initramfs + UKI), measure.nix
             (expected launch measurements against Onidel's pinned OVMF).
kernel/      kernel config fragments (base, debug).
scripts/     init-stage1.sh (network, fetch, switch_root), init-stage2-shell.sh (PID 1 in
             the Dangerzone rootfs), init-common.sh, udhcpc.script, the ISRG root for ACME,
             vendor-sigstore/ (rebuilds web/vendor/sigstore-browser.js).
policy/      what Dangerzone image may run: registry and tag, minimum Rekor index,
             FPF's cosign key, the Rekor key. Measured.
web/         the browser client, served by the VM: attest.js (AMD, via vendored snpverify),
             provenance.js (CI attestation), sigstore.js (FPF signature + Rekor),
             hpke.js, pdf.js, explain.js (chain and decoder), app.js (the page).
             .well-known/webcat/enrollment.json is the WEBCAT enrollment.
tests/       node tests (HPKE vectors, Sigstore), live checks, preview.mjs (serves web/ with
             the CSP against any enclave).
tools/       attestation-explorer: a local page decoding /attestation field by field.
debug/       ssh key for debug builds only.
.github/     release.yml: reproducible build, attestation, WEBCAT signing, release.
```

Top-level files: `deploy-cmdline.txt` (measured kernel cmdline: domain, repo, multi-use), `webcat.config.json` (CSP and WEBCAT manifest config), `debug-log-url.txt` (log sink, debug builds only).

## Build and check

```sh
nix build .#uki-v2-prod && sha256sum result/dz-enclave-v2-prod.efi   # compare with the release
nix run .#measure -- 4 EPYC-Milan                                       # expected measurements
nix build .#uki-v2-debug    # + ssh, serial shell, remote logs; different measurement, never trusted
```

Every push to `main` that changes the image publishes a release `uki-<16 hex of the prod UKI sha256>` (UKIs, `measurements.txt`, `SHA256SUMS`, WEBCAT `bundle.json`) and deletes the older ones; the page accepts only the latest.

## Deploy on Onidel

Upload `dz-enclave-v2-prod.efi` from the latest release as a measured boot image, enable SEV-SNP, no disks, boot. Set `dz.domain` in `deploy-cmdline.txt` (measured) and point its DNS at the VM. A wildcard `*.<domain>` record lets the VM fall back to a fresh name set if Let's Encrypt rate-limits the domain (5 certificates a week per name set, one per boot).

## API

- `GET /attestation`: everything a verifier needs in one JSON document: `report_b64`, `public_key_b64`, `image_digest`, `report_data_scheme`, `certs` (AMD VCEK/ASK/ARK/CRL), `dangerzone_image` (FPF signature record), `build_provenance` (CI's Sigstore attestation).
- `PUT /convert`: HPKE `DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM`. Envelope `[1B version][32B enc][ciphertext]`; request `[32B reply key][1B name len][name][document]`; response: the pixel stream sealed to the reply key, AAD = the request's `enc`.
- `GET /.well-known/webcat/bundle.json`: the WEBCAT bundle of this release.

```sh
dz-client attest  --url https://dz.nym.re --measurement <hex> --product Milan
dz-client convert --url https://dz.nym.re --measurement <hex> --in doc.docx --out doc-safe.pdf
```

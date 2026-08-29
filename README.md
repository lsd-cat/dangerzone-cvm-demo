# dz-snp-enclave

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
◀────────────  report + HPKE pubkey + certs             SHA-512(ctx || pubkey)
verify: AMD signature, measurement, key binding, policy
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
  `REPORT_DATA = SHA-512("dz-snp-enclave/v2/hpke-pubkey" || pubkey)` ties the
  public key to both the launch measurement and this boot.
- **Reproducible.** Pinned nixpkgs and sources, a fixed-digest Dangerzone image,
  and deterministic packaging. Every layer rebuilds bit-for-bit, so anyone can
  recompute the launch measurement from source.

## Boot flow

Two stages keep the uploaded image small:

1. **stage-1** — a ~5 MB UKI whose measured cmdline pins `dz.stage2.url=` and
   `dz.stage2.sha256=`. It DHCPs, fetches the stage-2 rootfs over HTTP, checks
   the pinned sha256 (mismatch → retry, never execute), and `switch_root`s in.
2. **stage-2** — the official Dangerzone image rootfs plus the `dz-enclave`
   binary. It attests, then serves the API and runs each conversion in gVisor.

Set the real stage-2 host in `stage2-baseurl.txt` **before** building — the URL
is part of the measurement.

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
- `GET /attestation` → JSON: `variant`, `hpke_suite`, `public_key_b64`,
  `report_b64`, `certs`, `report_data_scheme`.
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

## Layout

```
kernel/     minimal kernel config fragments (base + debug)
nix/        flake + derivations: kernel, agent, image, stage1/stage2, measure
agent/      Rust workspace: dz-enclave (server), dz-client, dz-common (wire format)
scripts/    PID-1 init scripts, udhcpc hook, OCI image flattener
debug/      authorized_keys for the debug image's ssh
```

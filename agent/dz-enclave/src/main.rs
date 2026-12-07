//! dz-enclave — the stage-2 enclave agent (invoked as `dz-enclave serve`).
//!
//! Runs as a CHILD of a busybox PID-1 shim inside the official Dangerzone image
//! rootfs (scripts/init-stage2-shell.sh). It mounts the pseudo-filesystems,
//! generates a boot-ephemeral HPKE keypair, binds the public key into the
//! SEV-SNP attestation report, then serves the document API. Each conversion is
//! driven through FPF's gVisor sandbox (runsc) + their converter, returning the
//! raw pixel stream sealed to the client.
//!
//! Stage-1 netboot (fetch the hash-pinned stage-2 over HTTP, verify its sha256
//! against the measured cmdline, unpack, switch_root) is done entirely by
//! busybox in scripts/init-stage1.sh — there is no Rust in stage 1.

mod acme;
mod endorse;
mod github;
mod serve;
mod sys;

fn main() {
    sys::early_boot();
    if let Err(e) = serve::run() {
        // log_remote never panics on a failed console write; a bare eprintln!
        // here could, and would take the process down with it.
        sys::log_remote(&format!("serve error: {e:#}"));
        std::process::exit(1);
    }
}

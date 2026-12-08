//! dz-enclave, the one custom program in the enclave. Two modes:
//!
//! - `fetch <root>` (stage 1, from scripts/init-stage1.sh): pull the Dangerzone
//!   image from FPF's registry, accept it only with FPF's cosign signature and
//!   Rekor entry at or above the floor in the measured policy, unpack into RAM.
//! - `serve` (stage 2, a child of the busybox PID 1 in scripts/init-stage2-shell.sh):
//!   per-boot HPKE key, SEV-SNP report binding key and image digest, TLS
//!   (Let's Encrypt), the web client and API, conversions in FPF's gVisor sandbox.

mod acme;
mod cosign;
mod endorse;
mod fetch;
mod github;
mod oci;
mod serve;
mod sys;

fn main() {
    sys::early_boot();
    let args: Vec<String> = std::env::args().collect();
    // `fetch <root>` (stage 1) or `serve` (stage 2).
    let r = match args.get(1).map(String::as_str) {
        Some("fetch") => fetch::run(std::path::Path::new(args.get(2).map(String::as_str).unwrap_or("/newroot"))),
        _ => serve::run(),
    };
    if let Err(e) = r {
        // log_remote never panics on a failed console write; a bare eprintln!
        // here could, and would take the process down with it.
        sys::log_remote(&format!("dz-enclave error: {e:#}"));
        std::process::exit(1);
    }
}

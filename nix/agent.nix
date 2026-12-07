{ pkgs, lib }:

let
  src = lib.cleanSourceWith {
    src = ../agent;
    filter = path: type: baseNameOf path != "target";
  };

  # Host-side verifier (dz-client): fetches the enclave attestation, checks the
  # AMD cert chain + launch measurement + HPKE key binding, then converts.
  client = pkgs.rustPlatform.buildRustPackage {
    pname = "dz-client";
    version = "0.1.0";
    inherit src;
    cargoLock.lockFile = ../agent/Cargo.lock;
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ pkgs.openssl ];
    cargoBuildFlags = [ "-p" "dz-client" ];
    doCheck = false;
  };

  # The enclave binary: an ordinary glibc build. The initramfs ships the shared
  # objects it links at their store paths (nix/stage1.nix), so it runs both in
  # stage 1 and inside the Dangerzone rootfs without patching.
  dzEnclave = pkgs.rustPlatform.buildRustPackage {
    pname = "dz-enclave";
    version = "0.1.0";
    inherit src;
    cargoLock.lockFile = ../agent/Cargo.lock;
    cargoBuildFlags = [ "-p" "dz-enclave" ];
    doCheck = false;
  };
in
{
  inherit client dzEnclave;
}

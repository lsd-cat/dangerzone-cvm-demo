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

  # The enclave binary runs inside the official Dangerzone image rootfs, so it
  # uses that image's own glibc: build against nix glibc, then patchelf the
  # interpreter and rpath to the FHS paths the Debian rootfs ships. nix glibc
  # (2.40) is older than the image's, so the binary runs against the newer libc.
  dzEnclave = pkgs.rustPlatform.buildRustPackage {
    pname = "dz-enclave";
    version = "0.1.0";
    inherit src;
    cargoLock.lockFile = ../agent/Cargo.lock;
    cargoBuildFlags = [ "-p" "dz-enclave" ];
    doCheck = false;
    nativeBuildInputs = [ pkgs.patchelf ];
    postFixup = ''
      patchelf \
        --set-interpreter /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 \
        --set-rpath /usr/lib/x86_64-linux-gnu \
        $out/bin/dz-enclave
    '';
  };
in
{
  inherit client dzEnclave;
}

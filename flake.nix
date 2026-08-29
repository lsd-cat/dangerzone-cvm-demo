{
  description = "Reproducible Dangerzone UKI enclave for AMD SEV-SNP (Onidel direct-boot)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/ac62194c3917d5f474c1a844b6fd6da2db95077d";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      lib = pkgs.lib;

      kernelFor = variant: import ./nix/kernel.nix { inherit pkgs lib variant; };
      dzimage = import ./nix/dzimage.nix { inherit pkgs lib; };
      agentPkgs = import ./nix/agent.nix { inherit pkgs lib; };

      # Base URL the stage-1 UKI fetches the hash-pinned stage-2 rootfs from
      # (URL + sha256 are baked into the measured cmdline).
      stage2BaseUrl = lib.fileContents ./stage2-baseurl.txt;

      # stage-2: official Dangerzone image rootfs + the dz-enclave binary.
      stage2v2For = variant: import ./nix/stage2-v2.nix {
        inherit pkgs lib variant dzimage;
        dzEnclave = agentPkgs.dzEnclave;
      };
      # stage-1: tiny netboot UKI that fetches + hash-verifies stage-2. The
      # kernel keeps namespaces + seccomp for gVisor; no modules/block/drivers.
      # variant "prod" = no ssh/logging; "debug" = dropbear ssh + remote log +
      # insecure-attestation fallback, for testing.
      ukiV2For = variant: import ./nix/stage1.nix {
        inherit pkgs lib variant;
        kernel = kernelFor variant;
        stage2 = stage2v2For variant;
        baseUrl = stage2BaseUrl;
        extraCmdline = (lib.fileContents ./deploy-cmdline.txt)
          + " dz.variant=" + variant
          + (if variant == "debug" then " dz.allow_insecure=1" else "");
        outName = "dz-enclave-v2-${variant}";
      };

      measure = import ./nix/measure.nix {
        inherit pkgs lib;
        uki-v2-prod = ukiV2For "prod";
        uki-v2-debug = ukiV2For "debug";
      };
    in
    {
      packages.${system} = {
        # Shipping enclave image (diskless, DHCP, RAM-only, real SEV-SNP
        # attestation binding a per-boot HPKE key, official Dangerzone in gVisor).
        uki-v2-prod = ukiV2For "prod";
        # Same image + dropbear ssh + remote logging, for testing on hardware.
        uki-v2-debug = ukiV2For "debug";
        default = ukiV2For "prod";

        # Client-side verifier (attest + convert against a running enclave).
        client = agentPkgs.client;

        # Building blocks (exposed for inspection / reuse).
        kernel-prod = kernelFor "prod";
        kernel-debug = kernelFor "debug";
        dz-enclave = agentPkgs.dzEnclave;
        stage2-v2-prod = stage2v2For "prod";
        stage2-v2-debug = stage2v2For "debug";
        inherit measure;
      };

      apps.${system}.measure = {
        type = "app";
        program = "${measure}/bin/dz-measure";
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [ cargo rustc rustfmt clippy qemu_kvm zstd ];
      };
    };
}

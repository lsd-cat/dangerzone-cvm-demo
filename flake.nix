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
      agentPkgs = import ./nix/agent.nix { inherit pkgs lib; };

      # UKI: kernel + initramfs with dz-enclave, the web client and the
      # Dangerzone image policy; the image itself is pulled from FPF's
      # registry at boot and accepted only with FPF's signature.
      ukiV2For = variant: import ./nix/stage1.nix {
        inherit pkgs lib variant;
        kernel = kernelFor variant;
        dzEnclave = agentPkgs.dzEnclave;
        logUrl = lib.fileContents ./debug-log-url.txt;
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
        # Shipping enclave image (diskless, RAM-only, SEV-SNP attestation binding
        # a per-boot HPKE key and the FPF-signed Dangerzone image it loaded).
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

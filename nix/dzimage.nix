# The OFFICIAL Dangerzone container image, pinned by its published OCI digest
# and flattened into a rootfs directory for the enclave. This is FPF's
# reproducible, cosign-signed release artifact — see:
#   https://github.com/freedomofpress/dangerzone-image  (image reproduce ...)
# Contents: /entrypoint.py + gVisor runsc (outer), inner converter rootfs at
# /home/dangerzone/dangerzone-image/rootfs (LibreOffice-nogui, PyMuPDF,
# dangerzone_insecure_converter).
{ pkgs, lib }:

let
  # Signed release 20261202-1.1.0-28-g46e3c53 (cosign + Rekor, see web/dz-image.json).
  imageDigest = "sha256:b83d6a231526f0c68d234131b559644876e0bd0602fee825f5e07baee156cfa2";

  pulled = pkgs.dockerTools.pullImage {
    imageName = "ghcr.io/freedomofpress/dangerzone/v1";
    inherit imageDigest;
    sha256 = "sha256-g1Pbrtvl5RsDMm8NR9+BjoxK3RaRDichu3z2K5I0+1I=";
    os = "linux";
    arch = "amd64";
  };
in
{
  inherit imageDigest;

  # Flatten the docker-archive into a plain rootfs tree, applying layers in
  # order and honoring OCI whiteouts.
  rootfs = pkgs.runCommand "dangerzone-image-rootfs"
    {
      nativeBuildInputs = [ pkgs.python3 ];
    } ''
    mkdir -p unpack $out
    tar -C unpack -xf ${pulled}
    python3 ${../scripts/flatten-oci.py} unpack $out
  '';
}

# The OFFICIAL Dangerzone container image, pinned by its published OCI digest
# and flattened into a rootfs directory for the enclave. This is FPF's
# reproducible, cosign-signed release artifact — see:
#   https://github.com/freedomofpress/dangerzone-image  (image reproduce ...)
# Contents: /entrypoint.py + gVisor runsc (outer), inner converter rootfs at
# /home/dangerzone/dangerzone-image/rootfs (LibreOffice-nogui, PyMuPDF,
# dangerzone_insecure_converter).
{ pkgs, lib }:

let
  imageDigest = "sha256:711f973c7ab0d2bc27e0a8783a550608a6f0fd1c5c8fa30b730b54b4ea96c987";

  pulled = pkgs.dockerTools.pullImage {
    imageName = "ghcr.io/freedomofpress/dangerzone/v1";
    inherit imageDigest;
    sha256 = "sha256-L589UAjUKlvWEdclJG7JmPFy5EmMpDK3Tx5nEXYCPtg=";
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

# Precompute the expected SEV-SNP launch measurement for both UKIs against
# Onidel's published OVMF (ovmf-amdsev build with the SNP kernel-hashes table).
{ pkgs, lib, uki-v2-prod, uki-v2-debug }:

let
  # Pinned firmware image, exactly as published in Onidel's KB:
  # https://kb.onidel.com/hc/kb/articles/1781997293-amd-sev_snp-expected-launch-measurement-verification
  onidelOvmf = pkgs.fetchurl {
    url = "https://onsecure.s3.ap-southeast-1.onidel.cloud/OVMF.amdsev.fd";
    sha256 = "ae562fa08aa0ae9419518b02a893c0be01ec39915da71d1ed4faa4ac8638988e";
  };
in
pkgs.writeShellApplication {
  name = "dz-measure";
  runtimeInputs = [ pkgs.sev-snp-measure pkgs.coreutils ];
  text = ''
    vcpus="''${1:-}"
    if [ -z "$vcpus" ]; then
      echo "usage: dz-measure VCPUS [EPYC-Milan|EPYC-Turin]" >&2
      echo "  Premium VPS = EPYC-Milan, High-Frequency VPS = EPYC-Turin" >&2
      exit 2
    fi
    vcpu_type="''${2:-EPYC-Milan}"

    echo "OVMF:   ${onidelOvmf}"
    echo "vCPUs:  $vcpus  type: $vcpu_type"
    echo
    for variant in prod debug; do
      case "$variant" in
        prod)  uki=${uki-v2-prod}/dz-enclave-v2-prod.efi ;;
        debug) uki=${uki-v2-debug}/dz-enclave-v2-debug.efi ;;
      esac
      echo "== $variant =="
      echo "UKI:     $uki"
      echo "sha256:  $(sha256sum "$uki" | cut -d' ' -f1)"
      m=$(sev-snp-measure \
        --mode snp \
        --vcpus "$vcpus" \
        --vcpu-type "$vcpu_type" \
        --ovmf ${onidelOvmf} \
        --kernel "$uki" \
        --output-format hex)
      echo "SEV-SNP launch measurement: $m"
      echo
    done
  '';
}

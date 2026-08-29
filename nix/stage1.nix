# Stage-1: a tiny static initramfs (busybox + zstd, ~a few MB) and the
# small network-boot UKI that carries the stage-2 URL + sha256 in its
# measured cmdline. The UKI output also ships a `serve/` directory with the
# correctly-named stage-2 image to publish on any HTTP host.
{ pkgs, lib, variant, kernel, stage2, baseUrl, extraCmdline ? ""
, outName ? "dz-enclave-net-${variant}" }:

let
  busybox = pkgs.pkgsStatic.busybox;
  zstd = pkgs.pkgsStatic.zstd;

  initramfs = pkgs.runCommand "dz-stage1-initramfs-${variant}"
    {
      nativeBuildInputs = [ pkgs.cpio pkgs.zstd ];
    } ''
    mkdir -p root/{bin,etc,proc,sys,dev,tmp,run,newroot}
    cp ${busybox}/bin/busybox root/bin/busybox
    cp ${zstd}/bin/zstd root/bin/zstd
    install -m0755 ${../scripts/init-stage1.sh} root/init
    install -m0644 ${../scripts/init-common.sh} root/etc/init-common.sh
    install -m0755 ${../scripts/udhcpc.script} root/etc/udhcpc.script

    find root -mindepth 1 -exec touch -h -d '@1' {} +
    (cd root && find . -mindepth 1 -print0 \
      | LC_ALL=C sort -z \
      | cpio -o -H newc -0 --reproducible --owner +0:+0 --quiet) \
      | zstd -19 -q -o $out
  '';

  # debug: log to the EFI framebuffer (hosted VNC consoles) AND serial,
  # and ship boot logs to the remote sink on the stage-2 host.
  cmdlineBase =
    (if variant == "debug"
    then "earlyprintk=efi,keep debug loglevel=7 console=tty0 console=ttyS0,115200 panic=30 rootfstype=ramfs rdinit=/init dz.log.url=${baseUrl}/log"
    else "panic=-1 rootfstype=ramfs rdinit=/init")
    + lib.optionalString (extraCmdline != "") " ${extraCmdline}";

  osrel = pkgs.writeText "os-release" ''
    NAME="dz-snp-enclave-net"
    ID=dz-snp-enclave-net
    VERSION_ID=${variant}
    PRETTY_NAME="Dangerzone SEV-SNP enclave netboot (${variant})"
  '';
in
pkgs.runCommand "dz-uki-net-${variant}"
{
  nativeBuildInputs = [ pkgs.systemdUkify ];
} ''
  sha=$(sha256sum ${stage2} | cut -d' ' -f1)
  name="stage2-${variant}-''${sha:0:16}.cpio.zst"

  mkdir -p $out/serve
  cp ${stage2} $out/serve/$name
  echo "$sha  $name" > $out/serve/SHA256SUMS

  ukify build \
    --linux ${kernel}/bzImage \
    --initrd ${initramfs} \
    --cmdline "${cmdlineBase} dz.stage2.url=${baseUrl}/$name dz.stage2.sha256=$sha" \
    --os-release @${osrel} \
    --uname 6.12.105 \
    --output $out/${outName}.efi
  sha256sum $out/${outName}.efi > $out/sha256
''

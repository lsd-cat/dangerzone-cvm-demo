# The UKI: kernel + a small initramfs holding everything of ours. At boot,
# stage 1 pulls the FPF-signed Dangerzone image from FPF's registry (policy:
# registry, tag, FPF cosign key, Rekor key, log-index floor; all measured),
# adds our files and switch_roots into it (stage 2).
{ pkgs, lib, variant, kernel, dzEnclave, logUrl, extraCmdline ? ""
, outName ? "dz-enclave-${variant}" }:

let
  busybox = pkgs.pkgsStatic.busybox;
  dropbearStatic = pkgs.pkgsStatic.dropbear;
  isDebug = variant == "debug";

  initramfs = pkgs.runCommand "dz-initramfs-${variant}"
    {
      nativeBuildInputs = [ pkgs.cpio pkgs.zstd pkgs.patchelf ];
    } ''
    mkdir -p root/{bin,etc/dz,proc,sys,dev,tmp,run,newroot,dzbin,stage2/etc}
    cp ${busybox}/bin/busybox root/bin/busybox
    install -m0755 ${../scripts/init-stage1.sh} root/init
    install -m0644 ${../scripts/init-common.sh} root/etc/init-common.sh
    install -m0755 ${../scripts/udhcpc.script} root/etc/udhcpc.script

    # dz-enclave is an ordinary glibc build; ship exactly the shared objects it
    # links, at their store paths, so the same binary runs here and in stage 2.
    cp ${dzEnclave}/bin/dz-enclave root/dzbin/dz-enclave
    for f in $( (patchelf --print-interpreter ${dzEnclave}/bin/dz-enclave; \
                 ${pkgs.glibc.bin}/bin/ldd ${dzEnclave}/bin/dz-enclave | grep -o '/nix/store/[^ ]*') | sort -u); do
      install -D -m0755 "$(readlink -f "$f")" "root$f"
    done

    # busybox applets for stage 2 (the Dangerzone rootfs has none of its own we use).
    cp ${busybox}/bin/busybox root/dzbin/busybox
    for app in sh mount umount ip udhcpc mkdir sleep wget hostname cat setsid; do
      ln -sf /dzbin/busybox "root/dzbin/$app"
    done
    cp ${../scripts/isrg-root-x1.pem} root/dzbin/isrg-root-x1.pem

    # Dangerzone image policy.
    cp ${../policy/dangerzone.json} root/etc/dz/policy.json
    cp ${../policy/fpf-cosign.pub} root/etc/dz/fpf-cosign.pub
    cp ${../policy/rekor.pub} root/etc/dz/rekor.pub

    # Web client and its CSP (WEBCAT).
    cp -r ${../web} root/web
    cp ${../webcat.config.json} root/webcat.config.json

    # Stage-2 files, copied over the Dangerzone rootfs before switch_root.
    install -m0755 ${../scripts/init-stage2-shell.sh} root/stage2/init
    install -m0755 ${../scripts/udhcpc.script} root/stage2/etc/udhcpc.script
    echo 'export PATH=/dzbin:$PATH' > root/stage2/etc/profile
    echo "127.0.0.1 localhost dz-enclave" > root/stage2/etc/hosts
    echo "dz-enclave" > root/stage2/etc/hostname
    ${lib.optionalString isDebug ''
      cp ${dropbearStatic}/bin/dropbear root/dzbin/dropbear-real
      mkdir -p root/stage2/etc/dropbear
      install -m0600 ${../debug/authorized_keys} root/stage2/etc/dropbear/authorized_keys
    ''}

    chmod -R u+w root
    find root -mindepth 1 -exec touch -h -d '@1' {} +
    (cd root && find . -mindepth 1 -print0 \
      | LC_ALL=C sort -z \
      | cpio -o -H newc -0 --reproducible --owner +0:+0 --quiet) \
      | zstd -19 -q -o $out
  '';

  # debug: log to the EFI framebuffer (hosted VNC consoles) AND serial, and
  # ship boot logs to the remote sink.
  cmdline =
    (if isDebug
    then "earlyprintk=efi,keep debug loglevel=7 console=tty0 console=ttyS0,115200 panic=30 rootfstype=ramfs rdinit=/init dz.log.url=${logUrl}"
    else "panic=-1 rootfstype=ramfs rdinit=/init")
    + lib.optionalString (extraCmdline != "") " ${extraCmdline}";

  osrel = pkgs.writeText "os-release" ''
    NAME="dz-snp-enclave"
    ID=dz-snp-enclave
    VERSION_ID=${variant}
    PRETTY_NAME="Dangerzone SEV-SNP enclave (${variant})"
  '';
in
pkgs.runCommand "dz-uki-${variant}"
{
  nativeBuildInputs = [ pkgs.systemdUkify ];
} ''
  mkdir -p $out
  ukify build \
    --linux ${kernel}/bzImage \
    --initrd ${initramfs} \
    --cmdline "${cmdline}" \
    --os-release @${osrel} \
    --uname 6.12.105 \
    --output $out/${outName}.efi
  sha256sum $out/${outName}.efi > $out/sha256
''

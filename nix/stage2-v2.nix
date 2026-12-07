# v2 stage-2 payload: the official Dangerzone image rootfs (FPF's signed,
# reproducible artifact) + our single dz-enclave binary as /init + busybox.
# Packed as a deterministic zstd cpio, hash-pinned by the stage-1 UKI cmdline.
{ pkgs, lib, variant, dzEnclave, dzimage }:

# The signature bundle the web client shows must be for the image we ship.
assert (builtins.fromJSON (builtins.readFile ../web/dz-image.json)).digest == dzimage.imageDigest;

let
  # Must be static: these run inside the official Debian rootfs, where nix
  # store paths (and nix's dynamic loader) do not exist.
  busybox = pkgs.pkgsStatic.busybox;
  dropbearStatic = pkgs.pkgsStatic.dropbear;
  isDebug = variant == "debug";
  authorizedKeys = ../debug/authorized_keys;
in
pkgs.runCommand "dz-stage2-v2-${variant}"
{
  nativeBuildInputs = [ pkgs.cpio pkgs.zstd ];
} ''
  # Start from the flattened official image rootfs (read-only store → copy).
  # NOTE: in this image /bin and /usr are absolute symlinks into the inner
  # rootfs, so we must not clobber them; put our tools in /dzbin instead and
  # have dz-enclave call busybox by absolute path there.
  cp -a ${dzimage.rootfs} root
  chmod -R u+w root
  mkdir -p root/proc root/sys root/dev root/tmp root/run root/newroot root/etc root/dzbin

  # busybox shell is PID 1; dz-enclave runs as a child, so a crash can't take
  # down the VM (the kernel panics if PID 1 dies).
  install -m0755 ${../scripts/init-stage2-shell.sh} root/init
  cp ${dzEnclave}/bin/dz-enclave root/dzbin/dz-enclave
  # Root for the in-enclave ACME client: instant-acme trusts exactly one PEM
  # cert, and the Let's Encrypt API chains to ISRG Root X1.
  cp ${../scripts/isrg-root-x1.pem} root/dzbin/isrg-root-x1.pem
  # Web client + the signed image's cosign/Rekor bundle, served from /web.
  cp -r ${../web} root/web
  # The enclave sends its default_csp on every response (WEBCAT).
  cp ${../webcat.config.json} root/webcat.config.json
  chmod -R u+w root/web

  # busybox: the only reused tool we add (kernel ops); applets by name.
  cp ${busybox}/bin/busybox root/dzbin/busybox
  for app in sh mount umount ip udhcpc unzstd cpio switch_root poweroff \
             setsid wait mkdir sleep wget hostname cat; do
    ln -sf /dzbin/busybox "root/dzbin/$app"
  done
  # Convenience for ssh/console use (debug builds): a login profile that puts
  # /dzbin on PATH, so `dz-enclave serve` works by name.
  echo 'export PATH=/dzbin:$PATH' > root/etc/profile
  install -m0755 ${../scripts/udhcpc.script} root/etc/udhcpc.script
  echo "127.0.0.1 localhost dz-enclave" > root/etc/hosts
  echo "dz-enclave" > root/etc/hostname

  ${lib.optionalString isDebug ''
    mkdir -p root/etc/dropbear root/root/.ssh
    cp ${dropbearStatic}/bin/dropbear root/dzbin/dropbear-real
    install -m0600 ${authorizedKeys} root/etc/dropbear/authorized_keys
  ''}

  # Deterministic cpio + zstd.
  find root -mindepth 1 -exec touch -h -d '@1' {} +
  (cd root && find . -mindepth 1 -print0 \
    | LC_ALL=C sort -z \
    | cpio -o -H newc -0 --reproducible --owner +0:+0 --quiet) \
    | zstd -19 -T0 -q -o $out
''

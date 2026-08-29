# Minimal, module-free kernel for the SEV-SNP enclave. Built from
# `make allnoconfig` + our fragment. The build checks that every required
# option is present and that no forbidden one (modules, block layer, extra
# drivers) got pulled in by a `select`.
{ pkgs, lib, variant ? "prod" }:

let
  version = "6.12.105";

  src = pkgs.fetchurl {
    url = "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${version}.tar.xz";
    sha256 = "eb36801e119529b13513c3459dc20e2a32f7053629f3aabb63ea501a4d88f63d";
  };

  fragments =
    [ ../kernel/fragment-base.config ]
    ++ lib.optional (lib.hasPrefix "debug" variant) ../kernel/fragment-debug.config;

  required = [
    "CONFIG_AMD_MEM_ENCRYPT=y"
    "CONFIG_SEV_GUEST=y"
    "CONFIG_VIRTIO_PCI=y"
    "CONFIG_VIRTIO_NET=y"
    "CONFIG_EFI_STUB=y"
    "CONFIG_UNACCEPTED_MEMORY=y"
    "CONFIG_BLK_DEV_INITRD=y"
    "CONFIG_RD_ZSTD=y"
    "CONFIG_TMPFS=y"
    "CONFIG_DEVTMPFS=y"
    "CONFIG_PROC_FS=y"
    "CONFIG_SYSFS=y"
    "CONFIG_INET=y"
    "CONFIG_UNIX=y"
    "CONFIG_PACKET=y"
    "CONFIG_SECCOMP=y"
    "CONFIG_PANIC_ON_OOPS=y"
  ] ++ lib.optionals (lib.hasPrefix "debug" variant) [
    "CONFIG_SERIAL_8250_CONSOLE=y"
    "CONFIG_FRAMEBUFFER_CONSOLE=y"
    "CONFIG_FB_EFI=y"
    "CONFIG_KEYBOARD_ATKBD=y"
  ];

  # These must be completely absent (not =y, not =m) from the final config.
  forbidden = [
    "CONFIG_MODULES=y"
    "CONFIG_BLOCK=y"
    "CONFIG_USB_SUPPORT=y"
    "CONFIG_HID_SUPPORT=y"
    "CONFIG_SCSI=y"
    "CONFIG_ATA=y"
    "CONFIG_VIRTIO_BLK=y"
    "CONFIG_VIRTIO_CONSOLE=y"
    "CONFIG_VIRTIO_BALLOON=y"
    "CONFIG_VSOCKETS=y"
    "CONFIG_IPV6=y"
    "CONFIG_IO_URING=y"
    "CONFIG_BPF_SYSCALL=y"
    "CONFIG_KEXEC=y"
    "CONFIG_DEVMEM=y"
    "CONFIG_FW_LOADER=y"
    "CONFIG_ETHERNET=y"
    "CONFIG_WLAN=y"
    "CONFIG_DRM=y"
    "CONFIG_SOUND=y"
    "CONFIG_I2C=y"
  ] ++ lib.optionals (variant == "prod") [
    "CONFIG_SERIAL_8250=y"
    "CONFIG_UNIX98_PTYS=y"
    "CONFIG_INPUT=y"
    "CONFIG_VT=y"
    "CONFIG_FB=y"
  ];

in
pkgs.stdenv.mkDerivation {
  pname = "dz-enclave-kernel-${variant}";
  inherit version src;

  nativeBuildInputs = with pkgs; [
    bc bison flex perl python3Minimal openssl elfutils gawk zstd cpio
  ];

  # Deterministic build stamps
  KBUILD_BUILD_TIMESTAMP = "Thu Jan  1 00:00:00 UTC 1970";
  KBUILD_BUILD_USER = "dz";
  KBUILD_BUILD_HOST = "enclave";
  KBUILD_BUILD_VERSION = "1";

  enableParallelBuilding = true;
  dontStrip = true;
  dontPatchELF = true;
  dontFixup = true;

  configurePhase = ''
    runHook preConfigure
    cat ${lib.concatStringsSep " " fragments} > .dz-fragment
    make ARCH=x86_64 allnoconfig KCONFIG_ALLCONFIG=.dz-fragment

    echo "==> asserting kernel config invariants"
    fail=0
    for opt in ${lib.concatStringsSep " " required}; do
      if ! grep -qx "$opt" .config; then
        echo "MISSING REQUIRED: $opt" >&2; fail=1
      fi
    done
    for opt in ${lib.concatStringsSep " " forbidden}; do
      name="''${opt%=*}"
      if grep -qE "^''${name}=[ym]" .config; then
        echo "FORBIDDEN PRESENT: $name" >&2; fail=1
      fi
    done
    if grep -qE '^CONFIG_MODULES=y' .config; then
      echo "FATAL: module support enabled" >&2; fail=1
    fi
    [ "$fail" = 0 ] || { echo "kernel config invariant check FAILED" >&2; exit 1; }
    runHook postConfigure
  '';

  buildPhase = ''
    runHook preBuild
    make ARCH=x86_64 -j"$NIX_BUILD_CORES" bzImage
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out
    cp arch/x86/boot/bzImage $out/bzImage
    cp .config $out/config
    runHook postInstall
  '';
}

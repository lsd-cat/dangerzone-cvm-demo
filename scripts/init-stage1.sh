#!/bin/busybox sh
# Stage-1 PID 1: pull the Dangerzone image from FPF's registry, accept it only
# if FPF's cosign key signed it (dz-enclave fetch, policy in /etc/dz), add our
# files, and pivot into it. Nothing that is downloaded needs to be trusted
# beyond that signature check; failure means we never reach stage 2.

. /etc/init-common.sh

/bin/busybox mkdir -p /newroot
/bin/busybox mount -t ramfs -o mode=0755 ramfs /newroot

n=0
until /dzbin/dz-enclave fetch /newroot; do
    n=$((n + 1))
    if [ "$n" -ge 30 ]; then
        dz_log "stage1: no verified Dangerzone image after $n attempts, powering off"
        /bin/busybox poweroff -f
    fi
    dz_log "stage1: fetch failed (attempt $n), retrying"
    /bin/busybox umount /newroot
    /bin/busybox mount -t ramfs -o mode=0755 ramfs /newroot
    /bin/busybox sleep 10
done

# Our files on top of the verified image: the binary and the exact libraries
# it links, busybox, the web client, and the stage-2 init.
cp() { /bin/busybox cp "$@"; }
cp -a /dzbin /nix /web /webcat.config.json /newroot/
cp -a /stage2/etc/. /newroot/etc/
cp /stage2/init /newroot/init
# Mount points stage 2 needs; container images ship without them.
/bin/busybox mkdir -p /newroot/proc /newroot/sys /newroot/dev /newroot/tmp /newroot/run

/bin/busybox umount -l /dev/shm /tmp /run /dev /sys /proc 2>/dev/null
dz_log "stage1: switching to stage 2"
exec /bin/busybox switch_root /newroot /init

#!/bin/busybox sh
# Stage-1 PID 1: fetch, verify, and pivot into the stage-2 root filesystem.
#
# The stage-2 URL and its sha256 are baked into the UKI kernel cmdline
# (dz.stage2.url= / dz.stage2.sha256=), so both are covered by the SEV-SNP
# launch measurement. The download source needs no trust: a mismatching
# hash means we power off rather than boot.

. /etc/init-common.sh

URL=""
SHA=""
for w in $(/bin/busybox cat /proc/cmdline); do
    case "$w" in
        dz.stage2.url=*) URL="${w#dz.stage2.url=}" ;;
        dz.stage2.sha256=*) SHA="${w#dz.stage2.sha256=}" ;;
    esac
done
if [ -z "$URL" ] || [ -z "$SHA" ]; then
    echo "stage1: FATAL: dz.stage2.url/sha256 missing from cmdline" >&2
    /bin/busybox poweroff -f
fi

n=0
while :; do
    dz_log "stage1: fetching $URL (attempt $((n + 1)))"
    /bin/busybox rm -f /run/stage2.img
    if /bin/busybox wget -q -O /run/stage2.img "$URL"; then
        if echo "$SHA  /run/stage2.img" | /bin/busybox sha256sum -c -s; then
            dz_log "stage1: stage-2 hash verified"
            break
        fi
        dz_log "stage1: HASH MISMATCH - refusing this stage-2 image"
    fi
    n=$((n + 1))
    if [ "$n" -ge 60 ]; then
        dz_log "stage1: giving up, powering off"
        /bin/busybox poweroff -f
    fi
    /bin/busybox sleep 5
done

/bin/busybox mkdir -p /newroot
/bin/busybox mount -t ramfs -o mode=0755 ramfs /newroot
cd /newroot
if ! /bin/zstd -dc /run/stage2.img | /bin/busybox cpio -id --quiet; then
    dz_log "stage1: FATAL: stage-2 unpack failed"
    /bin/busybox poweroff -f
fi
/bin/busybox rm -f /run/stage2.img
cd /

# Drop our mounts; stage-2 init re-mounts everything fresh.
/bin/busybox umount -l /dev/shm /tmp /run /dev /sys /proc 2>/dev/null
dz_log "stage1: switching to stage 2"
exec /bin/busybox switch_root /newroot /init

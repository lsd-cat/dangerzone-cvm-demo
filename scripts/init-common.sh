# Shared early-boot setup, sourced by all init scripts.
# Everything lives in RAM: the only mounts are pseudo-filesystems and tmpfs.

export PATH=/bin:/sbin

/bin/busybox mount -t proc -o nosuid,nodev,noexec proc /proc
/bin/busybox mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null
/bin/busybox mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /tmp
/bin/busybox mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
/bin/busybox mkdir -p /run/dz /dev/shm
/bin/busybox mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm

/bin/busybox hostname dz-enclave

# Measured cmdline knobs:
#   dz.net.ip=ADDR/PREFIX dz.net.gw=ADDR   static IPv4 (no DHCP attempted)
#   dz.log.url=http://host:port/log        remote log sink (debug builds)
DZ_IP=""
DZ_GW=""
DZ_LOG_URL=""
for w in $(/bin/busybox cat /proc/cmdline); do
    case "$w" in
        dz.net.ip=*) DZ_IP="${w#dz.net.ip=}" ;;
        dz.net.gw=*) DZ_GW="${w#dz.net.gw=}" ;;
        dz.log.url=*) DZ_LOG_URL="${w#dz.log.url=}" ;;
    esac
done

# Log to local console and, when configured, to the remote sink.
dz_log() {
    echo "$*" >&2
    if [ -n "$DZ_LOG_URL" ]; then
        /bin/busybox wget -q -O /dev/null -T 5 \
            --post-data "$0: $*" "$DZ_LOG_URL" 2>/dev/null
    fi
}

# Ship a whole file (e.g. dmesg) to the remote sink.
dz_log_file() {
    [ -n "$DZ_LOG_URL" ] || return 0
    /bin/busybox wget -q -O /dev/null -T 10 \
        --post-file "$1" "$DZ_LOG_URL" 2>/dev/null \
    || /bin/busybox wget -q -O /dev/null -T 10 \
        --post-data "$(/bin/busybox tail -c 60000 "$1")" "$DZ_LOG_URL" 2>/dev/null
}

# Bring up networking on eth0 (virtio-net is the only NIC driver):
# static config when provided on the measured cmdline, DHCP otherwise.
/bin/busybox ip link set lo up
/bin/busybox ip link set eth0 up 2>/dev/null

if [ -n "$DZ_IP" ]; then
    /bin/busybox ip addr add "$DZ_IP" dev eth0
    [ -n "$DZ_GW" ] && /bin/busybox ip route replace default via "$DZ_GW" dev eth0
    echo "init: static network $DZ_IP via $DZ_GW" >&2
else
    n=0
    until /bin/busybox udhcpc -i eth0 -f -q -n -s /etc/udhcpc.script >/dev/null 2>&1; do
        n=$((n + 1))
        echo "init: DHCP attempt $n failed, retrying" >&2
        /bin/busybox sleep 2
    done
fi
dz_log "network up ($(/bin/busybox ip -4 addr show eth0 2>/dev/null | /bin/busybox grep inet))"

# First remote breadcrumb: the full kernel log so far.
if [ -n "$DZ_LOG_URL" ]; then
    /bin/busybox dmesg > /run/dmesg.boot 2>/dev/null && dz_log_file /run/dmesg.boot
fi

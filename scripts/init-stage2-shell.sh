#!/dzbin/busybox sh
# Stage-2 init: busybox is PID 1, so a crashing dz-enclave (run as a CHILD)
# never takes down the VM — the shell survives and (debug builds) we keep an
# SSH/console for inspection. Brings up net + ssh, then runs `dz-enclave serve`
# as a child, restarting it if it exits.
bb=/dzbin/busybox
$bb mount -t proc proc /proc 2>/dev/null
$bb mount -t sysfs sysfs /sys 2>/dev/null
$bb mount -t devtmpfs devtmpfs /dev 2>/dev/null
$bb mount -t tmpfs tmpfs /tmp 2>/dev/null
$bb mount -t tmpfs tmpfs /run 2>/dev/null
$bb mkdir -p /home/dangerzone/.containers /root/.ssh

IP=""; GW=""; LOG=""; VARIANT=""
for w in $($bb cat /proc/cmdline); do
    case "$w" in
        dz.net.ip=*) IP="${w#dz.net.ip=}" ;;
        dz.net.gw=*) GW="${w#dz.net.gw=}" ;;
        dz.log.url=*) LOG="${w#dz.log.url=}" ;;
        dz.variant=*) VARIANT="${w#dz.variant=}" ;;
    esac
done
beacon() {
    echo "init: $*" > /dev/console 2>/dev/null
    echo "init: $*" > /dev/tty0 2>/dev/null
    [ -n "$LOG" ] && $bb wget -q -O /dev/null -T 5 --post-data "init: $*" "$LOG" 2>/dev/null
}

$bb ip link set lo up 2>/dev/null
$bb ip link set eth0 up 2>/dev/null
if [ -n "$IP" ]; then
    $bb ip addr add "$IP" dev eth0 2>/dev/null
    [ -n "$GW" ] && $bb ip route replace default via "$GW" dev eth0 2>/dev/null
else
    # No static IP baked in → DHCP, so IP rotation across VM recreations does
    # not require a rebuild. Best effort; console works regardless.
    $bb udhcpc -i eth0 -f -q -n -t 5 -s /etc/udhcpc.script 2>/dev/null &
    $bb sleep 4
fi
CURIP=$($bb ip -4 addr show eth0 2>/dev/null | $bb grep -o 'inet [0-9.]*' | $bb head -1)
beacon "stage2 shell PID1 up; $CURIP"

if [ -f /etc/dropbear/authorized_keys ]; then
    $bb cp /etc/dropbear/authorized_keys /root/.ssh/authorized_keys
    /dzbin/dropbear-real -R -E -p 22 2>/dev/null &
    beacon "dropbear ssh up on :22"
fi

# Debug builds only: root shells on the serial + framebuffer consoles. In prod
# these consoles belong to the operator and the cloud, so no shell there.
if [ "$VARIANT" = debug ]; then
    for con in ttyS0 tty1; do
        [ -e "/dev/$con" ] || continue
        ( while :; do $bb setsid -c $bb sh <"/dev/$con" >"/dev/$con" 2>&1; $bb sleep 1; done ) &
    done
fi

# Run the enclave daemon as a CHILD (busybox stays PID 1, so a crash can't
# take down the VM). Debug builds keep ssh + console up for inspection.
( while :; do
    beacon "launching dz-enclave serve (child)"
    /dzbin/dz-enclave serve
    beacon "dz-enclave exited rc=$?; restarting in 10s"
    $bb sleep 10
  done ) &

# PID 1: reap forever, never exit (so the VM never panics on init death).
while :; do wait; $bb sleep 1; done

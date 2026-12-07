//! Early-boot system setup for the enclave agent: mounts, networking, and
//! logging. Kernel operations run via busybox; this module orchestrates them.

use anyhow::Result;
use std::process::Command;
use std::sync::OnceLock;

static LOG_URL: OnceLock<Option<String>> = OnceLock::new();

fn bb_ok(args: &[&str]) {
    let _ = Command::new("/dzbin/busybox").args(args).status();
}

/// Read a `key=` value from the kernel command line.
pub fn cmdline_value(key: &str) -> Option<String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    for tok in cmdline.split_whitespace() {
        if let Some(v) = tok.strip_prefix(key) {
            return Some(v.to_string());
        }
    }
    None
}

/// Mount a pseudo-filesystem with mount(2), creating the mountpoint first.
fn mnt(fstype: &str, target: &str) {
    use std::ffi::CString;
    std::fs::create_dir_all(target).ok();
    let src = CString::new(fstype).unwrap();
    let tgt = CString::new(target).unwrap();
    let fst = CString::new(fstype).unwrap();
    let rc = unsafe {
        libc::mount(src.as_ptr(), tgt.as_ptr(), fst.as_ptr(), 0, std::ptr::null())
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        // EBUSY = already mounted; harmless.
        if e.raw_os_error() != Some(libc::EBUSY) {
            stderr_line(&format!("dz-enclave: mount {fstype} on {target} failed: {e}"));
        }
    }
}

/// Mount the pseudo-filesystems the agent needs. `full` also creates the
/// stage-2 work dir.
pub fn mount_base(full: bool) -> Result<()> {
    mnt("proc", "/proc");
    mnt("sysfs", "/sys");
    mnt("devtmpfs", "/dev");
    mnt("tmpfs", "/tmp");
    mnt("tmpfs", "/run");
    if full {
        std::fs::create_dir_all("/run/dz").ok();
    }
    // Cache the log URL once /proc is available.
    let _ = LOG_URL.set(cmdline_value("dz.log.url="));
    Ok(())
}

/// Mount the pseudo-filesystems, cache the log URL, and install the panic hook,
/// so logging works from the first instruction. Safe to call more than once.
pub fn early_boot() {
    mnt("proc", "/proc");
    mnt("devtmpfs", "/dev");
    mnt("sysfs", "/sys");
    mnt("tmpfs", "/tmp");
    mnt("tmpfs", "/run");
    let _ = LOG_URL.set(cmdline_value("dz.log.url="));

    // Report any panic, from any thread, to the console and the log sink with
    // its source location.
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "?".to_string());
        console(&format!("dz-enclave: PANIC at {loc}: {msg}"));
        log_remote(&format!("dz-enclave PANIC at {loc}: {msg}"));
    }));
}

/// Bring up networking: static IPv4 from the measured cmdline if given
/// (Onidel assigns static IPs), else DHCP via busybox udhcpc.
pub fn network_up() -> Result<()> {
    bb_ok(&["ip", "link", "set", "lo", "up"]);
    bb_ok(&["ip", "link", "set", "eth0", "up"]);

    if let Some(ip) = cmdline_value("dz.net.ip=") {
        // Best-effort: the address may already be set from an earlier stage.
        bb_ok(&["ip", "addr", "add", &ip, "dev", "eth0"]);
        if let Some(gw) = cmdline_value("dz.net.gw=") {
            bb_ok(&["ip", "route", "replace", "default", "via", &gw, "dev", "eth0"]);
        }
        log_remote(&format!("network up (static {ip})"));
    } else {
        let mut n = 0;
        loop {
            let ok = Command::new("/dzbin/busybox")
                .args(["udhcpc", "-i", "eth0", "-f", "-q", "-n", "-s", "/etc/udhcpc.script"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                break;
            }
            n += 1;
            stderr_line(&format!("dz-enclave: DHCP attempt {n} failed, retrying"));
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        log_remote("network up (dhcp)");
    }
    write_resolv_conf()
}

/// DNS for the registry, KDS, GitHub and ACME clients. The image's resolv.conf
/// may be a dangling symlink, so replace it with public resolvers.
pub fn write_resolv_conf() -> Result<()> {
    let _ = std::fs::remove_file("/etc/resolv.conf");
    std::fs::write("/etc/resolv.conf", "nameserver 1.1.1.1\nnameserver 9.9.9.9\n")?;
    Ok(())
}

/// Write a line to stderr, ignoring any error. The daemon's stderr is
/// /dev/console, which can fail to write at boot; `eprintln!` panics on a write
/// error, and since the panic hook logs here too that would panic while
/// panicking and abort the process. This never panics.
fn stderr_line(msg: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{msg}");
}

/// Write a line to every console the operator might be watching: stderr,
/// /dev/console (serial), and tty0/tty1 (the EFI framebuffer a hosted VNC shows).
pub fn console(msg: &str) {
    use std::io::Write;
    stderr_line(msg);
    for dev in ["/dev/console", "/dev/tty0", "/dev/tty1"] {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(dev) {
            let _ = writeln!(f, "{msg}");
        }
    }
}

/// POST a line to the remote log sink, if one was configured (debug builds).
pub fn log_remote(msg: &str) {
    stderr_line(&format!("dz-enclave: {msg}"));
    if let Some(Some(url)) = LOG_URL.get() {
        let _ = Command::new("/dzbin/busybox")
            .args(["wget", "-q", "-O", "/dev/null", "-T", "5", "--post-data", msg, url])
            .status();
    }
}

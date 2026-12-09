use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

use super::Launch;

const HOME: &str = "/work";
const SCRIPT: &str = "/cpm-install.sh";

// Expose system executables and libraries, plus the public configuration needed for DNS and TLS.
const SYSTEM_READS: &[&str] = &[
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/share",
    "/etc/ld.so.cache",
    "/etc/os-release",
    "/etc/alpine-release",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/extracted",
];

fn program() -> Result<&'static str> {
    ["/usr/bin/bwrap", "/bin/bwrap"].into_iter().find(|path| {
        fs::metadata(path).is_ok_and(|meta| {
            meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.mode() & 0o111 != 0
        })
    }).context("Installer script execution on Linux requires a system Bubblewrap (bwrap) binary in /usr/bin or /bin")
}

pub(in crate::installer) fn require() -> Result<()> {
    program().map(|_| ())
}

pub(in crate::installer) fn launch(work: &Path, script: &Path, network: bool) -> Result<Launch> {
    let mut command = Command::new(program()?);
    command.args([
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-uts",
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
    ]);
    if !network {
        command.arg("--unshare-net");
    }
    for path in SYSTEM_READS {
        command.args(["--ro-bind-try", path, path]);
    }
    command
        .args([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--symlink",
            "/work/tmp",
            "/tmp",
        ])
        .arg("--bind")
        .arg(work)
        .arg(HOME)
        .arg("--ro-bind")
        .arg(script)
        .arg(SCRIPT)
        .args(["--chdir", HOME]);

    let filter = socket_filter()?;
    inherit_filter(&mut command, &filter);
    command.arg("--");
    Ok(Launch {
        command,
        home: HOME.into(),
        script: SCRIPT.into(),
        _filter: filter,
    })
}

fn inherit_filter(command: &mut Command, filter: &File) {
    let descriptor = filter.as_raw_fd();
    command.arg("--seccomp").arg(descriptor.to_string());
    // SAFETY: only the child clears CLOEXEC on the open filter descriptor. Launch keeps
    // the File alive through spawn, and this uses only the async-signal-safe fcntl call.
    unsafe {
        command.pre_exec(move || make_inheritable(BorrowedFd::borrow_raw(descriptor)));
    }
}

fn make_inheritable(descriptor: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: the borrowed descriptor is open in the child.
    if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, 0) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn socket_filter() -> io::Result<File> {
    // Classic BPF instructions over Linux's seccomp_data structure. Ordinary
    // IP access must not grant access to the host's abstract Unix sockets.
    const LOAD_WORD: u16 = 0x20;
    const JUMP_EQUAL: u16 = 0x15;
    const JUMP_AT_LEAST: u16 = 0x35;
    const RETURN: u16 = 0x06;
    const SYSNO: u32 = 0;
    const ARCH: u32 = 4;
    const ARG0: u32 = 16;
    const ARG2: u32 = 32;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const ARCH_ID: u32 = if cfg!(target_arch = "x86_64") {
        0xc000_003e
    } else {
        0xc000_00b7
    };

    let load = |offset| (LOAD_WORD, 0u8, 0u8, offset);
    let equals = |value, yes, no| (JUMP_EQUAL, yes, no, value);
    let ret = |value| (RETURN, 0, 0, value);
    let allow = ret(libc::SECCOMP_RET_ALLOW);
    let errno = |code: i32| ret(libc::SECCOMP_RET_ERRNO | code as u32);
    let deny_socket = errno(libc::EAFNOSUPPORT);
    let rules = [
        load(ARCH),
        equals(ARCH_ID, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(SYSNO),
        (JUMP_AT_LEAST, 0, 1, X32_SYSCALL_BIT),
        errno(libc::ENOSYS),
        // io_uring can create sockets without going through socket(2).
        equals(libc::SYS_io_uring_setup as u32, 0, 1),
        errno(libc::ENOSYS),
        equals(libc::SYS_socket as u32, 1, 0),
        allow,
        load(ARG0),
        equals(libc::AF_INET as u32, 0, 1),
        allow,
        equals(libc::AF_INET6 as u32, 0, 1),
        allow,
        equals(libc::AF_NETLINK as u32, 1, 0),
        deny_socket,
        load(ARG2),
        equals(libc::NETLINK_ROUTE as u32, 0, 1),
        allow,
        deny_socket,
    ];
    let mut file = tempfile::tempfile()?;
    for (code, yes, no, value) in rules {
        file.write_all(&code.to_ne_bytes())?;
        file.write_all(&[yes, no])?;
        file.write_all(&value.to_ne_bytes())?;
    }
    file.rewind()?;
    Ok(file)
}

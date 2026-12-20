mod landlock;
mod policy;
mod procfs;
mod ptrace;
mod seccomp;

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::exit;

use policy::{Policy, ProcLister};
use ptrace::{Injector, Tracee};

macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

const USAGE: &str = "usage: lockpid <pid> [options]

Sandbox a process that is already running. The restrictions apply to every
thread of the process and stay until it exits. They cannot be undone.

options:
  --no-net              block new IPv4/IPv6 sockets (seccomp) and TCP bind/connect (Landlock)
  --no-unix             also block new unix domain sockets
  --cut-open            shut down network sockets the process already has open
  --read-only PATH      reads under PATH still work, writes are denied
  --deny PATH           deny reading, writing and executing under PATH
  --allow-write PATH    allow writes under PATH even inside a --read-only or --deny path
  --allow-exec PATH     allow executing files under PATH when --no-exec is set
  --no-exec             deny executing any file (execve fails with EACCES)
  --force               go ahead even if the process already has a seccomp filter
  --dry-run             print what would be applied, do not touch the process
  -v, --verbose         list every Landlock rule
  -h, --help            show this help
  -V, --version         show the version

PATH may be given several times. Relative paths are taken from the current
directory and resolved inside the target's own mount namespace.";

const SCRATCH_SIZE: u64 = 16384;
const OFF_ATTR: u64 = 0;
const OFF_RULE: u64 = 64;
const OFF_PAIR: u64 = 128;
const OFF_FPROG: u64 = 192;
const OFF_FILTER: u64 = 256;
const OFF_PATH: u64 = 8192;

#[derive(Clone, Copy, PartialEq)]
enum Flag {
    ReadOnly,
    Deny,
    AllowWrite,
    AllowExec,
}

#[derive(Default)]
struct Args {
    pid: i32,
    no_net: bool,
    no_unix: bool,
    cut_open: bool,
    no_exec: bool,
    force: bool,
    dry_run: bool,
    verbose: bool,
    paths: Vec<(Flag, PathBuf)>,
}

fn parse() -> Args {
    let mut a = Args::default();
    let mut pid = None;
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].clone();
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let flag = match name.as_str() {
            "--read-only" => Some(Flag::ReadOnly),
            "--deny" => Some(Flag::Deny),
            "--allow-write" => Some(Flag::AllowWrite),
            "--allow-exec" => Some(Flag::AllowExec),
            _ => None,
        };
        if let Some(f) = flag {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match raw.get(i) {
                        Some(v) => v.clone(),
                        None => die_usage(&format!("{name} needs a path")),
                    }
                }
            };
            a.paths.push((f, PathBuf::from(v)));
            i += 1;
            continue;
        }
        match name.as_str() {
            "--no-net" => a.no_net = true,
            "--no-unix" => a.no_unix = true,
            "--cut-open" => a.cut_open = true,
            "--no-exec" => a.no_exec = true,
            "--force" => a.force = true,
            "--dry-run" => a.dry_run = true,
            "-v" | "--verbose" => a.verbose = true,
            "-h" | "--help" => {
                say!("{USAGE}");
                exit(0);
            }
            "-V" | "--version" => {
                say!("lockpid {}", env!("CARGO_PKG_VERSION"));
                exit(0);
            }
            s if s.starts_with('-') => die_usage(&format!("unknown option {s}")),
            s => match (pid, s.parse::<i32>()) {
                (None, Ok(p)) if p > 0 => pid = Some(p),
                (None, _) => die_usage(&format!("not a pid: {s}")),
                (Some(_), _) => die_usage(&format!("unexpected argument {s}")),
            },
        }
        i += 1;
    }
    a.pid = pid.unwrap_or_else(|| die_usage("missing pid"));
    if !a.no_net && !a.no_unix && !a.cut_open && !a.no_exec && a.paths.is_empty() {
        die_usage("no policy given, nothing to do");
    }
    a
}

fn die_usage(msg: &str) -> ! {
    eprintln!("lockpid: {msg}\n\n{USAGE}");
    exit(1)
}

fn fail(msg: String) -> ! {
    eprintln!("lockpid: {msg}");
    exit(1)
}

fn permission_hint(pid: i32) -> String {
    let mut hints = Vec::new();
    let me = unsafe { libc::geteuid() };
    let target = procfs::uid_of(pid);
    if me != 0 {
        if let Some(t) = target {
            if t != me {
                hints.push(format!(
                    "the process belongs to uid {t} and you are uid {me}; only root can attach to another user's process"
                ));
            }
        }
        if let Ok(md) = std::fs::metadata(format!("/proc/{pid}/status")) {
            if md.uid() == 0 && target.is_some_and(|t| t != 0) {
                hints.push(
                    "the process is not dumpable (it called prctl(PR_SET_DUMPABLE, 0) or changed credentials), which needs CAP_SYS_PTRACE".into(),
                );
            }
        }
    }
    match procfs::yama_scope() {
        Some(1) if me != 0 => hints.push(
            "kernel.yama.ptrace_scope is 1, so only a parent process may attach; run lockpid as root or set it to 0".into(),
        ),
        Some(2) if me != 0 => hints.push("kernel.yama.ptrace_scope is 2, so only root may attach".into()),
        Some(3) => hints.push("kernel.yama.ptrace_scope is 3, so ptrace attach is disabled until reboot".into()),
        _ => {}
    }
    if hints.is_empty() {
        if me == 0 {
            hints.push("even root is refused here; the process may live in another user namespace or be protected by a security module".into());
        } else {
            hints.push("run lockpid as root or as the same user as the target".into());
        }
    }
    hints.iter().map(|h| format!("\n  - {h}")).collect()
}

fn os_err(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => {
            let s = e.to_string();
            let name = errno_name(n);
            match s.split_once(" (os error") {
                Some((m, _)) => format!("{m} ({name})"),
                None => s,
            }
        }
        None => e.to_string(),
    }
}

fn errno_name(n: i32) -> &'static str {
    match n {
        libc::EPERM => "EPERM",
        libc::EACCES => "EACCES",
        libc::ENOENT => "ENOENT",
        libc::ESRCH => "ESRCH",
        libc::EINVAL => "EINVAL",
        libc::ENOSYS => "ENOSYS",
        libc::EBADF => "EBADF",
        libc::ENOTCONN => "ENOTCONN",
        libc::E2BIG => "E2BIG",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        libc::ENOMEM => "ENOMEM",
        _ => "errno",
    }
}

struct Session {
    pid: i32,
    tracees: Vec<Tracee>,
}

impl Drop for Session {
    fn drop(&mut self) {
        ptrace::detach_all(self.pid, &mut self.tracees);
    }
}

#[derive(Default)]
struct ThreadReport {
    tid: i32,
    comm: String,
    nnp: Option<Result<(), String>>,
    landlock: Option<Result<(), String>>,
    seccomp: Option<Result<&'static str, String>>,
}

fn mark<T>(r: &Option<Result<T, String>>) -> String {
    match r {
        None => "-".into(),
        Some(Ok(_)) => "ok".into(),
        Some(Err(e)) => format!("FAILED ({e})"),
    }
}

fn main() {
    let a = parse();
    let pid = a.pid;
    if pid == std::process::id() as i32 {
        fail("refusing to lock lockpid itself".into());
    }
    if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
        fail(format!("no process with pid {pid}"));
    }
    let comm = procfs::comm(pid, pid);

    match procfs::elf_class(pid) {
        Ok((2, 62)) => {}
        Ok((c, m)) => fail(format!(
            "pid {pid} ({comm}) is not an x86_64 program (ELF class {c}, machine {m}); lockpid supports x86_64 only"
        )),
        Err(e) if e.raw_os_error() == Some(libc::EACCES) || e.raw_os_error() == Some(libc::EPERM) => fail(
            format!("cannot inspect pid {pid} ({comm}): permission denied{}", permission_hint(pid)),
        ),
        Err(e) => fail(format!("cannot read /proc/{pid}/exe: {}", os_err(&e))),
    }

    if let Some(t) = procfs::status(pid, pid, "TracerPid").and_then(|v| v.parse::<i32>().ok()) {
        if t != 0 {
            fail(format!(
                "pid {pid} ({comm}) is already being traced by pid {t} ({}); a process can only have one tracer",
                procfs::comm(t, t)
            ));
        }
    }
    match procfs::status(pid, pid, "Seccomp").as_deref() {
        Some("1") => fail(format!(
            "pid {pid} ({comm}) runs in seccomp strict mode; injected syscalls would kill it"
        )),
        Some("2") if !a.force => fail(format!(
            "pid {pid} ({comm}) already has a seccomp filter. If that filter kills on syscalls lockpid injects \
             (openat, landlock_*, prctl, seccomp, mmap, close), the process dies. Pass --force to go ahead anyway"
        )),
        _ => {}
    }

    let abi = landlock::abi();
    let root = procfs::root(pid);
    let w = landlock::write_rights(abi);
    let mut pol = Policy::default();
    if a.no_exec {
        pol.deny(PathBuf::from("/"), landlock::EXECUTE);
    }
    let mut shown: Vec<(&str, PathBuf)> = Vec::new();
    for (flag, p) in &a.paths {
        let abs = procfs::absolute(p)
            .unwrap_or_else(|e| fail(format!("{}: {}", p.display(), os_err(&e))));
        let real = match procfs::resolve(&root, &abs) {
            Ok(r) => r,
            Err(e) if e.raw_os_error() == Some(libc::EACCES) && !root.join(".").exists() => {
                fail(format!(
                    "cannot see the filesystem of pid {pid}: permission denied{}",
                    permission_hint(pid)
                ))
            }
            Err(e) => fail(format!(
                "{}: {} (inside pid {pid}'s view of the filesystem)",
                abs.display(),
                os_err(&e)
            )),
        };
        let label = match flag {
            Flag::ReadOnly => {
                pol.deny(real.clone(), w);
                "read-only"
            }
            Flag::Deny => {
                pol.deny(real.clone(), w | landlock::READ | landlock::EXECUTE);
                "deny"
            }
            Flag::AllowWrite => {
                pol.allow(real.clone(), w);
                "allow-write"
            }
            Flag::AllowExec => {
                pol.allow(real.clone(), landlock::EXECUTE);
                "allow-exec"
            }
        };
        shown.push((label, real));
    }
    let fs_handled = pol.handled(abi);
    let fs_needed = fs_handled & !landlock::REFER != 0;
    if fs_needed && abi == 0 {
        fail("this kernel has no Landlock (CONFIG_SECURITY_LANDLOCK off or not in the lsm= list); filesystem rules need it".into());
    }
    let net_handled = if a.no_net && abi >= 4 {
        landlock::NET_BIND_TCP | landlock::NET_CONNECT_TCP
    } else {
        0
    };
    let use_landlock = fs_needed || net_handled != 0;
    let plan = if fs_needed {
        pol.plan(fs_handled, &ProcLister { root: root.clone() })
            .unwrap_or_else(|e| fail(format!("planning rules: {}", os_err(&e))))
    } else {
        policy::Plan::default()
    };
    let use_seccomp = a.no_net || a.no_unix;
    let prog = seccomp::build(&seccomp::Options {
        inet: a.no_net,
        unix: a.no_unix,
    });

    let nthreads = procfs::threads(pid).map(|t| t.len()).unwrap_or(0);
    say!("lockpid: pid {pid} ({comm}), {nthreads} thread(s), landlock abi {abi}");
    say!("policy:");
    if a.no_net {
        say!("  no-net       seccomp: socket(AF_INET/AF_INET6/AF_PACKET), io_uring_setup -> EPERM");
        if net_handled != 0 {
            say!("               landlock: tcp bind/connect -> EACCES");
        } else {
            say!("               landlock network rules need abi 4, skipped");
        }
    }
    if a.no_unix {
        say!("  no-unix      seccomp: socket(AF_UNIX) -> EPERM");
    }
    if a.cut_open {
        say!(
            "  cut-open     shut down open {} sockets",
            if a.no_unix { "inet and unix" } else { "inet" }
        );
    }
    if a.no_exec {
        say!("  no-exec      landlock: execute denied everywhere not allowed below");
    }
    for (label, p) in &shown {
        say!("  {label:<12} {}", p.display());
    }
    if fs_needed {
        say!(
            "landlock: handling {}; {} rule(s){}",
            landlock::describe(fs_handled, abi),
            plan.rules.len(),
            if a.verbose { ":" } else { "" }
        );
        if a.verbose {
            for r in &plan.rules {
                say!(
                    "  allow {:<40} {}",
                    r.path.display(),
                    landlock::describe(r.access, abi)
                );
            }
        }
        for (p, e) in &plan.skipped {
            say!("  warning: could not list {}: {e}", p.display());
        }
    }
    if a.dry_run {
        say!("dry run: nothing applied");
        return;
    }

    block_signals(true);
    let tracees = match ptrace::attach_all(pid) {
        Ok(t) => t,
        Err(e) => {
            let base = format!(
                "cannot attach to pid {pid} ({comm}), thread {}: {}",
                e.tid,
                os_err(&e.err)
            );
            if matches!(e.err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
                fail(format!("{base}{}", permission_hint(pid)));
            }
            fail(base);
        }
    };
    if tracees.is_empty() {
        fail(format!("pid {pid} has no threads left to attach to"));
    }
    let mut s = Session { pid, tracees };
    let started = std::time::Instant::now();
    let gadget = ptrace::find_gadget(pid).unwrap_or_else(|e| {
        drop_and_fail(
            &mut s,
            format!("cannot inject into pid {pid}: {}", os_err(&e)),
        )
    });
    let inj = Injector { gadget };
    let mut reports: Vec<ThreadReport> = s
        .tracees
        .iter()
        .map(|t| ThreadReport {
            tid: t.tid,
            comm: procfs::comm(pid, t.tid),
            ..Default::default()
        })
        .collect();
    let mut problems = 0;

    let scratch = {
        let w = &mut s.tracees[0];
        let prot = (libc::PROT_READ | libc::PROT_WRITE) as u64;
        let flags = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
        match inj.check(
            w,
            libc::SYS_mmap,
            [0, SCRATCH_SIZE, prot, flags, u64::MAX, 0],
        ) {
            Ok(addr) => addr as u64,
            Err(e) => drop_and_fail(
                &mut s,
                format!("mmap inside pid {pid} failed: {}", os_err(&e)),
            ),
        }
    };

    if a.cut_open {
        match procfs::sockets(pid, a.no_unix) {
            Ok(socks) if socks.is_empty() => say!("cut-open: no open sockets to cut"),
            Ok(socks) => {
                let w = &mut s.tracees[0];
                let pair = inj.check(
                    w,
                    libc::SYS_socketpair,
                    [
                        libc::AF_UNIX as u64,
                        (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                        0,
                        scratch + OFF_PAIR,
                        0,
                        0,
                    ],
                );
                let dead = match pair {
                    Ok(_) => {
                        let mut b = [0u8; 8];
                        let _ = ptrace::read_mem(pid, scratch + OFF_PAIR, &mut b);
                        let d0 = i32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
                        let d1 = i32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
                        let _ = inj.call(w, libc::SYS_close, [d1 as u64, 0, 0, 0, 0, 0]);
                        Some(d0)
                    }
                    Err(e) => {
                        say!(
                            "cut-open: socketpair failed ({}), sockets are only shut down",
                            os_err(&e)
                        );
                        None
                    }
                };
                for sk in &socks {
                    let sh = inj.call(
                        w,
                        libc::SYS_shutdown,
                        [sk.fd as u64, libc::SHUT_RDWR as u64, 0, 0, 0, 0],
                    );
                    let sh = match sh {
                        Ok(0) => "shut down".to_string(),
                        Ok(r) if r == -(libc::ENOTCONN as i64) => "not connected".to_string(),
                        Ok(r) => format!("shutdown {}", errno_name(-r as i32)),
                        Err(e) => format!("shutdown {}", os_err(&e)),
                    };
                    let rep = match dead {
                        Some(d) => {
                            let fl = if sk.cloexec {
                                libc::O_CLOEXEC as u64
                            } else {
                                0
                            };
                            match inj.check(
                                w,
                                libc::SYS_dup3,
                                [d as u64, sk.fd as u64, fl, 0, 0, 0],
                            ) {
                                Ok(_) => ", replaced with a dead socket".to_string(),
                                Err(e) => {
                                    problems += 1;
                                    format!(", replace failed ({})", os_err(&e))
                                }
                            }
                        }
                        None => String::new(),
                    };
                    say!(
                        "cut-open: fd {} ({} socket:[{}]) {sh}{rep}",
                        sk.fd,
                        sk.family,
                        sk.inode
                    );
                }
                if let Some(d) = dead {
                    let _ = inj.call(w, libc::SYS_close, [d as u64, 0, 0, 0, 0, 0]);
                }
            }
            Err(e) => {
                problems += 1;
                say!("cut-open: cannot list sockets: {}", os_err(&e));
            }
        }
    }

    let mut ruleset: Option<i64> = None;
    if use_landlock {
        let w = &mut s.tracees[0];
        let attr = landlock::ruleset_attr(if fs_needed { fs_handled } else { 0 }, net_handled, abi);
        if let Err(e) = ptrace::write_mem(pid, scratch + OFF_ATTR, &attr) {
            drop_and_fail(&mut s, format!("writing into pid {pid}: {}", os_err(&e)));
        }
        match inj.check(
            w,
            landlock::SYS_CREATE_RULESET,
            [scratch + OFF_ATTR, attr.len() as u64, 0, 0, 0, 0],
        ) {
            Ok(fd) => ruleset = Some(fd),
            Err(e) => drop_and_fail(
                &mut s,
                format!(
                    "landlock_create_ruleset inside pid {pid} failed: {}",
                    os_err(&e)
                ),
            ),
        }
        let rfd = ruleset.unwrap() as u64;
        let mut added = 0;
        let w = &mut s.tracees[0];
        for r in &plan.rules {
            let bytes = r.path.as_os_str().as_encoded_bytes();
            if bytes.len() >= (SCRATCH_SIZE - OFF_PATH) as usize {
                say!("  warning: path too long, skipped: {}", r.path.display());
                continue;
            }
            let mut buf = bytes.to_vec();
            buf.push(0);
            if ptrace::write_mem(pid, scratch + OFF_PATH, &buf).is_err() {
                continue;
            }
            let oflags = (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
            let fd = match inj.check(
                w,
                libc::SYS_openat,
                [libc::AT_FDCWD as u64, scratch + OFF_PATH, oflags, 0, 0, 0],
            ) {
                Ok(fd) => fd,
                Err(e) => {
                    say!(
                        "  warning: cannot open {} inside the process: {}",
                        r.path.display(),
                        os_err(&e)
                    );
                    continue;
                }
            };
            let rule = landlock::path_beneath(r.access, fd as i32);
            let res = ptrace::write_mem(pid, scratch + OFF_RULE, &rule).and_then(|_| {
                inj.check(
                    w,
                    landlock::SYS_ADD_RULE,
                    [
                        rfd,
                        landlock::RULE_PATH_BENEATH,
                        scratch + OFF_RULE,
                        0,
                        0,
                        0,
                    ],
                )
            });
            match res {
                Ok(_) => added += 1,
                Err(e) => say!(
                    "  warning: landlock_add_rule {} failed: {}",
                    r.path.display(),
                    os_err(&e)
                ),
            }
            let _ = inj.call(w, libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
        }
        if fs_needed && added != plan.rules.len() {
            say!(
                "landlock: {added} of {} rules added; the missing paths end up more restricted, not less",
                plan.rules.len()
            );
        }
    }

    for (i, t) in s.tracees.iter_mut().enumerate() {
        if !t.alive {
            continue;
        }
        let nnp = inj
            .check(
                t,
                libc::SYS_prctl,
                [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0],
            )
            .map(|_| ())
            .map_err(|e| os_err(&e));
        if nnp.is_err() {
            problems += 1;
        }
        reports[i].nnp = Some(nnp);
        if let Some(rfd) = ruleset {
            let r = inj
                .check(t, landlock::SYS_RESTRICT_SELF, [rfd as u64, 0, 0, 0, 0, 0])
                .map(|_| ())
                .map_err(|e| os_err(&e));
            if r.is_err() {
                problems += 1;
            }
            reports[i].landlock = Some(r);
        }
    }

    if use_seccomp {
        let n = seccomp::insn_count(&prog) as u16;
        let mut fprog = Vec::new();
        fprog.extend_from_slice(&n.to_ne_bytes());
        fprog.extend_from_slice(&[0u8; 6]);
        fprog.extend_from_slice(&(scratch + OFF_FILTER).to_ne_bytes());
        let wrote = ptrace::write_mem(pid, scratch + OFF_FILTER, &prog)
            .and_then(|_| ptrace::write_mem(pid, scratch + OFF_FPROG, &fprog));
        if let Err(e) = wrote {
            drop_and_fail(
                &mut s,
                format!("writing seccomp filter into pid {pid}: {}", os_err(&e)),
            );
        }
        let w = &mut s.tracees[0];
        let tsync = inj.call(
            w,
            seccomp::SYS_SECCOMP,
            [
                seccomp::SET_MODE_FILTER,
                seccomp::FLAG_TSYNC,
                scratch + OFF_FPROG,
                0,
                0,
                0,
            ],
        );
        match tsync {
            Ok(0) => {
                for r in reports.iter_mut() {
                    r.seccomp = Some(Ok("tsync"));
                }
            }
            other => {
                let why = match other {
                    Ok(r) if r > 0 => format!("thread {r} has a different filter"),
                    Ok(r) => errno_name(-r as i32).to_string(),
                    Err(e) => os_err(&e),
                };
                say!("seccomp: thread sync failed ({why}), installing the filter in each thread");
                for (i, t) in s.tracees.iter_mut().enumerate() {
                    if !t.alive {
                        continue;
                    }
                    let r = inj
                        .check(
                            t,
                            seccomp::SYS_SECCOMP,
                            [seccomp::SET_MODE_FILTER, 0, scratch + OFF_FPROG, 0, 0, 0],
                        )
                        .map(|_| "per thread")
                        .map_err(|e| os_err(&e));
                    if r.is_err() {
                        problems += 1;
                    }
                    reports[i].seccomp = Some(r);
                }
            }
        }
    }

    {
        let w = &mut s.tracees[0];
        if let Some(rfd) = ruleset {
            let _ = inj.call(w, libc::SYS_close, [rfd as u64, 0, 0, 0, 0, 0]);
        }
        let _ = inj.call(w, libc::SYS_munmap, [scratch, SCRATCH_SIZE, 0, 0, 0, 0]);
    }
    let stopped_for = started.elapsed();
    drop(s);
    block_signals(false);

    say!(
        "threads (process was paused for {} ms):",
        stopped_for.as_millis()
    );
    say!(
        "  {:<8} {:<16} {:<14} {:<10} {}",
        "tid",
        "name",
        "no_new_privs",
        "landlock",
        "seccomp"
    );
    for r in &reports {
        let sec = match &r.seccomp {
            None => "-".to_string(),
            Some(Ok(how)) => format!("ok ({how})"),
            Some(Err(e)) => format!("FAILED ({e})"),
        };
        say!(
            "  {:<8} {:<16} {:<14} {:<10} {}",
            r.tid,
            r.comm,
            mark(&r.nnp),
            mark(&r.landlock),
            sec
        );
    }

    say!("verify (/proc/{pid}/task/*/status):");
    let mut bad = 0;
    match procfs::threads(pid) {
        Ok(tids) => {
            for tid in tids {
                let Some(nnp) = procfs::status(pid, tid, "NoNewPrivs") else {
                    continue;
                };
                let sec = procfs::status(pid, tid, "Seccomp").unwrap_or_else(|| "?".into());
                let nf = procfs::status(pid, tid, "Seccomp_filters").unwrap_or_else(|| "?".into());
                let ok = nnp == "1" && (!use_seccomp || sec == "2");
                if !ok {
                    bad += 1;
                }
                say!(
                    "  {tid:<8} NoNewPrivs {nnp}  Seccomp {sec} (filters {nf})  {}",
                    if ok { "ok" } else { "MISMATCH" }
                );
            }
        }
        Err(e) => {
            say!("  cannot read threads: {}", os_err(&e));
            bad += 1;
        }
    }
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    if !alive {
        say!("pid {pid} is gone");
        exit(2);
    }
    if problems > 0 || bad > 0 {
        say!("pid {pid} is still running, but some steps failed (see above)");
        exit(2);
    }
    say!("done: pid {pid} is still running; these limits last until it exits");
}

fn drop_and_fail(s: &mut Session, msg: String) -> ! {
    ptrace::detach_all(s.pid, &mut s.tracees);
    fail(msg)
}

fn block_signals(on: bool) {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGTSTP,
        ] {
            libc::sigaddset(&mut set, sig);
        }
        let how = if on {
            libc::SIG_BLOCK
        } else {
            libc::SIG_UNBLOCK
        };
        libc::sigprocmask(how, &set, std::ptr::null_mut());
    }
}

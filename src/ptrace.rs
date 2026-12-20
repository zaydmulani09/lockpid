use std::collections::HashSet;
use std::io;
use std::time::{Duration, Instant};

use crate::procfs;

pub type Regs = libc::user_regs_struct;

pub struct Tracee {
    pub tid: i32,
    pub saved: Regs,
    pub pending: Vec<i32>,
    pub alive: bool,
}

pub enum Stop {
    Stopped { sig: i32, event: i32 },
    Gone,
}

#[derive(Debug)]
pub struct AttachError {
    pub tid: i32,
    pub err: io::Error,
}

fn ptrace(req: i32, tid: i32, addr: usize, data: usize) -> io::Result<libc::c_long> {
    let r = unsafe {
        libc::ptrace(
            req as _,
            tid,
            addr as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn get_regs(tid: i32) -> io::Result<Regs> {
    let mut r: Regs = unsafe { std::mem::zeroed() };
    ptrace(
        libc::PTRACE_GETREGS as i32,
        tid,
        0,
        &mut r as *mut Regs as usize,
    )?;
    Ok(r)
}

pub fn set_regs(tid: i32, r: &Regs) -> io::Result<()> {
    ptrace(
        libc::PTRACE_SETREGS as i32,
        tid,
        0,
        r as *const Regs as usize,
    )?;
    Ok(())
}

pub fn wait(tid: i32, timeout: Duration) -> io::Result<Stop> {
    let start = Instant::now();
    loop {
        let mut st = 0;
        let r = unsafe { libc::waitpid(tid, &mut st, libc::__WALL | libc::WNOHANG) };
        if r < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ECHILD) => return Ok(Stop::Gone),
                _ => return Err(e),
            }
        }
        if r == 0 {
            if start.elapsed() > timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("thread {tid} did not stop within {:?}", timeout),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
            continue;
        }
        if libc::WIFSTOPPED(st) {
            return Ok(Stop::Stopped {
                sig: libc::WSTOPSIG(st),
                event: st >> 16,
            });
        }
        return Ok(Stop::Gone);
    }
}

pub fn attach_all(pid: i32) -> Result<Vec<Tracee>, AttachError> {
    let mut seen: HashSet<i32> = HashSet::new();
    let mut out = Vec::new();
    loop {
        let tids = procfs::threads(pid).map_err(|err| AttachError { tid: pid, err })?;
        let fresh: Vec<i32> = tids.into_iter().filter(|t| !seen.contains(t)).collect();
        if fresh.is_empty() {
            break;
        }
        let mut seized = Vec::new();
        for tid in fresh {
            seen.insert(tid);
            if procfs::thread_state(pid, tid) == Some('Z') {
                continue;
            }
            match ptrace(libc::PTRACE_SEIZE as i32, tid, 0, 0) {
                Ok(_) => seized.push(tid),
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(err) => {
                    detach_all(pid, &mut out);
                    for t in seized {
                        let _ = ptrace(libc::PTRACE_DETACH as i32, t, 0, 0);
                    }
                    return Err(AttachError { tid, err });
                }
            }
        }
        for &tid in &seized {
            let _ = ptrace(libc::PTRACE_INTERRUPT as i32, tid, 0, 0);
        }
        for tid in seized {
            let mut pending = Vec::new();
            loop {
                match wait(tid, Duration::from_secs(5)) {
                    Ok(Stop::Stopped { event, .. }) if event == libc::PTRACE_EVENT_STOP => {
                        match get_regs(tid) {
                            Ok(saved) => out.push(Tracee {
                                tid,
                                saved,
                                pending,
                                alive: true,
                            }),
                            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                            Err(err) => {
                                detach_all(pid, &mut out);
                                return Err(AttachError { tid, err });
                            }
                        }
                        break;
                    }
                    Ok(Stop::Stopped { sig, .. }) => {
                        if sig != libc::SIGTRAP {
                            pending.push(sig);
                        }
                        let _ = ptrace(libc::PTRACE_CONT as i32, tid, 0, 0);
                    }
                    Ok(Stop::Gone) => break,
                    Err(err) => {
                        let _ = ptrace(libc::PTRACE_DETACH as i32, tid, 0, 0);
                        detach_all(pid, &mut out);
                        return Err(AttachError { tid, err });
                    }
                }
            }
        }
    }
    Ok(out)
}

pub fn detach_all(pid: i32, tracees: &mut Vec<Tracee>) {
    for t in tracees.iter_mut() {
        if !t.alive {
            continue;
        }
        let _ = set_regs(t.tid, &t.saved);
        let _ = ptrace(libc::PTRACE_DETACH as i32, t.tid, 0, 0);
        for &sig in &t.pending {
            unsafe {
                libc::syscall(libc::SYS_tgkill, pid, t.tid, sig);
            }
        }
        t.alive = false;
    }
    tracees.clear();
}

pub fn find_gadget(pid: i32) -> io::Result<u64> {
    for (start, end, _) in procfs::exec_maps(pid)? {
        let mut addr = start;
        while addr < end {
            let len = ((end - addr) as usize).min(1 << 20);
            let mut buf = vec![0u8; len];
            if read_mem(pid, addr, &mut buf).is_err() {
                break;
            }
            if let Some(i) = buf.windows(2).position(|w| w == [0x0f, 0x05]) {
                return Ok(addr + i as u64);
            }
            addr += len as u64 - 1;
            if len < 2 {
                break;
            }
        }
    }
    Err(io::Error::other(
        "no syscall instruction found in executable memory",
    ))
}

pub fn read_mem(pid: i32, addr: u64, buf: &mut [u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let r = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if r as usize != buf.len() {
        return Err(io::Error::other("short read from target memory"));
    }
    Ok(())
}

pub fn write_mem(pid: i32, addr: u64, data: &[u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: data.len(),
    };
    let r = unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if r as usize != data.len() {
        return Err(io::Error::other("short write to target memory"));
    }
    Ok(())
}

pub struct Injector {
    pub gadget: u64,
}

impl Injector {
    pub fn call(&self, t: &mut Tracee, nr: i64, args: [u64; 6]) -> io::Result<i64> {
        let mut r = t.saved;
        r.rax = nr as u64;
        r.orig_rax = u64::MAX;
        r.rdi = args[0];
        r.rsi = args[1];
        r.rdx = args[2];
        r.r10 = args[3];
        r.r8 = args[4];
        r.r9 = args[5];
        r.rip = self.gadget;
        for _ in 0..64 {
            set_regs(t.tid, &r)?;
            ptrace(libc::PTRACE_SINGLESTEP as i32, t.tid, 0, 0)?;
            match wait(t.tid, Duration::from_secs(10))? {
                Stop::Gone => {
                    t.alive = false;
                    return Err(io::Error::other(format!(
                        "thread {} exited during injection",
                        t.tid
                    )));
                }
                Stop::Stopped { sig, .. } => {
                    let now = get_regs(t.tid)?;
                    if now.rip == self.gadget + 2 {
                        return Ok(now.rax as i64);
                    }
                    if sig != libc::SIGTRAP {
                        t.pending.push(sig);
                    }
                }
            }
        }
        Err(io::Error::other(format!(
            "could not run injected syscall in thread {}",
            t.tid
        )))
    }

    pub fn check(&self, t: &mut Tracee, nr: i64, args: [u64; 6]) -> io::Result<i64> {
        let r = self.call(t, nr, args)?;
        if (-4095..0).contains(&r) {
            Err(io::Error::from_raw_os_error(-r as i32))
        } else {
            Ok(r)
        }
    }
}

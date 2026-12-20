use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

pub fn threads(pid: i32) -> io::Result<Vec<i32>> {
    let mut v = Vec::new();
    for e in fs::read_dir(format!("/proc/{pid}/task"))?.flatten() {
        if let Some(t) = e.file_name().to_str().and_then(|s| s.parse().ok()) {
            v.push(t);
        }
    }
    v.sort();
    Ok(v)
}

pub fn status(pid: i32, tid: i32, key: &str) -> Option<String> {
    let s = fs::read_to_string(format!("/proc/{pid}/task/{tid}/status")).ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            if let Some(v) = rest.strip_prefix(':') {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn thread_state(pid: i32, tid: i32) -> Option<char> {
    status(pid, tid, "State").and_then(|s| s.chars().next())
}

pub fn comm(pid: i32, tid: i32) -> String {
    fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "?".into())
}

pub fn elf_class(pid: i32) -> io::Result<(u8, u16)> {
    use std::io::Read;
    let mut data = [0u8; 20];
    fs::File::open(format!("/proc/{pid}/exe"))?.read_exact(&mut data)?;
    if &data[0..4] != b"\x7fELF" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an ELF executable",
        ));
    }
    Ok((data[4], u16::from_le_bytes([data[18], data[19]])))
}

pub fn exec_maps(pid: i32) -> io::Result<Vec<(u64, u64, String)>> {
    let s = fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mut v = Vec::new();
    for line in s.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 || !f[1].starts_with("r") || f[1].as_bytes()[2] != b'x' {
            continue;
        }
        let (a, b) = match f[0].split_once('-') {
            Some(x) => x,
            None => continue,
        };
        let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else {
            continue;
        };
        let name = f.get(5).map(|s| s.to_string()).unwrap_or_default();
        v.push((a, b, name));
    }
    v.sort_by_key(|(_, _, n)| if n == "[vdso]" { 0 } else { 1 });
    Ok(v)
}

fn net_inodes(pid: i32, files: &[&str], col: usize) -> HashSet<u64> {
    let mut set = HashSet::new();
    for f in files {
        if let Ok(s) = fs::read_to_string(format!("/proc/{pid}/net/{f}")) {
            for line in s.lines().skip(1) {
                if let Some(i) = line
                    .split_whitespace()
                    .nth(col)
                    .and_then(|x| x.parse().ok())
                {
                    set.insert(i);
                }
            }
        }
    }
    set
}

#[derive(Debug)]
pub struct Socket {
    pub fd: i32,
    pub inode: u64,
    pub family: &'static str,
    pub cloexec: bool,
}

pub fn sockets(pid: i32, include_unix: bool) -> io::Result<Vec<Socket>> {
    let inet = net_inodes(pid, &["tcp", "udp", "raw", "udplite"], 9);
    let inet6 = net_inodes(pid, &["tcp6", "udp6", "raw6", "udplite6"], 9);
    let unix = net_inodes(pid, &["unix"], 6);
    let mut out = Vec::new();
    for e in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let Ok(e) = e else { continue };
        let Some(fd) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(link) = fs::read_link(e.path()) else {
            continue;
        };
        let link = link.to_string_lossy().to_string();
        let Some(ino) = link
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let family = if inet.contains(&ino) {
            "inet"
        } else if inet6.contains(&ino) {
            "inet6"
        } else if include_unix && unix.contains(&ino) {
            "unix"
        } else {
            continue;
        };
        let cloexec = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("flags:").map(|v| v.trim().to_string()))
            })
            .and_then(|v| u64::from_str_radix(&v, 8).ok())
            .map(|f| f & libc::O_CLOEXEC as u64 != 0)
            .unwrap_or(false);
        out.push(Socket {
            fd,
            inode: ino,
            family,
            cloexec,
        });
    }
    out.sort_by_key(|s| s.fd);
    Ok(out)
}

pub fn root(pid: i32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/root"))
}

pub fn absolute(path: &Path) -> io::Result<PathBuf> {
    let s = path.to_string_lossy();
    let p = if s == "~" || s.starts_with("~/") {
        let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME is not set"))?;
        PathBuf::from(home).join(s.trim_start_matches('~').trim_start_matches('/'))
    } else {
        path.to_path_buf()
    };
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

pub fn resolve(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let mut out = PathBuf::from("/");
    let mut pending: Vec<OsString> = Vec::new();
    push_components(&mut pending, path);
    let mut links = 0;
    while let Some(c) = pending.pop() {
        if c == ".." {
            out.pop();
            continue;
        }
        let cand = out.join(&c);
        let host = root.join(cand.strip_prefix("/").unwrap());
        let md = fs::symlink_metadata(&host)?;
        if md.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            let target = fs::read_link(&host)?;
            if target.is_absolute() {
                out = PathBuf::from("/");
            }
            push_components(&mut pending, &target);
        } else {
            out = cand;
        }
    }
    Ok(out)
}

fn push_components(stack: &mut Vec<OsString>, path: &Path) {
    let mut parts: Vec<OsString> = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => parts.push(n.to_os_string()),
            Component::ParentDir => parts.push("..".into()),
            _ => {}
        }
    }
    for p in parts.into_iter().rev() {
        stack.push(p);
    }
}

pub fn yama_scope() -> Option<i32> {
    fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

pub fn uid_of(pid: i32) -> Option<u32> {
    let s = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_follows_symlinks_inside_root() {
        let dir = std::env::temp_dir().join(format!("lockpid-resolve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real/inner")).unwrap();
        std::os::unix::fs::symlink("/real", dir.join("abs")).unwrap();
        std::os::unix::fs::symlink("real/inner", dir.join("rel")).unwrap();
        assert_eq!(
            resolve(&dir, Path::new("/abs/inner")).unwrap(),
            PathBuf::from("/real/inner")
        );
        assert_eq!(
            resolve(&dir, Path::new("/rel/../inner")).unwrap(),
            PathBuf::from("/real/inner")
        );
        assert_eq!(
            resolve(&dir, Path::new("/real/./inner/")).unwrap(),
            PathBuf::from("/real/inner")
        );
        assert!(resolve(&dir, Path::new("/missing")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}

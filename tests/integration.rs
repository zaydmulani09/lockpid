use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const EPERM: i32 = 1;
const EACCES: i32 = 13;
const EPIPE: i32 = 32;

struct Bins {
    lockpid: PathBuf,
    target: PathBuf,
    hello: PathBuf,
}

fn bins() -> &'static Bins {
    static B: OnceLock<Bins> = OnceLock::new();
    B.get_or_init(|| {
        let dir = PathBuf::from(format!("/tmp/lockpid-test-bin-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let lockpid = dir.join("lockpid");
        fs::copy(env!("CARGO_BIN_EXE_lockpid"), &lockpid).unwrap();
        let target = dir.join("target");
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/target.c");
        let st = Command::new("cc")
            .args(["-O1", "-pthread", "-o"])
            .arg(&target)
            .arg(&src)
            .status()
            .expect("cc not found");
        assert!(st.success(), "compiling target.c failed");
        let hello = dir.join("hello");
        let mut c = Command::new("cc")
            .args(["-static", "-x", "c", "-o"])
            .arg(&hello)
            .arg("-")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(b"int main(void){return 0;}\n")
            .unwrap();
        assert!(c.wait().unwrap().success(), "compiling static hello failed");
        for p in [&lockpid, &target, &hello] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Bins {
            lockpid,
            target,
            hello,
        }
    })
}

fn scratch(name: &str) -> PathBuf {
    let d = PathBuf::from(format!("/tmp/lockpid-test-{}-{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
    d
}

fn server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut first = true;
                loop {
                    match c.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if first
                                && (buf[..n].starts_with(b"POST") || buf[..n].starts_with(b"GET"))
                            {
                                let _ =
                                    c.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
                                break;
                            }
                            first = false;
                        }
                    }
                }
            });
        }
    });
    port
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn landlock_abi() -> i64 {
    unsafe { libc::syscall(444, 0usize, 0usize, 1u32) }
}

fn no_landlock() -> bool {
    if landlock_abi() < 1 {
        eprintln!("skipping: this kernel has no Landlock");
        return true;
    }
    false
}

#[derive(Debug, PartialEq)]
enum R {
    Ok,
    Err(i32),
}

struct Target {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Target {
    fn start(args: &[String]) -> Target {
        Self::start_cmd(Command::new(&bins().target).args(args))
    }

    fn start_cmd(cmd: &mut Command) -> Target {
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l2 = lines.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                l2.lock().unwrap().push(line);
            }
        });
        let t = Target { child, lines };
        assert!(
            t.wait_for(
                0,
                |l| l == "ready" || l.starts_with("pid ") || l.starts_with("tracing "),
                10
            ),
            "target never became ready"
        );
        t
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn len(&self) -> usize {
        self.lines.lock().unwrap().len()
    }

    fn since(&self, from: usize) -> Vec<String> {
        self.lines.lock().unwrap()[from..].to_vec()
    }

    fn wait_for(&self, from: usize, pred: impl Fn(&str) -> bool, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if self.since(from).iter().any(|l| pred(l)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    fn results(&self, from: usize, op: &str) -> Vec<R> {
        let ok = format!("{op} ok");
        let err = format!("{op} err ");
        self.since(from)
            .iter()
            .filter_map(|l| {
                if *l == ok {
                    Some(R::Ok)
                } else {
                    l.strip_prefix(&err)
                        .and_then(|n| n.parse().ok())
                        .map(R::Err)
                }
            })
            .collect()
    }

    fn wait_ok(&self, op: &str) {
        let ok = format!("{op} ok");
        assert!(
            self.wait_for(0, |l| l == ok, 10),
            "{op} never succeeded before locking: {:?}",
            self.since(0).iter().rev().take(10).collect::<Vec<_>>()
        );
    }

    fn assert_fails(&self, from: usize, op: &str, errno: i32) {
        let want = format!("{op} err {errno}");
        assert!(
            self.wait_for(from, |l| l == want, 10),
            "{op} did not start failing with errno {errno}; recent: {:?}",
            self.results(from, op)
        );
        let first = from + self.since(from).iter().position(|l| *l == want).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let after = self.results(first, op);
        assert!(after.len() >= 3, "{op} stopped reporting after it failed");
        assert!(
            after.iter().all(|r| *r == R::Err(errno)),
            "{op} did not keep failing: {after:?}"
        );
    }

    fn assert_works(&self, from: usize, op: &str) {
        std::thread::sleep(Duration::from_millis(300));
        let r = self.results(from, op);
        assert!(r.len() >= 3, "{op} stopped reporting: {r:?}");
        assert!(
            r.iter().all(|x| *x == R::Ok),
            "{op} should still work: {r:?}"
        );
    }

    fn assert_alive(&mut self, from: usize) {
        assert!(self.child.try_wait().unwrap().is_none(), "target died");
        let n0 = self
            .since(from)
            .iter()
            .filter(|l| l.starts_with("tick "))
            .count();
        std::thread::sleep(Duration::from_millis(300));
        let n1 = self
            .since(from)
            .iter()
            .filter(|l| l.starts_with("tick "))
            .count();
        assert!(n1 > n0, "target stopped ticking");
        assert!(self.child.try_wait().unwrap().is_none(), "target died");
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn lockpid(args: &[String]) -> Output {
    Command::new(&bins().lockpid).args(args).output().unwrap()
}

fn lock_ok(args: &[String]) -> String {
    let o = lockpid(args);
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(
        o.status.success(),
        "lockpid failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        o.status,
        out,
        String::from_utf8_lossy(&o.stderr)
    );
    out
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn path_arg(op: &str, p: &Path) -> String {
    format!("{op}:{}", p.display())
}

fn task_status(pid: i32) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let tid = e.unwrap().file_name().into_string().unwrap();
        let st = fs::read_to_string(format!("/proc/{pid}/task/{tid}/status")).unwrap_or_default();
        let get = |k: &str| {
            st.lines()
                .find_map(|l| l.strip_prefix(k))
                .map(|v| v.trim_start_matches(':').trim().to_string())
                .unwrap_or_default()
        };
        v.push((get("NoNewPrivs"), get("Seccomp")));
    }
    v
}

#[test]
fn no_net_blocks_new_sockets_and_keeps_running() {
    let port = server();
    let d = scratch("nonet");
    let w = path_arg("write", &d.join("a"));
    let mut t = Target::start(
        &[
            s(&["tick", "net", &format!("port:{port}")]),
            vec![w.clone()],
        ]
        .concat(),
    );
    t.wait_ok("net");
    t.wait_ok(&w);
    let m = t.len();
    let out = lock_ok(&s(&[&t.pid().to_string(), "--no-net"]));
    assert!(out.contains("ok (tsync)"), "{out}");
    t.assert_fails(m, "net", EPERM);
    t.assert_works(t.len(), &w);
    t.assert_alive(m);
    for (nnp, sec) in task_status(t.pid()) {
        assert_eq!(nnp, "1");
        assert_eq!(sec, "2");
    }
}

#[test]
fn no_net_blocks_connect_on_socket_created_before_lock() {
    if landlock_abi() < 4 {
        eprintln!("skipping: landlock abi < 4 has no network rules");
        return;
    }
    let port = server();
    let mut t = Target::start(&s(&["tick", "presock", &format!("port:{port}")]));
    t.wait_ok("presock");
    let m = t.len();
    lock_ok(&s(&[&t.pid().to_string(), "--no-net"]));
    t.assert_fails(m, "presock", EACCES);
    t.assert_alive(m);
}

#[test]
fn open_socket_survives_no_net_without_cut_open() {
    let port = server();
    let mut t = Target::start(&s(&[&format!("port:{port}"), "tick", "held"]));
    t.wait_ok("held");
    let m = t.len();
    lock_ok(&s(&[&t.pid().to_string(), "--no-net"]));
    t.assert_works(m, "held");
    t.assert_alive(m);
}

#[test]
fn cut_open_breaks_sockets_that_were_already_open() {
    let port = server();
    let mut t = Target::start(&s(&[&format!("port:{port}"), "tick", "held", "net"]));
    t.wait_ok("held");
    let m = t.len();
    let out = lock_ok(&s(&[&t.pid().to_string(), "--no-net", "--cut-open"]));
    assert!(out.contains("replaced with a dead socket"), "{out}");
    t.assert_fails(m, "held", EPIPE);
    t.assert_fails(m, "net", EPERM);
    t.assert_alive(m);
}

#[test]
fn read_only_denies_writes_but_not_reads() {
    if no_landlock() {
        return;
    }
    let d = scratch("ro");
    let ro = d.join("ro");
    let other = d.join("other");
    fs::create_dir_all(&ro).unwrap();
    fs::create_dir_all(&other).unwrap();
    fs::write(ro.join("r"), "hello").unwrap();
    let wro = path_arg("write", &ro.join("w"));
    let rro = path_arg("read", &ro.join("r"));
    let wother = path_arg("write", &other.join("w"));
    let mut t =
        Target::start(&[s(&["tick"]), vec![wro.clone(), rro.clone(), wother.clone()]].concat());
    t.wait_ok(&wro);
    t.wait_ok(&wother);
    let m = t.len();
    lock_ok(&s(&[
        &t.pid().to_string(),
        "--read-only",
        ro.to_str().unwrap(),
    ]));
    t.assert_fails(m, &wro, EACCES);
    t.assert_works(t.len(), &rro);
    t.assert_works(t.len(), &wother);
    t.assert_alive(m);
}

#[test]
fn deny_blocks_reads_and_writes() {
    if no_landlock() {
        return;
    }
    let d = scratch("deny");
    let secret = d.join("secret");
    let open = d.join("open");
    fs::create_dir_all(&secret).unwrap();
    fs::create_dir_all(&open).unwrap();
    fs::write(secret.join("key"), "k").unwrap();
    fs::write(open.join("pub"), "p").unwrap();
    let rs = path_arg("read", &secret.join("key"));
    let ws = path_arg("write", &secret.join("w"));
    let ro = path_arg("read", &open.join("pub"));
    let mut t = Target::start(&[s(&["tick"]), vec![rs.clone(), ws.clone(), ro.clone()]].concat());
    t.wait_ok(&rs);
    t.wait_ok(&ws);
    let m = t.len();
    lock_ok(&s(&[
        &t.pid().to_string(),
        "--deny",
        secret.to_str().unwrap(),
    ]));
    t.assert_fails(m, &rs, EACCES);
    t.assert_fails(m, &ws, EACCES);
    t.assert_works(t.len(), &ro);
    t.assert_alive(m);
}

#[test]
fn allow_write_opens_a_hole_in_read_only() {
    if no_landlock() {
        return;
    }
    let d = scratch("allow");
    let sub = d.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let wbase = path_arg("write", &d.join("a"));
    let wsub = path_arg("write", &sub.join("b"));
    let mut t = Target::start(&[s(&["tick"]), vec![wbase.clone(), wsub.clone()]].concat());
    t.wait_ok(&wbase);
    t.wait_ok(&wsub);
    let m = t.len();
    lock_ok(&s(&[
        &t.pid().to_string(),
        "--read-only",
        d.to_str().unwrap(),
        "--allow-write",
        sub.to_str().unwrap(),
    ]));
    t.assert_fails(m, &wbase, EACCES);
    t.assert_works(t.len(), &wsub);
    t.assert_alive(m);
}

#[test]
fn no_exec_blocks_execve_and_allow_exec_makes_exceptions() {
    if no_landlock() {
        return;
    }
    let d = scratch("exec");
    let yes = d.join("yes");
    let no = d.join("no");
    fs::create_dir_all(&yes).unwrap();
    fs::create_dir_all(&no).unwrap();
    for dir in [&yes, &no] {
        fs::copy(&bins().hello, dir.join("hello")).unwrap();
        fs::set_permissions(dir.join("hello"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ey = path_arg("exec", &yes.join("hello"));
    let en = path_arg("exec", &no.join("hello"));
    let mut t = Target::start(&[s(&["tick", "period:40"]), vec![ey.clone(), en.clone()]].concat());
    t.wait_ok(&ey);
    t.wait_ok(&en);
    let m = t.len();
    lock_ok(&s(&[
        &t.pid().to_string(),
        "--no-exec",
        "--allow-exec",
        yes.to_str().unwrap(),
    ]));
    t.assert_fails(m, &en, EACCES);
    t.assert_works(t.len(), &ey);
    t.assert_alive(m);
}

#[test]
fn every_thread_of_a_busy_multithreaded_process_is_locked() {
    if no_landlock() {
        return;
    }
    let port = server();
    let d = scratch("multi");
    let writers: Vec<String> = (0..6)
        .map(|i| path_arg("write", &d.join(format!("w{i}"))))
        .collect();
    let sw = path_arg("spawnwrite", &d.join("late"));
    let mut args = s(&["tick", "net", "idle:24", &format!("port:{port}")]);
    args.extend(writers.clone());
    args.push(sw.clone());
    let mut t = Target::start(&args);
    for w in &writers {
        t.wait_ok(w);
    }
    t.wait_ok(&sw);
    t.wait_ok("net");
    let nthreads = fs::read_dir(format!("/proc/{}/task", t.pid()))
        .unwrap()
        .count();
    assert!(nthreads >= 30, "expected many threads, got {nthreads}");
    let m = t.len();
    let out = lock_ok(&s(&[
        &t.pid().to_string(),
        "--no-net",
        "--read-only",
        d.to_str().unwrap(),
    ]));
    let locked = out
        .lines()
        .filter(|l| l.contains("ok (tsync)") && !l.contains("FAILED"))
        .count();
    assert!(
        locked >= nthreads - 1,
        "only {locked} of {nthreads} threads reported locked:\n{out}"
    );
    for w in &writers {
        t.assert_fails(m, w, EACCES);
    }
    t.assert_fails(m, &sw, EACCES);
    t.assert_fails(m, "net", EPERM);
    t.assert_alive(m);
    assert!(
        !t.since(0).iter().any(|l| l.starts_with("idle err")),
        "a blocked read was disturbed"
    );
    let st = task_status(t.pid());
    assert!(st.len() >= nthreads - 1);
    for (nnp, sec) in st {
        assert_eq!((nnp.as_str(), sec.as_str()), ("1", "2"));
    }
}

#[test]
fn no_unix_is_separate_from_no_net_and_second_run_needs_force() {
    let mut t = Target::start(&s(&["tick", "unix"]));
    t.wait_ok("unix");
    let m = t.len();
    lock_ok(&s(&[&t.pid().to_string(), "--no-net"]));
    t.assert_works(m, "unix");
    let o = lockpid(&s(&[&t.pid().to_string(), "--no-unix"]));
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--force"));
    let m = t.len();
    lock_ok(&s(&[&t.pid().to_string(), "--no-unix", "--force"]));
    t.assert_fails(m, "unix", EPERM);
    t.assert_alive(m);
}

#[test]
fn python_script_keeps_running_while_its_requests_and_writes_fail() {
    if no_landlock() {
        return;
    }
    let port = server();
    let d = scratch("python");
    let log = d.join("log.txt");
    let app = Path::new(env!("CARGO_MANIFEST_DIR")).join("demo/app.py");
    let mut cmd = Command::new("python3");
    cmd.arg("-u")
        .arg(&app)
        .arg(format!("http://127.0.0.1:{port}/"))
        .arg(&log);
    let mut t = Target::start_cmd(&mut cmd);
    assert!(t.wait_for(
        0,
        |l| l.contains("post ok (200)") && l.contains("write ok"),
        10
    ));
    let m = t.len();
    lock_ok(&s(&[
        &t.pid().to_string(),
        "--no-net",
        "--read-only",
        d.to_str().unwrap(),
    ]));
    assert!(t.wait_for(
        m,
        |l| l.contains("post FAILED: Operation not permitted")
            && l.contains("write FAILED: Permission denied"),
        10
    ));
    let before = t.len();
    std::thread::sleep(Duration::from_millis(1600));
    let later = t.since(before);
    assert!(later.len() >= 2, "python script stopped printing");
    assert!(later.iter().all(|l| l.contains("FAILED")), "{later:?}");
    assert!(t.child.try_wait().unwrap().is_none());
}

#[test]
fn dry_run_touches_nothing() {
    if no_landlock() {
        return;
    }
    let d = scratch("dry");
    let mut t = Target::start(&s(&["tick"]));
    let out = lock_ok(&s(&[
        &t.pid().to_string(),
        "--no-net",
        "--read-only",
        d.to_str().unwrap(),
        "--dry-run",
        "-v",
    ]));
    assert!(out.contains("dry run: nothing applied"));
    assert!(out.contains("allow "));
    for (nnp, sec) in task_status(t.pid()) {
        assert_eq!((nnp.as_str(), sec.as_str()), ("0", "0"));
    }
    t.assert_alive(0);
}

#[test]
fn refuses_a_process_of_another_user_with_a_clear_error() {
    if !is_root() {
        eprintln!("skipping: needs root to switch users");
        return;
    }
    let t = Target::start(&s(&["tick", "period:100"]));
    let o = Command::new(&bins().lockpid)
        .args([t.pid().to_string(), "--no-net".into()])
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("permission denied"), "{err}");
    assert!(err.contains("belongs to uid 0"), "{err}");
    assert_eq!(task_status(t.pid())[0], ("0".into(), "0".into()));
}

#[test]
fn refuses_a_non_dumpable_process_with_a_clear_error() {
    if !is_root() {
        eprintln!("skipping: needs root to switch users");
        return;
    }
    let mut cmd = Command::new(&bins().target);
    cmd.args(["tick", "period:100", "nodump"])
        .uid(65534)
        .gid(65534);
    let t = Target::start_cmd(&mut cmd);
    let o = Command::new(&bins().lockpid)
        .args([t.pid().to_string(), "--no-net".into()])
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("not dumpable"), "{err}");
}

#[test]
fn refuses_a_process_that_already_has_a_tracer() {
    let t = Target::start(&s(&["tick", "period:100"]));
    let tracer = Target::start_cmd(
        Command::new(&bins().target).args(["--trace".to_string(), t.pid().to_string()]),
    );
    assert!(tracer.wait_for(0, |l| l.starts_with("tracing"), 5));
    let o = lockpid(&s(&[&t.pid().to_string(), "--no-net"]));
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("already being traced by pid"), "{err}");
}

#[test]
fn bad_input_gives_clear_errors() {
    let o = lockpid(&s(&["--no-net"]));
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("missing pid"));
    let o = lockpid(&s(&["4194304", "--no-net"]));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no process with pid"));
    let t = Target::start(&s(&["tick", "period:100"]));
    let o = lockpid(&s(&[&t.pid().to_string()]));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no policy given"));
    let o = lockpid(&s(&[
        &t.pid().to_string(),
        "--read-only",
        "/does/not/exist",
    ]));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("/does/not/exist") && err.contains("No such file"),
        "{err}"
    );
}

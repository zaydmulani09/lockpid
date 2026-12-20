# lockpid

![lockpid demo](docs/demo.gif)

lockpid sandboxes a process that is already running. You give it a pid and a
policy, and from then on that process can no longer open network connections,
write to the paths you protect, or run new programs. The process is not
restarted. It keeps its memory, its open files and its state, and it keeps
running.

```
lockpid <pid> --no-net --read-only ~ --deny ~/.ssh
```

In the recording above, a Python script posts to a local HTTP server and
appends to `~/notes/log.txt` every half second. After `lockpid <pid> --no-net
--read-only ~/notes` its requests fail with `Operation not permitted` and its
writes fail with `Permission denied`, while the script keeps printing. The
recording is a real terminal session made with `demo/record.sh` (asciinema,
agg). An mp4 copy is in [docs/demo.mp4](docs/demo.mp4).

Typical uses:

- A long running job (a build, a data import, an agent, a notebook kernel)
  that you started without a sandbox and now want to fence in without losing
  its progress.
- A process you no longer trust, where killing it is worse than limiting it.
- Locking down a service after it finished its startup, when it no longer
  needs the network or write access it used while starting.

## Install

lockpid is a single static binary for x86_64 Linux. Build it with a recent
Rust toolchain:

```
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
sudo install target/x86_64-unknown-linux-musl/release/lockpid /usr/local/bin/
```

The binary has no runtime dependencies. It needs a kernel with Landlock for the
filesystem rules (see Limits).

## Usage

```
lockpid <pid> [options]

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
```

Path options can be repeated. When two options name the same path, the later
one wins. When paths are nested, the deepest one wins, so
`--read-only ~ --allow-write ~/project` makes your home read-only except for
`~/project`.

Run it as root, or as the same user as the target with
`kernel.yama.ptrace_scope` set to 0.

### Example: the Python script from the demo

This is the output of a real run on Linux 6.18. The script is `demo/app.py`
and the server is `demo/server.py`.

```
$ lockpid 26882 --no-net --read-only ~/notes
lockpid: pid 26882 (python3), 1 thread(s), landlock abi 7
policy:
  no-net       seccomp: socket(AF_INET/AF_INET6/AF_PACKET), io_uring_setup -> EPERM
               landlock: tcp bind/connect -> EACCES
  read-only    /root/notes
landlock: handling write,refer; 41 rule(s)
threads (process was paused for 39 ms):
  tid      name             no_new_privs   landlock   seccomp
  26882    python3          ok             ok         ok (tsync)
verify (/proc/26882/task/*/status):
  26882    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
done: pid 26882 is still running; these limits last until it exits
```

What the script printed meanwhile:

```
pid 26882: posting to http://127.0.0.1:8000/ and appending to /root/notes/log.txt
21:19:44 #1   post ok (200)  write ok
21:19:45 #2   post ok (200)  write ok
21:19:45 #3   post ok (200)  write ok
21:19:46 #4   post ok (200)  write ok
21:19:46 #5   post FAILED: Operation not permitted  write FAILED: Permission denied
21:19:47 #6   post FAILED: Operation not permitted  write FAILED: Permission denied
21:19:47 #7   post FAILED: Operation not permitted  write FAILED: Permission denied
```

### Example: a multithreaded program with a connection already open

The target here is the C program from the test suite (`tests/target.c`). It
has eight threads. One keeps sending on a TCP connection it opened at startup,
one opens a new connection every tick, one appends to `/tmp/data/out`, and
four sit blocked in `read` and `nanosleep`.

```
$ lockpid 26909 --no-net --cut-open --read-only /tmp/data
lockpid: pid 26909 (worker), 8 thread(s), landlock abi 7
policy:
  no-net       seccomp: socket(AF_INET/AF_INET6/AF_PACKET), io_uring_setup -> EPERM
               landlock: tcp bind/connect -> EACCES
  cut-open     shut down open inet sockets
  read-only    /tmp/data
landlock: handling write,refer; 54 rule(s)
cut-open: fd 3 (inet socket:[1489552]) shut down, replaced with a dead socket
threads (process was paused for 58 ms):
  tid      name             no_new_privs   landlock   seccomp
  26909    worker           ok             ok         ok (tsync)
  26911    worker           ok             ok         ok (tsync)
  26912    worker           ok             ok         ok (tsync)
  26913    worker           ok             ok         ok (tsync)
  26914    worker           ok             ok         ok (tsync)
  26915    worker           ok             ok         ok (tsync)
  26916    worker           ok             ok         ok (tsync)
  26917    worker           ok             ok         ok (tsync)
verify (/proc/26909/task/*/status):
  26909    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26911    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26912    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26913    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26914    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26915    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26916    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
  26917    NoNewPrivs 1  Seccomp 2 (filters 1)  ok
done: pid 26909 is still running; these limits last until it exits
```

After that the program reports `net err 1` (EPERM from `socket`), `held err
32` (EPIPE on the old connection) and `write:/tmp/data/out err 13` (EACCES).

Use `--dry-run -v` to see every Landlock rule before touching anything:

```
$ lockpid 26909 --no-net --deny ~/.ssh --read-only /tmp/data --dry-run -v
...
landlock: handling read,write,execute,refer; 74 rule(s):
  allow /bin.usr-is-merged                       read,write,execute,refer
  allow /boot                                    read,write,execute,refer
  allow /container_info.json                     execute,write_file,read_file,truncate
  allow /dev                                     read,write,execute,refer
  allow /etc                                     read,write,execute,refer
...
  allow /root/.bashrc                            execute,write_file,read_file,truncate
...
dry run: nothing applied
```

### Errors

lockpid checks the usual reasons an attach fails and says which one applies:

```
$ lockpid 3593 --no-net
lockpid: pid 3593 (tgt) is already being traced by pid 3596 (tgt); a process can only have one tracer

$ lockpid 3579 --no-net          # run as uid 65534, target owned by root
lockpid: cannot inspect pid 3579 (tgt): permission denied
  - the process belongs to uid 0 and you are uid 65534; only root can attach to another user's process

$ lockpid 3583 --no-net          # same uid, but the target called prctl(PR_SET_DUMPABLE, 0)
lockpid: cannot inspect pid 3583 (tgt): permission denied
  - the process is not dumpable (it called prctl(PR_SET_DUMPABLE, 0) or changed credentials), which needs CAP_SYS_PTRACE

$ lockpid 26882 --no-net         # second run on a process that already has a filter
lockpid: pid 26882 (python3) already has a seccomp filter. If that filter kills on syscalls lockpid injects (openat, landlock_*, prctl, seccomp, mmap, close), the process dies. Pass --force to go ahead anyway
```

With Yama enabled, a non-root user also gets a line naming the
`kernel.yama.ptrace_scope` value that blocks the attach.

Exit codes: 0 when everything was applied and verified, 1 when nothing was
changed, 2 when the process was changed but some step failed.

## How it works

Landlock and seccomp are both "restrict yourself" APIs. A process can only call
`landlock_restrict_self` or `seccomp` on itself, and the restriction applies to
the calling thread. So lockpid makes the target call them.

1. It reads `/proc/PID/task` and attaches to every thread with
   `PTRACE_SEIZE` and `PTRACE_INTERRUPT`. It reads the list again until no new
   threads show up, so a thread created during the attach is not missed. All
   threads are now stopped. A thread that was blocked in a syscall is stopped
   with the syscall ready to restart.
2. It finds a `syscall` instruction (`0f 05`) in an executable mapping of the
   target, usually the vDSO.
3. To run a syscall inside a thread, it saves the thread's registers, sets
   `rax` to the syscall number, the argument registers to the arguments,
   `orig_rax` to -1 so the kernel does not try to restart the interrupted
   syscall, and `rip` to that instruction. Then it single-steps once and reads
   the result from `rax`.
4. It injects `mmap` to get a scratch page inside the target and writes
   strings and structs there with `process_vm_writev`.
5. Landlock: it injects `landlock_create_ruleset`. For each rule it writes the
   path to the scratch page, injects `openat(AT_FDCWD, path, O_PATH)` so the
   path is opened in the target's own mount namespace and root, injects
   `landlock_add_rule`, then closes the fd.
6. In every thread it injects `prctl(PR_SET_NO_NEW_PRIVS, 1)` and
   `landlock_restrict_self`. Linux 6.18 (Landlock ABI 7) has no flag that
   applies a Landlock domain to all threads at once, so this is done thread by
   thread while all of them are stopped. Threads created later inherit the
   domain from their creator.
7. seccomp: it writes a small BPF filter and injects `seccomp` with
   `SECCOMP_FILTER_FLAG_TSYNC`, which applies it to every thread. If that
   fails, it installs the filter in each thread instead. The filter returns
   EPERM for `socket` with `AF_INET`, `AF_INET6` or `AF_PACKET` (and `AF_UNIX`
   with `--no-unix`), for `io_uring_setup`, for the i386 `socketcall` entry
   point and for x32 syscalls.
8. With `--cut-open` it finds socket fds in `/proc/PID/fd`, matches their
   inodes against `/proc/PID/net/{tcp,udp,raw}*` (and `unix`), injects
   `shutdown(fd, SHUT_RDWR)` and then `dup3`s a unix socket whose peer is
   already closed over the same fd number. The fd stays valid, so the program
   never ends up writing to a reused fd number, but reads return EOF and
   writes return EPIPE.
9. It closes the ruleset, unmaps the scratch page, restores every thread's
   registers, detaches, and re-sends any signal that arrived while the threads
   were stopped. Then it reads `NoNewPrivs` and `Seccomp` from
   `/proc/PID/task/*/status` for every thread to confirm.

### How the filesystem policy becomes Landlock rules

Landlock is an allow list. Once a ruleset handles an access right, that right
is denied everywhere except beneath the paths a rule allows it on, and a rule
on a directory covers everything below it. To express "everything is allowed
except writes under `/home/u`", lockpid walks from `/` down to `/home/u` and
adds an allow rule for every sibling along the way (`/etc`, `/usr`, `/tmp`,
`/home/v`, and so on), but no rule for `/`, `/home` or `/home/u`. The
directory listings are read through `/proc/PID/root`, so they match what the
target sees. Symlinks are resolved inside the target's root before planning.

`LANDLOCK_ACCESS_FS_REFER` is always handled when Landlock is used, because a
ruleset that does not handle it blocks every cross-directory rename and link.
lockpid grants it wherever writes are allowed.

## Limits

- **Already open files.** Landlock checks access when a file is opened. A file
  the process opened for writing before lockpid ran stays writable.
  `--cut-open` deals with sockets only.
- **Ancestor directories.** Because of the allow list approach above, the
  process can no longer create or delete entries directly inside the
  directories between `/` and a protected path. With `--read-only /tmp/data`
  it cannot create `/tmp/newfile`, though `/tmp/somedir/newfile` works if
  `somedir` existed when lockpid ran. Entries that other processes create later
  directly in those directories are not covered by any rule, so the target
  cannot write to them either. Both errors fail closed.
- **Network coverage.** Landlock network rules cover TCP `bind` and `connect`
  only. New UDP and raw sockets are blocked by seccomp. A UDP socket that
  already existed keeps working unless you pass `--cut-open`. An io_uring
  instance created before lockpid ran could still create sockets with
  `IORING_OP_SOCKET`.
- **Kernel support.** Filesystem rules need Landlock, which means Linux 5.13 or
  newer with `landlock` in the active LSM list. TCP rules need Landlock ABI 4
  (Linux 6.7). Without ABI 4, `--no-net` still blocks new inet sockets through
  seccomp. lockpid prints the ABI it found.
- **ptrace access.** lockpid needs root, or the same uid with
  `kernel.yama.ptrace_scope=0`. With Yama at 1 only a parent process may
  attach, so a regular user cannot use lockpid on a sibling process. A process
  that already has a tracer (a debugger, strace) cannot be attached. A
  non-dumpable process needs `CAP_SYS_PTRACE`.
- **Existing seccomp filters.** Processes in Docker containers, systemd
  services with `SystemCallFilter=` and browsers already run under a seccomp
  filter. If that filter kills on one of the syscalls lockpid injects, the
  target dies. lockpid refuses such processes unless you pass `--force`. I
  have not tested it against processes inside Docker containers.
- **No undo.** Landlock and seccomp restrictions cannot be lifted. They last
  until the process exits. Children inherit them.
- **Pause.** The process is stopped while lockpid works, about 40 to 60 ms in
  the examples above. Large directories along a protected path mean more rules
  and a longer pause.
- **Nesting.** Landlock allows at most 16 stacked domains per thread, so
  lockpid can be applied to the same process a limited number of times.
- **Architectures.** x86_64 only. It has been tested on Linux 6.18 (Landlock
  ABI 7). The register handling and syscall numbers are x86_64 specific and
  aarch64 is not supported. 32-bit processes are refused.

## Comparison

| Tool | Works on a running process | How |
| --- | --- | --- |
| lockpid | yes | ptrace injection of Landlock and seccomp |
| firejail | no | namespaces and seccomp set up at launch. `--join` enters a sandbox that firejail created earlier |
| bubblewrap (bwrap) | no | namespaces at launch |
| landrun | no | Landlock at launch |
| Sandlock | no | Landlock and seccomp at launch |
| systemd service sandboxing | partly | most options apply when the unit starts. `IPAddressDeny=` uses cgroup BPF and can be set on a running unit with `systemctl set-property` |
| cgroup BPF programs (`cgroup/connect4` and similar) | yes, for network | attach to a cgroup that the process is moved into. No filesystem rules |

Landlock and seccomp on their own can only restrict the calling process. The
trick of making a running process call a syscall with `gdb -p PID` and `call
prctl(...)` is old. lockpid does the same thing for every thread, with
the Landlock and seccomp setup and the checks around it.

## Tests

```
cargo test                     # unit tests and integration tests
sudo -E env "PATH=$PATH" cargo test
```

The integration tests in `tests/integration.rs` compile `tests/target.c`, start
it with threads that keep writing files, reading files, running programs,
creating TCP connections to a local server and sending on a connection opened
at startup, then run lockpid on it. Each test checks that the targeted
operation starts failing with the expected errno (EPERM, EACCES or EPIPE),
that the other operations keep working, and that the process is still alive
and ticking. There is one test per policy flag, a test against a target with
more than 30 threads (including threads created after the lock), a test that
runs `demo/app.py` under Python, and tests for the error cases: another user's
process, a non-dumpable process, a process that already has a tracer, and bad
input. The tests that switch users need root. CI runs everything as root on
`ubuntu-latest`.

## License

MIT

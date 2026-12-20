pub const SYS_SECCOMP: i64 = 317;
pub const SET_MODE_FILTER: u64 = 1;
pub const FLAG_TSYNC: u64 = 1;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_I386: u32 = 0x4000_0003;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const RET_K: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0: u32 = 16;

#[derive(Clone, Copy)]
enum Op {
    Ld(u32),
    Jeq(u32, &'static str),
    Jge(u32, &'static str),
    Ret(u32),
    Label(&'static str),
}

pub struct Options {
    pub inet: bool,
    pub unix: bool,
}

pub fn build(opts: &Options) -> Vec<u8> {
    let deny = RET_ERRNO | libc::EPERM as u32;
    let mut ops = vec![
        Op::Ld(OFF_ARCH),
        Op::Jeq(AUDIT_ARCH_X86_64, "x86_64"),
        Op::Jeq(AUDIT_ARCH_I386, "i386"),
        Op::Ret(RET_ALLOW),
        Op::Label("x86_64"),
        Op::Ld(OFF_NR),
        Op::Jge(0x4000_0000, "deny"),
        Op::Jeq(libc::SYS_socket as u32, "domain"),
    ];
    if opts.inet {
        ops.push(Op::Jeq(libc::SYS_io_uring_setup as u32, "deny"));
    }
    ops.extend([
        Op::Ret(RET_ALLOW),
        Op::Label("i386"),
        Op::Ld(OFF_NR),
        Op::Jeq(359, "domain"),
    ]);
    if opts.inet {
        ops.push(Op::Jeq(102, "deny"));
        ops.push(Op::Jeq(425, "deny"));
    }
    ops.extend([Op::Ret(RET_ALLOW), Op::Label("domain"), Op::Ld(OFF_ARG0)]);
    if opts.inet {
        ops.push(Op::Jeq(libc::AF_INET as u32, "deny"));
        ops.push(Op::Jeq(libc::AF_INET6 as u32, "deny"));
        ops.push(Op::Jeq(libc::AF_PACKET as u32, "deny"));
    }
    if opts.unix {
        ops.push(Op::Jeq(libc::AF_UNIX as u32, "deny"));
    }
    ops.extend([Op::Ret(RET_ALLOW), Op::Label("deny"), Op::Ret(deny)]);
    assemble(&ops)
}

fn assemble(ops: &[Op]) -> Vec<u8> {
    let mut labels = std::collections::HashMap::new();
    let mut n = 0usize;
    for op in ops {
        match op {
            Op::Label(l) => {
                labels.insert(*l, n);
            }
            _ => n += 1,
        }
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    for op in ops {
        let (code, jt, k) = match *op {
            Op::Label(_) => continue,
            Op::Ld(off) => (LD_W_ABS, 0u8, off),
            Op::Ret(v) => (RET_K, 0, v),
            Op::Jeq(v, l) => (JEQ_K, (labels[l] - i - 1) as u8, v),
            Op::Jge(v, l) => (JGE_K, (labels[l] - i - 1) as u8, v),
        };
        out.extend_from_slice(&code.to_ne_bytes());
        out.push(jt);
        out.push(0);
        out.extend_from_slice(&k.to_ne_bytes());
        i += 1;
    }
    out
}

pub fn insn_count(prog: &[u8]) -> usize {
    prog.len() / 8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(prog: &[u8], arch: u32, nr: u32, arg0: u32) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        data[16..20].copy_from_slice(&arg0.to_ne_bytes());
        let mut acc = 0u32;
        let mut pc = 0usize;
        loop {
            let ins = &prog[pc * 8..pc * 8 + 8];
            let code = u16::from_ne_bytes([ins[0], ins[1]]);
            let jt = ins[2] as usize;
            let jf = ins[3] as usize;
            let k = u32::from_ne_bytes([ins[4], ins[5], ins[6], ins[7]]);
            match code {
                LD_W_ABS => {
                    let o = k as usize;
                    acc = u32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
                    pc += 1;
                }
                JEQ_K => pc += 1 + if acc == k { jt } else { jf },
                JGE_K => pc += 1 + if acc >= k { jt } else { jf },
                RET_K => return k,
                _ => panic!("bad op"),
            }
        }
    }

    #[test]
    fn blocks_inet_but_not_unix() {
        let p = build(&Options {
            inet: true,
            unix: false,
        });
        let deny = RET_ERRNO | 1;
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 41, 2), deny);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 41, 10), deny);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 41, 1), RET_ALLOW);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 0, 2), RET_ALLOW);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 425, 0), deny);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 0x4000_0029, 2), deny);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 102, 1), deny);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 359, 2), deny);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 359, 1), RET_ALLOW);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 3, 0), RET_ALLOW);
    }

    #[test]
    fn unix_option() {
        let p = build(&Options {
            inet: true,
            unix: true,
        });
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 41, 1), RET_ERRNO | 1);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 41, 16), RET_ALLOW);
    }
}

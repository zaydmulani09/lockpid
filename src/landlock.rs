pub const SYS_CREATE_RULESET: i64 = 444;
pub const SYS_ADD_RULE: i64 = 445;
pub const SYS_RESTRICT_SELF: i64 = 446;

pub const RULE_PATH_BENEATH: u64 = 1;

pub const EXECUTE: u64 = 1 << 0;
pub const WRITE_FILE: u64 = 1 << 1;
pub const READ_FILE: u64 = 1 << 2;
pub const READ_DIR: u64 = 1 << 3;
pub const REMOVE_DIR: u64 = 1 << 4;
pub const REMOVE_FILE: u64 = 1 << 5;
pub const MAKE_CHAR: u64 = 1 << 6;
pub const MAKE_DIR: u64 = 1 << 7;
pub const MAKE_REG: u64 = 1 << 8;
pub const MAKE_SOCK: u64 = 1 << 9;
pub const MAKE_FIFO: u64 = 1 << 10;
pub const MAKE_BLOCK: u64 = 1 << 11;
pub const MAKE_SYM: u64 = 1 << 12;
pub const REFER: u64 = 1 << 13;
pub const TRUNCATE: u64 = 1 << 14;
pub const IOCTL_DEV: u64 = 1 << 15;

pub const NET_BIND_TCP: u64 = 1 << 0;
pub const NET_CONNECT_TCP: u64 = 1 << 1;

pub const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

pub const READ: u64 = READ_FILE | READ_DIR;

pub fn write_rights(abi: i64) -> u64 {
    let mut w = WRITE_FILE
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM;
    if abi >= 2 {
        w |= REFER;
    }
    if abi >= 3 {
        w |= TRUNCATE;
    }
    w
}

pub fn abi() -> i64 {
    let r = unsafe { libc::syscall(SYS_CREATE_RULESET, 0usize, 0usize, 1u32) };
    if r < 0 {
        0
    } else {
        r
    }
}

pub fn ruleset_attr(fs: u64, net: u64, abi: i64) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&fs.to_ne_bytes());
    if abi >= 4 {
        v.extend_from_slice(&net.to_ne_bytes());
    }
    v
}

pub fn path_beneath(access: u64, fd: i32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&access.to_ne_bytes());
    v.extend_from_slice(&fd.to_ne_bytes());
    v
}

pub fn describe(mask: u64, abi: i64) -> String {
    let names = [
        (EXECUTE, "execute"),
        (WRITE_FILE, "write_file"),
        (READ_FILE, "read_file"),
        (READ_DIR, "read_dir"),
        (REMOVE_DIR, "remove_dir"),
        (REMOVE_FILE, "remove_file"),
        (MAKE_CHAR, "make_char"),
        (MAKE_DIR, "make_dir"),
        (MAKE_REG, "make_reg"),
        (MAKE_SOCK, "make_sock"),
        (MAKE_FIFO, "make_fifo"),
        (MAKE_BLOCK, "make_block"),
        (MAKE_SYM, "make_sym"),
        (REFER, "refer"),
        (TRUNCATE, "truncate"),
        (IOCTL_DEV, "ioctl_dev"),
    ];
    let mut left = mask;
    let mut parts: Vec<String> = Vec::new();
    if left & READ == READ {
        parts.push("read".into());
        left &= !READ;
    }
    let w = write_rights(abi) & !REFER;
    if left & w == w {
        parts.push("write".into());
        left &= !w;
    }
    for (b, n) in names.iter() {
        if left & b != 0 {
            parts.push((*n).into());
        }
    }
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(",")
    }
}

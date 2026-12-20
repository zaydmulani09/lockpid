use crate::landlock;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Dir,
    File,
    Symlink,
}

pub trait Lister {
    fn list(&self, dir: &Path) -> io::Result<Vec<(OsString, Kind)>>;
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Point {
    pub allow: u64,
    pub deny: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: PathBuf,
    pub access: u64,
    pub dir: bool,
}

#[derive(Default, Debug)]
pub struct Plan {
    pub rules: Vec<Rule>,
    pub skipped: Vec<(PathBuf, String)>,
}

#[derive(Default, Debug)]
pub struct Policy {
    pub points: BTreeMap<PathBuf, Point>,
}

impl Policy {
    pub fn deny(&mut self, path: PathBuf, mask: u64) {
        let p = self.points.entry(path).or_default();
        p.allow &= !mask;
        p.deny |= mask;
    }

    pub fn allow(&mut self, path: PathBuf, mask: u64) {
        let p = self.points.entry(path).or_default();
        p.deny &= !mask;
        p.allow |= mask;
    }

    pub fn handled(&self, abi: i64) -> u64 {
        let mut h = 0;
        for p in self.points.values() {
            h |= p.deny;
        }
        if h != 0 && abi >= 2 {
            h |= landlock::REFER;
        }
        h
    }

    fn eff_at(&self, path: &Path, handled: u64) -> u64 {
        let mut eff = handled;
        for anc in ancestors_top_down(path) {
            if let Some(p) = self.points.get(&anc) {
                eff = (eff & !p.deny) | (p.allow & handled);
            }
        }
        eff
    }

    fn below<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = &'a PathBuf> + 'a {
        self.points
            .keys()
            .filter(move |q| q.as_path() != path && q.starts_with(path))
    }

    fn subtree_and(&self, path: &Path, handled: u64) -> u64 {
        let mut m = self.eff_at(path, handled);
        for q in self.below(path) {
            m &= self.eff_at(q, handled);
        }
        m
    }

    fn interesting(&self, path: &Path) -> bool {
        self.points.keys().any(|q| q.starts_with(path))
    }

    pub fn plan(&self, handled: u64, lister: &dyn Lister) -> io::Result<Plan> {
        let mut plan = Plan::default();
        if handled & !landlock::REFER == 0 {
            return Ok(plan);
        }
        self.walk(Path::new("/"), Kind::Dir, 0, handled, lister, &mut plan)?;
        Ok(plan)
    }

    fn walk(
        &self,
        path: &Path,
        kind: Kind,
        granted: u64,
        handled: u64,
        lister: &dyn Lister,
        plan: &mut Plan,
    ) -> io::Result<()> {
        let g = self.subtree_and(path, handled) & !granted & handled;
        push(plan, path, g, kind);
        let granted = granted | g;
        if kind != Kind::Dir || self.below(path).next().is_none() {
            return Ok(());
        }
        let eff = self.eff_at(path, handled);
        let mut entries = match lister.list(path) {
            Ok(e) => e,
            Err(e) => {
                plan.skipped.push((path.to_path_buf(), e.to_string()));
                return Ok(());
            }
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, k) in entries {
            let child = path.join(&name);
            if self.interesting(&child) {
                self.walk(&child, k, granted, handled, lister, plan)?;
            } else if k != Kind::Symlink {
                push(plan, &child, eff & !granted & handled, k);
            }
        }
        Ok(())
    }
}

fn push(plan: &mut Plan, path: &Path, access: u64, kind: Kind) {
    let access = match kind {
        Kind::Dir => access,
        _ => access & landlock::FILE_RIGHTS,
    };
    if access != 0 && kind != Kind::Symlink {
        plan.rules.push(Rule {
            path: path.to_path_buf(),
            access,
            dir: kind == Kind::Dir,
        });
    }
}

fn ancestors_top_down(path: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = path.ancestors().map(|p| p.to_path_buf()).collect();
    v.reverse();
    v
}

pub struct ProcLister {
    pub root: PathBuf,
}

impl ProcLister {
    fn host(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }
}

fn kind_of(ft: std::fs::FileType) -> Kind {
    if ft.is_symlink() {
        Kind::Symlink
    } else if ft.is_dir() {
        Kind::Dir
    } else {
        Kind::File
    }
}

impl Lister for ProcLister {
    fn list(&self, dir: &Path) -> io::Result<Vec<(OsString, Kind)>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(self.host(dir))? {
            let e = e?;
            out.push((e.file_name(), kind_of(e.file_type()?)));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::landlock::*;
    use std::collections::HashMap;

    struct Fake {
        tree: HashMap<PathBuf, Vec<(OsString, Kind)>>,
    }

    impl Fake {
        fn new(spec: &[(&str, &[(&str, Kind)])]) -> Fake {
            let mut tree = HashMap::new();
            for (dir, entries) in spec {
                tree.insert(
                    PathBuf::from(dir),
                    entries
                        .iter()
                        .map(|(n, k)| (OsString::from(n), *k))
                        .collect(),
                );
            }
            Fake { tree }
        }
    }

    impl Lister for Fake {
        fn list(&self, dir: &Path) -> io::Result<Vec<(OsString, Kind)>> {
            self.tree
                .get(dir)
                .cloned()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
        }
    }

    fn fake() -> Fake {
        use Kind::*;
        Fake::new(&[
            (
                "/",
                &[
                    ("bin", Symlink),
                    ("etc", Dir),
                    ("home", Dir),
                    ("tmp", Dir),
                    ("vmlinuz", File),
                ],
            ),
            ("/home", &[("u", Dir), ("v", Dir)]),
            (
                "/home/u",
                &[("proj", Dir), ("notes.txt", File), (".ssh", Dir)],
            ),
            ("/home/u/proj", &[("src", Dir)]),
        ])
    }

    fn find(plan: &Plan, p: &str) -> Option<u64> {
        plan.rules
            .iter()
            .find(|r| r.path == Path::new(p))
            .map(|r| r.access)
    }

    #[test]
    fn read_only_grants_write_to_siblings_only() {
        let mut pol = Policy::default();
        let w = write_rights(7);
        pol.deny("/home/u".into(), w);
        let h = pol.handled(7);
        assert_eq!(h, w);
        let plan = pol.plan(h, &fake()).unwrap();
        assert_eq!(find(&plan, "/"), None);
        assert_eq!(find(&plan, "/home"), None);
        assert_eq!(find(&plan, "/home/u"), None);
        assert_eq!(find(&plan, "/bin"), None);
        assert_eq!(find(&plan, "/etc"), Some(w));
        assert_eq!(find(&plan, "/tmp"), Some(w));
        assert_eq!(find(&plan, "/home/v"), Some(w));
        assert_eq!(find(&plan, "/vmlinuz"), Some(w & FILE_RIGHTS));
        assert_eq!(plan.rules.len(), 4);
    }

    #[test]
    fn allow_write_inside_read_only() {
        let mut pol = Policy::default();
        let w = write_rights(7);
        pol.deny("/home/u".into(), w);
        pol.allow("/home/u/proj".into(), w);
        let plan = pol.plan(pol.handled(7), &fake()).unwrap();
        assert_eq!(find(&plan, "/home/u/proj"), Some(w));
        assert_eq!(find(&plan, "/home/u/notes.txt"), None);
        assert_eq!(find(&plan, "/home/u/.ssh"), None);
        assert_eq!(find(&plan, "/home/v"), Some(w));
    }

    #[test]
    fn deny_inside_tree_keeps_read_elsewhere() {
        let mut pol = Policy::default();
        let w = write_rights(7);
        pol.deny("/home/u/.ssh".into(), READ | w | EXECUTE);
        let h = pol.handled(7);
        let plan = pol.plan(h, &fake()).unwrap();
        assert_eq!(find(&plan, "/"), None);
        assert_eq!(find(&plan, "/etc"), Some(h));
        assert_eq!(find(&plan, "/home/u/proj"), Some(h));
        assert_eq!(find(&plan, "/home/u/notes.txt"), Some(h & FILE_RIGHTS));
        assert_eq!(find(&plan, "/home/u/.ssh"), None);
    }

    #[test]
    fn no_exec_with_allow_exec() {
        let mut pol = Policy::default();
        pol.deny("/".into(), EXECUTE);
        pol.allow("/home/u/proj".into(), EXECUTE);
        let h = pol.handled(7);
        assert_eq!(h, EXECUTE | REFER);
        let plan = pol.plan(h, &fake()).unwrap();
        assert_eq!(find(&plan, "/"), Some(REFER));
        assert_eq!(find(&plan, "/home/u/proj"), Some(EXECUTE));
        assert_eq!(plan.rules.len(), 2);
    }

    #[test]
    fn no_exec_alone_is_one_rule() {
        let mut pol = Policy::default();
        pol.deny("/".into(), EXECUTE);
        let plan = pol.plan(pol.handled(7), &fake()).unwrap();
        assert_eq!(
            plan.rules,
            vec![Rule {
                path: "/".into(),
                access: REFER,
                dir: true
            }]
        );
    }

    #[test]
    fn later_flag_wins_on_same_path() {
        let mut pol = Policy::default();
        let w = write_rights(7);
        pol.allow("/tmp".into(), w);
        pol.deny("/tmp".into(), w);
        assert_eq!(pol.points[Path::new("/tmp")].allow, 0);
        pol.allow("/tmp".into(), w);
        assert_eq!(pol.points[Path::new("/tmp")].deny, 0);
    }

    #[test]
    fn allow_only_handles_nothing() {
        let mut pol = Policy::default();
        pol.allow("/tmp".into(), write_rights(7));
        assert_eq!(pol.handled(7), 0);
        assert!(pol.plan(0, &fake()).unwrap().rules.is_empty());
    }

    #[test]
    fn old_abi_has_no_refer() {
        let mut pol = Policy::default();
        pol.deny("/home".into(), write_rights(1));
        assert_eq!(pol.handled(1) & REFER, 0);
        assert_eq!(pol.handled(1) & TRUNCATE, 0);
    }
}

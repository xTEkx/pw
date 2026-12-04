//! Дерево сейфа: папки и файлы, пути, операции как в unix и сериализация.
//!
//! Значения файлов — `Zeroizing<String>`: при перезаписи/удалении затираются.

use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::Res;

#[derive(Clone)]
pub enum Node {
    Dir(Dir),
    File(FileNode),
}

#[derive(Clone, Default)]
pub struct Dir {
    pub children: BTreeMap<String, Node>,
    pub mtime: u64,
}

#[derive(Clone)]
pub struct FileNode {
    pub value: Zeroizing<String>,
    pub mtime: u64,
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Node {
    pub fn is_dir(&self) -> bool {
        matches!(self, Node::Dir(_))
    }
    pub fn mtime(&self) -> u64 {
        match self {
            Node::Dir(d) => d.mtime,
            Node::File(f) => f.mtime,
        }
    }
}

// ---------------------------------------------------------------- пути

pub fn check_name(name: &str) -> Res<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("недопустимое имя «{name}»"));
    }
    if name.len() > 255 {
        return Err("слишком длинное имя (больше 255 байт)".into());
    }
    if name.chars().any(|c| c == '/' || c.is_control()) {
        return Err(format!("недопустимый символ в имени «{}»", name.escape_debug()));
    }
    Ok(())
}

/// Разбирает путь относительно `cwd` в список компонентов от корня.
/// Понимает `/`, `.`, `..`, `~` (= корень).
pub fn resolve(cwd: &[String], path: &str) -> Res<Vec<String>> {
    let mut out: Vec<String> = if path.starts_with('/') || path == "~" || path.starts_with("~/") {
        Vec::new()
    } else {
        cwd.to_vec()
    };
    let rest = path.strip_prefix('~').unwrap_or(path);
    for comp in rest.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            name => {
                check_name(name)?;
                out.push(name.to_string());
            }
        }
    }
    Ok(out)
}

pub fn display(comps: &[String]) -> String {
    format!("/{}", comps.join("/"))
}

/// Подсказка, когда к полю обратились как к папке: `cat gmail/work` → «это папка».
fn not_found(comps: &[String]) -> String {
    format!("{}: нет такого файла или папки", display(comps))
}

// ---------------------------------------------------------------- операции

impl Dir {
    pub fn get(&self, comps: &[String]) -> Option<&Node> {
        let (first, rest) = comps.split_first()?;
        let node = self.children.get(first)?;
        if rest.is_empty() {
            return Some(node);
        }
        match node {
            Node::Dir(d) => d.get(rest),
            Node::File(_) => None,
        }
    }

    pub fn get_dir(&self, comps: &[String]) -> Res<&Dir> {
        if comps.is_empty() {
            return Ok(self);
        }
        match self.get(comps) {
            Some(Node::Dir(d)) => Ok(d),
            Some(Node::File(_)) => Err(format!("{}: это поле, а не папка", display(comps))),
            None => Err(not_found(comps)),
        }
    }

    pub fn get_dir_mut(&mut self, comps: &[String]) -> Res<&mut Dir> {
        let mut cur = self;
        for (i, c) in comps.iter().enumerate() {
            cur = match cur.children.get_mut(c) {
                Some(Node::Dir(d)) => d,
                Some(Node::File(_)) => {
                    return Err(format!("{}: это поле, а не папка", display(&comps[..=i])));
                }
                None => return Err(not_found(&comps[..=i])),
            };
        }
        Ok(cur)
    }

    pub fn get_file(&self, comps: &[String]) -> Res<&FileNode> {
        match self.get(comps) {
            Some(Node::File(f)) => Ok(f),
            Some(Node::Dir(_)) => Err(format!("{}: это папка (для учётки целиком — show)", display(comps))),
            None => Err(not_found(comps)),
        }
    }

    /// mkdir; с `parents` — как `mkdir -p` (без ошибки, если уже есть).
    pub fn mkdir(&mut self, comps: &[String], parents: bool) -> Res<()> {
        if comps.is_empty() {
            return if parents { Ok(()) } else { Err("/: уже существует".into()) };
        }
        let t = now();
        let mut cur = self;
        for (i, c) in comps.iter().enumerate() {
            let last = i + 1 == comps.len();
            if !cur.children.contains_key(c) {
                if !last && !parents {
                    return Err(format!("{}: нет такой папки (mkdir -p создаст)", display(&comps[..=i])));
                }
                cur.children.insert(c.clone(), Node::Dir(Dir { children: BTreeMap::new(), mtime: t }));
                cur.mtime = t;
            } else if last && !parents {
                return Err(format!("{}: уже существует", display(comps)));
            }
            cur = match cur.children.get_mut(c) {
                Some(Node::Dir(d)) => d,
                _ => return Err(format!("{}: это поле, а не папка", display(&comps[..=i]))),
            };
        }
        Ok(())
    }

    /// Записать значение поля. Недостающие папки создаются (как `mkdir -p`).
    pub fn set_file(&mut self, comps: &[String], value: Zeroizing<String>) -> Res<()> {
        let (name, parent) = comps.split_last().ok_or("нельзя записать в /")?;
        self.mkdir(parent, true)?;
        let t = now();
        let dir = self.get_dir_mut(parent)?;
        match dir.children.get_mut(name) {
            Some(Node::Dir(_)) => return Err(format!("{}: это папка", display(comps))),
            Some(Node::File(f)) => {
                f.value = value; // старое значение затирается при удалении
                f.mtime = t;
            }
            None => {
                dir.children.insert(name.clone(), Node::File(FileNode { value, mtime: t }));
            }
        }
        dir.mtime = t;
        Ok(())
    }

    pub fn remove(&mut self, comps: &[String]) -> Res<Node> {
        let (name, parent) = comps.split_last().ok_or("нельзя удалить /")?;
        let dir = self.get_dir_mut(parent)?;
        let node = dir.children.remove(name).ok_or_else(|| not_found(comps))?;
        dir.mtime = now();
        Ok(node)
    }

    /// Куда класть при mv/cp: если `dst` — существующая папка, то внутрь неё.
    fn target(&self, src: &[String], dst: &[String]) -> Res<Vec<String>> {
        let mut dst = dst.to_vec();
        if let Some(Node::Dir(_)) = self.get(&dst) {
            dst.push(src.last().ok_or("нельзя трогать /")?.clone());
        } else if dst.is_empty() {
            dst.push(src.last().ok_or("нельзя трогать /")?.clone());
        }
        if self.get(&dst).is_some() {
            return Err(format!("{}: уже существует (сначала rm)", display(&dst)));
        }
        let (_, parent) = dst.split_last().unwrap();
        self.get_dir(parent)?;
        Ok(dst)
    }

    pub fn mv(&mut self, src: &[String], dst: &[String]) -> Res<Vec<String>> {
        if src.is_empty() {
            return Err("нельзя переместить /".into());
        }
        self.get(src).ok_or_else(|| not_found(src))?;
        let dst = self.target(src, dst)?;
        if dst.starts_with(src) {
            return Err("нельзя переместить папку внутрь самой себя".into());
        }
        let node = self.remove(src)?;
        let (name, parent) = dst.split_last().unwrap();
        let dir = self.get_dir_mut(parent)?;
        dir.children.insert(name.clone(), node);
        dir.mtime = now();
        Ok(dst)
    }

    pub fn cp(&mut self, src: &[String], dst: &[String], recursive: bool) -> Res<Vec<String>> {
        let node = self.get(src).ok_or_else(|| not_found(src))?;
        if src.is_empty() || (node.is_dir() && !recursive) {
            return Err(format!("{}: это папка (нужен cp -r)", display(src)));
        }
        let node = node.clone();
        let dst = self.target(src, dst)?;
        let (name, parent) = dst.split_last().unwrap();
        let dir = self.get_dir_mut(parent)?;
        dir.children.insert(name.clone(), node);
        dir.mtime = now();
        Ok(dst)
    }

    /// Поиск по имени: подстрока без учёта регистра, или glob с `*`/`?`.
    pub fn find(&self, pattern: &str) -> Vec<(Vec<String>, bool)> {
        let pat = pattern.to_lowercase();
        let glob = pat.contains('*') || pat.contains('?');
        let mut out = Vec::new();
        let mut path = Vec::new();
        fn walk(d: &Dir, pat: &str, glob: bool, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, bool)>) {
            for (name, node) in &d.children {
                path.push(name.clone());
                let n = name.to_lowercase();
                if if glob { glob_match(pat.as_bytes(), n.as_bytes()) } else { n.contains(pat) } {
                    out.push((path.clone(), node.is_dir()));
                }
                if let Node::Dir(sub) = node {
                    walk(sub, pat, glob, path, out);
                }
                path.pop();
            }
        }
        walk(self, &pat, glob, &mut path, &mut out);
        out
    }
}

pub fn glob_match(p: &[u8], s: &[u8]) -> bool {
    // Классический жадный алгоритм с откатом к последней `*`.
    let (mut pi, mut si) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------- сериализация
//
// v1: 1 | корень
// v2: 2 | extra_len u32 | extra | корень      (extra — настройки сейфа, напр. 2FA)
//   dir:  0 | mtime u64 | count u32 | (name_len u16 | name | node)*
//   file: 1 | mtime u64 | len u32 | value

const FORMAT_VERSION: u8 = 2;
const MAX_DEPTH: usize = 64;

impl Dir {
    fn encoded_len(&self) -> usize {
        1 + 8 + 4
            + self
                .children
                .iter()
                .map(|(name, node)| {
                    2 + name.len()
                        + match node {
                            Node::Dir(d) => d.encoded_len(),
                            Node::File(f) => 1 + 8 + 4 + f.value.len(),
                        }
                })
                .sum::<usize>()
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(0);
        out.extend_from_slice(&self.mtime.to_le_bytes());
        out.extend_from_slice(&(self.children.len() as u32).to_le_bytes());
        for (name, node) in &self.children {
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            match node {
                Node::Dir(d) => d.write(out),
                Node::File(f) => {
                    out.push(1);
                    out.extend_from_slice(&f.mtime.to_le_bytes());
                    out.extend_from_slice(&(f.value.len() as u32).to_le_bytes());
                    out.extend_from_slice(f.value.as_bytes());
                }
            }
        }
    }

    /// Сериализует дерево (и блок настроек `extra`) в буфер ровно нужного
    /// размера — без переаллокаций, которые оставили бы копии секретов.
    pub fn serialize(&self, extra: &[u8]) -> Zeroizing<Vec<u8>> {
        let len = 1 + 4 + extra.len() + self.encoded_len();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&(extra.len() as u32).to_le_bytes());
        out.extend_from_slice(extra);
        self.write(&mut out);
        debug_assert_eq!(out.len(), len);
        debug_assert_eq!(out.capacity(), len);
        out
    }

    /// Возвращает дерево и блок настроек (у старого формата v1 он пустой).
    pub fn deserialize(data: &[u8]) -> Res<(Dir, Zeroizing<Vec<u8>>)> {
        let mut r = Reader { data, pos: 0 };
        let extra = match r.u8()? {
            1 => Zeroizing::new(Vec::new()),
            2 => {
                let n = r.u32()? as usize;
                Zeroizing::new(r.take(n)?.to_vec())
            }
            _ => return Err("неизвестная версия формата данных сейфа (нужен более новый pw?)".into()),
        };
        if r.u8()? != 0 {
            return Err("испорченные данные: корень не папка".into());
        }
        let root = r.dir(0)?;
        if r.pos != data.len() {
            return Err("испорченные данные: лишние байты".into());
        }
        Ok((root, extra))
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.data.len());
        let end = end.ok_or("испорченные данные: обрыв")?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Res<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn str(&mut self, n: usize) -> Res<&'a str> {
        std::str::from_utf8(self.take(n)?).map_err(|_| "испорченные данные: не UTF-8".to_string())
    }

    fn dir(&mut self, depth: usize) -> Res<Dir> {
        if depth > MAX_DEPTH {
            return Err("испорченные данные: слишком глубокая вложенность".into());
        }
        let mtime = self.u64()?;
        let count = self.u32()?;
        let mut children = BTreeMap::new();
        for _ in 0..count {
            let n = self.u16()? as usize;
            let name = self.str(n)?.to_string();
            let node = match self.u8()? {
                0 => Node::Dir(self.dir(depth + 1)?),
                1 => {
                    let mtime = self.u64()?;
                    let len = self.u32()? as usize;
                    // String::from(&str) выделяет ровно len байт — без лишних копий.
                    let value = Zeroizing::new(String::from(self.str(len)?));
                    Node::File(FileNode { value, mtime })
                }
                _ => return Err("испорченные данные: неизвестный тип узла".into()),
            };
            check_name(&name)?;
            if children.insert(name, node).is_some() {
                return Err("испорченные данные: повтор имени".into());
            }
        }
        Ok(Dir { children, mtime })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Vec<String> {
        resolve(&[], s).unwrap()
    }
    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn paths() {
        let cwd = p("/gmail/work");
        assert_eq!(resolve(&cwd, "password").unwrap(), p("/gmail/work/password"));
        assert_eq!(resolve(&cwd, "../personal/totp").unwrap(), p("/gmail/personal/totp"));
        assert_eq!(resolve(&cwd, "/steam//main/").unwrap(), p("/steam/main"));
        assert_eq!(resolve(&cwd, "../../..").unwrap(), Vec::<String>::new());
        assert_eq!(resolve(&cwd, "~").unwrap(), Vec::<String>::new());
        assert_eq!(resolve(&cwd, "~/x").unwrap(), p("/x"));
        assert_eq!(resolve(&cwd, ".").unwrap(), cwd);
        assert!(resolve(&cwd, "a\nb").is_err());
        assert_eq!(display(&p("/a/b")), "/a/b");
        assert_eq!(display(&[]), "/");
    }

    #[test]
    fn ops() {
        let mut root = Dir::default();
        root.set_file(&p("/gmail/work/password"), z("s3cret")).unwrap();
        root.set_file(&p("/gmail/work/login"), z("me@work")).unwrap();
        root.mkdir(&p("/gmail/personal"), false).unwrap();
        assert!(root.mkdir(&p("/gmail/personal"), false).is_err());
        assert!(root.mkdir(&p("/a/b"), false).is_err());
        root.mkdir(&p("/a/b"), true).unwrap();
        assert_eq!(&**root.get_file(&p("/gmail/work/password")).unwrap().value, "s3cret");
        assert!(root.get_file(&p("/gmail/work")).is_err());
        assert!(root.set_file(&p("/gmail/work/password/x"), z("x")).is_err());

        // cp: папка без -r нельзя; с -r — глубокая копия
        assert!(root.cp(&p("/gmail/work"), &p("/gmail/work2"), false).is_err());
        root.cp(&p("/gmail/work"), &p("/gmail/work2"), true).unwrap();
        root.set_file(&p("/gmail/work2/password"), z("other")).unwrap();
        assert_eq!(&**root.get_file(&p("/gmail/work/password")).unwrap().value, "s3cret");

        // mv в существующую папку кладёт внутрь
        root.mv(&p("/gmail/work2"), &p("/a")).unwrap();
        assert!(root.get(&p("/a/work2/login")).is_some());
        // переименование
        root.mv(&p("/a/work2"), &p("/a/renamed")).unwrap();
        assert!(root.get(&p("/a/work2")).is_none());
        // нельзя затереть и нельзя в себя
        assert!(root.mv(&p("/a/renamed/login"), &p("/gmail/work/login")).is_err());
        assert!(root.mv(&p("/a"), &p("/a/b")).is_err());

        root.remove(&p("/a")).unwrap();
        assert!(root.get(&p("/a")).is_none());
        assert!(root.remove(&p("/a")).is_err());

        let found: Vec<String> = root.find("WORK").into_iter().map(|(c, _)| display(&c)).collect();
        assert_eq!(found, vec!["/gmail/work"]);
        let found: Vec<String> = root.find("pass*").into_iter().map(|(c, _)| display(&c)).collect();
        assert_eq!(found, vec!["/gmail/work/password"]);
    }

    #[test]
    fn serialize_roundtrip() {
        let mut root = Dir::default();
        root.set_file(&p("/gmail/work/password"), z("пароль ✓")).unwrap();
        root.set_file(&p("/gmail/work/notes"), z("line1\nline2")).unwrap();
        root.mkdir(&p("/empty"), false).unwrap();
        for extra in [&b""[..], &b"settings"[..]] {
            let bytes = root.serialize(extra);
            let (back, ex) = Dir::deserialize(&bytes).unwrap();
            assert_eq!(&ex[..], extra);
            assert_eq!(&**back.get_file(&p("/gmail/work/password")).unwrap().value, "пароль ✓");
            assert_eq!(&**back.get_file(&p("/gmail/work/notes")).unwrap().value, "line1\nline2");
            assert!(back.get_dir(&p("/empty")).is_ok());
            assert_eq!(&back.serialize(extra)[..], &bytes[..]);
            // обрезанные данные не паникуют
            for n in 0..bytes.len() {
                assert!(Dir::deserialize(&bytes[..n]).is_err());
            }
        }
    }

    #[test]
    fn reads_v1() {
        let mut root = Dir::default();
        root.set_file(&p("/a/b"), z("v1 value")).unwrap();
        let mut v1 = vec![1u8];
        root.write(&mut v1);
        let (back, extra) = Dir::deserialize(&v1).unwrap();
        assert!(extra.is_empty());
        assert_eq!(&**back.get_file(&p("/a/b")).unwrap().value, "v1 value");
    }

    #[test]
    fn globbing() {
        assert!(glob_match(b"g*l", b"gmail"));
        assert!(glob_match(b"*", b""));
        assert!(glob_match(b"?ail", b"mail"));
        assert!(!glob_match(b"g*x", b"gmail"));
        assert!(glob_match(b"*a*a*", b"banana"));
    }
}

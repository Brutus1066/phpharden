//! Files as PHP on the audited system sees them. Paths are always shown as that system
//! names them (`/etc/php/8.3/fpm/php.ini`, `C:\xampp\php\php.ini`). With `--root` they are
//! read under a folder (a mounted disk, a container's files), and links are followed inside
//! that folder, so `/etc/x -> /usr/y` never reads a file of the computer running phpharden.

use crate::config::{MAX_FILE, plain_error};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    File,
    Dir,
    /// A symbolic link (or a Windows junction): not followed when walking folders.
    Link,
    Other,
}

#[derive(Debug, Clone)]
pub struct Fs {
    root: Option<PathBuf>,
}

impl Fs {
    /// This computer's own files.
    pub fn here() -> Fs {
        Fs { root: None }
    }

    /// The files of a Linux system found under `root`.
    pub fn under(root: &Path) -> Fs {
        Fs {
            root: Some(root.to_path_buf()),
        }
    }

    pub fn is_rooted(&self) -> bool {
        self.root.is_some()
    }

    /// The real path to open for a path as the audited system names it.
    pub fn real(&self, shown: &str) -> PathBuf {
        match &self.root {
            None => PathBuf::from(shown),
            Some(r) => r.join(resolve(r, shown)),
        }
    }

    pub fn is_file(&self, shown: &str) -> bool {
        self.real(shown).is_file()
    }

    pub fn is_dir(&self, shown: &str) -> bool {
        self.real(shown).is_dir()
    }

    pub fn read(&self, shown: &str) -> Result<String, String> {
        use std::io::Read;
        let f = std::fs::File::open(self.real(shown)).map_err(|e| plain_error(&e))?;
        let mut buf = Vec::new();
        f.take(MAX_FILE + 1)
            .read_to_end(&mut buf)
            .map_err(|e| plain_error(&e))?;
        if buf.len() as u64 > MAX_FILE {
            return Err("larger than 4 MiB, not read".into());
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Names in a folder, sorted (byte order, as glob and PHP's scan sort them).
    pub fn names(&self, shown_dir: &str) -> Result<Vec<String>, String> {
        let rd = std::fs::read_dir(self.real(shown_dir)).map_err(|e| plain_error(&e))?;
        let mut v: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        Ok(v)
    }

    /// What is in a folder, sorted by name, without following links: (name, kind).
    pub fn entries(&self, shown_dir: &str) -> Result<Vec<(String, EntryKind)>, String> {
        let rd = std::fs::read_dir(self.real(shown_dir)).map_err(|e| plain_error(&e))?;
        let mut v: Vec<(String, EntryKind)> = rd
            .flatten()
            .map(|e| {
                let kind = match e.file_type() {
                    Ok(t) if t.is_symlink() => EntryKind::Link,
                    Ok(t) if t.is_dir() => EntryKind::Dir,
                    Ok(t) if t.is_file() => EntryKind::File,
                    _ => EntryKind::Other,
                };
                (e.file_name().to_string_lossy().into_owned(), kind)
            })
            .collect();
        v.sort();
        Ok(v)
    }

    /// Owner, group and mode; None where files have none, or where they say nothing: a folder
    /// given with --root that everybody can write to, such as a Windows drive seen from WSL.
    pub fn owner(&self, shown: &str) -> Option<(u32, u32, u32)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(r) = &self.root
                && std::fs::metadata(r).ok()?.mode() & 0o002 != 0
            {
                return None;
            }
            let m = std::fs::metadata(self.real(shown)).ok()?;
            Some((m.uid(), m.gid(), m.mode()))
        }
        #[cfg(not(unix))]
        {
            let _ = shown;
            None
        }
    }

    /// Joins a folder and a name the way the audited system writes paths.
    pub fn join(&self, dir: &str, name: &str) -> String {
        let sep = if self.windows_style(dir) { '\\' } else { '/' };
        if dir.ends_with(['/', '\\']) {
            format!("{dir}{name}")
        } else {
            format!("{dir}{sep}{name}")
        }
    }

    fn windows_style(&self, path: &str) -> bool {
        self.root.is_none() && (path.contains('\\') || path.get(1..2) == Some(":"))
    }

    /// The folder part of a path.
    pub fn parent(&self, path: &str) -> String {
        match path.rfind(['/', '\\']) {
            Some(0) => "/".into(),
            Some(i) => path[..i].to_string(),
            None => ".".into(),
        }
    }

    /// The files matching a pattern with `*`, `?` or `[...]` in its last part only (the form
    /// PHP-FPM's `include=` uses in practice), sorted as glob sorts them.
    pub fn glob(&self, pattern: &str) -> Result<Vec<String>, String> {
        let dir = self.parent(pattern);
        let last = &pattern[pattern.rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0)..];
        if dir.contains(['*', '?', '[']) {
            return Err("a pattern in a folder name, not followed".into());
        }
        if !last.contains(['*', '?', '[']) {
            return Ok(if self.is_file(pattern) {
                vec![pattern.to_string()]
            } else {
                Vec::new()
            });
        }
        let names = match self.names(&dir) {
            Ok(n) => n,
            // glob gives nothing for a missing folder: so does PHP-FPM, without an error.
            Err(e) if e == "not found" => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(names
            .into_iter()
            .filter(|n| !n.starts_with('.') && wildcard(last, n))
            .map(|n| self.join(&dir, &n))
            .filter(|p| self.is_file(p))
            .collect())
    }
}

/// Shell-style matching of one name: `*`, `?` and `[abc]` / `[a-z]` / `[!a]`.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some('?') => !n.is_empty() && go(&p[1..], &n[1..]),
            Some('[') => {
                let Some(end) = p.iter().skip(1).position(|&c| c == ']').map(|i| i + 1) else {
                    return !n.is_empty() && n[0] == '[' && go(&p[1..], &n[1..]);
                };
                let Some(&c) = n.first() else { return false };
                let set = &p[1..end];
                let (negate, set) = match set.first() {
                    Some('!' | '^') => (true, &set[1..]),
                    _ => (false, set),
                };
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == '-' {
                        hit |= set[i] <= c && c <= set[i + 2];
                        i += 3;
                    } else {
                        hit |= set[i] == c;
                        i += 1;
                    }
                }
                hit != negate && go(&p[end + 1..], &n[1..])
            }
            Some(&c) => n.first() == Some(&c) && go(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

/// Follows symbolic links inside `root`, so that an absolute link target such as `/usr/x`
/// means `root/usr/x`. Returns the path relative to `root`, without a leading slash.
pub fn resolve(root: &Path, shown: &str) -> String {
    // Both separators split, so that "..\.." cannot climb out on Windows; a ':' could make a
    // part a drive ("C:") that replaces the root when joined, so it is kept as text.
    let mut todo: Vec<String> = shown
        .split(['/', '\\'])
        .filter(|p| !p.is_empty())
        .rev()
        .map(String::from)
        .collect();
    let mut cur: Vec<String> = Vec::new();
    let mut hops = 0;
    while let Some(part) = todo.pop() {
        match part.as_str() {
            "." => continue,
            ".." => {
                cur.pop();
                continue;
            }
            _ => cur.push(part.replace(':', "%3A")),
        }
        let here = root.join(cur.join("/"));
        if let Ok(target) = std::fs::read_link(&here) {
            hops += 1;
            if hops > 40 {
                break; // a loop of links
            }
            cur.pop();
            let t = target.to_string_lossy().replace('\\', "/");
            if t.starts_with('/') {
                cur.clear();
            }
            todo.extend(
                t.split(['/', '\\'])
                    .filter(|p| !p.is_empty())
                    .rev()
                    .map(String::from),
            );
        }
    }
    cur.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildcard("*.conf", "www.conf"));
        assert!(!wildcard("*.conf", "www.conf.bak"));
        assert!(wildcard("www?.conf", "www2.conf"));
        assert!(wildcard("[a-c]*.conf", "b.conf") && !wildcard("[!a-c]*.conf", "b.conf"));
        assert!(wildcard("*", ""));
    }

    #[test]
    fn paths_stay_inside_the_root() {
        let root = Path::new("/r");
        assert_eq!(resolve(root, "/etc/../../../x"), "x");
        assert_eq!(resolve(root, "/etc/..\\..\\..\\x"), "x");
        assert_eq!(resolve(root, "/C:/Windows/win.ini"), "C%3A/Windows/win.ini");
        assert_eq!(resolve(root, "C:\\Windows"), "C%3A/Windows");
    }

    #[test]
    fn globs_read_under_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Fs::under(dir.path());
        std::fs::create_dir_all(dir.path().join("etc/php-fpm.d")).unwrap();
        for n in ["www.conf", "a.conf", "x.conf.default", ".hidden.conf"] {
            std::fs::write(dir.path().join("etc/php-fpm.d").join(n), "").unwrap();
        }
        assert_eq!(
            fs.glob("/etc/php-fpm.d/*.conf").unwrap(),
            ["/etc/php-fpm.d/a.conf", "/etc/php-fpm.d/www.conf"]
        );
        assert_eq!(fs.glob("/etc/none/*.conf").unwrap(), Vec::<String>::new());
        assert!(fs.glob("/etc/*/www.conf").is_err());
        assert_eq!(
            fs.glob("/etc/php-fpm.d/www.conf").unwrap(),
            ["/etc/php-fpm.d/www.conf"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn absolute_links_stay_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        std::fs::create_dir_all(r.join("etc/php/8.3/mods-available")).unwrap();
        std::fs::create_dir_all(r.join("etc/php/8.3/fpm/conf.d")).unwrap();
        std::fs::write(
            r.join("etc/php/8.3/mods-available/opcache.ini"),
            "zend_extension=opcache.so\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/etc/php/8.3/mods-available/opcache.ini",
            r.join("etc/php/8.3/fpm/conf.d/10-opcache.ini"),
        )
        .unwrap();
        let fs = Fs::under(r);
        assert_eq!(
            fs.read("/etc/php/8.3/fpm/conf.d/10-opcache.ini").unwrap(),
            "zend_extension=opcache.so\n"
        );
    }
}

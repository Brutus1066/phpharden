//! PHP-FPM's configuration (sapi/fpm/fpm/fpm_conf.c): the main file, its `include=` files in
//! order, `[global]` and one section per pool. A pool may be set up across several files with
//! the same section name (the official Docker image does this); each `$pool` in a value is the
//! pool's name, and a relative `include` path starts at FPM's install prefix.

use crate::fs::Fs;
use crate::ini::{self, Known, Reader, Section};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Value {
    pub value: String,
    pub file: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
}

/// A PHP setting given to a pool's scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PhpValue {
    pub key: String,
    pub value: String,
    pub file: String,
    pub line: usize,
    /// `php_admin_value`/`php_admin_flag`: scripts cannot change it.
    pub admin: bool,
    /// `${VAR}` names in the value, which phpharden cannot see.
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Pool {
    pub name: String,
    /// FPM's own settings for the pool (`listen`, `user`, `pm.status_path` ...), last one wins.
    pub settings: BTreeMap<String, Value>,
    /// PHP settings for its scripts, in the order given.
    pub php: Vec<PhpValue>,
}

impl Pool {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.settings.get(key)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Fpm {
    pub main: String,
    pub files: Vec<String>,
    pub global: BTreeMap<String, Value>,
    pub pools: Vec<Pool>,
    pub gaps: Vec<String>,
    /// Files and folders that could not be read: pools may be missing.
    #[serde(skip)]
    pub unreadable: Vec<String>,
}

/// More nested includes than this means a loop.
/// The most PHP-FPM files read for one configuration.
const MAX_FILES: usize = 1000;
const MAX_DEPTH: usize = 8;

/// `known` holds php.ini's settings, which `${NAME}` finds.
pub fn read(fs: &Fs, main: &str, known: &Known) -> Fpm {
    let mut f = Fpm {
        main: main.to_string(),
        ..Fpm::default()
    };
    let mut current: Option<String> = None;
    let prefix = prefix_of(fs, main);
    load(fs, main, &prefix, known, &mut f, &mut current, 0);
    f
}

/// FPM's install prefix, which a relative `include` starts from: the folder above `etc`
/// for a file in an `etc` folder (`/usr/local/etc/php-fpm.conf` gives `/usr/local`),
/// otherwise `/usr`, the prefix distribution packages use.
fn prefix_of(fs: &Fs, main: &str) -> String {
    let dir = fs.parent(main);
    if dir.ends_with("/etc") || dir.ends_with("\\etc") {
        fs.parent(&dir)
    } else if dir.contains('\\') {
        dir
    } else {
        "/usr".into()
    }
}

fn load(
    fs: &Fs,
    path: &str,
    prefix: &str,
    known: &Known,
    f: &mut Fpm,
    current: &mut Option<String>,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        f.gaps.push(format!(
            "{path}: includes nested too deeply (a loop?), not read"
        ));
        return;
    }
    // A file that includes its own folder repeats itself at every depth: stop at a count no
    // real setup comes near.
    if f.files.len() >= MAX_FILES {
        if !f.gaps.iter().any(|g| g.starts_with("more than")) {
            f.gaps.push(format!(
                "more than {MAX_FILES} PHP-FPM files (includes in a loop?): the rest are not read"
            ));
        }
        return;
    }
    let text = match fs.read(path) {
        Ok(t) => t,
        Err(e) => {
            f.gaps.push(format!("{path}: {e}"));
            f.unreadable.push(path.to_string());
            return;
        }
    };
    f.files.push(path.to_string());
    let parsed = ini::parse(&text, Reader::Fpm, known);
    if let Some((line, why)) = &parsed.problem {
        // FPM refuses to start with a broken file; what was read so far is still shown.
        f.gaps.push(format!(
            "{path}:{line}: {why} (PHP-FPM would refuse to start)"
        ));
    }
    // Sections carry over from one file into the files it includes, as in FPM.
    let mut last_section: Option<Section> = None;
    for e in parsed.entries {
        if last_section.as_ref() != Some(&e.section) {
            *current = match &e.section {
                Section::Named(n) if !n.eq_ignore_ascii_case("global") => Some(n.clone()),
                Section::Named(_) => None,
                // A file's first lines before any section keep the section in effect.
                Section::Global if last_section.is_none() => current.clone(),
                _ => None,
            };
            last_section = Some(e.section.clone());
        }
        if e.key == "include" {
            let pattern = if e.value.starts_with('/') || e.value.get(1..2) == Some(":") {
                e.value.clone()
            } else {
                fs.join(prefix, e.value.trim_start_matches("$prefix/"))
            };
            match fs.glob(&pattern) {
                Ok(files) => {
                    for file in files {
                        load(fs, &file, prefix, known, f, current, depth + 1);
                    }
                }
                Err(why) => {
                    f.gaps
                        .push(format!("{path}:{}: include={}: {why}", e.line, e.value));
                    f.unreadable.push(e.value.clone());
                }
            }
            // The including file goes on in the section the included files ended in, as in
            // FPM, until it starts a new section itself.
            last_section = Some(e.section.clone());
            continue;
        }
        let Some(pool_name) = current.clone() else {
            f.global.insert(
                e.key,
                Value {
                    value: e.value,
                    file: path.to_string(),
                    line: e.line,
                    unresolved: e.unresolved,
                },
            );
            continue;
        };
        let pool = match f
            .pools
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(&pool_name))
        {
            Some(i) => &mut f.pools[i],
            None => {
                f.pools.push(Pool {
                    name: pool_name.clone(),
                    ..Pool::default()
                });
                f.pools.last_mut().unwrap()
            }
        };
        let value = e.value.replace("$pool", &pool_name);
        if let Some((kind, key)) = php_key(&e.key) {
            pool.php.push(PhpValue {
                key: key.to_string(),
                // A flag is a boolean: FPM accepts only on/off-style values for it.
                value: if kind.ends_with("flag") {
                    flag(&value)
                } else {
                    value
                },
                file: path.to_string(),
                line: e.line,
                admin: kind.starts_with("php_admin"),
                unresolved: e.unresolved,
            });
        } else {
            pool.settings.insert(
                e.key,
                Value {
                    value,
                    file: path.to_string(),
                    line: e.line,
                    unresolved: e.unresolved,
                },
            );
        }
    }
}

/// `php_admin_value[display_errors]` -> ("php_admin_value", "display_errors").
fn php_key(key: &str) -> Option<(&str, &str)> {
    let (kind, rest) = key.split_once('[')?;
    let name = rest.strip_suffix(']')?.trim();
    matches!(
        kind.trim(),
        "php_value" | "php_flag" | "php_admin_value" | "php_admin_flag"
    )
    .then_some((kind.trim(), name))
}

fn flag(v: &str) -> String {
    if ini::truthy(v) {
        "1".into()
    } else {
        "0".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &std::path::Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn docker_style_pool_across_files_with_a_relative_include() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(
            r,
            "usr/local/etc/php-fpm.conf",
            "[global]\nerror_log = /proc/self/fd/2\ninclude=etc/php-fpm.d/*.conf\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.d/www.conf",
            "[www]\nuser = www-data\nlisten = 127.0.0.1:9000\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.d/docker.conf",
            "[global]\ndaemonize = no\n[www]\nclear_env = no\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.d/zz-docker.conf",
            "[global]\ndaemonize = no\n\n[www]\nlisten = 9000\n",
        );
        let f = read(
            &Fs::under(r),
            "/usr/local/etc/php-fpm.conf",
            &Default::default(),
        );
        assert!(f.gaps.is_empty(), "{:?}", f.gaps);
        assert_eq!(f.pools.len(), 1);
        let www = &f.pools[0];
        assert_eq!(
            www.get("listen").unwrap().value,
            "9000",
            "zz-docker.conf is read last and wins"
        );
        assert_eq!(
            www.get("listen").unwrap().file,
            "/usr/local/etc/php-fpm.d/zz-docker.conf"
        );
        assert_eq!(www.get("clear_env").unwrap().value, "");
        assert_eq!(www.get("user").unwrap().value, "www-data");
        assert_eq!(f.global.get("daemonize").unwrap().value, "");
    }

    #[test]
    fn debian_style_with_php_values_and_pool_names() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(
            r,
            "etc/php/8.3/fpm/php-fpm.conf",
            "[global]\npid = /run/php/php8.3-fpm.pid\ninclude=/etc/php/8.3/fpm/pool.d/*.conf\n",
        );
        write(
            r,
            "etc/php/8.3/fpm/pool.d/shop.conf",
            "[shop]\nuser = shop\nlisten = /run/php/$pool.sock\nlisten.mode = 0666\nphp_admin_value[open_basedir] = /srv/shop\nphp_flag[display_errors] = on\nphp_admin_flag[log_errors] = off\nenv[PATH] = /usr/bin\n",
        );
        write(
            r,
            "etc/php/8.3/fpm/pool.d/www.conf",
            "[www]\nuser = www-data\nlisten = /run/php/php8.3-fpm.sock\n",
        );
        let f = read(
            &Fs::under(r),
            "/etc/php/8.3/fpm/php-fpm.conf",
            &Default::default(),
        );
        let names: Vec<&str> = f.pools.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["shop", "www"]);
        let shop = &f.pools[0];
        assert_eq!(shop.get("listen").unwrap().value, "/run/php/shop.sock");
        let php: Vec<(&str, &str, bool)> = shop
            .php
            .iter()
            .map(|p| (p.key.as_str(), p.value.as_str(), p.admin))
            .collect();
        assert_eq!(
            php,
            [
                ("open_basedir", "/srv/shop", true),
                ("display_errors", "1", false),
                ("log_errors", "0", true)
            ]
        );
        assert!(shop.get("env[PATH]").is_some());
    }

    #[test]
    fn pool_names_as_fpm_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        // [php] is a pool like any other in FPM's files; names match whatever their case.
        write(
            r,
            "etc/php-fpm.conf",
            "[global]\npid = x\n[php]\nlisten = 9000\n[www]\nuser = a\n[WWW]\nlisten = 9001\n",
        );
        let f = read(&Fs::under(r), "/etc/php-fpm.conf", &Default::default());
        let names: Vec<&str> = f.pools.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["php", "www"]);
        assert_eq!(f.pools[1].get("listen").unwrap().value, "9001");
        assert!(f.global.contains_key("pid"));
    }

    #[test]
    fn a_folder_that_includes_itself_stops() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/php-fpm.conf", "include=/etc/d/*.conf\n");
        for n in ["a", "b", "c", "d", "e", "f"] {
            write(
                r,
                &format!("etc/d/{n}.conf"),
                &format!("include=/etc/d/*.conf\n[{n}]\nuser = {n}\n"),
            );
        }
        let f = read(&Fs::under(r), "/etc/php-fpm.conf", &Default::default());
        assert_eq!(f.files.len(), MAX_FILES);
        assert!(f.gaps.iter().any(|g| g.starts_with("more than")));
    }

    #[test]
    fn missing_and_looping_includes_are_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(
            r,
            "etc/php-fpm.conf",
            "include=/etc/php-fpm.conf\n[www]\nuser = a\n",
        );
        let f = read(&Fs::under(r), "/etc/php-fpm.conf", &Default::default());
        assert!(
            f.gaps.iter().any(|g| g.contains("nested too deeply")),
            "{:?}",
            f.gaps
        );
        let g = read(&Fs::under(r), "/etc/missing.conf", &Default::default());
        assert_eq!(g.gaps, ["/etc/missing.conf: not found"]);
    }
}

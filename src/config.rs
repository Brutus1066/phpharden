//! What PHP really uses: its built-in defaults, then php.ini, then the scan folder's files in
//! alphabetical order (main/php_ini.c, php_alphasort), each later value replacing the earlier.

use crate::ini::{self, Section};
use serde::Serialize;
use std::collections::BTreeMap;

/// PHP's built-in values for the settings phpharden judges, used when no file sets them.
/// From PHP's source (branch PHP-8.4): main/main.c, ext/session/session.c, Zend/zend.c,
/// main/fopen_wrappers.c, sapi/cgi/cgi_main.c, ext/opcache and ext/phar.
pub const DEFAULTS: &[(&str, &str)] = &[
    ("allow_url_fopen", "1"),
    ("allow_url_include", "0"),
    ("auto_append_file", ""),
    ("auto_prepend_file", ""),
    ("cgi.fix_pathinfo", "1"),
    ("disable_classes", ""),
    ("disable_functions", ""),
    ("display_errors", "1"),
    ("display_startup_errors", "1"),
    ("enable_dl", "1"),
    ("error_log", ""),
    ("expose_php", "1"),
    ("file_uploads", "1"),
    ("html_errors", "1"),
    ("log_errors", "0"),
    ("mail.add_x_header", "0"),
    ("max_input_vars", "1000"),
    ("opcache.restrict_api", ""),
    ("opcache.validate_permission", "0"),
    ("opcache.validate_root", "0"),
    ("open_basedir", ""),
    ("phar.readonly", "1"),
    ("post_max_size", "8M"),
    ("session.cookie_httponly", "0"),
    ("session.cookie_samesite", ""),
    ("session.cookie_secure", "0"),
    ("session.save_path", ""),
    ("session.sid_bits_per_character", "4"),
    ("session.sid_length", "32"),
    ("session.use_only_cookies", "1"),
    ("session.use_strict_mode", "0"),
    ("session.use_trans_sid", "0"),
    ("upload_max_filesize", "2M"),
    ("user_ini.filename", ".user.ini"),
    ("zend.assertions", "1"),
    ("zend.exception_ignore_args", "0"),
];

/// Where a value comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "from", rename_all = "kebab-case")]
pub enum Origin {
    /// No file sets it: PHP's own built-in value.
    Default,
    /// No file sets it: a built-in value the distribution changed in its build of PHP.
    Patched { by: String },
    /// A php.ini or scan-folder file.
    File { file: String, line: usize },
    /// A PHP-FPM pool: `php_value`/`php_flag` (a script may change it) or
    /// `php_admin_value`/`php_admin_flag` (fixed for the pool).
    Pool {
        file: String,
        line: usize,
        admin: bool,
    },
}

impl Origin {
    /// No file sets it.
    pub fn is_default(&self) -> bool {
        matches!(self, Origin::Default | Origin::Patched { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Origin::Default => "PHP's built-in default: no file sets it".into(),
            Origin::Patched { by } => format!("{by}'s built-in default: no file sets it"),
            Origin::File { file, line } => format!("{file}:{line}"),
            Origin::Pool {
                file,
                line,
                admin: true,
            } => format!("{file}:{line} (php_admin_value)"),
            Origin::Pool {
                file,
                line,
                admin: false,
            } => format!("{file}:{line} (php_value)"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Setting {
    pub value: String,
    pub raw: String,
    pub origin: Origin,
    /// Set through `${VAR}`: the real value depends on how PHP is started.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
}

/// Settings that apply only to some requests (`[PATH=...]`, `[HOST=...]` sections).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Scoped {
    pub scope: String,
    pub key: String,
    pub value: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Effective {
    /// Files read, in the order PHP reads them.
    pub files: Vec<String>,
    /// Every setting a file sets, by name. Built-in defaults are looked up with `get`.
    pub set: BTreeMap<String, Setting>,
    pub scoped: Vec<Scoped>,
    /// Every `extension=` and `zend_extension=` value, in order (a name repeats, so the
    /// settings map keeps only the last).
    pub extensions: Vec<String>,
    /// Places that could not be read, and lines PHP would not accept.
    pub gaps: Vec<String>,
    /// Built-in values a distribution changed: (setting, value, distribution).
    #[serde(skip)]
    pub patched: Vec<(String, String, String)>,
}

impl Effective {
    /// The value PHP uses: from a file, or the built-in default.
    pub fn get(&self, key: &str) -> Option<Setting> {
        if let Some(s) = self.set.get(key) {
            return Some(s.clone());
        }
        if let Some((_, v, by)) = self.patched.iter().find(|p| p.0 == key) {
            return Some(Setting {
                value: v.clone(),
                raw: v.clone(),
                origin: Origin::Patched { by: by.clone() },
                unresolved: Vec::new(),
            });
        }
        None.or_else(|| {
            DEFAULTS
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| Setting {
                    value: v.to_string(),
                    raw: v.to_string(),
                    origin: Origin::Default,
                    unresolved: Vec::new(),
                })
        })
    }

    /// Applies one file's settings on top of what is there.
    pub fn apply(&mut self, text: &str, shown: &str) {
        let parsed = ini::parse(text);
        self.files.push(shown.to_string());
        for (line, why) in &parsed.problems {
            self.gaps.push(format!(
                "{shown}:{line}: {why} (PHP stops reading this file here)"
            ));
        }
        // PHP stops at its first syntax error: values after it are not used.
        let stop = parsed
            .problems
            .iter()
            .map(|p| p.0)
            .min()
            .unwrap_or(usize::MAX);
        for e in parsed.entries.into_iter().filter(|e| e.line < stop) {
            match &e.section {
                Section::Path(p) | Section::Host(p) => {
                    let kind = if matches!(e.section, Section::Path(_)) {
                        "PATH"
                    } else {
                        "HOST"
                    };
                    self.scoped.push(Scoped {
                        scope: format!("{kind}={p}"),
                        key: e.key,
                        value: e.value,
                        file: shown.to_string(),
                        line: e.line,
                    });
                }
                Section::Global | Section::Named(_) => {
                    if e.key == "extension" || e.key == "zend_extension" {
                        self.extensions.push(e.value.clone());
                    }
                    self.set.insert(
                        e.key,
                        Setting {
                            value: e.value,
                            raw: e.raw,
                            origin: Origin::File {
                                file: shown.to_string(),
                                line: e.line,
                            },
                            unresolved: e.unresolved,
                        },
                    );
                }
            }
        }
    }
}

/// Reads at most this much of one file: real php.ini files are about 70 KB.
pub const MAX_FILE: u64 = 4 << 20;

pub fn plain_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "not found".into(),
        std::io::ErrorKind::PermissionDenied => {
            "permission denied (run with sudo or as administrator to read it)".into()
        }
        _ => e.to_string(),
    }
}

/// Reads php.ini (if any) and the scan folder's `*.ini` files in PHP's order: byte order of
/// the names, like php_alphasort's strcoll in the C locale PHP starts in.
pub fn load(fs: &crate::fs::Fs, ini: Option<&str>, scan_dir: Option<&str>) -> Effective {
    let mut e = Effective::default();
    if let Some(path) = ini {
        match fs.read(path) {
            Ok(text) => e.apply(&text, path),
            Err(why) => e.gaps.push(format!("{path}: {why}")),
        }
    }
    if let Some(dir) = scan_dir {
        match fs.names(dir) {
            Ok(names) => {
                for name in names.iter().filter(|n| n.ends_with(".ini")) {
                    let path = fs.join(dir, name);
                    if !fs.is_file(&path) {
                        continue;
                    }
                    match fs.read(&path) {
                        Ok(text) => e.apply(&text, &path),
                        Err(why) => e.gaps.push(format!("{path}: {why}")),
                    }
                }
            }
            Err(why) if why == "not found" => {}
            Err(why) => e.gaps.push(format!("{dir}: {why}")),
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn later_files_win_and_defaults_fill_in() {
        let mut e = Effective::default();
        e.apply("display_errors = On\nexpose_php = Off\n", "/etc/php.ini");
        e.apply(
            "display_errors = Off\n[PATH=/var/www/dev]\ndisplay_errors = On\n",
            "/etc/php.d/90-x.ini",
        );
        let d = e.get("display_errors").unwrap();
        assert_eq!(d.value, "");
        assert_eq!(
            d.origin,
            Origin::File {
                file: "/etc/php.d/90-x.ini".into(),
                line: 1
            }
        );
        assert_eq!(e.get("expose_php").unwrap().value, "");
        let s = e.get("session.use_strict_mode").unwrap();
        assert_eq!((s.value.as_str(), &s.origin), ("0", &Origin::Default));
        assert_eq!(e.scoped.len(), 1);
        assert_eq!(e.scoped[0].scope, "PATH=/var/www/dev");
        assert!(e.get("no.such.setting").is_none());
    }

    #[test]
    fn values_after_a_syntax_error_are_not_used() {
        let mut e = Effective::default();
        e.apply("a = 1\nb = \"open\nc = 3\n", "x.ini");
        assert!(e.set.contains_key("a"));
        assert!(!e.set.contains_key("c"));
        assert_eq!(e.gaps.len(), 1);
    }

    #[test]
    fn scan_folder_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc/php.d")).unwrap();
        std::fs::write(
            dir.path().join("etc/php.ini"),
            "expose_php = On\nmax_input_vars = 1\n",
        )
        .unwrap();
        for (n, t) in [
            ("20-b.ini", "expose_php = Off\n"),
            ("10-a.ini", "expose_php = On\n"),
            ("B.ini", "max_input_vars = 3\n"),
            ("notes.txt", "expose_php = On\n"),
        ] {
            std::fs::write(dir.path().join("etc/php.d").join(n), t).unwrap();
        }
        let e = load(
            &crate::fs::Fs::under(dir.path()),
            Some("/etc/php.ini"),
            Some("/etc/php.d"),
        );
        assert_eq!(
            e.files,
            [
                "/etc/php.ini",
                "/etc/php.d/10-a.ini",
                "/etc/php.d/20-b.ini",
                "/etc/php.d/B.ini"
            ]
        );
        assert_eq!(e.get("expose_php").unwrap().value, "");
        assert_eq!(e.get("max_input_vars").unwrap().value, "3");
        let none = load(
            &crate::fs::Fs::under(dir.path()),
            Some("/etc/missing.ini"),
            Some("/etc/nope.d"),
        );
        assert_eq!(none.gaps, ["/etc/missing.ini: not found"]);
    }

    #[test]
    fn every_default_is_what_php_8_4_says() {
        // Checked against PHP's source; a change here must be checked there too.
        let want = [
            ("display_errors", "1"),
            ("expose_php", "1"),
            ("enable_dl", "1"),
            ("log_errors", "0"),
            ("session.use_strict_mode", "0"),
            ("session.cookie_httponly", "0"),
            ("session.use_only_cookies", "1"),
            ("cgi.fix_pathinfo", "1"),
            ("zend.assertions", "1"),
        ];
        for (k, v) in want {
            assert_eq!(Effective::default().get(k).unwrap().value, v, "{k}");
        }
        let mut keys: Vec<&str> = DEFAULTS.iter().map(|d| d.0).collect();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n, "no setting twice");
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "kept in order");
    }
}

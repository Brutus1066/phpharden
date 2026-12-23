//! What PHP really uses: its built-in defaults, then php.ini, then the scan folder's files in
//! alphabetical order (main/php_ini.c, php_alphasort), each later value replacing the earlier.

use crate::ini::{self, Known, Reader, Section};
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
    ("cgi.force_redirect", "1"),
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
    ("max_execution_time", "30"),
    ("max_input_vars", "1000"),
    ("memory_limit", "128M"),
    ("mysqli.default_pw", ""),
    ("opcache.enable", "1"),
    ("opcache.restrict_api", ""),
    ("opcache.validate_permission", "0"),
    ("opcache.validate_root", "0"),
    ("open_basedir", ""),
    ("phar.readonly", "1"),
    ("post_max_size", "8M"),
    ("register_argc_argv", "1"),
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
    ("xdebug.discover_client_host", "0"),
    ("xdebug.mode", "develop"),
    ("xdebug.start_with_request", "default"),
    ("zend.assertions", "1"),
    ("zend.exception_ignore_args", "0"),
];

/// Built-in values that differ from PHP 8.4's: (setting, value, first or only version).
/// From the same source files on the branches PHP-7.4 to PHP-8.6.
pub fn version_defaults(branch: &str) -> Vec<(String, String, String)> {
    let since = |major, minor| crate::checks::at_least(branch, major, minor);
    let mut v = Vec::new();
    if !since(8, 0) {
        v.push(("display_startup_errors", "0"));
    }
    if since(8, 5) {
        v.push(("register_argc_argv", "0"));
    }
    if since(8, 6) {
        v.push(("session.cookie_httponly", "1"));
        v.push(("session.cookie_samesite", "Lax"));
        v.push(("session.use_strict_mode", "1"));
    }
    v.into_iter()
        .map(|(k, x)| (k.into(), x.into(), format!("PHP {branch}")))
        .collect()
}

/// A setting that holds a password, as far as its name and value tell.
fn secret(key: &str, value: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let v = value.to_ascii_lowercase();
    ["pass", "_pw", "secret", "token", "auth", "credential"]
        .iter()
        .any(|w| k.contains(w))
        // session.save_path = "tcp://redis:6379?auth=..." or "redis://user:word@host"
        || ["auth", "pass", "secret"].iter().any(|w| v.contains(&format!("{w}=")) || v.contains(&format!("{w}[")))
        || v.split_once("://").is_some_and(|(_, rest)| rest.contains('@'))
}

/// Text from a settings file or a file name, made safe to print. A site writes its own
/// `.user.ini` files and folder names: control characters in them could change what an
/// administrator's terminal shows, and a new line could add a setting to `fix`'s output.
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            // Also the signs that turn the direction of text around.
            let hidden = matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || hidden { ' ' } else { c }
        })
        .collect()
}

/// A value for a report: passwords are not repeated.
pub fn shown(key: &str, value: &str) -> String {
    match value.trim() {
        "" => "(empty)".into(),
        v if secret(key, v) => "(set, not shown)".into(),
        v => printable(v),
    }
}

pub fn shown_setting(key: &str, s: &Setting) -> String {
    let as_written = !s.origin.is_default() && !s.raw.trim().is_empty();
    shown(key, if as_written { &s.raw } else { &s.value })
}

/// Where a value comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "from", rename_all = "kebab-case")]
pub enum Origin {
    /// No file sets it: PHP's own built-in value.
    Default,
    /// No file sets it: a built-in value of this version of PHP, or of the distribution's build.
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
    /// Apache's or nginx's own configuration; `by` is the directive.
    WebServer {
        file: String,
        line: usize,
        by: String,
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
            Origin::WebServer { file, line, by } => format!("{file}:{line} ({by})"),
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
    /// What `${NAME}` in later files finds: php.ini's settings, without a pool's own.
    #[serde(skip)]
    pub known: Known,
    /// Places that could not be read.
    pub gaps: Vec<String>,
    /// php.ini or a scan folder file that could not be read: what PHP uses is then unknown.
    #[serde(skip)]
    pub unreadable: Vec<String>,
    /// Where PHP stops reading a file: (file, line, reason).
    #[serde(skip)]
    pub broken: Vec<(String, usize, String)>,
    /// Every value set, in the order PHP reads them.
    #[serde(skip)]
    pub history: Vec<(String, Setting)>,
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

    /// Sets a value on top of what is there.
    pub fn put(&mut self, key: String, s: Setting) {
        self.history.push((key.clone(), s.clone()));
        self.set.insert(key, s);
    }

    /// Applies one file's settings on top of what is there.
    pub fn apply(&mut self, text: &str, shown: &str) {
        let parsed = ini::parse(text, Reader::PhpIni, &self.known);
        self.files.push(shown.to_string());
        if let Some((line, why)) = &parsed.problem {
            self.broken.push((shown.to_string(), *line, why.clone()));
        }
        for e in parsed.entries {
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
                    if ["extension", "zend_extension"]
                        .iter()
                        .any(|k| e.key.eq_ignore_ascii_case(k))
                    {
                        self.extensions.push(e.value);
                        continue;
                    }
                    self.known
                        .insert(e.key.clone(), (e.value.clone(), e.unresolved.clone()));
                    self.put(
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
            Err(why) => {
                e.gaps.push(format!("{path}: {why}"));
                e.unreadable.push(path.to_string());
            }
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
                        Err(why) => {
                            e.gaps.push(format!("{path}: {why}"));
                            e.unreadable.push(path);
                        }
                    }
                }
            }
            Err(why) if why == "not found" => {}
            Err(why) => {
                e.gaps.push(format!("{dir}: {why}"));
                e.unreadable.push(dir.to_string());
            }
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
        assert_eq!((e.broken[0].0.as_str(), e.broken[0].1), ("x.ini", 2));
    }

    #[test]
    fn defaults_follow_the_version() {
        let get = |branch: &str, key: &str| {
            let e = Effective {
                patched: version_defaults(branch),
                ..Effective::default()
            };
            let s = e.get(key).unwrap();
            (s.value.clone(), s.origin.describe())
        };
        assert_eq!(get("8.4", "session.use_strict_mode").0, "0");
        let (value, from) = get("8.6", "session.use_strict_mode");
        assert_eq!(
            (value.as_str(), from.as_str()),
            ("1", "PHP 8.6's built-in default: no file sets it")
        );
        assert_eq!(get("8.6", "session.cookie_samesite").0, "Lax");
        assert_eq!(get("8.4", "register_argc_argv").0, "1");
        assert_eq!(get("8.5", "register_argc_argv").0, "0");
        assert_eq!(get("7.4", "display_startup_errors").0, "0");
    }

    #[test]
    fn passwords_are_not_shown() {
        for (k, v) in [
            ("mysqli.default_pw", "x"),
            ("session.save_path", "tcp://10.0.0.5:6379?auth=x"),
            ("session.save_path", "tcp://h:6379?auth[]=u&auth[]=x"),
            ("session.save_path", "redis://u:x@h"),
            ("newrelic.auth_token", "x"),
        ] {
            assert_eq!(shown(k, v), "(set, not shown)", "{k}");
        }
        assert_eq!(
            shown("session.save_path", "/var/lib/php/sessions"),
            "/var/lib/php/sessions"
        );
        assert_eq!(shown("open_basedir", ""), "(empty)");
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

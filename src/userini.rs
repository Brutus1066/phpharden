//! `.user.ini` files in web folders. PHP-FPM and php-cgi read them for every request, from the
//! document root down to the script's folder (a deeper file wins), and apply them with
//! PHP_INI_PERDIR rights (sapi/fpm/fpm/fpm_main.c, php_cgi_ini_activate_user_config). So only
//! settings that may be changed per folder take effect, and never one a pool fixes with
//! `php_admin_value`. mod_php and the command line do not read them.

use crate::checks::{self, Finding, Severity};
use crate::config::{Effective, Origin, Setting};
use crate::fs::{EntryKind, Fs};
use crate::ini::{self, Reader, Section};
use crate::layout::Sapi;
use std::collections::{BTreeMap, BTreeSet};

/// Who may change a setting (PHP_INI_SYSTEM / PERDIR / ALL), for every setting phpharden
/// judges. From PHP-8.4's source: main/main.c, ext/session/session.c, Zend/zend.c,
/// sapi/cgi/cgi_main.c, ext/opcache/zend_accelerator_module.c, ext/phar/phar.c.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Only php.ini, the scan folder, or a pool (`php_value` or `php_admin_value`).
    System,
    /// Also `.user.ini` (PHP_INI_PERDIR or PHP_INI_ALL).
    PerDir,
}

pub const MODES: &[(&str, Mode)] = &[
    ("allow_url_fopen", Mode::System),
    ("allow_url_include", Mode::System),
    ("auto_append_file", Mode::PerDir),
    ("auto_prepend_file", Mode::PerDir),
    ("cgi.fix_pathinfo", Mode::System),
    ("cgi.force_redirect", Mode::System),
    ("disable_classes", Mode::System),
    ("disable_functions", Mode::System),
    ("display_errors", Mode::PerDir),
    ("display_startup_errors", Mode::PerDir),
    ("enable_dl", Mode::System),
    ("error_log", Mode::PerDir),
    ("expose_php", Mode::System),
    ("file_uploads", Mode::System),
    ("html_errors", Mode::PerDir),
    ("log_errors", Mode::PerDir),
    ("mail.add_x_header", Mode::PerDir),
    ("max_execution_time", Mode::PerDir),
    ("max_input_vars", Mode::PerDir),
    ("memory_limit", Mode::PerDir),
    ("mysqli.default_pw", Mode::PerDir),
    ("opcache.enable", Mode::PerDir),
    ("opcache.restrict_api", Mode::System),
    ("opcache.validate_permission", Mode::System),
    ("opcache.validate_root", Mode::System),
    ("open_basedir", Mode::PerDir),
    ("phar.readonly", Mode::PerDir),
    ("post_max_size", Mode::PerDir),
    ("register_argc_argv", Mode::PerDir),
    ("session.cookie_httponly", Mode::PerDir),
    ("session.cookie_samesite", Mode::PerDir),
    ("session.cookie_secure", Mode::PerDir),
    ("session.save_path", Mode::PerDir),
    ("session.sid_bits_per_character", Mode::PerDir),
    ("session.sid_length", Mode::PerDir),
    ("session.use_only_cookies", Mode::PerDir),
    ("session.use_strict_mode", Mode::PerDir),
    ("session.use_trans_sid", Mode::PerDir),
    ("upload_max_filesize", Mode::PerDir),
    ("user_ini.cache_ttl", Mode::System),
    ("user_ini.filename", Mode::System),
    ("xdebug.discover_client_host", Mode::PerDir),
    ("xdebug.mode", Mode::System),
    ("xdebug.start_with_request", Mode::PerDir),
    ("zend.assertions", Mode::PerDir),
    ("zend.exception_ignore_args", Mode::PerDir),
];

pub fn mode(key: &str) -> Option<Mode> {
    MODES.iter().find(|(k, _)| *k == key).map(|(_, m)| *m)
}

/// Bounds for walking a web folder.
const MAX_DEPTH: usize = 64;
const MAX_DIRS: usize = 200_000;
const MAX_FILES: usize = 10_000;

/// A part of PHP that reads `.user.ini` files: a PHP-FPM pool, php-cgi, or a shared PHP that
/// may be served through either.
#[derive(Debug, Clone)]
pub struct Context {
    pub label: String,
    pub sapi: Sapi,
    /// Its settings before any `.user.ini`.
    pub eff: Effective,
    /// Settings fixed with `php_admin_value`/`php_admin_flag`: `.user.ini` cannot change them.
    pub locked: BTreeSet<String>,
    /// True when it is not known whether this PHP is served through PHP-FPM or php-cgi at all
    /// (a shared php.ini that mod_php may read instead).
    pub maybe: bool,
}

impl Context {
    /// The file name it looks for; None when the feature is turned off (an empty name).
    pub fn file_name(&self) -> Option<String> {
        self.eff
            .get("user_ini.filename")
            .filter(|s| s.unresolved.is_empty())
            .map(|s| s.value.trim().to_string())
            .filter(|n| !n.is_empty())
    }
}

/// A folder with at least one user ini file, and every such file from the web root down to
/// it (outermost first).
#[derive(Debug, Clone, PartialEq)]
pub struct Folder {
    pub dir: String,
    pub chain: Vec<(String, String)>, // (file name, shown path)
}

/// Every folder under `root` holding a file with one of `names`. Folder links are not followed
/// (they could loop); they are counted in `gaps`.
pub fn walk(fs: &Fs, root: &str, names: &BTreeSet<String>, gaps: &mut Vec<String>) -> Vec<Folder> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_string(), 0usize, Vec::<(String, String)>::new())];
    let (mut dirs, mut files, mut links) = (0usize, 0usize, 0usize);
    let mut stopped = None;
    while let Some((dir, depth, chain)) = stack.pop() {
        dirs += 1;
        if dirs > MAX_DIRS {
            stopped = Some(format!("more than {MAX_DIRS} folders"));
            break;
        }
        let entries = match fs.entries(&dir) {
            Ok(e) => e,
            Err(why) => {
                gaps.push(format!("{dir}: {why}"));
                continue;
            }
        };
        let mut chain = chain;
        let mut here = false;
        for (name, kind) in &entries {
            // A user ini that is a link to a file is read, as PHP reads it (stat follows links).
            if names.contains(name)
                && matches!(kind, EntryKind::File | EntryKind::Link)
                && fs.is_file(&fs.join(&dir, name))
            {
                chain.push((name.clone(), fs.join(&dir, name)));
                here = true;
                files += 1;
            }
        }
        if files > MAX_FILES {
            stopped = Some(format!("more than {MAX_FILES} files"));
            break;
        }
        if here {
            out.push(Folder {
                dir: dir.clone(),
                chain: chain.clone(),
            });
        }
        // Deepest last on the stack: walked in name order.
        let mut subs: Vec<String> = Vec::new();
        for (name, kind) in &entries {
            match kind {
                EntryKind::Dir => subs.push(fs.join(&dir, name)),
                EntryKind::Link if !fs.is_file(&fs.join(&dir, name)) => links += 1,
                _ => {}
            }
        }
        if depth >= MAX_DEPTH {
            if !subs.is_empty() {
                stopped = Some(format!("folders deeper than {MAX_DEPTH} levels"));
            }
            continue;
        }
        for s in subs.into_iter().rev() {
            stack.push((s, depth + 1, chain.clone()));
        }
    }
    if let Some(why) = stopped {
        gaps.push(format!(
            "{root}: stopped looking for .user.ini files at {why}"
        ));
    }
    if links > 0 {
        gaps.push(format!(
            "{root}: {links} link(s) to folders not followed when looking for .user.ini files"
        ));
    }
    out.sort_by(|a, b| a.dir.cmp(&b.dir));
    out
}

/// A line of a user ini file that does nothing, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NoEffect {
    key: String,
    value: String,
    file: String,
    line: usize,
    why: String,
}

/// Applies a context's user ini chain the way PHP does. Returns the settings and the lines
/// that do nothing.
fn apply(
    ctx: &Context,
    chain: &[(String, String)],
    texts: &BTreeMap<String, String>,
) -> (Effective, Vec<NoEffect>) {
    let mut eff = ctx.eff.clone();
    let mut none = Vec::new();
    for (_, path) in chain {
        let Some(text) = texts.get(path) else {
            continue;
        };
        let parsed = ini::parse(text, Reader::UserIni, &ctx.eff.known);
        for e in parsed.entries {
            if matches!(e.section, Section::Path(_) | Section::Host(_)) {
                continue; // said once, in `gaps`
            }
            let skip = |why: &str| NoEffect {
                key: e.key.clone(),
                value: crate::config::shown(&e.key, &e.raw),
                file: path.clone(),
                line: e.line,
                why: why.to_string(),
            };
            if e.key == "extension" || e.key == "zend_extension" {
                none.push(skip("extensions cannot be loaded from a .user.ini file"));
                continue;
            }
            if mode(&e.key) == Some(Mode::System) {
                none.push(skip(
                    "PHP accepts it only from php.ini or the PHP-FPM pool, not from .user.ini",
                ));
                continue;
            }
            if ctx.locked.contains(&e.key) {
                none.push(skip(
                    "the pool fixes it with php_admin_value, which .user.ini cannot change",
                ));
                continue;
            }
            let cur = eff.get(&e.key);
            match e.key.as_str() {
                // Only a stricter value is accepted: never a weakening, so not judged.
                "open_basedir" => continue,
                // OnUpdateAssertions: -1 can be switched only in php.ini.
                "zend.assertions" if e.unresolved.is_empty() => {
                    let old = cur.as_ref().map_or(1, |s| ini::leading_number(&s.value));
                    let new = ini::leading_number(&e.value);
                    if old != new && (old < 0 || new < 0) {
                        none.push(skip(
                            "zend.assertions can be switched to or from -1 only in php.ini",
                        ));
                        continue;
                    }
                }
                // phar_ini_modify_handler: it cannot be turned off at run time.
                "phar.readonly"
                    if e.unresolved.is_empty()
                        && !ini::truthy(&e.value)
                        && cur.as_ref().is_some_and(|s| ini::truthy(&s.value)) =>
                {
                    none.push(skip("phar.readonly can be turned off only in php.ini"));
                    continue;
                }
                // OnEnable: OPcache can only be turned off for a request, never on.
                "opcache.enable" if ini::truthy(&e.value) => continue,
                _ => {}
            }
            eff.set.insert(
                e.key,
                Setting {
                    value: e.value,
                    raw: e.raw,
                    origin: Origin::File {
                        file: path.clone(),
                        line: e.line,
                    },
                    unresolved: e.unresolved,
                },
            );
        }
    }
    (eff, none)
}

fn absolute(p: &str) -> bool {
    p.starts_with('/') || p.starts_with('\\') || p.get(1..2) == Some(":")
}

/// What one folder's own user ini file does for one context.
fn judge(
    fs: &Fs,
    ctx: &Context,
    folder: &Folder,
    texts: &BTreeMap<String, String>,
    branch: Option<&str>,
) -> (Vec<Finding>, Vec<NoEffect>) {
    let Some(name) = ctx.file_name() else {
        return (Vec::new(), Vec::new());
    };
    let chain: Vec<(String, String)> = folder
        .chain
        .iter()
        .filter(|(n, _)| *n == name)
        .cloned()
        .collect();
    // Only the folder's own file is judged here: its parents are judged in their own folders.
    let Some((_, own)) = chain.last().filter(|(_, p)| fs.parent(p) == folder.dir) else {
        return (Vec::new(), Vec::new());
    };
    let own = own.clone();
    let (eff, none) = apply(ctx, &chain, texts);
    let from_own = |f: &Finding| {
        f.source
            .as_deref()
            .is_some_and(|s| s.rsplit_once(':').is_some_and(|(file, _)| file == own))
    };
    let mut found: Vec<Finding> = checks::settings(&eff, ctx.sapi, branch)
        .into_iter()
        .filter(|f| {
            from_own(f) && !matches!(f.id.as_str(), "auto_prepend_file" | "auto_append_file")
        })
        .collect();
    for (k, when) in [
        ("auto_prepend_file", "before"),
        ("auto_append_file", "after"),
    ] {
        let Some(s) = eff.get(k) else { continue };
        let set_here = matches!(&s.origin, Origin::File { file, .. } if *file == own);
        let v = s.value.trim();
        if !set_here || v.is_empty() || !s.unresolved.is_empty() {
            continue;
        }
        let exists = if absolute(v) {
            if fs.is_file(v) {
                String::new()
            } else {
                " The file does not exist, so every page in this folder fails with an error.".into()
            }
        } else {
            " The path is relative: PHP looks it up through include_path, so it was not checked."
                .into()
        };
        found.push(Finding {
            id: format!("userini.{k}"),
            severity: Severity::Medium,
            title: format!("Runs a file {when} every script in this folder"),
            why: format!(
                "Security plugins such as Wordfence's firewall work this way, and so do some backdoors, because the file runs on every request without changing the site's own files.{exists}"
            ),
            fix: "Make sure you know the file and that the web server's user cannot change it; remove the line if not.".into(),
            setting: Some(k.into()),
            value: Some(v.into()),
            source: Some(s.origin.describe()),
        });
    }
    let none = none.into_iter().filter(|n| n.file == own).collect();
    (found, none)
}

/// Reports for one web root and the contexts of one PHP install. Each folder with its own user
/// ini file is one part: (folder, files read, findings, note).
pub struct FolderReport {
    pub dir: String,
    pub files: Vec<String>,
    pub findings: Vec<Finding>,
    pub note: Option<String>,
}

pub fn audit(
    fs: &Fs,
    root: &str,
    contexts: &[Context],
    branch: Option<&str>,
    gaps: &mut Vec<String>,
) -> Vec<FolderReport> {
    let names: BTreeSet<String> = contexts.iter().filter_map(Context::file_name).collect();
    if names.is_empty() {
        return Vec::new();
    }
    let folders = walk(fs, root, &names, gaps);
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for f in &folders {
        for (_, p) in &f.chain {
            if texts.contains_key(p) {
                continue;
            }
            match fs.read(p) {
                Ok(t) => {
                    let parsed = ini::parse(&t, Reader::UserIni, &Default::default());
                    if let Some((line, why)) = &parsed.problem {
                        gaps.push(format!(
                            "{p}:{line}: {why} (PHP stops reading this file here)"
                        ));
                    }
                    if parsed
                        .entries
                        .iter()
                        .any(|e| matches!(e.section, Section::Path(_) | Section::Host(_)))
                    {
                        gaps.push(format!(
                            "{p}: [PATH=]/[HOST=] sections in a .user.ini file are not judged"
                        ));
                    }
                    texts.insert(p.clone(), t);
                }
                Err(why) => gaps.push(format!("{p}: {why}")),
            }
        }
    }
    report(fs, &folders, &texts, contexts, branch)
}

/// Judges folders already found, with the text of each file (`texts`, by shown path).
pub fn report(
    fs: &Fs,
    folders: &[Folder],
    texts: &BTreeMap<String, String>,
    contexts: &[Context],
    branch: Option<&str>,
) -> Vec<FolderReport> {
    let labels: Vec<&str> = contexts.iter().map(|c| c.label.as_str()).collect();
    let mut out = Vec::new();
    for folder in folders {
        // Each finding with the contexts it applies to.
        let mut merged: Vec<(Finding, Vec<usize>)> = Vec::new();
        let mut no_effect: BTreeMap<NoEffect, Vec<usize>> = BTreeMap::new();
        for (i, ctx) in contexts.iter().enumerate() {
            let (found, none) = judge(fs, ctx, folder, texts, branch);
            for f in found {
                match merged.iter_mut().find(|(g, _)| *g == f) {
                    Some((_, who)) => who.push(i),
                    None => merged.push((f, vec![i])),
                }
            }
            for n in none {
                no_effect.entry(n).or_default().push(i);
            }
        }
        // A line that does nothing in only some contexts is said in the findings it causes.
        let readers: Vec<usize> = (0..contexts.len())
            .filter(|&i| {
                contexts[i].file_name().is_some_and(|n| {
                    folder
                        .chain
                        .iter()
                        .any(|(m, p)| *m == n && fs.parent(p) == folder.dir)
                })
            })
            .collect();
        if readers.is_empty() {
            continue;
        }
        let mut findings: Vec<Finding> = Vec::new();
        for (mut f, who) in merged {
            if who.len() < readers.len() {
                let yes: Vec<&str> = who.iter().map(|&i| labels[i]).collect();
                let no: Vec<&str> = readers
                    .iter()
                    .filter(|i| !who.contains(i))
                    .map(|&i| labels[i])
                    .collect();
                f.why = format!(
                    "{} Applies to {}; not to {}.",
                    f.why,
                    yes.join(", "),
                    no.join(", ")
                );
            }
            findings.push(f);
        }
        for (n, who) in no_effect {
            if who.len() < readers.len() {
                continue;
            }
            findings.push(Finding {
                id: "userini.no-effect".into(),
                severity: Severity::Info,
                title: format!("{} here does nothing", n.key),
                why: format!("{}.", capital(&n.why)),
                fix: "Remove the line, or set the value where PHP accepts it.".into(),
                setting: Some(n.key.clone()),
                value: Some(n.value.clone()),
                source: Some(format!("{}:{}", n.file, n.line)),
            });
        }
        // By severity, then where the line is (file, then line number).
        let place = |f: &Finding| {
            let src = f.source.as_deref().unwrap_or("");
            match src.rsplit_once(':') {
                Some((file, line)) => (file.to_string(), line.parse::<usize>().unwrap_or(0)),
                None => (src.to_string(), 0),
            }
        };
        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| place(a).cmp(&place(b)))
                .then_with(|| a.id.cmp(&b.id))
        });
        let files: Vec<String> = folder.chain.iter().map(|(_, p)| p.clone()).collect();
        let maybe = readers.iter().all(|&i| contexts[i].maybe);
        out.push(FolderReport {
            dir: folder.dir.clone(),
            files,
            note: maybe.then(|| {
                "Applies only if this PHP serves the folder through PHP-FPM or php-cgi: Apache's mod_php does not read .user.ini files.".to_string()
            }),
            findings,
        });
    }
    out
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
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

    fn base(text: &str) -> Effective {
        let mut e = Effective::default();
        e.apply(text, "/etc/php/8.4/fpm/php.ini");
        e
    }

    fn ctx(label: &str, eff: Effective, locked: &[&str]) -> Context {
        Context {
            label: label.into(),
            sapi: Sapi::Fpm,
            eff,
            locked: locked.iter().map(|s| s.to_string()).collect(),
            maybe: false,
        }
    }

    const SAFE: &str = "display_errors = Off\nlog_errors = On\nzend.assertions = -1\nphar.readonly = On\nexpose_php = Off\nsession.cookie_httponly = 1\n";

    fn run(root: &std::path::Path, contexts: &[Context]) -> (Vec<FolderReport>, Vec<String>) {
        let mut gaps = Vec::new();
        let r = audit(
            &Fs::under(root),
            "/var/www",
            contexts,
            Some("8.4"),
            &mut gaps,
        );
        (r, gaps)
    }

    fn ids(f: &FolderReport) -> Vec<(&str, Severity)> {
        f.findings
            .iter()
            .map(|f| (f.id.as_str(), f.severity))
            .collect()
    }

    #[test]
    fn modes_cover_every_judged_default() {
        for (k, _) in crate::config::DEFAULTS {
            assert!(mode(k).is_some(), "{k} has no mode");
        }
        // spot checks against PHP's source
        assert_eq!(mode("display_errors"), Some(Mode::PerDir));
        assert_eq!(mode("expose_php"), Some(Mode::System));
        assert_eq!(mode("allow_url_include"), Some(Mode::System));
        assert_eq!(mode("auto_prepend_file"), Some(Mode::PerDir));
        let mut keys: Vec<&str> = MODES.iter().map(|m| m.0).collect();
        let n = keys.len();
        keys.dedup();
        assert!(keys.len() == n && keys.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn nested_files_deeper_wins_and_each_folder_judges_its_own_file() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "var/www/.user.ini", "display_errors = On\n");
        write(
            r,
            "var/www/blog/.user.ini",
            "display_errors = Off\nsession.cookie_httponly = 0\n",
        );
        write(r, "var/www/blog/wp/index.php", "");
        let (rep, gaps) = run(r, &[ctx("pool [www]", base(SAFE), &[])]);
        assert!(gaps.is_empty(), "{gaps:?}");
        let dirs: Vec<&str> = rep.iter().map(|f| f.dir.as_str()).collect();
        assert_eq!(dirs, ["/var/www", "/var/www/blog"]);
        assert_eq!(ids(&rep[0]), [("display_errors", Severity::High)]);
        assert_eq!(
            rep[0].findings[0].source.as_deref(),
            Some("/var/www/.user.ini:1")
        );
        // the blog's own file turns display_errors off again, and weakens a cookie
        assert_eq!(
            ids(&rep[1]),
            [("session.cookie_httponly", Severity::Medium)]
        );
        assert_eq!(
            rep[1].files,
            ["/var/www/.user.ini", "/var/www/blog/.user.ini"]
        );
    }

    #[test]
    fn locked_and_system_settings_do_nothing() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "var/www/.user.ini",
            "display_errors = On\nexpose_php = On\nallow_url_include = On\nextension = evil.so\n",
        );
        // one pool locks display_errors, the other does not
        let (rep, _) = run(
            r,
            &[
                ctx("pool [a]", base(SAFE), &["display_errors"]),
                ctx("pool [b]", base(SAFE), &[]),
            ],
        );
        let f = &rep[0].findings;
        let display = f.iter().find(|x| x.id == "display_errors").unwrap();
        assert!(
            display
                .why
                .ends_with("Applies to pool [b]; not to pool [a]."),
            "{}",
            display.why
        );
        let none: Vec<&str> = f
            .iter()
            .filter(|x| x.id == "userini.no-effect")
            .map(|x| x.setting.as_deref().unwrap())
            .collect();
        // in the order of the file's lines
        assert_eq!(none, ["expose_php", "allow_url_include", "extension"]);
        assert!(
            !f.iter()
                .any(|x| x.id == "expose_php" || x.id == "allow_url_include")
        );
        // locked in every pool: no finding, and said to do nothing
        let (rep, _) = run(r, &[ctx("pool [a]", base(SAFE), &["display_errors"])]);
        assert!(!rep[0].findings.iter().any(|x| x.id == "display_errors"));
        assert!(rep[0].findings.iter().any(|x| x.id == "userini.no-effect"
            && x.setting.as_deref() == Some("display_errors")
            && x.why.contains("php_admin_value")));
    }

    #[test]
    fn values_php_refuses_at_run_time() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "var/www/.user.ini",
            // line 10 must come after line 2 (as text, "10" sorts before "2")
            "\nzend.assertions = 1\n\n\n\n\n\n\n\nphar.readonly = Off\n",
        );
        let (rep, _) = run(r, &[ctx("pool [www]", base(SAFE), &[])]);
        let none: Vec<&str> = rep[0]
            .findings
            .iter()
            .filter(|x| x.id == "userini.no-effect")
            .map(|x| x.setting.as_deref().unwrap())
            .collect();
        assert_eq!(none, ["zend.assertions", "phar.readonly"]);
        assert!(!rep[0].findings.iter().any(|x| x.id == "zend.assertions"));
        // with assertions at 0 in php.ini, 1 is accepted and judged
        let (rep, _) = run(
            r,
            &[ctx(
                "pool [www]",
                base("zend.assertions = 0\nphar.readonly = On\n"),
                &[],
            )],
        );
        assert!(
            rep[0].findings.iter().any(|x| x.id == "zend.assertions"),
            "{:?}",
            rep[0].findings
        );
    }

    #[test]
    fn prepended_files() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "var/www/.user.ini",
            "auto_prepend_file = /var/www/wordfence-waf.php\n",
        );
        write(r, "var/www/wordfence-waf.php", "<?php\n");
        write(
            r,
            "var/www/shop/.user.ini",
            "auto_append_file = '/tmp/gone.php'\n",
        );
        write(r, "var/www/old/.user.ini", "auto_prepend_file = x.php\n");
        let (rep, _) = run(r, &[ctx("pool [www]", base(SAFE), &[])]);
        let by: BTreeMap<&str, &FolderReport> = rep.iter().map(|f| (f.dir.as_str(), f)).collect();
        let www = &by["/var/www"].findings[0];
        assert_eq!(
            (www.id.as_str(), www.severity),
            ("userini.auto_prepend_file", Severity::Medium)
        );
        assert!(!www.why.contains("does not exist") && !www.why.contains("relative"));
        assert!(
            by["/var/www/shop"].findings[0]
                .why
                .contains("does not exist")
        );
        assert_eq!(
            by["/var/www/shop"].findings[0].id,
            "userini.auto_append_file"
        );
        assert!(by["/var/www/old"].findings[0].why.contains("relative"));
        // the parent's prepend is not repeated for the child folders
        assert_eq!(by["/var/www/shop"].findings.len(), 1);
    }

    #[test]
    fn file_names_off_and_maybe() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "var/www/.user.ini", "display_errors = On\n");
        write(r, "var/www/a/custom.ini", "display_errors = On\n");
        // feature turned off: nothing is read
        let (rep, _) = run(
            r,
            &[ctx(
                "pool [x]",
                base(&format!("{SAFE}user_ini.filename =\n")),
                &[],
            )],
        );
        assert!(rep.is_empty());
        // another name: only those files count
        let (rep, _) = run(
            r,
            &[ctx(
                "pool [x]",
                base(&format!("{SAFE}user_ini.filename = custom.ini\n")),
                &[],
            )],
        );
        let dirs: Vec<&str> = rep.iter().map(|f| f.dir.as_str()).collect();
        assert_eq!(dirs, ["/var/www/a"]);
        // a shared PHP that may be mod_php says so
        let mut c = ctx("PHP", base(SAFE), &[]);
        c.maybe = true;
        c.sapi = Sapi::Shared;
        let (rep, _) = run(r, &[c]);
        assert!(rep[0].note.as_deref().unwrap().contains("mod_php"));
    }

    #[test]
    fn walking_limits_links_and_errors() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "var/www/a/b/c/.user.ini", "display_errors = On\n");
        write(r, "var/www/bad/.user.ini", "display_errors = \"open\n");
        // another .ini file is none of PHP's business here: not read
        write(r, "var/www/lib/settings.ini", "x = \"open\n");
        #[cfg(unix)]
        std::os::unix::fs::symlink(r.join("var/www"), r.join("var/www/loop")).unwrap();
        let (rep, gaps) = run(r, &[ctx("pool [www]", base(SAFE), &[])]);
        let dirs: Vec<&str> = rep.iter().map(|f| f.dir.as_str()).collect();
        assert_eq!(dirs, ["/var/www/a/b/c", "/var/www/bad"]);
        assert!(
            gaps.iter()
                .any(|g| g.starts_with("/var/www/bad/.user.ini:1")),
            "{gaps:?}"
        );
        assert!(!gaps.iter().any(|g| g.contains("settings.ini")), "{gaps:?}");
        #[cfg(unix)]
        assert!(
            gaps.iter()
                .any(|g| g.contains("1 link(s) to folders not followed")),
            "{gaps:?}"
        );
        // a missing web root is a gap, not an error
        let mut gaps = Vec::new();
        let rep = audit(
            &Fs::under(r),
            "/srv/none",
            &[ctx("p", base(SAFE), &[])],
            None,
            &mut gaps,
        );
        assert!(
            rep.is_empty() && gaps == ["/srv/none: not found"],
            "{gaps:?}"
        );
    }

    #[test]
    fn pools_with_different_file_names() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "var/www/.user.ini", "display_errors = On\n");
        write(r, "var/www/a/custom.ini", "session.cookie_httponly = 0\n");
        let plain = ctx("pool [plain]", base(SAFE), &[]);
        let custom = ctx(
            "pool [custom]",
            base(&format!("{SAFE}user_ini.filename = custom.ini\n")),
            &[],
        );
        let (rep, _) = run(r, &[plain, custom]);
        let by: BTreeMap<&str, &FolderReport> = rep.iter().map(|f| (f.dir.as_str(), f)).collect();
        // only the plain pool reads .user.ini: the finding is plain, with no "applies to"
        let www = &by["/var/www"].findings;
        assert_eq!(www.len(), 1);
        assert_eq!(www[0].id, "display_errors");
        assert!(!www[0].why.contains("Applies to"), "{}", www[0].why);
        // custom.ini, judged for the custom pool; the parent's .user.ini is not judged again
        let a = &by["/var/www/a"].findings;
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0].id, "session.cookie_httponly");
        assert_eq!(a[0].source.as_deref(), Some("/var/www/a/custom.ini:1"));
        // a folder with both files: each pool judges only its own name
        write(r, "var/www/b/.user.ini", "log_errors = Off\n");
        write(r, "var/www/b/custom.ini", "session.cookie_httponly = 0\n");
        let both = [
            ctx("pool [plain]", base(SAFE), &[]),
            ctx(
                "pool [custom]",
                base(&format!("{SAFE}user_ini.filename = custom.ini\n")),
                &[],
            ),
        ];
        let (rep, _) = run(r, &both);
        let b = rep.iter().find(|f| f.dir == "/var/www/b").unwrap();
        let mut seen: Vec<(&str, bool)> = b
            .findings
            .iter()
            .map(|f| (f.id.as_str(), f.why.contains("Applies to pool [plain]")))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [("log_errors", true), ("session.cookie_httponly", false)]
        );
    }

    #[test]
    fn opcache_can_be_turned_off_but_not_on() {
        let path = "/w/.user.ini".to_string();
        let chain = [(".user.ini".to_string(), path.clone())];
        let c = ctx("p", base("opcache.enable = 0\n"), &[]);
        let texts: BTreeMap<String, String> =
            [(path.clone(), "opcache.enable = 1\n".to_string())].into();
        let (eff, _) = apply(&c, &chain, &texts);
        assert_eq!(eff.get("opcache.enable").unwrap().value, "0");
        let c = ctx("p", base("opcache.enable = 1\n"), &[]);
        let texts: BTreeMap<String, String> = [(path, "opcache.enable = 0\n".to_string())].into();
        let (eff, _) = apply(&c, &chain, &texts);
        assert_eq!(eff.get("opcache.enable").unwrap().value, "0");
        assert!(matches!(
            eff.get("opcache.enable").unwrap().origin,
            Origin::File { .. }
        ));
    }

    #[test]
    #[cfg(unix)]
    fn folder_links_are_not_walked() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "srv/other/.user.ini", "display_errors = On\n");
        write(r, "var/www/index.php", "");
        std::os::unix::fs::symlink(r.join("srv/other"), r.join("var/www/linked")).unwrap();
        let (rep, gaps) = run(r, &[ctx("pool [www]", base(SAFE), &[])]);
        assert!(
            rep.is_empty(),
            "{:?}",
            rep.iter().map(|f| &f.dir).collect::<Vec<_>>()
        );
        assert!(
            gaps.iter().any(|g| g.contains("1 link(s) to folders")),
            "{gaps:?}"
        );
    }
}

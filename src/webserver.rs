//! PHP settings made in the web server's own configuration: `php_value`, `php_flag`,
//! `php_admin_value` and `php_admin_flag` in Apache's files (mod_php), and `fastcgi_param
//! PHP_VALUE` / `PHP_ADMIN_VALUE` in nginx's (PHP-FPM only; php-cgi does not know them). They win over php.ini.
//!
//! Which site a line belongs to is not worked out: each line is judged on its own, with its
//! file and line number.

use crate::audit::Part;
use crate::checks::{self, Finding, Severity};
use crate::config::{self, Effective, Origin, Setting};
use crate::fs::Fs;
use crate::ini::{self, Known, Reader};
use crate::layout::Sapi;
use crate::userini::{Mode, mode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Server {
    Apache,
    Nginx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    key: String,
    value: String,
    line: usize,
    /// `php_admin_value`, `php_admin_flag` or `PHP_ADMIN_VALUE`.
    admin: bool,
    /// The directive, as the report names it.
    by: &'static str,
    unresolved: Vec<String>,
}

/// The files each server reads in its packaged setups; links (sites-enabled) are followed.
fn files(fs: &Fs, server: Server, gaps: &mut Vec<String>) -> Vec<String> {
    let patterns: &[&str] = match server {
        Server::Apache => &[
            "/etc/apache2/apache2.conf",
            "/etc/apache2/mods-enabled/*.conf",
            "/etc/apache2/conf-enabled/*.conf",
            "/etc/apache2/sites-enabled/*.conf",
            "/etc/apache2/conf.d/*.conf",
            "/etc/apache2/vhosts.d/*.conf",
            "/etc/httpd/conf/httpd.conf",
            "/etc/httpd/conf/extra/*.conf",
            "/etc/httpd/conf.d/*.conf",
        ],
        Server::Nginx => &[
            "/etc/nginx/nginx.conf",
            "/etc/nginx/fastcgi_params",
            "/etc/nginx/fastcgi.conf",
            "/etc/nginx/conf.d/*.conf",
            "/etc/nginx/default.d/*.conf",
            "/etc/nginx/http.d/*.conf",
            "/etc/nginx/snippets/*",
            "/etc/nginx/sites-enabled/*",
        ],
    };
    let mut out = Vec::new();
    for p in patterns {
        match fs.glob(p) {
            Ok(v) => out.extend(v),
            Err(why) => gaps.push(format!("{p}: {why}")),
        }
    }
    out
}

/// One part per file that sets PHP settings worth saying something about.
pub fn audit(fs: &Fs, server: Server, gaps: &mut Vec<String>) -> Vec<Part> {
    let mut out = Vec::new();
    for file in files(fs, server, gaps) {
        let text = match fs.read(&file) {
            Ok(t) => t,
            Err(why) => {
                gaps.push(format!("{file}: {why}"));
                continue;
            }
        };
        let lines = match server {
            Server::Apache => apache(&text),
            Server::Nginx => nginx(&text),
        };
        if lines.is_empty() {
            continue;
        }
        let mut findings: Vec<Finding> = Vec::new();
        for f in lines.iter().flat_map(|l| judge(server, &file, l)) {
            if !findings.contains(&f) {
                findings.push(f);
            }
        }
        findings.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));
        out.push(Part {
            title: match server {
                Server::Apache => format!("PHP settings in Apache's {file}"),
                Server::Nginx => format!("PHP settings in nginx's {file}"),
            },
            sapi: match server {
                Server::Apache => Sapi::Apache,
                Server::Nginx => Sapi::Fpm,
            },
            files: vec![file],
            installed: true,
            findings,
            ..Part::default()
        });
    }
    out
}

fn judge(server: Server, file: &str, l: &Line) -> Vec<Finding> {
    let origin = Origin::WebServer {
        file: file.to_string(),
        line: l.line,
        by: l.by.to_string(),
    };
    let nothing = |severity, why: &str, fix: &str| {
        vec![Finding {
            id: "webserver.no-effect".into(),
            severity,
            title: format!("{} here does nothing", l.key),
            why: why.into(),
            fix: fix.into(),
            setting: Some(l.key.clone()),
            value: Some(config::shown(&l.key, &l.value)),
            source: Some(origin.describe()),
        }]
    };
    if server == Server::Apache && matches!(l.key.as_str(), "disable_functions" | "disable_classes")
    {
        return nothing(
            Severity::Medium,
            "PHP turns functions off only when it starts, from php.ini. Set here, they all stay usable, although it looks as if they were off.",
            "Set it in php.ini or its scan folder, and remove the line here.",
        );
    }
    // Only Apache asks PHP whether the setting may change here. PHP-FPM changes any setting
    // (fpm_php.c, fpm_php_zend_ini_alter_master).
    if server == Server::Apache && !l.admin && mode(&l.key) == Some(Mode::System) {
        return nothing(
            Severity::Info,
            &format!(
                "PHP accepts this setting only as an admin value, not with {}.",
                l.by
            ),
            "Use the admin form of the directive, or remove the line.",
        );
    }
    let mut e = Effective::default();
    e.set.insert(
        l.key.clone(),
        Setting {
            value: l.value.clone(),
            raw: l.value.clone(),
            origin,
            unresolved: l.unresolved.clone(),
        },
    );
    let sapi = match server {
        Server::Apache => Sapi::Apache,
        Server::Nginx => Sapi::Fpm,
    };
    let mut found = checks::settings(&e, sapi, None);
    // Everything else in `e` is a built-in default, judged where it really applies.
    // PHP-FPM adds disable_functions to php.ini's, so one line does not say what is left open.
    found.retain(|f| f.setting.as_deref() == Some(&l.key) && f.id != "disable_functions.partial");
    found
}

/// Apache's `php_*` directives. A backslash at the end of a line continues it.
fn apache(text: &str) -> Vec<Line> {
    let mut out = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((i, first)) = lines.next() {
        let mut whole = first.to_string();
        while whole.ends_with('\\') {
            whole.pop();
            match lines.next() {
                Some((_, more)) => whole.push_str(more),
                None => break,
            }
        }
        let mut words = apache_words(&whole).into_iter();
        let Some(directive) = words.next() else {
            continue;
        };
        let (admin, flag, by) = match directive.to_ascii_lowercase().as_str() {
            "php_value" => (false, false, "php_value"),
            "php_flag" => (false, true, "php_flag"),
            "php_admin_value" => (true, false, "php_admin_value"),
            "php_admin_flag" => (true, true, "php_admin_flag"),
            _ => continue,
        };
        let (Some(key), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        // sapi/apache2handler/apache_config.c: a flag is "1" for on or 1, otherwise "0"; the
        // value "none" is an empty one.
        let value = match flag {
            true if value.eq_ignore_ascii_case("on") || value.starts_with('1') => "1".into(),
            true => "0".into(),
            false if value.eq_ignore_ascii_case("none") => String::new(),
            false => value,
        };
        // Apache fills in ${NAME} itself, from Define or its environment.
        let unresolved = variables(&value, "${", '}');
        out.push(Line {
            key,
            value,
            line: i + 1,
            admin,
            by,
            unresolved,
        });
    }
    out
}

/// Words separated by blanks; quotes keep blanks. `#` starts a comment only as the first sign.
fn apache_words(line: &str) -> Vec<String> {
    let line = line.trim();
    if line.starts_with(['#', '<']) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut word = String::new();
        if c == '"' || c == '\'' {
            chars.next();
            while let Some(x) = chars.next() {
                match x {
                    '\\' if chars.peek() == Some(&c) => word.extend(chars.next()),
                    x if x == c => break,
                    x => word.push(x),
                }
            }
        } else {
            while let Some(x) = chars.next_if(|x| !x.is_whitespace()) {
                word.push(x);
            }
        }
        out.push(word);
    }
    out
}

fn variables(value: &str, open: &str, close: char) -> Vec<String> {
    value
        .split(open)
        .skip(1)
        .filter_map(|rest| rest.split_once(close))
        .map(|(name, _)| name.to_string())
        .collect()
}

/// nginx's `fastcgi_param PHP_VALUE "a=1 \n b=2";`, whose value PHP reads as INI text.
fn nginx(text: &str) -> Vec<Line> {
    let mut out = Vec::new();
    let mut words: Vec<(String, usize)> = Vec::new();
    let mut word: Option<(String, usize)> = None;
    let mut line = 1;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => {
                line += 1;
                words.extend(word.take());
            }
            c if c.is_whitespace() => words.extend(word.take()),
            '#' if word.is_none() => while chars.next_if(|x| *x != '\n').is_some() {},
            '"' | '\'' if word.is_none() => {
                let start = line;
                let mut text = String::new();
                while let Some(x) = chars.next() {
                    match x {
                        // ngx_conf_read_token: \" \' \\ \t \r \n are turned into the sign.
                        '\\' => match chars.next() {
                            Some('n') => text.push('\n'),
                            Some('t') => text.push('\t'),
                            Some('r') => text.push('\r'),
                            Some(q @ ('"' | '\'' | '\\')) => text.push(q),
                            Some(other) => text.extend(['\\', other]),
                            None => {}
                        },
                        x if x == c => break,
                        x => {
                            line += usize::from(x == '\n');
                            text.push(x);
                        }
                    }
                }
                words.push((text, start));
            }
            ';' | '{' | '}' => {
                words.extend(word.take());
                if c == ';' {
                    nginx_directive(&words, &mut out);
                }
                words.clear();
            }
            c => word.get_or_insert((String::new(), line)).0.push(c),
        }
    }
    out
}

fn nginx_directive(words: &[(String, usize)], out: &mut Vec<Line>) {
    let [(name, line), (param, _), (value, _), ..] = words else {
        return;
    };
    let (admin, by) = match param.as_str() {
        "PHP_VALUE" => (false, "PHP_VALUE"),
        "PHP_ADMIN_VALUE" => (true, "PHP_ADMIN_VALUE"),
        _ => return,
    };
    if name != "fastcgi_param" {
        return;
    }
    for e in ini::parse(&format!("{value}\n"), Reader::UserIni, &Known::new()).entries {
        // nginx fills in $name for each request.
        let mut unresolved = e.unresolved;
        unresolved.extend(e.value.split('$').skip(1).map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect()
        }));
        out.push(Line {
            key: e.key,
            value: e.value,
            line: *line,
            admin,
            by,
            unresolved,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(v: &[Line]) -> Vec<(&str, &str, usize, bool)> {
        v.iter()
            .map(|l| (l.key.as_str(), l.value.as_str(), l.line, l.admin))
            .collect()
    }

    #[test]
    fn apache_directives() {
        let v = apache(
            "<VirtualHost *:80>\n  # php_flag display_errors on\n  php_flag display_errors on\n  PHP_Admin_Value open_basedir \"/srv/a b:/tmp\"\n  php_value auto_prepend_file none\n  php_admin_value \\\n    memory_limit -1\n  php_admin_flag engine Off\n</VirtualHost>\n",
        );
        assert_eq!(
            keys(&v),
            [
                ("display_errors", "1", 3, false),
                ("open_basedir", "/srv/a b:/tmp", 4, true),
                ("auto_prepend_file", "", 5, false),
                ("memory_limit", "-1", 6, true),
                ("engine", "0", 8, true),
            ]
        );
    }

    #[test]
    fn nginx_parameters() {
        let v = nginx(
            "server {\n  # fastcgi_param PHP_VALUE \"a=1\";\n  location ~ \\.php$ {\n    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n    fastcgi_param PHP_VALUE \"display_errors=on \\n memory_limit=64M\";\n    fastcgi_param PHP_ADMIN_VALUE \"open_basedir=$document_root/:/tmp/\";\n  }\n}\n",
        );
        assert_eq!(
            keys(&v),
            [
                ("display_errors", "1", 5, false),
                ("memory_limit", "64M", 5, false),
                ("open_basedir", "$document_root/:/tmp/", 6, true),
            ]
        );
        assert_eq!(v[2].unresolved, ["document_root"]);
    }

    #[test]
    fn each_line_is_judged_on_its_own() {
        let j = |server, key: &str, value: &str, admin| {
            let l = Line {
                key: key.into(),
                value: value.into(),
                line: 7,
                admin,
                by: "php_value",
                unresolved: vec![],
            };
            judge(server, "/etc/x.conf", &l)
                .into_iter()
                .map(|f| (f.id, f.severity, f.source.unwrap()))
                .collect::<Vec<_>>()
        };
        let source = "/etc/x.conf:7 (php_value)".to_string();
        assert_eq!(
            j(Server::Apache, "display_errors", "1", false),
            [("display_errors".into(), Severity::High, source.clone())]
        );
        assert!(j(Server::Apache, "display_errors", "0", false).is_empty());
        assert!(j(Server::Apache, "engine", "0", true).is_empty());
        assert_eq!(
            j(Server::Apache, "disable_functions", "exec", true),
            [(
                "webserver.no-effect".into(),
                Severity::Medium,
                source.clone()
            )]
        );
        assert_eq!(
            j(Server::Apache, "allow_url_include", "1", false),
            [("webserver.no-effect".into(), Severity::Info, source)]
        );
        // Seen on a live PHP-FPM 8.4: PHP_VALUE does turn it on.
        assert_eq!(
            j(Server::Nginx, "allow_url_include", "1", false)[0].1,
            Severity::High
        );
        assert!(j(Server::Nginx, "disable_functions", "exec", true).is_empty());
        assert_eq!(
            j(Server::Nginx, "allow_url_include", "1", true)[0].1,
            Severity::High
        );
    }
}

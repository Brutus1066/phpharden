//! `phpharden fix`: the settings to change, as INI text ready to be saved. Nothing is written:
//! the lines say where they belong, and what could break is left as a comment to decide on.

use crate::audit::{Audit, Part};
use crate::checks::{Finding, Severity};
use std::fmt::Write as _;

/// The line for a finding, and what to check first when it can break a site.
fn line(id: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match id {
        "display_errors" => ("display_errors = Off", None),
        "display_startup_errors" => ("display_startup_errors = Off", None),
        "log_errors" => ("log_errors = On", None),
        "expose_php" => ("expose_php = Off", None),
        "allow_url_include" => ("allow_url_include = Off", None),
        "enable_dl" => ("enable_dl = Off", None),
        "register_argc_argv" => ("register_argc_argv = Off", None),
        "zend.assertions" => ("zend.assertions = -1", None),
        "zend.exception_ignore_args" => ("zend.exception_ignore_args = On", None),
        "mail.add_x_header" => ("mail.add_x_header = Off", None),
        "phar.readonly" => ("phar.readonly = On", None),
        "memory_limit" => ("memory_limit = 128M", None),
        "max_execution_time" => ("max_execution_time = 30", None),
        "xdebug.debug" | "xdebug.loaded" => ("xdebug.mode = off", None),
        "opcache.validate_permission" => ("opcache.validate_permission = On", None),
        "session.cookie_httponly" => ("session.cookie_httponly = On", None),
        "session.use_strict_mode" => ("session.use_strict_mode = On", None),
        "session.use_only_cookies" => ("session.use_only_cookies = On", None),
        "session.use_trans_sid" => ("session.use_trans_sid = Off", None),
        "session.cookie_samesite" => ("session.cookie_samesite = Lax", None),
        "session.cookie_secure" => (
            "session.cookie_secure = On",
            Some(
                "only when every site here is served over HTTPS: logins stop working over plain http",
            ),
        ),
        "cgi.fix_pathinfo" => (
            "cgi.fix_pathinfo = 0",
            Some("only when no site uses addresses like /index.php/page"),
        ),
        "cgi.force_redirect" => (
            "cgi.force_redirect = On",
            Some("not with IIS, which needs it off"),
        ),
        _ => return None,
    })
}

pub fn text(a: &Audit) -> String {
    let mut s = String::from(
        "; What phpharden would change. Nothing has been written: check each part and save it yourself.\n",
    );
    let mut any = false;
    for i in &a.installs {
        for p in i.parts.iter().filter(|p| p.installed) {
            any |= part(&mut s, &i.name, p);
        }
        let left: Vec<&Finding> = i.findings.iter().filter(|f| worth(f)).collect();
        any |= other(&mut s, &i.name, &left);
    }
    for p in &a.web_server {
        let left: Vec<&Finding> = p.findings.iter().filter(|f| worth(f)).collect();
        any |= other(&mut s, &p.title, &left);
    }
    if !any {
        s.push_str("; Nothing to change.\n");
    }
    s
}

fn worth(f: &Finding) -> bool {
    f.severity < Severity::Info
}

fn part(s: &mut String, php: &str, p: &Part) -> bool {
    // A pool's own line wins over php.ini, so it has to be changed where it stands.
    let (ini, elsewhere): (Vec<&Finding>, Vec<&Finding>) = p
        .findings
        .iter()
        .filter(|f| worth(f))
        .partition(|f| p.pool.is_none() && p.effective.is_some() && line(&f.id).is_some());
    if !ini.is_empty() {
        let _ = writeln!(s, "\n; ==== {php}, {}", p.title);
        let _ = match &p.drop_in {
            Some(file) => writeln!(s, "; Save as {file} and restart this part of PHP."),
            None => writeln!(
                s,
                "; Change these lines in {} and restart this part of PHP.",
                p.files.first().map_or("php.ini", |f| f.as_str())
            ),
        };
        for f in &ini {
            match line(&f.id) {
                Some((l, None)) => {
                    let _ = writeln!(s, "{l}");
                }
                Some((l, Some(check))) => {
                    let _ = writeln!(s, "; Decide: {check}.\n;{l}");
                }
                None => {}
            }
        }
    }
    let rest = other(s, &format!("{php}, {}", p.title), &elsewhere);
    !ini.is_empty() || rest
}

/// What no line in php.ini can change: said as comments, with the place.
fn other(s: &mut String, title: &str, v: &[&Finding]) -> bool {
    if v.is_empty() {
        return false;
    }
    let _ = writeln!(s, "\n; ==== {title}: change by hand");
    for f in v {
        let at = f
            .source
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        let _ = writeln!(s, "; {}{at}\n;   {}", f.title, f.fix.replace('\n', " "));
    }
    true
}

/// A file name in the scan folder that PHP reads after all the others there.
pub fn drop_in(names: &[String]) -> &'static str {
    ["99-hardening.ini", "zz-hardening.ini", "zzz-hardening.ini"]
        .into_iter()
        .find(|n| {
            names
                .iter()
                .filter(|x| x.ends_with(".ini"))
                .all(|x| x.as_str() < *n)
        })
        .unwrap_or("zzzz-hardening.ini")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ini::{self, Known, Reader};

    #[test]
    fn read_last() {
        let v = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            drop_in(&v(&["10-opcache.ini", "20-a.ini", "zz.txt"])),
            "99-hardening.ini"
        );
        assert_eq!(drop_in(&v(&["99-site.ini"])), "zz-hardening.ini");
        assert_eq!(
            drop_in(&v(&["docker-php-ext-sodium.ini"])),
            "zz-hardening.ini"
        );
    }

    #[test]
    fn the_text_is_settings_php_can_read() {
        let t = text(&crate::demo::audit());
        let p = ini::parse(&t, Reader::PhpIni, &Known::new());
        assert_eq!(p.problem, None, "{t}");
        assert!(
            p.entries
                .iter()
                .any(|e| e.key == "expose_php" && e.value.is_empty())
        );
        // The shop's open port is not a php.ini setting: said, not set.
        assert!(
            t.contains("; PHP-FPM listens on every network address"),
            "{t}"
        );
    }
}

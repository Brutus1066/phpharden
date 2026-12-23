//! The rules. Each finding says what PHP really uses, where that comes from, why it matters
//! and what to change. Values that depend on how PHP is started (`${VAR}`) are said to be
//! unknown instead of judged.

use crate::config::{self, Effective, Origin, Setting};
use crate::fpm::{Fpm, Pool, Value};
use crate::ini;
use crate::layout::Sapi;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub why: String,
    pub fix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Where the value comes from: "file:line", or PHP's built-in default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl Finding {
    fn new(id: &str, severity: Severity, title: &str, why: &str, fix: &str) -> Finding {
        Finding {
            id: id.into(),
            severity,
            title: title.into(),
            why: why.into(),
            fix: fix.into(),
            setting: None,
            value: None,
            source: None,
        }
    }

    fn at(mut self, key: &str, s: &Setting) -> Finding {
        self.setting = Some(key.into());
        self.value = Some(config::shown_setting(key, s));
        self.source = Some(s.origin.describe());
        self
    }

    fn at_pool(mut self, key: &str, value: &str, file: &str, line: usize) -> Finding {
        self.setting = Some(key.into());
        self.value = Some(if value.is_empty() {
            "(empty)".into()
        } else {
            value.into()
        });
        self.source = Some(format!("{file}:{line}"));
        self
    }
}

fn on(s: &Setting) -> bool {
    ini::truthy(&s.value)
}

/// display_errors also takes "stderr" and "stdout" (main/main.c, php_get_display_errors_mode).
fn display_mode(v: &str) -> DisplayMode {
    let t = v.trim().to_ascii_lowercase();
    match t.as_str() {
        "on" | "yes" | "true" | "stdout" => DisplayMode::Stdout,
        "stderr" => DisplayMode::Stderr,
        _ => match ini::leading_number(&t) {
            0 => DisplayMode::Off,
            2 => DisplayMode::Stderr,
            _ => DisplayMode::Stdout,
        },
    }
}

#[derive(PartialEq)]
enum DisplayMode {
    Off,
    Stdout,
    Stderr,
}

/// The checks for one part of PHP with its effective settings.
pub fn settings(e: &Effective, sapi: Sapi, version: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    let web = sapi.web();
    let get = |k: &str| e.get(k);
    for (file, line, why) in &e.broken {
        let mut f = Finding::new(
            "ini.syntax",
            Severity::Medium,
            "PHP stops reading a settings file halfway",
            &format!(
                "{file}, line {line}: {why}. Every setting after it in this file is not used, whatever it says."
            ),
            "Correct the line, then restart PHP and run phpharden again: the settings after it will count.",
        );
        f.setting = Some("line".into());
        f.value = Some(line.to_string());
        f.source = Some(format!("{file}:{line}"));
        out.push(f);
    }
    // Values that come from the environment are not judged.
    let mut unknown = |k: &str, s: &Setting, out: &mut Vec<Finding>| -> bool {
        if s.unresolved.is_empty() {
            return false;
        }
        out.push(
            Finding::new(
                &format!("{k}.unknown"),
                Severity::Info,
                &format!("{k} depends on how PHP is started"),
                &format!("It is set from the environment variable(s) {}, which phpharden cannot see.", s.unresolved.join(", ")),
                "Check the value where PHP is started (the service file, the container's environment).",
            )
            .at(k, s),
        );
        true
    };

    if web
        && let Some(s) = get("display_errors")
        && !unknown("display_errors", &s, &mut out)
        && display_mode(&s.value) == DisplayMode::Stdout
    {
        out.push(
            Finding::new(
                "display_errors",
                Severity::High,
                "Error messages are shown to visitors",
                "PHP errors are printed into the page: file paths, SQL, parts of code and sometimes passwords end up in front of anyone who can make an error happen.",
                "display_errors = Off, and log_errors = On to keep them in the log.",
            )
            .at("display_errors", &s),
        );
    }
    if web
        && let Some(s) = get("display_startup_errors")
        && !unknown("display_startup_errors", &s, &mut out)
        && display_mode(&s.value) == DisplayMode::Stdout
    {
        out.push(
            Finding::new(
                "display_startup_errors",
                Severity::Low,
                "Errors while PHP starts are shown",
                "Problems loading extensions or settings are printed into the output, with paths.",
                "display_startup_errors = Off",
            )
            .at("display_startup_errors", &s),
        );
    }
    if web
        && let Some(s) = get("log_errors")
        && !unknown("log_errors", &s, &mut out)
        && !on(&s)
    {
        out.push(
            Finding::new(
                "log_errors",
                Severity::Low,
                "Errors are not written to a log",
                "Without a log, errors and attacks that cause them leave no trace.",
                "log_errors = On (and error_log = a file the PHP user can write, or leave it empty for the web server's log).",
            )
            .at("log_errors", &s),
        );
    }
    if web
        && let Some(s) = get("expose_php")
        && !unknown("expose_php", &s, &mut out)
        && on(&s)
    {
        out.push(
            Finding::new(
                "expose_php",
                Severity::Low,
                "Every response says which PHP version runs",
                "PHP adds an X-Powered-By: PHP/<version> header, which tells scanners which known bugs to try.",
                "expose_php = Off",
            )
            .at("expose_php", &s),
        );
    }
    if let Some(s) = get("allow_url_include")
        && !unknown("allow_url_include", &s, &mut out)
        && on(&s)
    {
        out.push(
            Finding::new(
                "allow_url_include",
                Severity::High,
                "include and require can load code from a web address",
                "A script that includes a file named by a visitor then runs code from any server: the classic remote file inclusion. PHP has warned that this setting is deprecated since 7.4.",
                "allow_url_include = Off",
            )
            .at("allow_url_include", &s),
        );
    }
    if web
        && let Some(s) = get("allow_url_fopen")
        && !unknown("allow_url_fopen", &s, &mut out)
        && on(&s)
    {
        out.push(
            Finding::new(
                "allow_url_fopen",
                Severity::Info,
                "Scripts can open web addresses like files",
                "Many applications need it (fetching feeds, APIs). With a bug that lets visitors choose a file name it helps server-side request forgery.",
                "allow_url_fopen = Off if no application needs it.",
            )
            .at("allow_url_fopen", &s),
        );
    }
    // dl() exists only for the command line, php-cgi and embedded PHP (removed from FPM in 7.0).
    if matches!(sapi, Sapi::Cgi | Sapi::Shared)
        && let Some(s) = get("enable_dl")
        && !unknown("enable_dl", &s, &mut out)
        && on(&s)
    {
        let sev = if sapi == Sapi::Cgi {
            Severity::Medium
        } else {
            Severity::Low
        };
        out.push(
            Finding::new(
                "enable_dl",
                sev,
                "Scripts can load PHP extensions with dl()",
                "With php-cgi (and the command line) a script can load any extension file it can reach, which gets around disable_functions.",
                "enable_dl = Off",
            )
            .at("enable_dl", &s),
        );
    }
    if web
        && let Some(s) = get("zend.assertions")
        && !unknown("zend.assertions", &s, &mut out)
        && ini::leading_number(&s.value) > 0
    {
        out.push(
            Finding::new(
                "zend.assertions",
                Severity::Low,
                "assert() code runs in production",
                "Assertion code is compiled and run; it is meant for development and can slow pages or show internals.",
                "zend.assertions = -1 (set it in php.ini: it cannot be changed to or from -1 at run time).",
            )
            .at("zend.assertions", &s),
        );
    }
    if web
        && let Some(s) = get("zend.exception_ignore_args")
        && !unknown("zend.exception_ignore_args", &s, &mut out)
        && !on(&s)
    {
        out.push(
            Finding::new(
                "zend.exception_ignore_args",
                Severity::Low,
                "Stack traces include function arguments",
                "Passwords, tokens and personal data passed to functions show up in logs and error pages.",
                "zend.exception_ignore_args = On",
            )
            .at("zend.exception_ignore_args", &s),
        );
    }
    if web
        && let Some(s) = get("mail.add_x_header")
        && !unknown("mail.add_x_header", &s, &mut out)
        && on(&s)
    {
        out.push(
            Finding::new(
                "mail.add_x_header",
                Severity::Low,
                "Sent mail names the script that sent it",
                "An X-PHP-Originating-Script header gives away script names and the user id.",
                "mail.add_x_header = Off",
            )
            .at("mail.add_x_header", &s),
        );
    }
    if web
        && let Some(s) = get("phar.readonly")
        && !unknown("phar.readonly", &s, &mut out)
        && !on(&s)
    {
        out.push(
            Finding::new(
                "phar.readonly",
                Severity::Low,
                "Scripts can write phar archives",
                "Phar files can be made to run code when read; writing them is only needed to build them.",
                "phar.readonly = On",
            )
            .at("phar.readonly", &s),
        );
    }

    if web
        && let Some(s) = get("register_argc_argv")
        && !unknown("register_argc_argv", &s, &mut out)
        && on(&s)
        // PHP 8.5 turned it off by default: without the version the default is not known.
        && (!s.origin.is_default() || version.is_some())
    {
        out.push(
            Finding::new(
                "register_argc_argv",
                Severity::Medium,
                "Visitors can pass command-line arguments to scripts",
                "The part of an address after ? becomes $argv. Scripts made for the command line then obey a visitor: attackers have run code this way through PEAR's pearcmd.php and Craft CMS (CVE-2024-56145).",
                "register_argc_argv = Off (the php command always has it on)",
            )
            .at("register_argc_argv", &s),
        );
    }
    if matches!(sapi, Sapi::Cgi | Sapi::Shared)
        && let Some(s) = get("cgi.force_redirect")
        && !unknown("cgi.force_redirect", &s, &mut out)
        && !on(&s)
    {
        out.push(
            Finding::new(
                "cgi.force_redirect",
                if sapi == Sapi::Cgi {
                    Severity::Medium
                } else {
                    Severity::Low
                },
                "php-cgi can be called directly",
                "If php-cgi is inside a folder the web server serves, a visitor can call it by its address and have it read files past the server's own access rules. It has to be off with IIS, and does not matter where php-cgi is not used.",
                "cgi.force_redirect = On, except with IIS.",
            )
            .at("cgi.force_redirect", &s),
        );
    }
    if web
        && let Some(s) = get("mysqli.default_pw")
        && s.unresolved.is_empty()
        && !s.value.is_empty()
    {
        out.push(
            Finding::new(
                "mysqli.default_pw",
                Severity::Medium,
                "A database password is in PHP's settings",
                "Every script of every site can read it with ini_get(), and phpinfo() pages show it.",
                "Remove it, and give each application its own password in its own configuration.",
            )
            .at("mysqli.default_pw", &s),
        );
    }
    for (k, unlimited, title, fix) in [
        (
            "memory_limit",
            "-1",
            "One request may use all of the server's memory",
            "memory_limit = 128M, or what the largest page needs.",
        ),
        (
            "max_execution_time",
            "0",
            "A script may run for ever",
            "max_execution_time = 30, or what the slowest page needs.",
        ),
    ] {
        if web
            && let Some(s) = get(k)
            && !unknown(k, &s, &mut out)
            && ini::leading_number(&s.value).to_string() == unlimited
        {
            out.push(
                Finding::new(
                    k,
                    Severity::Low,
                    title,
                    "A few requests to a slow or hungry page are then enough to stop the server.",
                    fix,
                )
                .at(k, &s),
            );
        }
    }
    if web {
        xdebug(e, &mut out, &mut unknown);
    }

    // Sessions: only for web parts.
    if web {
        session_checks(e, version, &mut out, &mut unknown);
    }

    if matches!(sapi, Sapi::Fpm | Sapi::Cgi)
        && let Some(s) = get("cgi.fix_pathinfo")
        && !unknown("cgi.fix_pathinfo", &s, &mut out)
        && on(&s)
    {
        out.push(
            Finding::new(
                "cgi.fix_pathinfo",
                Severity::Low,
                "PHP runs the nearest existing file for a made-up path",
                "For /upload/photo.jpg/x.php PHP runs photo.jpg as PHP. It matters only if the web server passes such paths to PHP; PHP-FPM's security.limit_extensions stops it for non-.php files.",
                "cgi.fix_pathinfo = 0, or make sure the web server only passes existing .php files (try_files in nginx).",
            )
            .at("cgi.fix_pathinfo", &s),
        );
    }
    for k in ["auto_prepend_file", "auto_append_file"] {
        if let Some(s) = get(k)
            && !s.value.trim().is_empty()
            && !unknown(k, &s, &mut out)
        {
            out.push(
                Finding::new(
                    k,
                    Severity::Info,
                    "A file runs with every script",
                    "Useful for monitoring tools, but also a favourite place to hide a backdoor.",
                    "Make sure the file is one you know, and that only root can change it.",
                )
                .at(k, &s),
            );
        }
    }
    if web {
        for (k, title, why, fix) in [
            (
                "open_basedir",
                "Scripts can open any file the PHP user can read",
                "open_basedir limits PHP's file functions to the folders named. It is a second line of defence, mostly for servers with several sites.",
                "open_basedir = /var/www/site:/tmp (the site's own folders), per site or pool.",
            ),
            (
                "disable_functions",
                "No PHP functions are turned off",
                "Functions that run programs (exec, system, shell_exec, passthru, proc_open, popen) make any bug in a script a way to run commands.",
                "disable_functions = exec,passthru,shell_exec,system,proc_open,popen (if no application needs them).",
            ),
        ] {
            if let Some(s) = get(k)
                && s.value.trim().is_empty()
                && s.unresolved.is_empty()
            {
                out.push(Finding::new(k, Severity::Info, title, why, fix).at(k, &s));
            }
        }
    }
    if web
        && let Some(s) = get("disable_functions")
        && s.unresolved.is_empty()
    {
        let off: Vec<&str> = s.value.split([',', ' ']).map(str::trim).collect();
        let open: Vec<&str> = RUN_PROGRAMS
            .iter()
            .copied()
            .filter(|f| !off.contains(f))
            .collect();
        if !open.is_empty() && open.len() < RUN_PROGRAMS.len() {
            out.push(
                Finding::new(
                    "disable_functions.partial",
                    Severity::Low,
                    "Some functions that run programs are off, others are not",
                    &format!(
                        "{} still can run any command, so turning off the others stops nobody.",
                        open.join(", ")
                    ),
                    &format!(
                        "Add {} to disable_functions, if no application needs them.",
                        open.join(",")
                    ),
                )
                .at("disable_functions", &s),
            );
        }
    }
    if !e.scoped.is_empty() {
        let scopes: Vec<String> = e
            .scoped
            .iter()
            .map(|s| {
                format!(
                    "{} ({} = {})",
                    s.scope,
                    s.key,
                    config::shown(&s.key, &s.value)
                )
            })
            .collect();
        out.push(Finding::new(
            "scoped-settings",
            Severity::Info,
            "Some settings apply only to some sites or folders",
            &format!("[PATH=]/[HOST=] sections change settings for those requests only, and are not judged here: {}.", scopes.join("; ")),
            "Check those values by hand.",
        ));
    }
    out
}

/// PHP's functions that start other programs.
const RUN_PROGRAMS: [&str; 6] = [
    "exec",
    "passthru",
    "shell_exec",
    "system",
    "proc_open",
    "popen",
];

/// Xdebug on a web server (xdebug.org/docs/all_settings, Xdebug 3).
fn xdebug(
    e: &Effective,
    out: &mut Vec<Finding>,
    unknown: &mut dyn FnMut(&str, &Setting, &mut Vec<Finding>) -> bool,
) {
    let loaded = e.extensions.iter().any(|x| {
        x.rsplit(['/', '\\'])
            .next()
            .is_some_and(|name| name.to_ascii_lowercase().contains("xdebug"))
    });
    let Some(mode) = e.get("xdebug.mode").filter(|_| loaded) else {
        return;
    };
    if unknown("xdebug.mode", &mode, out) {
        return;
    }
    let modes: Vec<&str> = mode.value.split(',').map(str::trim).collect();
    if modes.contains(&"debug") {
        let on = |k: &str| {
            e.get(k)
                .filter(|s| s.unresolved.is_empty())
                .is_some_and(|s| ini::truthy(&s.value))
        };
        let (sev, title, why) = if on("xdebug.discover_client_host") {
            (
                Severity::High,
                "Any visitor can debug this server and run code",
                "Xdebug's debugger connects back to whoever makes the request (xdebug.discover_client_host is on). A debugger can run any PHP code.",
            )
        } else {
            (
                Severity::Medium,
                "Xdebug's debugger is on",
                "For a request that asks for it, PHP connects to a debugger at xdebug.client_host and lets it run any code. It also slows every page.",
            )
        };
        out.push(
            Finding::new(
                "xdebug.debug",
                sev,
                title,
                why,
                "Remove Xdebug from the web server's PHP, or set xdebug.mode = off.",
            )
            .at("xdebug.mode", &mode),
        );
    } else if modes.iter().any(|m| !m.is_empty() && *m != "off") {
        out.push(
            Finding::new(
                "xdebug.loaded",
                Severity::Low,
                "Xdebug is loaded",
                "It is made for development: it slows every page, and errors that are shown include the values of variables. An XDEBUG_MODE variable in PHP's environment would replace this mode.",
                "Remove Xdebug from the web server's PHP, or set xdebug.mode = off.",
            )
            .at("xdebug.mode", &mode),
        );
    }
}

fn session_checks(
    e: &Effective,
    version: Option<&str>,
    out: &mut Vec<Finding>,
    unknown: &mut dyn FnMut(&str, &Setting, &mut Vec<Finding>) -> bool,
) {
    let get = |k: &str| e.get(k);
    let rules: [(&str, bool, Severity, &str, &str, &str); 5] = [
        (
            "session.cookie_httponly",
            false,
            Severity::Medium,
            "Scripts in the page can read the session cookie",
            "Any cross-site scripting bug then lets an attacker steal logged-in sessions.",
            "session.cookie_httponly = On",
        ),
        (
            "session.cookie_secure",
            false,
            Severity::Medium,
            "The session cookie is also sent over plain http",
            "Anyone on the network path can copy it from an http request. (Only right if the site is served over HTTPS, which it should be.)",
            "session.cookie_secure = On",
        ),
        (
            "session.use_strict_mode",
            false,
            Severity::Medium,
            "PHP accepts session ids it never handed out",
            "An attacker can give a victim a session id of their choosing and use it after the victim logs in (session fixation).",
            "session.use_strict_mode = On",
        ),
        (
            "session.use_only_cookies",
            false,
            Severity::High,
            "Session ids are accepted from the address",
            "Ids in URLs leak through shared links, logs and Referer headers, and make fixation easy.",
            "session.use_only_cookies = On",
        ),
        (
            "session.use_trans_sid",
            true,
            Severity::High,
            "PHP adds session ids to links",
            "Ids in URLs leak through shared links, logs and Referer headers.",
            "session.use_trans_sid = Off",
        ),
    ];
    for (k, bad_when_on, sev, title, why, fix) in rules {
        if let Some(s) = get(k)
            && !unknown(k, &s, out)
            && on(&s) == bad_when_on
        {
            out.push(Finding::new(k, sev, title, why, fix).at(k, &s));
        }
    }
    if let Some(s) = get("session.cookie_samesite")
        && !unknown("session.cookie_samesite", &s, out)
        && s.value.trim().is_empty()
    {
        out.push(
            Finding::new(
                "session.cookie_samesite",
                Severity::Low,
                "The session cookie has no SameSite rule",
                "Browsers then decide; Lax or Strict blocks most cross-site request forgery that rides on the session.",
                "session.cookie_samesite = Lax (or Strict)",
            )
            .at("session.cookie_samesite", &s),
        );
    }
    // Session id strength: length x bits per character (the defaults give 32 x 4 = 128).
    if let (Some(len), Some(bits)) = (
        get("session.sid_length"),
        get("session.sid_bits_per_character"),
    ) && len.unresolved.is_empty()
        && bits.unresolved.is_empty()
    {
        let strength = ini::leading_number(&len.value) * ini::leading_number(&bits.value);
        let deprecated = version.is_some_and(|v| at_least(v, 8, 4));
        if strength > 0 && strength < 128 {
            let worst = if ini::leading_number(&len.value) * 4 < 128 {
                ("session.sid_length", &len)
            } else {
                ("session.sid_bits_per_character", &bits)
            };
            out.push(
                Finding::new(
                    "session.sid_strength",
                    Severity::Medium,
                    "Session ids are short enough to guess",
                    &format!("{} characters of {} bits give {strength} bits; 128 is the least to use.", len.value, bits.value),
                    "Remove session.sid_length and session.sid_bits_per_character (the defaults give 128 bits).",
                )
                .at(worst.0, worst.1),
            );
        } else if deprecated {
            for (k, s) in [
                ("session.sid_length", &len),
                ("session.sid_bits_per_character", &bits),
            ] {
                if !s.origin.is_default() {
                    out.push(
                        Finding::new(
                            &format!("{k}.deprecated"),
                            Severity::Info,
                            &format!("{k} is deprecated since PHP 8.4"),
                            "PHP 8.4 warns about it at start-up; PHP 9 removes it.",
                            &format!("Remove {k}."),
                        )
                        .at(k, s),
                    );
                }
            }
        }
    }
    if let Some(s) = get("session.save_path")
        && s.value.trim().is_empty()
        && s.unresolved.is_empty()
    {
        out.push(
            Finding::new(
                "session.save_path",
                Severity::Info,
                "Sessions are kept in the system's temporary folder",
                "Every program and user on the server can list (and with a bad umask read) session files there.",
                "session.save_path = a folder only the PHP user can read (Debian and RHEL packages do this).",
            )
            .at("session.save_path", &s),
        );
    }
}

/// "8.4" or "8.4.1" is at least major.minor.
pub fn at_least(v: &str, major: i64, minor: i64) -> bool {
    let mut p = v.split('.').map(ini::leading_number);
    let (a, b) = (p.next().unwrap_or(0), p.next().unwrap_or(0));
    (a, b) >= (major, minor)
}

/// An FPM pool's own settings: where it listens, as whom, what it shows.
pub fn pool(p: &Pool, docker: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    // A value set from an environment variable is not judged: FPM fills it in at start.
    let mut unknown: Vec<(&'static str, &Value)> = Vec::new();
    let mut known = |k: &'static str| -> Option<&Value> {
        let v = p.get(k)?;
        if v.unresolved.is_empty() {
            return Some(v);
        }
        unknown.push((k, v));
        None
    };
    let user_v = known("user");
    let user = user_v.map(|v| v.value.clone()).unwrap_or_default();
    let allowed = match p.get("listen.allowed_clients") {
        Some(v) if !v.unresolved.is_empty() => {
            Some(v.value.trim().to_string() + " (from the environment)")
        }
        Some(v) => Some(v.value.trim().to_string()).filter(|v| !v.is_empty()),
        None => None,
    };
    let listen = known("listen");
    let mode = known("listen.mode");
    let group_v = known("group");
    let limit = known("security.limit_extensions");
    let status = known("pm.status_path");
    let clear_env = known("clear_env");
    if let Some(l) = listen {
        match listen_kind(&l.value) {
            Listen::Everywhere(port) => {
                let (sev, extra) = match &allowed {
                    Some(a) => (
                        Severity::Medium,
                        format!(
                            " listen.allowed_clients limits it to {a}, which FPM checks by address only."
                        ),
                    ),
                    None => (Severity::High, String::new()),
                };
                let docker_note = if docker {
                    format!(
                        " The official Docker image is set up this way on purpose: it is safe only if port {port} is not published outside the container network (no -p {port}:{port})."
                    )
                } else {
                    String::new()
                };
                out.push(
                    Finding::new(
                        "fpm.listen",
                        sev,
                        "PHP-FPM listens on every network address",
                        &format!(
                            "Anyone who can reach port {port} can send FastCGI requests straight to PHP, with their own settings (PHP_VALUE), and run code as {}.{extra}{docker_note}",
                            if user.is_empty() { "the pool's user".into() } else { format!("user {user}") }
                        ),
                        "listen = 127.0.0.1:9000 or a socket such as /run/php/php-fpm.sock, or a firewall rule that allows only the web server.",
                    )
                    .at_pool("listen", &l.value, &l.file, l.line),
                );
            }
            Listen::Address(addr) if allowed.is_none() => {
                out.push(
                    Finding::new(
                        "fpm.listen",
                        Severity::Medium,
                        "PHP-FPM listens on a network address",
                        &format!("Every computer that can reach {addr} can send FastCGI requests straight to PHP and run code as the pool's user."),
                        "listen.allowed_clients = the web server's address, and a firewall rule.",
                    )
                    .at_pool("listen", &l.value, &l.file, l.line),
                );
            }
            // FPM creates the socket with this mode (fpm_sockets.c) and adds listen.acl_*
            // entries on top of it (fpm_unix.c), so ACLs do not take the other users' bits
            // away. Connecting needs write permission.
            Listen::Socket => {
                let bits = mode
                    .map(|m| u32::from_str_radix(m.value.trim(), 8).unwrap_or(0o660))
                    .unwrap_or(0o660);
                if bits & 0o002 != 0
                    && let Some(m) = mode
                {
                    out.push(
                        Finding::new(
                            "fpm.listen.mode",
                            Severity::High,
                            "Any user on the server can use PHP-FPM's socket",
                            &format!(
                                "With mode {:o} every local account (other sites, a hacked service) can send FastCGI requests and run code as {}.",
                                bits,
                                if user.is_empty() { "the pool's user".into() } else { format!("user {user}") }
                            ),
                            "listen.mode = 0660 with listen.owner/listen.group set to the web server's user (or listen.acl_users). ACLs add to the mode; they do not replace it.",
                        )
                        .at_pool("listen.mode", &m.value, &m.file, m.line),
                    );
                }
            }
            _ => {}
        }
    }
    for (k, v) in [("user", user_v), ("group", group_v)] {
        if let Some(v) = v
            && (v.value.trim() == "root" || v.value.trim() == "0")
        {
            out.push(
                Finding::new(
                    &format!("fpm.{k}"),
                    Severity::High,
                    &format!("The pool is set to run scripts with {k} root"),
                    "PHP-FPM refuses to start such a pool unless it is started with --allow-to-run-as-root (-R). If this PHP-FPM is running, it was, and any bug in any script gives full control of the server.",
                    &format!("{k} = a user of its own for the site (such as www-data)."),
                )
                .at_pool(k, &v.value, &v.file, v.line),
            );
        }
    }
    if let Some(v) = limit {
        let exts: Vec<&str> = v.value.split_whitespace().collect();
        const PHP: [&str; 8] = [
            ".php", ".phar", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml",
        ];
        let other: Vec<&str> = exts
            .iter()
            .copied()
            .filter(|e| !PHP.contains(&e.to_ascii_lowercase().as_str()))
            .collect();
        if exts.is_empty() {
            out.push(
                Finding::new(
                    "fpm.limit_extensions",
                    Severity::Medium,
                    "PHP-FPM runs any file as PHP",
                    "An empty security.limit_extensions removes the check: an uploaded picture with PHP code inside can be run if the web server is tricked into passing it.",
                    "security.limit_extensions = .php (remove the line for the default .php .phar).",
                )
                .at_pool("security.limit_extensions", &v.value, &v.file, v.line),
            );
        } else if !other.is_empty() {
            out.push(
                Finding::new(
                    "fpm.limit_extensions",
                    Severity::Medium,
                    "PHP-FPM runs files that are not PHP",
                    &format!("security.limit_extensions allows {}: such files (often uploads) can be run as PHP.", other.join(" ")),
                    "security.limit_extensions = .php",
                )
                .at_pool("security.limit_extensions", &v.value, &v.file, v.line),
            );
        }
    }
    if let Some(v) = status.filter(|v| !v.value.trim().is_empty()) {
        out.push(
            Finding::new(
                "fpm.status_path",
                Severity::Low,
                "PHP-FPM's status page is turned on",
                "It lists clients, request addresses and script names. It is only reachable if the web server passes that path to PHP.",
                "Make sure the web server allows that path only from your own addresses, or remove pm.status_path.",
            )
            .at_pool("pm.status_path", &v.value, &v.file, v.line),
        );
    }
    if let Some(v) = clear_env.filter(|v| !ini::truthy(&v.value)) {
        out.push(
            Finding::new(
                "fpm.clear_env",
                Severity::Info,
                "Scripts see PHP-FPM's whole environment",
                "Secrets in FPM's environment (database passwords in a container) reach every script, and getenv() shows them in errors.",
                "clear_env = yes, and pass only what is needed with env[NAME] = $NAME.",
            )
            .at_pool("clear_env", &v.value, &v.file, v.line),
        );
    }
    for (key, v) in unknown {
        out.push(
            Finding::new(
                &format!("fpm.{key}.unknown"),
                Severity::Info,
                &format!("{key} depends on how PHP-FPM is started"),
                &format!("It is set from the environment variable(s) {}, which phpharden cannot see.", v.unresolved.join(", ")),
                "Check the value where PHP-FPM is started (the service file, the container's environment).",
            )
            .at_pool(key, &v.value, &v.file, v.line),
        );
    }
    out
}

/// Checks across all pools of one PHP-FPM.
///
/// OPcache counts only when it is loaded: always from PHP 8.5 (UPGRADING), before that with a
/// `zend_extension=opcache` line, and only if opcache.enable is on.
pub fn fpm_wide(f: &Fpm, base: &Effective, version: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    let loaded = version.is_some_and(|v| at_least(v, 8, 5))
        || base
            .extensions
            .iter()
            .any(|x| x.to_ascii_lowercase().contains("opcache"));
    let enabled = base
        .get("opcache.enable")
        .is_none_or(|s| ini::truthy(&s.value));
    if !loaded || !enabled {
        return out;
    }
    let mut users: Vec<String> = f
        .pools
        .iter()
        .filter_map(|p| p.get("user").map(|v| v.value.trim().to_string()))
        .collect();
    users.sort();
    users.dedup();
    if users.len() > 1 {
        let off = |k: &str| base.get(k).is_some_and(|s| !ini::truthy(&s.value));
        if off("opcache.validate_permission") {
            let s = base.get("opcache.validate_permission").unwrap();
            out.push(
                Finding::new(
                    "opcache.validate_permission",
                    Severity::Medium,
                    "Pools for different users share one OPcache without checks",
                    &format!(
                        "OPcache is loaded and shared by every pool of one PHP-FPM ({}). Without opcache.validate_permission, a script of one site can include another site's files from the cache even when file permissions forbid reading them.",
                        users.join(", ")
                    ),
                    "opcache.validate_permission = On (and opcache.validate_root = On if pools use chroot), or one PHP-FPM per user.",
                )
                .at("opcache.validate_permission", &s),
            );
        }
    }
    out
}

/// The settings for one pool's scripts: FPM's php.ini settings with the pool's own
/// php_value/php_admin_value on top.
///
/// FPM applies every php_value first and every php_admin_value after (fpm_php.c), so an admin
/// value wins whatever the order in the files. Within each kind the *first* line wins: FPM puts
/// each new line at the front of its list (fpm_conf.c, fpm_conf_set_array) and applies the list
/// from the front.
pub fn pool_effective(base: &Effective, p: &Pool) -> Effective {
    let mut e = base.clone();
    let plain = p.php.iter().rev().filter(|v| !v.admin);
    for v in plain.chain(p.php.iter().rev().filter(|v| v.admin)) {
        // fpm_php.c: functions turned off for a pool are added to php.ini's.
        let before = e
            .set
            .get(&v.key)
            .filter(|s| v.key == "disable_functions" && !s.value.trim().is_empty())
            .map(|s| s.value.clone());
        let value = match before {
            Some(b) if v.value.trim().is_empty() => b,
            Some(b) => format!("{b},{}", v.value),
            None => v.value.clone(),
        };
        e.put(
            v.key.clone(),
            Setting {
                raw: value.clone(),
                value,
                origin: Origin::Pool {
                    file: v.file.clone(),
                    line: v.line,
                    admin: v.admin,
                },
                unresolved: v.unresolved.clone(),
            },
        );
    }
    e
}

#[derive(Debug, PartialEq)]
enum Listen {
    Socket,
    Local,
    Everywhere(String),
    Address(String),
}

/// How FPM reads `listen` (fpm_sockets.c): a path is a socket, a bare port means every
/// address, `host:port` that host.
fn listen_kind(v: &str) -> Listen {
    let v = v.trim();
    if v.starts_with('/') || v.starts_with('.') {
        return Listen::Socket;
    }
    if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) {
        return Listen::Everywhere(v.to_string());
    }
    let (host, port) = match v.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.trim_matches(['[', ']']), p),
        _ => return Listen::Socket, // no port: FPM takes it as a socket path
    };
    match host {
        "" | "*" | "0.0.0.0" | "::" | "[::]" => Listen::Everywhere(port.to_string()),
        h if h.starts_with("127.") || h == "::1" || h.eq_ignore_ascii_case("localhost") => {
            Listen::Local
        }
        h => Listen::Address(format!("{h}:{port}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eff(text: &str) -> Effective {
        let mut e = Effective::default();
        e.apply(text, "/etc/php.ini");
        e
    }

    fn ids(v: &[Finding]) -> Vec<&str> {
        v.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn built_in_defaults_are_judged_for_the_web() {
        // The official Docker image has no php.ini: these come from PHP's defaults.
        let f = settings(&Effective::default(), Sapi::Fpm, Some("8.3"));
        let got = ids(&f);
        for want in [
            "display_errors",
            "display_startup_errors",
            "log_errors",
            "expose_php",
            "zend.assertions",
            "session.cookie_httponly",
            "session.use_strict_mode",
            "cgi.fix_pathinfo",
        ] {
            assert!(got.contains(&want), "{want} missing from {got:?}");
        }
        let d = f.iter().find(|x| x.id == "display_errors").unwrap();
        assert_eq!(
            d.source.as_deref(),
            Some("PHP's built-in default: no file sets it")
        );
        assert_eq!(d.severity, Severity::High);
        assert!(!got.contains(&"enable_dl"), "dl() does not exist in FPM");
        assert!(!got.contains(&"allow_url_include"));
    }

    #[test]
    fn production_php_ini_leaves_little() {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/php.ini-production"
        ))
        .to_string();
        let f = settings(&eff(&text), Sapi::Fpm, Some("8.4"));
        let high: Vec<&str> = f
            .iter()
            .filter(|x| x.severity == Severity::High)
            .map(|x| x.id.as_str())
            .collect();
        assert!(high.is_empty(), "{high:?}");
        assert!(!ids(&f).contains(&"display_errors"));
        assert!(ids(&f).contains(&"expose_php"));
    }

    #[test]
    fn the_command_line_is_judged_lightly() {
        let f = settings(
            &eff("display_errors = On\nallow_url_include = On\n"),
            Sapi::Cli,
            None,
        );
        assert_eq!(ids(&f), ["allow_url_include"]);
    }

    #[test]
    fn display_errors_to_stderr_is_not_shown_to_visitors() {
        let f = settings(&eff("display_errors = stderr\n"), Sapi::Fpm, None);
        assert!(!ids(&f).contains(&"display_errors"));
        let f = settings(&eff("display_errors = \"stdout\"\n"), Sapi::Apache, None);
        assert_eq!(f[0].id, "display_errors");
        assert_eq!(f[0].value.as_deref(), Some("\"stdout\""));
        assert_eq!(f[0].source.as_deref(), Some("/etc/php.ini:1"));
    }

    #[test]
    fn environment_values_are_unknown_not_judged() {
        let f = settings(&eff("display_errors = ${SHOW_ERRORS}\n"), Sapi::Fpm, None);
        assert!(ids(&f).contains(&"display_errors.unknown"));
        assert!(!ids(&f).contains(&"display_errors"));
    }

    #[test]
    fn session_strength_and_deprecation() {
        let f = settings(&eff("session.sid_length = 22\n"), Sapi::Fpm, Some("8.3"));
        let s = f.iter().find(|x| x.id == "session.sid_strength").unwrap();
        assert!(s.why.contains("88 bits"), "{}", s.why);
        let f = settings(&eff("session.sid_length = 48\n"), Sapi::Fpm, Some("8.4"));
        assert!(ids(&f).contains(&"session.sid_length.deprecated"));
        let f = settings(&eff("session.sid_length = 48\n"), Sapi::Fpm, Some("8.3"));
        assert!(!ids(&f).iter().any(|i| i.starts_with("session.sid")));
    }

    fn pool_with(settings: &[(&str, &str)]) -> Pool {
        let mut p = Pool {
            name: "www".into(),
            ..Pool::default()
        };
        for (i, (k, v)) in settings.iter().enumerate() {
            p.settings.insert(
                k.to_string(),
                Value {
                    value: v.to_string(),
                    file: "/etc/php-fpm.d/www.conf".into(),
                    line: i + 1,
                    unresolved: vec![],
                },
            );
        }
        p
    }

    #[test]
    fn listen_forms() {
        assert_eq!(listen_kind("9000"), Listen::Everywhere("9000".into()));
        assert_eq!(
            listen_kind("0.0.0.0:9000"),
            Listen::Everywhere("9000".into())
        );
        assert_eq!(listen_kind("[::]:9000"), Listen::Everywhere("9000".into()));
        assert_eq!(listen_kind("*:9000"), Listen::Everywhere("9000".into()));
        assert_eq!(
            listen_kind("[2001:db8::5]:9000"),
            Listen::Address("2001:db8::5:9000".into())
        );
        assert_eq!(listen_kind("127.0.0.1:9000"), Listen::Local);
        assert_eq!(listen_kind("[::1]:9000"), Listen::Local);
        assert_eq!(listen_kind("localhost:9000"), Listen::Local);
        assert_eq!(listen_kind("/run/php/php8.3-fpm.sock"), Listen::Socket);
        assert_eq!(
            listen_kind("10.0.0.5:9000"),
            Listen::Address("10.0.0.5:9000".into())
        );
    }

    #[test]
    fn pool_rules() {
        let f = pool(
            &pool_with(&[("listen", "9000"), ("user", "www-data")]),
            true,
        );
        assert_eq!(
            (f[0].id.as_str(), f[0].severity),
            ("fpm.listen", Severity::High)
        );
        assert!(f[0].why.contains("official Docker image") && f[0].why.contains("user www-data"));
        let f = pool(
            &pool_with(&[
                ("listen", "0.0.0.0:9000"),
                ("listen.allowed_clients", "10.0.0.2"),
            ]),
            false,
        );
        assert_eq!(f[0].severity, Severity::Medium);
        let f = pool(
            &pool_with(&[("listen", "/run/php/a.sock"), ("listen.mode", "0666")]),
            false,
        );
        assert_eq!(ids(&f), ["fpm.listen.mode"]);
        let f = pool(
            &pool_with(&[
                ("listen", "/run/php/a.sock"),
                ("listen.mode", "0666"),
                ("listen.acl_users", "nginx"),
            ]),
            false,
        );
        assert_eq!(
            ids(&f),
            ["fpm.listen.mode"],
            "ACLs add to the mode, not replace it"
        );
        let f = pool(
            &pool_with(&[("listen", "/run/php/a.sock"), ("listen.mode", "0604")]),
            false,
        );
        assert!(f.is_empty(), "connecting needs write permission");
        let f = pool(&pool_with(&[("listen", "/run/php/a.sock")]), false);
        assert!(f.is_empty(), "0660 by default");
        let f = pool(
            &pool_with(&[
                ("user", "root"),
                ("security.limit_extensions", ""),
                ("pm.status_path", "/status"),
                ("clear_env", ""),
            ]),
            false,
        );
        assert_eq!(
            ids(&f),
            [
                "fpm.user",
                "fpm.limit_extensions",
                "fpm.status_path",
                "fpm.clear_env"
            ]
        );
        let f = pool(
            &pool_with(&[("security.limit_extensions", ".php .html .jpg")]),
            false,
        );
        assert!(f[0].why.contains(".html .jpg"));
        assert!(
            pool(
                &pool_with(&[("security.limit_extensions", ".php .php7 .phtml")]),
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn values_from_the_environment_are_not_judged_in_pools() {
        let mut p = pool_with(&[
            ("listen", ":9000"),
            ("security.limit_extensions", ""),
            ("user", "root"),
        ]);
        for v in p.settings.values_mut() {
            v.unresolved = vec!["X".into()];
        }
        let f = pool(&p, false);
        assert!(
            f.iter()
                .all(|x| x.severity == Severity::Info && x.id.ends_with(".unknown")),
            "{:?}",
            ids(&f)
        );
        assert_eq!(f.len(), 3);
        p.php.push(crate::fpm::PhpValue {
            key: "session.cookie_httponly".into(),
            value: "".into(),
            file: "/etc/php-fpm.d/www.conf".into(),
            line: 9,
            admin: false,
            unresolved: vec!["HTTPONLY".into()],
        });
        let e = pool_effective(&eff("session.cookie_httponly = On\n"), &p);
        let ids2: Vec<String> = settings(&e, Sapi::Fpm, None)
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert!(
            ids2.contains(&"session.cookie_httponly.unknown".to_string()),
            "{ids2:?}"
        );
        assert!(!ids2.contains(&"session.cookie_httponly".to_string()));
    }

    #[test]
    fn the_first_of_two_php_value_lines_wins() {
        let mut p = pool_with(&[]);
        for (value, line) in [("64M", 3), ("-1", 9)] {
            p.php.push(crate::fpm::PhpValue {
                key: "memory_limit".into(),
                value: value.into(),
                file: "/etc/php-fpm.d/www.conf".into(),
                line,
                admin: false,
                unresolved: vec![],
            });
        }
        assert_eq!(
            pool_effective(&eff(""), &p)
                .get("memory_limit")
                .unwrap()
                .value,
            "64M"
        );
    }

    #[test]
    fn php_admin_value_wins_whatever_the_order() {
        let mut p = pool_with(&[]);
        for (value, line, admin) in [("Off", 3, true), ("On", 9, false)] {
            p.php.push(crate::fpm::PhpValue {
                key: "display_errors".into(),
                value: value.into(),
                file: "/etc/php-fpm.d/www.conf".into(),
                line,
                admin,
                unresolved: vec![],
            });
        }
        let e = pool_effective(&eff(""), &p);
        assert_eq!(e.get("display_errors").unwrap().value, "Off");
        assert!(!ids(&settings(&e, Sapi::Fpm, None)).contains(&"display_errors"));
    }

    #[test]
    fn xdebug_on_a_web_server() {
        let got = |text: &str, sapi| -> Vec<(String, Severity)> {
            settings(&eff(text), sapi, Some("8.4"))
                .into_iter()
                .filter(|f| f.id.starts_with("xdebug"))
                .map(|f| (f.id, f.severity))
                .collect()
        };
        let one = |id: &str, s| vec![(id.to_string(), s)];
        let on = "zend_extension=/usr/lib/php/20240924/xdebug.so\n";
        assert_eq!(got(on, Sapi::Fpm), one("xdebug.loaded", Severity::Low));
        assert!(got(on, Sapi::Cli).is_empty());
        assert!(
            got("xdebug.mode = debug\n", Sapi::Fpm).is_empty(),
            "not loaded"
        );
        assert!(got(&format!("{on}xdebug.mode = off\n"), Sapi::Fpm).is_empty());
        let debug = format!("{on}xdebug.mode = develop,debug\n");
        assert_eq!(
            got(&debug, Sapi::Fpm),
            one("xdebug.debug", Severity::Medium)
        );
        assert_eq!(
            got(
                &format!("{debug}xdebug.discover_client_host = 1\n"),
                Sapi::Fpm
            ),
            one("xdebug.debug", Severity::High)
        );
        assert_eq!(
            got(&format!("{on}xdebug.mode = ${{M}}\n"), Sapi::Fpm),
            one("xdebug.mode.unknown", Severity::Info)
        );
    }

    #[test]
    fn functions_left_on() {
        let find = |text: &str| {
            settings(&eff(text), Sapi::Fpm, None)
                .into_iter()
                .find(|f| f.id == "disable_functions.partial")
        };
        let f = find("disable_functions = exec, system,passthru,shell_exec\n").unwrap();
        assert!(f.why.starts_with("proc_open, popen still can"), "{}", f.why);
        assert!(
            find("disable_functions = exec,passthru,shell_exec,system,proc_open,popen\n").is_none()
        );
        assert!(find("disable_functions = phpinfo\n").is_none());
        // A pool adds to php.ini's list.
        let mut p = pool_with(&[]);
        p.php.push(crate::fpm::PhpValue {
            key: "disable_functions".into(),
            value: "proc_open,popen".into(),
            file: "/etc/php-fpm.d/www.conf".into(),
            line: 9,
            admin: true,
            unresolved: vec![],
        });
        let e = pool_effective(
            &eff("disable_functions = exec,passthru,shell_exec,system\n"),
            &p,
        );
        assert!(!ids(&settings(&e, Sapi::Fpm, None)).contains(&"disable_functions.partial"));
    }

    #[test]
    fn arguments_limits_and_a_password() {
        let get = |text: &str, v| ids(&settings(&eff(text), Sapi::Fpm, v)).join(" ");
        assert!(get("", Some("8.4")).contains("register_argc_argv"));
        assert!(
            !get("", None).contains("register_argc_argv"),
            "8.5 changed the default"
        );
        assert!(get("register_argc_argv = 1\n", None).contains("register_argc_argv"));
        let all = get(
            "memory_limit = -1\nmax_execution_time = 0\nmysqli.default_pw = x\n",
            None,
        );
        for id in ["memory_limit", "max_execution_time", "mysqli.default_pw"] {
            assert!(all.contains(id), "{id} missing from {all}");
        }
        let f = settings(
            &eff("mysqli.default_pw = hunter2\n[PATH=/a]\nmysqli.default_pw = hunter3\n"),
            Sapi::Fpm,
            None,
        );
        assert!(!format!("{f:?}").contains("hunter"));
    }

    #[test]
    fn a_broken_file_is_said_in_every_part() {
        let f = settings(
            &eff("error_log = a=b\ndisplay_errors = Off\n"),
            Sapi::Cli,
            None,
        );
        assert_eq!(
            (f[0].id.as_str(), f[0].severity),
            ("ini.syntax", Severity::Medium)
        );
        assert_eq!(f[0].source.as_deref(), Some("/etc/php.ini:1"));
        let f = settings(
            &eff("error_log = a=b\ndisplay_errors = Off\n"),
            Sapi::Fpm,
            None,
        );
        assert!(
            ids(&f).contains(&"display_errors"),
            "the line after it does not count"
        );
    }

    #[test]
    fn assertions_off_or_compiled_out() {
        for (v, fires) in [("1", true), ("0", false), ("-1", false)] {
            let f = settings(&eff(&format!("zend.assertions = {v}\n")), Sapi::Fpm, None);
            assert_eq!(ids(&f).contains(&"zend.assertions"), fires, "{v}");
        }
    }

    #[test]
    fn pool_values_override_php_ini_and_say_where() {
        let base = eff("display_errors = Off\n");
        let mut p = pool_with(&[]);
        p.php.push(crate::fpm::PhpValue {
            key: "display_errors".into(),
            value: "1".into(),
            file: "/etc/php-fpm.d/www.conf".into(),
            line: 9,
            admin: false,
            unresolved: vec![],
        });
        let e = pool_effective(&base, &p);
        let f = settings(&e, Sapi::Fpm, None);
        let d = f.iter().find(|x| x.id == "display_errors").unwrap();
        assert_eq!(
            d.source.as_deref(),
            Some("/etc/php-fpm.d/www.conf:9 (php_value)")
        );
    }

    #[test]
    fn shared_opcache_between_users() {
        let mut f = Fpm::default();
        f.pools.push(pool_with(&[("user", "alice")]));
        f.pools.push(pool_with(&[("user", "bob")]));
        let loaded = eff("zend_extension=opcache.so\n");
        assert_eq!(
            ids(&fpm_wide(&f, &loaded, Some("8.3"))),
            ["opcache.validate_permission"]
        );
        // Not loaded before 8.5 without the line; always loaded from 8.5; turned off.
        assert!(fpm_wide(&f, &Effective::default(), Some("8.3")).is_empty());
        assert!(fpm_wide(&f, &Effective::default(), None).is_empty());
        assert_eq!(fpm_wide(&f, &Effective::default(), Some("8.5")).len(), 1);
        assert!(fpm_wide(&f, &eff("zend_extension=opcache\nopcache.enable=0\n"), None).is_empty());
        assert!(
            fpm_wide(
                &f,
                &eff("zend_extension=opcache\nopcache.validate_permission = 1\n"),
                None
            )
            .is_empty()
        );
        f.pools.pop();
        assert!(fpm_wide(&f, &loaded, None).is_empty());
    }
}

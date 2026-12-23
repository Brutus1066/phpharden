//! End-to-end: the real binary against made-up system folders. Never reads this computer's
//! PHP and never goes online.

use std::path::Path;
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_phpharden"));
    c.env("NO_COLOR", "1");
    c
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// A Debian-style server: production php.ini for both parts, one well set-up pool.
fn debian(root: &Path) {
    let prod = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/php.ini-production"
    ))
    .to_string();
    assert!(prod.contains("\nexpose_php = On\n"));
    let prod = prod.replace("\nexpose_php = On\n", "\nexpose_php = Off\n");
    write(root, "etc/php/8.5/cli/php.ini", &prod);
    write(root, "etc/php/8.5/fpm/php.ini", &prod);
    write(
        root,
        "etc/php/8.5/fpm/php-fpm.conf",
        "[global]\ninclude=/etc/php/8.5/fpm/pool.d/*.conf\n",
    );
    write(
        root,
        "etc/php/8.5/fpm/pool.d/www.conf",
        "[www]\nuser = www-data\ngroup = www-data\nlisten = /run/php/php8.5-fpm.sock\n",
    );
    write(root, "usr/bin/php8.5", "");
    write(root, "usr/sbin/php-fpm8.5", "");
}

#[test]
fn version_and_help() {
    let o = run(&["--version"]);
    assert_eq!(code(&o), 0);
    assert!(text(&o).contains(env!("CARGO_PKG_VERSION")));
    let o = run(&["audit", "--help"]);
    assert_eq!(code(&o), 0);
    assert!(text(&o).contains("--fail-on"));
}

#[test]
fn a_well_set_up_server_exits_0() {
    let dir = tempfile::tempdir().unwrap();
    debian(dir.path());
    let o = run(&["audit", "--root", dir.path().to_str().unwrap()]);
    let t = text(&o);
    assert_eq!(code(&o), 0, "{t}");
    assert!(
        t.contains("PHP 8.5 (Debian/Ubuntu packages)") && t.contains("PHP-FPM pool [www]"),
        "{t}"
    );
    // php.ini-production leaves the session cookie settings open: medium, not high.
    assert!(t.contains("WORTH FIXING  0 high, 3 medium"), "{t}");
    // medium findings (session settings) fail with --fail-on medium
    let o = run(&[
        "audit",
        "--root",
        dir.path().to_str().unwrap(),
        "--fail-on",
        "medium",
    ]);
    assert_eq!(code(&o), 1, "{}", text(&o));
}

#[test]
fn high_findings_exit_1_and_say_where() {
    let dir = tempfile::tempdir().unwrap();
    debian(dir.path());
    write(
        dir.path(),
        "etc/php/8.5/fpm/pool.d/www.conf",
        "[www]\nuser = www-data\nlisten = 0.0.0.0:9000\nphp_admin_flag[display_errors] = on\n",
    );
    let o = run(&["audit", "--root", dir.path().to_str().unwrap()]);
    let t = text(&o);
    assert_eq!(code(&o), 1, "{t}");
    assert!(
        t.contains("PHP-FPM listens on every network address"),
        "{t}"
    );
    assert!(t.contains("/etc/php/8.5/fpm/pool.d/www.conf:3"), "{t}");
    assert!(
        t.contains("/etc/php/8.5/fpm/pool.d/www.conf:4 (php_admin_value)"),
        "{t}"
    );
    assert_eq!(
        code(&run(&[
            "audit",
            "--root",
            dir.path().to_str().unwrap(),
            "--fail-on",
            "never"
        ])),
        0
    );
}

#[test]
fn json_and_reports() {
    let dir = tempfile::tempdir().unwrap();
    debian(dir.path());
    let o = run(&["audit", "--root", dir.path().to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["schema"], 1);
    assert_eq!(v["installs"][0]["version"]["branch"], "8.5");
    assert_eq!(v["installs"][0]["parts"].as_array().unwrap().len(), 3);
    let md = dir.path().join("r.md");
    let js = dir.path().join("r.json");
    for (f, needle) in [(&md, "# PHPHarden report"), (&js, "\"schema\": 1")] {
        let o = run(&[
            "audit",
            "--root",
            dir.path().to_str().unwrap(),
            "--report",
            f.to_str().unwrap(),
        ]);
        assert_eq!(code(&o), 0, "{}", text(&o));
        assert!(std::fs::read_to_string(f).unwrap().contains(needle));
    }
    let o = run(&[
        "audit",
        "--root",
        dir.path().to_str().unwrap(),
        "--report",
        "x.txt",
    ]);
    assert_eq!(code(&o), 2);
}

#[test]
fn single_files() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "php.ini",
        "display_errors = On\nallow_url_include = On\n",
    );
    write(dir.path(), "conf.d/zz.ini", "allow_url_include = Off\n");
    let ini = dir.path().join("php.ini");
    let scan = dir.path().join("conf.d");
    let o = run(&[
        "audit",
        "--ini",
        ini.to_str().unwrap(),
        "--scan-dir",
        scan.to_str().unwrap(),
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let ids: Vec<&str> = v["installs"][0]["parts"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&"display_errors") && !ids.contains(&"allow_url_include"),
        "{ids:?}"
    );
    assert_eq!(code(&o), 1);
}

#[test]
fn errors_exit_2() {
    assert_eq!(
        code(&run(&["audit", "--root", "/no/such/folder/at/all"])),
        2
    );
    assert_eq!(code(&run(&["audit", "--ini", "/no/such/php.ini"])), 2);
    assert_eq!(code(&run(&["--no-such-option"])), 2);
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        code(&run(&["audit", "--root", dir.path().to_str().unwrap()])),
        2,
        "not a system folder"
    );
}

#[test]
fn nothing_found_is_said() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc")).unwrap();
    let o = run(&["audit", "--root", dir.path().to_str().unwrap()]);
    assert_eq!(
        code(&o),
        2,
        "nothing was checked, so it is not a clean result"
    );
    assert!(text(&o).contains("No PHP found"));
}

#[test]
fn demo_runs_offline() {
    let o = run(&["demo"]);
    assert_eq!(code(&o), 1);
    let t = text(&o);
    assert!(
        t.contains("made-up server") && t.contains("PHP-FPM pool [shop]"),
        "{t}"
    );
}

#[test]
fn menu_reads_choices() {
    use std::io::Write;
    let mut c = bin()
        .arg("menu")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(b"x\n6\nq\n").unwrap();
    let o = c.wait_with_output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        t.contains("Type a number") && t.contains("made-up server"),
        "{t}"
    );
}

#[test]
fn webroot_judges_user_ini_files() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    debian(r);
    let root = r.to_str().unwrap();
    // A clean server exits 0; the hint says .user.ini files were not looked at.
    let o = run(&["audit", "--root", root]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("add --webroot DIR"), "{}", text(&o));
    // A site's .user.ini turns errors on: high, exit 2, file and line named.
    write(
        r,
        "var/www/html/shop/.user.ini",
        "display_errors = On\nexpose_php = On\n",
    );
    let o = run(&["audit", "--root", root, "--webroot", "/var/www/html"]);
    let t = text(&o);
    assert_eq!(code(&o), 1, "{t}");
    assert!(t.contains(".user.ini in /var/www/html/shop"), "{t}");
    assert!(t.contains("(/var/www/html/shop/.user.ini:1)"), "{t}");
    assert!(!t.contains("add --webroot DIR"), "{t}");
    // expose_php cannot be set there: shown for information with --all only.
    assert!(!t.contains("expose_php here does nothing"), "{t}");
    let o = run(&[
        "audit",
        "--root",
        root,
        "--webroot",
        "/var/www/html",
        "--all",
    ]);
    assert!(
        text(&o).contains("expose_php here does nothing"),
        "{}",
        text(&o)
    );
    // JSON lists the web roots.
    let o = run(&[
        "audit",
        "--root",
        root,
        "--webroot",
        "/var/www/html",
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["webroots"][0], "/var/www/html");
}

#[test]
fn why_shows_which_file_decides() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    debian(r);
    write(
        r,
        "etc/php/8.5/fpm/conf.d/20-site.ini",
        "display_errors = stderr\n",
    );
    write(
        r,
        "etc/php/8.5/fpm/pool.d/www.conf",
        "[www]\nuser = www-data\nlisten = /run/a.sock\nphp_flag[display_errors] = on\n",
    );
    let o = run(&[
        "why",
        "display_errors",
        "--root",
        r.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let pool = &v[2];
    assert_eq!(pool["part"], "PHP-FPM pool [www]");
    assert_eq!(pool["used"]["value"], "1");
    assert_eq!(
        pool["used"]["source"],
        "/etc/php/8.5/fpm/pool.d/www.conf:4 (php_value)"
    );
    assert_eq!(pool["replaces"][0]["value"], "stderr");
    assert_eq!(pool["replaces"][1]["value"], "Off");
    let t = text(&run(&[
        "why",
        "display_errors",
        "--root",
        r.to_str().unwrap(),
    ]));
    assert!(t.contains("replaces stderr"), "{t}");
    let t = text(&run(&["why", "made.up", "--root", r.to_str().unwrap()]));
    assert!(t.contains("no file sets it"), "{t}");
}

#[test]
fn what_fix_prints_does_fix_it() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    debian(r);
    let root = r.to_str().unwrap();
    write(
        r,
        "etc/php/8.5/fpm/php.ini",
        "allow_url_include = On\nmemory_limit = -1\n",
    );
    write(
        r,
        "etc/php/8.5/fpm/conf.d/99-mine.ini",
        "display_errors = On\n",
    );
    let args = ["audit", "--root", root, "--fail-on", "low"];
    assert_eq!(code(&run(&args)), 1);
    let o = run(&["fix", "--root", root]);
    let t = text(&o);
    assert_eq!(code(&o), 0, "{t}");
    let name = "etc/php/8.5/fpm/conf.d/zz-hardening.ini";
    assert!(t.contains(&format!("Save as /{name}")), "{t}");
    // Including what it leaves to decide on.
    let all = t
        .replace("\n;session.cookie_secure", "\nsession.cookie_secure")
        .replace("\n;cgi.fix_pathinfo", "\ncgi.fix_pathinfo");
    write(r, name, &all);
    let o = run(&args);
    assert_eq!(code(&o), 0, "{}", text(&o));
}

#[test]
fn ignored_findings_are_left_out_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "php.ini", "display_errors = On\n");
    let ini = dir.path().join("php.ini");
    let args = ["audit", "--ini", ini.to_str().unwrap()];
    assert_eq!(code(&run(&args)), 1);
    let o = run(&[&args[..], &["--ignore", "display_errors"]].concat());
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("1 finding(s) left out: --ignore display_errors"));
}

#[test]
fn the_web_server_s_own_settings_are_judged() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    debian(r);
    write(
        r,
        "etc/nginx/sites-enabled/shop",
        "server {\n  fastcgi_param PHP_VALUE \"display_errors=On\";\n}\n",
    );
    // Without mod_php Apache's php_* lines are not PHP's settings.
    write(
        r,
        "etc/apache2/sites-enabled/a.conf",
        "php_flag display_errors on\n",
    );
    let o = run(&["audit", "--root", r.to_str().unwrap()]);
    let t = text(&o);
    assert_eq!(code(&o), 1, "{t}");
    assert!(
        t.contains("(/etc/nginx/sites-enabled/shop:2 (PHP_VALUE))"),
        "{t}"
    );
    assert!(!t.contains("a.conf"), "{t}");
}

/// A settings file that cannot be read is not a clean result.
#[cfg(unix)]
#[test]
fn unreadable_settings_exit_2() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    debian(r);
    let ini = r.join("etc/php/8.5/fpm/php.ini");
    std::fs::set_permissions(&ini, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&ini).is_ok() {
        return; // root reads everything
    }
    let o = run(&["audit", "--root", r.to_str().unwrap()]);
    let t = text(&o);
    assert_eq!(code(&o), 2, "{t}");
    assert!(
        t.contains("NOT JUDGED") && !t.contains("[OK] WELL SET UP"),
        "{t}"
    );
}

//! Puts it together: finds each PHP, works out each part's settings, runs the checks.

use crate::checks::{self, Finding, Severity};
use crate::config;
use crate::fpm;
use crate::fs::Fs;
use crate::layout::{self, Install, Packaging, Sapi, Version};
use crate::userini;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Part {
    pub title: String,
    pub sapi: Sapi,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    pub files: Vec<String>,
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub name: String,
    pub packaging: Packaging,
    pub version: Version,
    /// About the version itself.
    pub findings: Vec<Finding>,
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Audit {
    pub schema: u32,
    pub tool: String,
    pub version: String,
    pub scope: String,
    pub collected_at: String,
    /// The date of the built-in PHP support dates.
    pub support_data: String,
    pub installs: Vec<InstallReport>,
    pub gaps: Vec<String>,
    /// Web folders searched for `.user.ini` files (--webroot).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub webroots: Vec<String>,
}

impl Audit {
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.installs.iter().flat_map(|i| {
            i.findings
                .iter()
                .chain(i.parts.iter().flat_map(|p| p.findings.iter()))
        })
    }

    pub fn count(&self, s: Severity) -> usize {
        self.all_findings().filter(|f| f.severity == s).count()
    }

    pub fn worst(&self) -> Option<Severity> {
        self.all_findings().map(|f| f.severity).min()
    }
}

pub fn run(
    fs: &Fs,
    installs: Vec<Install>,
    scope: &str,
    webroots: &[String],
    today: jiff::civil::Date,
) -> Audit {
    let mut gaps = Vec::new();
    let reports = installs
        .into_iter()
        .map(|i| one(fs, i, webroots, today, &mut gaps))
        .collect();
    gaps.sort();
    gaps.dedup();
    Audit {
        schema: 1,
        tool: "phpharden".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        scope: scope.into(),
        collected_at: jiff::Timestamp::now()
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
        support_data: crate::support::DATA_DATE.into(),
        installs: reports,
        gaps,
        webroots: webroots.to_vec(),
    }
}

fn sorted(mut v: Vec<Finding>) -> Vec<Finding> {
    v.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));
    v
}

fn one(
    fs: &Fs,
    i: Install,
    webroots: &[String],
    today: jiff::civil::Date,
    gaps: &mut Vec<String>,
) -> InstallReport {
    let any_installed = i.sapis.iter().any(|s| s.installed) || i.packaging == Packaging::Given;
    let branch = i.version.branch.clone();
    let mut parts = Vec::new();
    let mut fpm_base: Option<(config::Effective, Sapi, usize)> = None;
    // The parts of PHP that read .user.ini files: PHP-FPM pools and php-cgi.
    let mut readers: Vec<userini::Context> = Vec::new();
    let mut maybe_reader: Option<config::Effective> = None;
    for s in &i.sapis {
        let mut eff = config::load(fs, s.ini.as_deref(), s.scan_dir.as_deref());
        eff.patched = i.patched.clone();
        gaps.extend(eff.gaps.iter().cloned());
        // A shared php.ini on a system with no web part of PHP is only read by the command line.
        let judged_as = if s.sapi == Sapi::Shared && !s.web {
            Sapi::Cli
        } else {
            s.sapi
        };
        let title = if judged_as != s.sapi && s.installed {
            "all of PHP (only the command line is installed)".to_string()
        } else {
            s.sapi.label().to_string()
        };
        let mut part = Part {
            title,
            sapi: s.sapi,
            pool: None,
            files: eff.files.clone(),
            installed: s.installed,
            note: None,
            findings: Vec::new(),
        };
        if !s.installed {
            part.note = Some("Settings left behind: the program for this part is not installed (a removed package?), so nothing is judged.".into());
            parts.push(part);
            continue;
        }
        if s.ini.is_none() {
            part.note = Some(format!(
                "No php.ini at {}: PHP's built-in defaults apply, which are made for development (errors shown, and more).",
                s.ini_expected
            ));
        }
        part.findings = sorted(checks::settings(&eff, judged_as, branch.as_deref()));
        if s.sapi == Sapi::Cgi {
            readers.push(userini::Context {
                label: "php-cgi".into(),
                sapi: Sapi::Cgi,
                eff: eff.clone(),
                locked: Default::default(),
                maybe: false,
            });
        } else if s.sapi == Sapi::Shared && s.web && maybe_reader.is_none() {
            maybe_reader = Some(eff.clone());
        }
        let is_fpm_base = s.sapi == Sapi::Fpm || (s.sapi == Sapi::Shared && fpm_base.is_none());
        parts.push(part);
        if is_fpm_base {
            fpm_base = Some((eff, s.sapi, parts.len() - 1));
        }
    }
    // PHP-FPM's own part says whether it is installed; with one shared php.ini, a web program.
    let fpm_installed = i.packaging == Packaging::Given
        || match i.sapis.iter().find(|s| s.sapi == Sapi::Fpm) {
            Some(s) => s.installed,
            None => i
                .sapis
                .iter()
                .any(|s| s.sapi == Sapi::Shared && s.installed && s.web),
        };
    if let Some(main) = &i.fpm
        && !fpm_installed
    {
        parts.push(Part {
            title: "PHP-FPM".into(),
            sapi: Sapi::Fpm,
            pool: None,
            files: vec![main.clone()],
            installed: false,
            note: Some("Settings left behind: PHP-FPM is not installed (a removed package?), so its pools are not judged.".into()),
            findings: Vec::new(),
        });
    } else if let Some(main) = &i.fpm {
        let f = fpm::read(fs, main);
        gaps.extend(f.gaps.iter().cloned());
        // Without php.ini (--fpm alone) PHP's real settings are unknown: only what each pool
        // sets itself is judged.
        let only_own = fpm_base.is_none();
        let (base, _, at) =
            fpm_base.unwrap_or_else(|| (config::Effective::default(), Sapi::Fpm, usize::MAX));
        let docker = i.packaging == Packaging::Upstream
            && i.fpm.as_deref() == Some("/usr/local/etc/php-fpm.conf");
        if at < parts.len() {
            let wide = checks::fpm_wide(&f, &base, branch.as_deref());
            parts[at].findings.extend(wide);
            let v = std::mem::take(&mut parts[at].findings);
            parts[at].findings = sorted(v);
        }
        let shown_base: Vec<Finding> = parts
            .get(at)
            .map(|p| p.findings.clone())
            .unwrap_or_default();
        for p in &f.pools {
            let eff = checks::pool_effective(&base, p);
            let mut found = checks::settings(&eff, Sapi::Fpm, branch.as_deref());
            // What the php.ini part already says is not repeated for every pool.
            found.retain(|x| !shown_base.contains(x));
            if only_own {
                found.retain(|x| {
                    x.setting
                        .as_ref()
                        .is_some_and(|k| p.php.iter().any(|v| &v.key == k))
                });
            }
            found.extend(checks::pool(p, docker));
            readers.push(userini::Context {
                label: format!("pool [{}]", p.name),
                sapi: Sapi::Fpm,
                eff: eff.clone(),
                locked: p
                    .php
                    .iter()
                    .filter(|v| v.admin)
                    .map(|v| v.key.clone())
                    .collect(),
                maybe: false,
            });
            let mut files: Vec<String> = p
                .settings
                .values()
                .map(|v| v.file.clone())
                .chain(p.php.iter().map(|v| v.file.clone()))
                .collect();
            files.sort();
            files.dedup();
            parts.push(Part {
                title: format!("PHP-FPM pool [{}]", p.name),
                sapi: Sapi::Fpm,
                pool: Some(p.name.clone()),
                files,
                installed: true,
                note: only_own.then(|| {
                    "No php.ini given (--ini): only the settings this pool makes itself are judged.".to_string()
                }),
                findings: sorted(found),
            });
        }
        if f.pools.is_empty() {
            gaps.push(format!("{main}: no pools found (PHP-FPM would not start)"));
        }
    }
    if readers.is_empty()
        && let Some(eff) = maybe_reader
    {
        readers.push(userini::Context {
            label: "PHP".into(),
            sapi: Sapi::Shared,
            eff,
            locked: Default::default(),
            maybe: true,
        });
    }
    if any_installed {
        user_ini_parts(fs, webroots, &readers, branch.as_deref(), &mut parts, gaps);
    }
    let findings = if any_installed {
        sorted(crate::support::check(&i.version, i.packaging, today))
    } else {
        Vec::new()
    };
    InstallReport {
        name: i.name,
        packaging: i.packaging,
        version: i.version,
        findings,
        parts,
    }
}

/// One part per web folder with its own `.user.ini` file; a part saying so when there is
/// none, or when nothing here reads them.
fn user_ini_parts(
    fs: &Fs,
    webroots: &[String],
    readers: &[userini::Context],
    branch: Option<&str>,
    parts: &mut Vec<Part>,
    gaps: &mut Vec<String>,
) {
    for root in webroots {
        if readers.is_empty() {
            // Only mod_php or the command line: the files are there for nothing (or for another PHP).
            let reader = userini::Context {
                label: "-".into(),
                sapi: Sapi::Shared,
                eff: config::Effective::default(),
                locked: Default::default(),
                maybe: false,
            };
            let mut ignore = Vec::new();
            let found = userini::audit(fs, root, &[reader], branch, &mut ignore);
            if !found.is_empty() {
                parts.push(Part {
                    title: format!(".user.ini files under {root}"),
                    sapi: Sapi::Apache,
                    pool: None,
                    files: found.iter().flat_map(|f| f.files.clone()).collect(),
                    installed: true,
                    note: Some(format!(
                        "{} folder(s) have a .user.ini file, but no PHP-FPM or php-cgi of this PHP reads them (mod_php and the command line do not). Not judged.",
                        found.len()
                    )),
                    findings: Vec::new(),
                });
            }
            continue;
        }
        let found = userini::audit(fs, root, readers, branch, gaps);
        if found.is_empty() {
            parts.push(Part {
                title: format!(".user.ini files under {root}"),
                sapi: readers[0].sapi,
                pool: None,
                files: Vec::new(),
                installed: true,
                note: Some("None found.".into()),
                findings: Vec::new(),
            });
        }
        for f in found {
            parts.push(Part {
                title: format!(".user.ini in {}", f.dir),
                sapi: readers[0].sapi,
                pool: None,
                files: f.files,
                installed: true,
                note: f.note,
                findings: f.findings,
            });
        }
    }
}

/// What to audit: this computer, a folder holding a system's files, or files given by name.
pub enum Target {
    ThisComputer,
    Root(std::path::PathBuf),
    Files {
        ini: Option<String>,
        scan_dir: Option<String>,
        fpm: Option<String>,
    },
}

pub fn audit(target: &Target, today: jiff::civil::Date) -> Result<Audit, String> {
    audit_with(target, &[], today)
}

/// The audit, also looking for `.user.ini` files in each web folder given.
pub fn audit_with(
    target: &Target,
    webroots: &[String],
    today: jiff::civil::Date,
) -> Result<Audit, String> {
    match target {
        Target::ThisComputer => {
            let fs = Fs::here();
            Ok(run(
                &fs,
                layout::find(&fs),
                "this computer",
                webroots,
                today,
            ))
        }
        Target::Root(dir) => {
            if !dir.join("etc").is_dir() && !dir.join("usr").is_dir() && !dir.join("opt").is_dir() {
                return Err(format!(
                    "{} does not look like a system's files (no etc, usr or opt folder)",
                    dir.display()
                ));
            }
            let fs = Fs::under(dir);
            let shown = std::path::absolute(dir).unwrap_or_else(|_| dir.clone());
            Ok(run(
                &fs,
                layout::find(&fs),
                &format!("the files under {}", shown.display()),
                webroots,
                today,
            ))
        }
        Target::Files { ini, scan_dir, fpm } => {
            let fs = Fs::here();
            for p in [ini, fpm].into_iter().flatten() {
                if !std::path::Path::new(p).is_file() {
                    return Err(format!("{p}: not found"));
                }
            }
            let i = layout::given(&fs, ini.as_deref(), scan_dir.as_deref(), fpm.as_deref());
            Ok(run(&fs, vec![i], "the files given", webroots, today))
        }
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

    fn today() -> jiff::civil::Date {
        "2026-12-12".parse().unwrap()
    }

    #[test]
    fn docker_image_defaults_and_its_open_port() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "usr/local/etc/php/php.ini-production", "");
        write(
            r,
            "usr/local/etc/php/conf.d/docker-php-ext-sodium.ini",
            "extension=sodium\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.conf",
            "[global]\ninclude=etc/php-fpm.d/*.conf\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.d/www.conf",
            "[www]\nuser = www-data\ngroup = www-data\nlisten = 127.0.0.1:9000\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.d/docker.conf",
            "[www]\nclear_env = no\n",
        );
        write(
            r,
            "usr/local/etc/php-fpm.d/zz-docker.conf",
            "[global]\ndaemonize = no\n[www]\nlisten = 9000\n",
        );
        write(r, "usr/local/sbin/php-fpm", "");
        write(
            r,
            "usr/local/include/php/main/php_version.h",
            "#define PHP_VERSION \"8.3.14\"\n",
        );
        let a = audit(&Target::Root(r.to_path_buf()), today()).unwrap();
        assert_eq!(a.installs.len(), 1);
        let i = &a.installs[0];
        let version: Vec<&str> = i.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(version, ["php.version.patch", "php.version.security-only"]);
        assert!(
            i.parts[0]
                .note
                .as_deref()
                .unwrap()
                .contains("No php.ini at /usr/local/etc/php/php.ini")
        );
        assert!(
            i.parts[0]
                .findings
                .iter()
                .any(|f| f.id == "display_errors" && f.severity == Severity::High)
        );
        let pool = &i.parts[1];
        assert_eq!(pool.title, "PHP-FPM pool [www]");
        let ids: Vec<&str> = pool.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            ["fpm.listen", "cgi.fix_pathinfo", "fpm.clear_env"],
            "display_errors is not repeated for the pool"
        );
        assert!(pool.findings[0].why.contains("official Docker image"));
        assert_eq!(a.worst(), Some(Severity::High));
    }

    #[test]
    fn debian_cli_and_fpm_side_by_side() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let prod = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/php.ini-production"
        ))
        .to_string();
        write(r, "etc/php/8.3/cli/php.ini", &prod);
        write(r, "etc/php/8.3/fpm/php.ini", &prod);
        write(
            r,
            "etc/php/8.3/fpm/conf.d/99-site.ini",
            "session.cookie_secure = 1\nsession.cookie_httponly = 1\n",
        );
        write(
            r,
            "etc/php/8.3/fpm/conf.d/10-opcache.ini",
            "zend_extension=opcache.so\n",
        );
        write(
            r,
            "etc/php/8.3/fpm/php-fpm.conf",
            "[global]\ninclude=/etc/php/8.3/fpm/pool.d/*.conf\n",
        );
        write(
            r,
            "etc/php/8.3/fpm/pool.d/www.conf",
            "[www]\nuser = www-data\nlisten = /run/php/php8.3-fpm.sock\nlisten.mode = 0660\n",
        );
        write(
            r,
            "etc/php/8.3/fpm/pool.d/shop.conf",
            "[shop]\nuser = shop\nlisten = /run/php/shop.sock\nlisten.mode = 0666\nphp_admin_flag[display_errors] = on\n",
        );
        write(r, "usr/bin/php8.3", "");
        write(r, "usr/sbin/php-fpm8.3", "");
        let a = audit(&Target::Root(r.to_path_buf()), today()).unwrap();
        let i = &a.installs[0];
        let titles: Vec<&str> = i.parts.iter().map(|p| p.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "command line (php)",
                "PHP-FPM (web)",
                "PHP-FPM pool [shop]",
                "PHP-FPM pool [www]"
            ]
        );
        assert!(i.parts[0].findings.is_empty(), "{:?}", i.parts[0].findings);
        let fpm: Vec<&str> = i.parts[1].findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            fpm.contains(&"opcache.validate_permission") && !fpm.contains(&"session.cookie_secure"),
            "{fpm:?}"
        );
        let shop: Vec<(&str, Severity)> = i.parts[2]
            .findings
            .iter()
            .map(|f| (f.id.as_str(), f.severity))
            .collect();
        assert_eq!(
            shop,
            [
                ("display_errors", Severity::High),
                ("fpm.listen.mode", Severity::High)
            ]
        );
        assert!(i.parts[3].findings.is_empty());
        // Debian builds PHP with /var/lib/php/sessions as the default: not the temp folder.
        let all: Vec<&str> = i
            .parts
            .iter()
            .flat_map(|p| p.findings.iter().map(|f| f.id.as_str()))
            .collect();
        assert!(!all.contains(&"session.save_path"), "{all:?}");
        assert!(i.parts[1].files.last().unwrap().ends_with("99-site.ini"));
    }

    #[test]
    fn left_behind_settings_are_not_judged() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/php/7.4/fpm/php.ini", "display_errors = On\n");
        let a = audit(&Target::Root(r.to_path_buf()), today()).unwrap();
        let i = &a.installs[0];
        assert!(i.findings.is_empty() && i.parts[0].findings.is_empty());
        assert!(i.parts[0].note.as_deref().unwrap().contains("left behind"));
    }

    #[test]
    fn a_removed_php_fpm_leaves_its_pools_unjudged() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/php/8.1/fpm/php.ini", "");
        write(
            r,
            "etc/php/8.1/fpm/php-fpm.conf",
            "include=/etc/php/8.1/fpm/pool.d/*.conf\n",
        );
        write(
            r,
            "etc/php/8.1/fpm/pool.d/www.conf",
            "[www]\nlisten = 9000\n",
        );
        let a = audit(&Target::Root(r.to_path_buf()), today()).unwrap();
        let i = &a.installs[0];
        assert_eq!(a.all_findings().count(), 0, "{:?}", i.parts);
        assert!(
            i.parts
                .iter()
                .all(|p| p.note.as_deref().is_some_and(|n| n.contains("left behind")))
        );
    }

    #[test]
    fn a_pool_alone_is_judged_on_its_own_settings() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(
            r,
            "www.conf",
            "[www]\nlisten = /run/a.sock\nphp_admin_value[expose_php] = On\n",
        );
        let a = audit(
            &Target::Files {
                ini: None,
                scan_dir: None,
                fpm: Some(r.join("www.conf").to_string_lossy().into_owned()),
            },
            today(),
        )
        .unwrap();
        let p = &a.installs[0].parts[0];
        let ids: Vec<&str> = p.findings.iter().map(|f| f.id.as_str()).collect();
        // Not display_errors and the rest of PHP's defaults: php.ini was not given.
        assert_eq!(ids, ["expose_php"]);
        assert!(p.note.as_deref().unwrap().contains("No php.ini given"));
    }

    #[test]
    fn a_command_line_only_image_is_judged_as_the_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        // php:8.4-cli: no php.ini, no php-fpm, no mod_php
        write(
            r,
            "usr/local/etc/php/conf.d/docker-php-ext-sodium.ini",
            "extension=sodium\n",
        );
        write(r, "usr/local/bin/php", "");
        let a = audit(&Target::Root(r.to_path_buf()), today()).unwrap();
        let p = &a.installs[0].parts[0];
        assert_eq!(p.title, "all of PHP (only the command line is installed)");
        assert!(
            p.findings.iter().all(|f| f.severity != Severity::High),
            "{:?}",
            p.findings
        );
    }

    #[test]
    fn not_a_system_folder() {
        let dir = tempfile::tempdir().unwrap();
        assert!(audit(&Target::Root(dir.path().to_path_buf()), today()).is_err());
    }

    #[test]
    fn user_ini_files_with_pools_and_with_mod_php_only() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let safe = "display_errors = Off\nlog_errors = On\nexpose_php = Off\nzend.assertions = -1\nsession.cookie_httponly = 1\nsession.cookie_secure = 1\nsession.use_strict_mode = 1\nsession.cookie_samesite = Lax\n";
        write(r, "etc/php/8.4/fpm/php.ini", safe);
        write(
            r,
            "etc/php/8.4/fpm/php-fpm.conf",
            "include=/etc/php/8.4/fpm/pool.d/*.conf\n",
        );
        write(
            r,
            "etc/php/8.4/fpm/pool.d/a.conf",
            "[a]\nuser = a\nlisten = /run/a.sock\nphp_admin_flag[display_errors] = off\n",
        );
        write(
            r,
            "etc/php/8.4/fpm/pool.d/b.conf",
            "[b]\nuser = b\nlisten = /run/b.sock\n",
        );
        write(r, "usr/sbin/php-fpm8.4", "");
        write(r, "var/www/site/.user.ini", "display_errors = On\n");
        let roots = ["/var/www/site".to_string()];
        let a = audit_with(&Target::Root(r.to_path_buf()), &roots, today()).unwrap();
        assert_eq!(a.webroots, roots);
        let part = a.installs[0]
            .parts
            .iter()
            .find(|p| p.title == ".user.ini in /var/www/site")
            .unwrap();
        let d = part
            .findings
            .iter()
            .find(|f| f.id == "display_errors")
            .unwrap();
        assert_eq!(d.severity, Severity::High);
        // pool [a] fixes display_errors with php_admin_flag
        assert!(
            d.why.ends_with("Applies to pool [b]; not to pool [a]."),
            "{}",
            d.why
        );
        assert_eq!(a.worst(), Some(Severity::High));
        // Without --webroot nothing of it is judged.
        let plain = audit(&Target::Root(r.to_path_buf()), today()).unwrap();
        assert!(plain.all_findings().all(|f| f.id != "display_errors"));

        // The same files with only Apache's mod_php: not read, so not judged.
        let dir2 = tempfile::tempdir().unwrap();
        let r2 = dir2.path();
        write(r2, "etc/php/8.4/apache2/php.ini", safe);
        write(r2, "usr/lib/apache2/modules/libphp8.4.so", "");
        write(r2, "var/www/site/.user.ini", "display_errors = On\n");
        let a = audit_with(&Target::Root(r2.to_path_buf()), &roots, today()).unwrap();
        let part = a.installs[0].parts.last().unwrap();
        assert_eq!(part.title, ".user.ini files under /var/www/site");
        assert!(
            part.note
                .as_deref()
                .unwrap()
                .contains("no PHP-FPM or php-cgi")
        );
        assert!(a.all_findings().all(|f| f.id != "display_errors"));
        // A web folder with no such files says so.
        write(r, "var/www/empty/index.php", "");
        let a = audit_with(
            &Target::Root(r.to_path_buf()),
            &["/var/www/empty".into()],
            today(),
        )
        .unwrap();
        assert!(
            a.installs[0]
                .parts
                .iter()
                .any(|p| p.title == ".user.ini files under /var/www/empty"
                    && p.note.as_deref() == Some("None found."))
        );
    }
}

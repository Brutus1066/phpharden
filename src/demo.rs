//! A made-up server for `phpharden demo`: built in memory, nothing is read from disk.
//! Ubuntu-style PHP 8.2 with a production php.ini for the command line, a PHP-FPM php.ini
//! with a few common mistakes, and two pools: one open to the network, one with a socket
//! any user can use and errors shown.

use crate::audit::{Audit, InstallReport, Part};
use crate::checks;
use crate::config::Effective;
use crate::fpm::{PhpValue, Pool, Value};
use crate::layout::{Packaging, Sapi, Version};

fn pool(
    name: &str,
    file: &str,
    settings: &[(&str, &str, usize)],
    php: &[(&str, &str, usize, bool)],
) -> Pool {
    let mut p = Pool {
        name: name.into(),
        ..Pool::default()
    };
    for (k, v, line) in settings {
        p.settings.insert(
            k.to_string(),
            Value {
                value: v.to_string(),
                file: file.into(),
                line: *line,
                unresolved: vec![],
            },
        );
    }
    for (k, v, line, admin) in php {
        p.php.push(PhpValue {
            key: k.to_string(),
            value: v.to_string(),
            file: file.into(),
            line: *line,
            admin: *admin,
            unresolved: vec![],
        });
    }
    p
}

fn sorted(mut v: Vec<checks::Finding>) -> Vec<checks::Finding> {
    v.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));
    v
}

pub fn audit() -> Audit {
    let today: jiff::civil::Date = crate::support::DATA_DATE.parse().unwrap();
    let version = Version {
        branch: Some("8.2".into()),
        exact: None,
        from: "the folder name /etc/php/8.2".into(),
    };

    let mut cli = Effective::default();
    cli.apply(
        "display_errors = Off\nlog_errors = On\nexpose_php = Off\nzend.assertions = -1\nzend.exception_ignore_args = On\n",
        "/etc/php/8.2/cli/php.ini",
    );
    let mut fpm = Effective::default();
    fpm.apply(
        "display_errors = Off\nlog_errors = On\nexpose_php = On\nallow_url_include = Off\nregister_argc_argv = Off\nzend.assertions = -1\nzend.exception_ignore_args = On\nsession.cookie_httponly = 1\nsession.cookie_secure = 1\nsession.cookie_samesite = Lax\nsession.save_path = /var/lib/php/sessions\n",
        "/etc/php/8.2/fpm/php.ini",
    );
    fpm.apply(
        "zend_extension=opcache.so\nopcache.enable = 1\n",
        "/etc/php/8.2/fpm/conf.d/10-opcache.ini",
    );

    let shop = pool(
        "shop",
        "/etc/php/8.2/fpm/pool.d/shop.conf",
        &[
            ("user", "shop", 2),
            ("group", "shop", 3),
            ("listen", "0.0.0.0:9000", 4),
            ("pm.status_path", "/fpm-status", 12),
        ],
        &[("open_basedir", "/srv/shop:/tmp", 15, true)],
    );
    let blog = pool(
        "blog",
        "/etc/php/8.2/fpm/pool.d/blog.conf",
        &[
            ("user", "blog", 2),
            ("group", "blog", 3),
            ("listen", "/run/php/blog.sock", 4),
            ("listen.mode", "0666", 7),
            ("security.limit_extensions", ".php .html", 20),
        ],
        &[("display_errors", "On", 24, false)],
    );

    let cli_part = Part {
        title: Sapi::Cli.label().into(),
        sapi: Sapi::Cli,
        pool: None,
        files: cli.files.clone(),
        installed: true,
        note: None,
        findings: sorted(checks::settings(&cli, Sapi::Cli, Some("8.2"))),
        effective: Some(cli.clone()),
        ..Part::default()
    };
    let mut fpm_findings = checks::settings(&fpm, Sapi::Fpm, Some("8.2"));
    let all_pools = crate::fpm::Fpm {
        pools: vec![blog.clone(), shop.clone()],
        ..Default::default()
    };
    fpm_findings.extend(checks::fpm_wide(&all_pools, &fpm, Some("8.2")));
    let fpm_findings = sorted(fpm_findings);
    let mut parts = vec![
        cli_part,
        Part {
            title: Sapi::Fpm.label().into(),
            sapi: Sapi::Fpm,
            pool: None,
            files: fpm.files.clone(),
            installed: true,
            note: None,
            findings: fpm_findings.clone(),
            effective: Some(fpm.clone()),
            drop_in: Some("/etc/php/8.2/fpm/conf.d/99-hardening.ini".into()),
            ..Part::default()
        },
    ];
    for p in [&blog, &shop] {
        let eff = checks::pool_effective(&fpm, p);
        let mut found = checks::settings(&eff, Sapi::Fpm, Some("8.2"));
        found.retain(|x| !fpm_findings.contains(x));
        found.extend(checks::pool(p, false));
        parts.push(Part {
            title: format!("PHP-FPM pool [{}]", p.name),
            sapi: Sapi::Fpm,
            pool: Some(p.name.clone()),
            files: vec![
                p.settings
                    .values()
                    .next()
                    .map(|v| v.file.clone())
                    .unwrap_or_default(),
            ],
            installed: true,
            note: None,
            findings: sorted(found),
            effective: Some(eff),
            ..Part::default()
        });
    }
    // A .user.ini in the shop's folder turns errors back on.
    let contexts: Vec<crate::userini::Context> = [&blog, &shop]
        .iter()
        .map(|p| crate::userini::Context {
            label: format!("pool [{}]", p.name),
            sapi: Sapi::Fpm,
            eff: checks::pool_effective(&fpm, p),
            locked: p
                .php
                .iter()
                .filter(|v| v.admin)
                .map(|v| v.key.clone())
                .collect(),
            maybe: false,
        })
        .collect();
    let file = "/srv/shop/public/.user.ini".to_string();
    let folders = [crate::userini::Folder {
        dir: "/srv/shop/public".into(),
        chain: vec![(".user.ini".into(), file.clone())],
    }];
    let texts = [(
        file,
        "display_errors = On\nexpose_php = On\nauto_prepend_file = helpers/boot.php\n".to_string(),
    )]
    .into_iter()
    .collect();
    for f in crate::userini::report(
        &crate::fs::Fs::under(std::path::Path::new("/nonexistent-phpharden-demo")),
        &folders,
        &texts,
        &contexts,
        Some("8.2"),
    ) {
        parts.push(Part {
            title: format!(".user.ini in {}", f.dir),
            sapi: Sapi::Fpm,
            pool: None,
            files: f.files,
            installed: true,
            note: f.note,
            findings: f.findings,
            ..Part::default()
        });
    }
    Audit {
        schema: 1,
        tool: "phpharden".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        scope: "a made-up server (demo)".into(),
        collected_at: format!("{}T12:00:00Z", crate::support::DATA_DATE),
        support_data: crate::support::DATA_DATE.into(),
        installs: vec![InstallReport {
            name: "PHP 8.2 (Debian/Ubuntu packages)".into(),
            packaging: Packaging::Distro,
            findings: sorted(crate::support::check(&version, Packaging::Distro, today)),
            version,
            parts,
        }],
        web_server: Vec::new(),
        ignored: Vec::new(),
        gaps: Vec::new(),
        webroots: vec!["/srv/shop/public".into()],
    }
}

#[cfg(test)]
mod tests {
    use crate::checks::Severity;

    #[test]
    fn the_demo_shows_each_kind_of_problem() {
        let a = super::audit();
        let ids: Vec<&str> = a.all_findings().map(|f| f.id.as_str()).collect();
        for want in [
            "php.version.ending",
            "fpm.listen",
            "fpm.listen.mode",
            "fpm.limit_extensions",
            "display_errors",
            "opcache.validate_permission",
            "expose_php",
            "userini.auto_prepend_file",
            "userini.no-effect",
        ] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        assert!(
            a.installs[0].parts[0].findings.is_empty(),
            "the command line is fine"
        );
        assert_eq!(a.worst(), Some(Severity::High));
    }
}

//! PHP's support dates, built in (phpharden makes no network connections). From
//! endoflife.date's PHP data, which follows php.net/supported-versions.

use crate::checks::{Finding, Severity};
use crate::layout::{Packaging, Version};
use jiff::civil::Date;

/// When the table below was taken.
pub const DATA_DATE: &str = "2026-12-12";

/// (branch, active support ends, security support ends, newest release at DATA_DATE).
pub const BRANCHES: &[(&str, &str, &str, &str)] = &[
    ("8.6", "2028-12-31", "2030-12-31", "8.6.0"),
    ("8.5", "2027-12-31", "2029-12-31", "8.5.13"),
    ("8.4", "2026-12-31", "2028-12-31", "8.4.28"),
    ("8.3", "2025-12-31", "2027-12-31", "8.3.37"),
    ("8.2", "2024-12-31", "2026-12-31", "8.2.36"),
    ("8.1", "2023-11-25", "2025-12-31", "8.1.34"),
    ("8.0", "2022-11-26", "2023-11-26", "8.0.30"),
    ("7.4", "2021-11-28", "2022-11-28", "7.4.33"),
    ("7.3", "2020-12-06", "2021-12-06", "7.3.33"),
    ("7.2", "2019-11-30", "2020-11-30", "7.2.34"),
    ("7.1", "2018-12-01", "2019-12-01", "7.1.33"),
    ("7.0", "2018-01-04", "2019-01-10", "7.0.33"),
    ("5.6", "2017-01-19", "2018-12-31", "5.6.40"),
];

fn date(s: &str) -> Date {
    s.parse().expect("dates in the table are valid")
}

/// Findings about the version itself, judged on `today`.
pub fn check(v: &Version, packaging: Packaging, today: Date) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(branch) = v.branch.as_deref() else {
        out.push(finding(
            "php.version.unknown",
            Severity::Info,
            "PHP's version is not known",
            &format!("The version was {}. phpharden does not run PHP to ask it.", v.from),
            match packaging {
                Packaging::Distro => "Check it with `php -v`, or the package manager (`rpm -q php-common`, `dpkg -l 'php*'`, `apk info -v php*`), and compare with php.net/supported-versions.",
                _ => "Check it with `php -v` (and `php-fpm -v`) and compare with php.net/supported-versions.",
            },
            None,
        ));
        return out;
    };
    let shown = v.exact.clone().unwrap_or_else(|| branch.to_string());
    let distro = matches!(packaging, Packaging::Distro | Packaging::Panel);
    let row = BRANCHES.iter().find(|r| r.0 == branch);
    let oldest = BRANCHES.last().unwrap().0;
    let older_than_table = row.is_none() && newer_or_same(oldest, branch);
    let newer_than_table = row.is_none() && newer_or_same(branch, BRANCHES[0].0);
    if row.is_none() && !older_than_table && !newer_than_table {
        out.push(finding(
            "php.version.unknown",
            Severity::Info,
            &format!("PHP {shown} is not a release branch phpharden knows"),
            &format!("The version was {}.", v.from),
            "Check it with `php -v` and compare with php.net/supported-versions.",
            Some(&shown),
        ));
        return out;
    }
    if newer_than_table {
        out.push(finding(
            "php.version.new",
            Severity::Info,
            &format!("PHP {shown} is newer than phpharden's support dates ({DATA_DATE})"),
            "A newer phpharden knows its dates.",
            "Nothing to do.",
            Some(&shown),
        ));
        return out;
    }
    let security_end = row.map(|r| date(r.2));
    if older_than_table || security_end.is_some_and(|d| d < today) {
        let ended = security_end.map(|d| format!(" on {d}")).unwrap_or_default();
        let (sev, why) = if distro {
            (
                Severity::Medium,
                format!(
                    "PHP itself stopped fixing security bugs in {branch}{ended}. Distributions and panels sometimes keep patching their own packages for longer: check that yours still does, or move to a supported branch."
                ),
            )
        } else {
            (
                Severity::High,
                format!(
                    "PHP stopped fixing security bugs in {branch}{ended}. Every bug found since stays open."
                ),
            )
        };
        out.push(finding(
            "php.version.eol",
            sev,
            &format!("PHP {shown} gets no more security fixes from PHP"),
            &why,
            "Move to a supported branch (see php.net/supported-versions).",
            Some(&shown),
        ));
        return out;
    }
    let (_, active, security, newest) = *row.unwrap();
    let security = date(security);
    let days = (security - today).get_days().max(0);
    let soon = today
        .checked_add(jiff::Span::new().days(90))
        .map(|d| security <= d)
        .unwrap_or(false);
    if soon {
        out.push(finding(
            "php.version.ending",
            Severity::Medium,
            &format!("PHP {branch} gets security fixes only until {security}"),
            &format!(
                "That is in {days} days.{}",
                if distro {
                    " Your distribution may patch its own package for longer."
                } else {
                    ""
                }
            ),
            "Plan the move to a newer branch now.",
            Some(&shown),
        ));
    } else if date(active) < today {
        out.push(finding(
            "php.version.security-only",
            Severity::Info,
            &format!("PHP {branch} gets security fixes only (until {security})"),
            "Bugs that are not security problems are no longer fixed.",
            "Plan the move to a newer branch before then.",
            Some(&shown),
        ));
    }
    // Only builds made from PHP's own source can be compared with PHP's releases:
    // distributions keep their own numbers and backport fixes.
    if let Some(exact) = &v.exact
        && !distro
        && newer_or_same(newest, exact)
        && newest != exact
    {
        out.push(finding(
            "php.version.patch",
            Severity::Medium,
            &format!("PHP {exact} is not the newest {branch} release"),
            &format!("{newest} was the newest on {DATA_DATE}; each release fixes bugs, often security ones."),
            &match packaging {
                Packaging::Windows => format!("Update to {newest} or later (windows.php.net, or a newer XAMPP, Laragon or WampServer)."),
                _ => format!("Update to {newest} or later (a newer image tag, or a new build)."),
            },
            Some(exact),
        ));
    }
    if (today - date(DATA_DATE)).get_days() > 365 {
        out.push(finding(
            "php.version.data-age",
            Severity::Info,
            &format!("phpharden's support dates are from {DATA_DATE}"),
            "Newer releases and changed dates are not known to this copy.",
            "Update phpharden.",
            None,
        ));
    }
    out
}

/// True when version `a` is later than (or the same as) `b`, part by part.
fn newer_or_same(a: &str, b: &str) -> bool {
    let parts = |s: &str| -> Vec<i64> { s.split('.').map(crate::ini::leading_number).collect() };
    let (x, y) = (parts(a), parts(b));
    let n = x.len().max(y.len());
    let at = |v: &Vec<i64>, i: usize| v.get(i).copied().unwrap_or(0);
    (0..n)
        .map(|i| (at(&x, i), at(&y, i)))
        .find(|(p, q)| p != q)
        .is_none_or(|(p, q)| p > q)
}

fn finding(
    id: &str,
    severity: Severity,
    title: &str,
    why: &str,
    fix: &str,
    value: Option<&str>,
) -> Finding {
    let mut f = Finding {
        id: id.into(),
        severity,
        title: title.into(),
        why: why.into(),
        fix: fix.into(),
        setting: None,
        value: None,
        source: None,
    };
    if let Some(v) = value {
        f.setting = Some("PHP version".into());
        f.value = Some(v.into());
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(branch: Option<&str>, exact: Option<&str>) -> Version {
        Version {
            branch: branch.map(String::from),
            exact: exact.map(String::from),
            from: "test".into(),
        }
    }

    fn ids(f: &[Finding]) -> Vec<(&str, Severity)> {
        f.iter().map(|x| (x.id.as_str(), x.severity)).collect()
    }

    #[test]
    fn support_states() {
        let today = date("2026-12-12");
        assert_eq!(
            ids(&check(&v(Some("8.1"), None), Packaging::Upstream, today)),
            [("php.version.eol", Severity::High)]
        );
        assert_eq!(
            ids(&check(&v(Some("8.1"), None), Packaging::Distro, today)),
            [("php.version.eol", Severity::Medium)]
        );
        assert_eq!(
            ids(&check(&v(Some("7.0"), None), Packaging::Windows, today)),
            [("php.version.eol", Severity::High)]
        );
        assert_eq!(
            ids(&check(&v(Some("5.4"), None), Packaging::Windows, today)),
            [("php.version.eol", Severity::High)]
        );
        assert_eq!(
            ids(&check(&v(Some("8.2"), None), Packaging::Distro, today)),
            [("php.version.ending", Severity::Medium)]
        );
        assert!(
            check(&v(Some("8.2"), None), Packaging::Distro, today)[0]
                .why
                .contains("19 days")
        );
        assert_eq!(
            ids(&check(&v(Some("8.3"), None), Packaging::Distro, today)),
            [("php.version.security-only", Severity::Info)]
        );
        assert!(check(&v(Some("8.5"), None), Packaging::Distro, today).is_empty());
        assert_eq!(
            ids(&check(&v(Some("9.0"), None), Packaging::Upstream, today)),
            [("php.version.new", Severity::Info)]
        );
        assert_eq!(
            ids(&check(&v(None, None), Packaging::Distro, today)),
            [("php.version.unknown", Severity::Info)]
        );
    }

    #[test]
    fn patch_level_only_for_php_s_own_builds() {
        let today = date("2026-12-12");
        assert_eq!(
            ids(&check(
                &v(Some("8.5"), Some("8.5.2")),
                Packaging::Upstream,
                today
            )),
            [("php.version.patch", Severity::Medium)]
        );
        assert!(check(&v(Some("8.5"), Some("8.5.13")), Packaging::Upstream, today).is_empty());
        assert!(check(&v(Some("8.5"), Some("8.5.20")), Packaging::Upstream, today).is_empty());
        assert!(
            check(&v(Some("8.5"), Some("8.5.2")), Packaging::Distro, today).is_empty(),
            "distributions backport"
        );
    }

    #[test]
    fn stale_data_is_said() {
        let later = date("2028-03-01");
        let f = check(&v(Some("8.5"), None), Packaging::Distro, later);
        assert!(ids(&f).contains(&("php.version.data-age", Severity::Info)));
    }

    #[test]
    fn version_order() {
        assert!(newer_or_same("8.3.37", "8.3.4"));
        assert!(!newer_or_same("8.3.4", "8.3.37"));
        assert!(newer_or_same("8.3", "8.3"));
        assert!(newer_or_same("5.6", "5.4") && !newer_or_same("5.6", "7.0"));
    }
}

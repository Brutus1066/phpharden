//! Where PHP keeps its settings on each kind of system, and which PHP versions are there.
//! Each layout is checked against the program files too, so that settings left behind by a
//! removed package are said to be left behind instead of being judged as a running PHP.

use crate::fs::Fs;
use serde::Serialize;

/// The part of PHP that reads a settings file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sapi {
    /// The `php` command.
    Cli,
    /// PHP-FPM, which serves web requests for nginx, Apache (proxy_fcgi), Caddy ...
    Fpm,
    /// Apache's mod_php.
    Apache,
    /// php-cgi.
    Cgi,
    /// One php.ini read by every part (RHEL, Alpine, Arch, Docker images, Windows).
    #[default]
    Shared,
}

impl Sapi {
    pub fn label(self) -> &'static str {
        match self {
            Sapi::Cli => "command line (php)",
            Sapi::Fpm => "PHP-FPM (web)",
            Sapi::Apache => "Apache mod_php (web)",
            Sapi::Cgi => "php-cgi (web)",
            Sapi::Shared => "all of PHP (command line and web)",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Sapi::Cli => "cli",
            Sapi::Fpm => "fpm",
            Sapi::Apache => "apache",
            Sapi::Cgi => "cgi",
            Sapi::Shared => "shared",
        }
    }

    /// Serves web pages (so what visitors can see matters).
    pub fn web(self) -> bool {
        !matches!(self, Sapi::Cli)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SapiConf {
    pub sapi: Sapi,
    /// The php.ini PHP reads; None when there is none (built-in defaults then apply).
    pub ini: Option<String>,
    /// Where PHP looks for it, said when it is missing.
    pub ini_expected: String,
    pub scan_dir: Option<String>,
    /// False when the settings are there but the program is not (a removed package).
    pub installed: bool,
    /// A part that serves web pages with these settings is installed (PHP-FPM, php-cgi or
    /// mod_php). A shared php.ini without one is judged as the command line's.
    pub web: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Version {
    /// "8.3".
    pub branch: Option<String>,
    /// "8.3.14", only from PHP's own version file.
    pub exact: Option<String>,
    /// How the version was found.
    pub from: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Packaging {
    /// A distribution's packages: the distribution may patch a branch PHP no longer supports.
    Distro,
    /// Built from PHP's source, such as the official Docker image: only PHP's support counts.
    Upstream,
    /// A hosting panel's build (cPanel, Plesk).
    Panel,
    /// A Windows build (php.net, XAMPP, Laragon, WampServer).
    Windows,
    /// Files given with --ini/--fpm.
    Given,
}

#[derive(Debug, Clone, Serialize)]
pub struct Install {
    pub name: String,
    pub packaging: Packaging,
    pub version: Version,
    pub sapis: Vec<SapiConf>,
    /// PHP-FPM's main file.
    pub fpm: Option<String>,
    /// Built-in values this build changed: (setting, value, who).
    #[serde(skip)]
    pub patched: Vec<(String, String, String)>,
}

/// Finds every PHP on the system the files belong to.
pub fn find(fs: &Fs) -> Vec<Install> {
    let mut v = Vec::new();
    if cfg!(windows) && !fs.is_rooted() {
        windows(fs, &mut v);
        return v;
    }
    debian(fs, &mut v);
    opensuse(fs, &mut v);
    shared_layouts(fs, &mut v);
    versioned(fs, &mut v);
    homebrew(fs, &mut v);
    v
}

/// Files given by name: one php.ini (and its scan folder) and/or one PHP-FPM file.
pub fn given(fs: &Fs, ini: Option<&str>, scan_dir: Option<&str>, fpm: Option<&str>) -> Install {
    let mut sapis = Vec::new();
    if let Some(i) = ini {
        sapis.push(SapiConf {
            sapi: Sapi::Shared,
            ini: Some(i.to_string()),
            ini_expected: i.to_string(),
            scan_dir: scan_dir.map(String::from),
            installed: true,
            // A file given by name may be read by any part of PHP: judged as web.
            web: true,
        });
    }
    let version = ini.or(fpm).map(version_from_path).unwrap_or_default();
    let _ = fs;
    Install {
        name: "the files given".into(),
        packaging: Packaging::Given,
        version,
        sapis,
        fpm: fpm.map(String::from),
        patched: Vec::new(),
    }
}

fn any(fs: &Fs, paths: &[String]) -> bool {
    paths.iter().any(|p| fs.is_file(p))
}

/// Debian, Ubuntu (and the ondrej/sury packages): /etc/php/8.3/{cli,fpm,apache2,cgi}/.
fn debian(fs: &Fs, v: &mut Vec<Install>) {
    let Ok(names) = fs.names("/etc/php") else {
        return;
    };
    for ver in names.iter().filter(|n| is_branch(n)) {
        let base = format!("/etc/php/{ver}");
        let mut sapis = Vec::new();
        for (dir, sapi, programs) in [
            ("cli", Sapi::Cli, vec![format!("/usr/bin/php{ver}")]),
            ("fpm", Sapi::Fpm, vec![format!("/usr/sbin/php-fpm{ver}")]),
            (
                "apache2",
                Sapi::Apache,
                vec![format!("/usr/lib/apache2/modules/libphp{ver}.so")],
            ),
            (
                "cgi",
                Sapi::Cgi,
                vec![
                    format!("/usr/bin/php-cgi{ver}"),
                    format!("/usr/lib/cgi-bin/php{ver}"),
                ],
            ),
        ] {
            let d = format!("{base}/{dir}");
            if !fs.is_dir(&d) {
                continue;
            }
            let ini = format!("{d}/php.ini");
            let installed = any(fs, &programs);
            sapis.push(SapiConf {
                sapi,
                ini: fs.is_file(&ini).then(|| ini.clone()),
                ini_expected: ini,
                scan_dir: Some(format!("{d}/conf.d")),
                installed,
                web: installed && sapi.web(),
            });
        }
        if sapis.is_empty() {
            continue;
        }
        let fpm = format!("{base}/fpm/php-fpm.conf");
        v.push(Install {
            // Debian's packages build PHP with this session folder as the default (a root-only
            // folder cleaned by a timer); the string is in their php and php-fpm programs.
            patched: vec![(
                "session.save_path".into(),
                "/var/lib/php/sessions".into(),
                "Debian".into(),
            )],
            name: format!("PHP {ver} (Debian/Ubuntu packages)"),
            packaging: Packaging::Distro,
            version: Version {
                branch: Some(ver.clone()),
                exact: None,
                from: format!("the folder name {base}"),
            },
            fpm: fs.is_file(&fpm).then_some(fpm),
            sapis,
        });
    }
}

/// openSUSE: /etc/php8/{cli,fpm,apache2}/php.ini with one shared /etc/php8/conf.d.
fn opensuse(fs: &Fs, v: &mut Vec<Install>) {
    for major in ["7", "8"] {
        let base = format!("/etc/php{major}");
        let mut sapis = Vec::new();
        for (dir, sapi, program) in [
            ("cli", Sapi::Cli, format!("/usr/bin/php{major}")),
            ("fpm", Sapi::Fpm, "/usr/sbin/php-fpm".to_string()),
            (
                "apache2",
                Sapi::Apache,
                format!("/usr/lib64/apache2/mod_php{major}.so"),
            ),
        ] {
            let ini = format!("{base}/{dir}/php.ini");
            if fs.is_file(&ini) {
                let installed =
                    fs.is_file(&program) || fs.is_file(&program.replace("/lib64/", "/lib/"));
                sapis.push(SapiConf {
                    sapi,
                    ini: Some(ini.clone()),
                    ini_expected: ini,
                    scan_dir: Some(format!("{base}/conf.d")),
                    installed,
                    web: installed && sapi.web(),
                });
            }
        }
        if sapis.is_empty() {
            continue;
        }
        let fpm = format!("{base}/fpm/php-fpm.conf");
        v.push(Install {
            patched: Vec::new(),
            name: format!("PHP {major} (openSUSE packages)"),
            packaging: Packaging::Distro,
            version: exact_version(
                fs,
                &[
                    "/usr/include/php/main/php_version.h",
                    &format!("/usr/include/php{major}/main/php_version.h"),
                ],
            ),
            fpm: fs.is_file(&fpm).then_some(fpm),
            sapis,
        });
    }
}

/// One php.ini for all: RHEL and Fedora (/etc/php.ini), Arch (/etc/php/php.ini), source
/// builds and the official Docker image (/usr/local/etc/php, /usr/local/lib/php.ini).
fn shared_layouts(fs: &Fs, v: &mut Vec<Install>) {
    struct L {
        name: &'static str,
        packaging: Packaging,
        dir: &'static str,
        ini: &'static str,
        scan: &'static str,
        fpm: &'static str,
        programs: &'static [&'static str],
        /// PHP-FPM, php-cgi and mod_php.
        web: &'static [&'static str],
        version_files: &'static [&'static str],
        /// Present even without php.ini (the Docker image has none by default).
        marker: &'static str,
    }
    let layouts = [
        L {
            name: "PHP (RHEL, Fedora, Rocky, AlmaLinux packages)",
            packaging: Packaging::Distro,
            dir: "/etc",
            ini: "/etc/php.ini",
            scan: "/etc/php.d",
            fpm: "/etc/php-fpm.conf",
            programs: &["/usr/bin/php", "/usr/sbin/php-fpm"],
            web: &[
                "/usr/sbin/php-fpm",
                "/usr/bin/php-cgi",
                "/usr/lib64/httpd/modules/libphp.so",
                "/usr/lib64/httpd/modules/libphp7.so",
                "/usr/lib/httpd/modules/libphp.so",
            ],
            version_files: &["/usr/include/php/main/php_version.h"],
            marker: "/etc/php.d",
        },
        L {
            name: "PHP (Arch Linux packages)",
            packaging: Packaging::Distro,
            dir: "/etc/php",
            ini: "/etc/php/php.ini",
            scan: "/etc/php/conf.d",
            fpm: "/etc/php/php-fpm.conf",
            programs: &["/usr/bin/php", "/usr/bin/php-fpm"],
            web: &[
                "/usr/bin/php-fpm",
                "/usr/bin/php-cgi",
                "/usr/lib/httpd/modules/libphp.so",
            ],
            version_files: &["/usr/include/php/main/php_version.h"],
            marker: "/etc/php/php.ini",
        },
        L {
            name: "PHP built from source (official Docker image layout)",
            packaging: Packaging::Upstream,
            dir: "/usr/local/etc/php",
            ini: "/usr/local/etc/php/php.ini",
            scan: "/usr/local/etc/php/conf.d",
            fpm: "/usr/local/etc/php-fpm.conf",
            programs: &["/usr/local/bin/php", "/usr/local/sbin/php-fpm"],
            // php:fpm has php-fpm, php:apache mod_php; php:cli has neither. FrankenPHP's image
            // is built on the same layout.
            web: &[
                "/usr/local/bin/frankenphp",
                "/usr/local/sbin/php-fpm",
                "/usr/local/bin/php-cgi",
                "/usr/lib/apache2/modules/libphp.so",
                "/usr/lib/apache2/modules/libphp7.so",
            ],
            version_files: &["/usr/local/include/php/main/php_version.h"],
            // Its scan folder: always made by the image's build, never by Homebrew, whose
            // /usr/local/etc/php holds one folder per version instead.
            marker: "/usr/local/etc/php/conf.d",
        },
        L {
            name: "PHP built from source (/usr/local/lib/php.ini)",
            packaging: Packaging::Upstream,
            dir: "/usr/local/lib",
            ini: "/usr/local/lib/php.ini",
            scan: "",
            fpm: "/usr/local/etc/php-fpm.conf",
            programs: &["/usr/local/bin/php", "/usr/local/sbin/php-fpm"],
            web: &["/usr/local/sbin/php-fpm", "/usr/local/bin/php-cgi"],
            version_files: &["/usr/local/include/php/main/php_version.h"],
            marker: "/usr/local/lib/php.ini",
        },
    ];
    for l in layouts {
        let marker = fs.is_file(l.marker) || fs.is_dir(l.marker);
        if !marker && !fs.is_file(l.ini) {
            continue;
        }
        let programs: Vec<String> = l.programs.iter().map(|s| s.to_string()).collect();
        let installed = any(fs, &programs);
        let web: Vec<String> = l.web.iter().map(|s| s.to_string()).collect();
        let scan_dir = (!l.scan.is_empty()).then(|| l.scan.to_string());
        let mut sapis = per_sapi_files(fs, l.dir, scan_dir.as_deref(), installed);
        sapis.insert(
            0,
            SapiConf {
                sapi: Sapi::Shared,
                ini: fs.is_file(l.ini).then(|| l.ini.to_string()),
                ini_expected: l.ini.into(),
                scan_dir,
                installed,
                web: any(fs, &web),
            },
        );
        v.push(Install {
            patched: Vec::new(),
            name: l.name.into(),
            packaging: l.packaging,
            version: exact_version(fs, l.version_files),
            fpm: fs.is_file(l.fpm).then(|| l.fpm.to_string()),
            sapis,
        });
    }
}

/// PHP reads `php-<sapi>.ini` instead of php.ini when it is in the same folder
/// (main/php_ini.c): php-cli.ini, php-fpm-fcgi.ini, php-apache2handler.ini, php-cgi-fcgi.ini.
/// The scan folder is read after it all the same.
fn per_sapi_files(fs: &Fs, dir: &str, scan_dir: Option<&str>, installed: bool) -> Vec<SapiConf> {
    [
        ("php-cli.ini", Sapi::Cli),
        ("php-fpm-fcgi.ini", Sapi::Fpm),
        ("php-apache2handler.ini", Sapi::Apache),
        ("php-cgi-fcgi.ini", Sapi::Cgi),
    ]
    .into_iter()
    .filter_map(|(name, sapi)| {
        let p = fs.join(dir, name);
        fs.is_file(&p).then(|| SapiConf {
            sapi,
            ini: Some(p.clone()),
            ini_expected: p,
            scan_dir: scan_dir.map(String::from),
            installed,
            web: installed && sapi.web(),
        })
    })
    .collect()
}

/// Homebrew (macOS on Apple silicon and Intel, and Linuxbrew): <prefix>/etc/php/8.4/php.ini,
/// conf.d and php-fpm.conf, with the installed release in <prefix>/Cellar/php[@8.4]/8.4.28.
/// Homebrew builds PHP's own releases, so its numbers can be compared with PHP's.
fn homebrew(fs: &Fs, v: &mut Vec<Install>) {
    for prefix in ["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"] {
        let etc = format!("{prefix}/etc/php");
        let Ok(names) = fs.names(&etc) else { continue };
        for ver in names.iter().filter(|n| is_branch(n)) {
            let base = format!("{etc}/{ver}");
            let ini = format!("{base}/php.ini");
            if !fs.is_dir(&base) {
                continue;
            }
            // The formula is php@8.3 for older branches, php for the newest.
            let mut exact = None;
            let mut program = None;
            for formula in [format!("php@{ver}"), "php".to_string()] {
                let cellar = format!("{prefix}/Cellar/{formula}");
                if let Ok(releases) = fs.names(&cellar) {
                    let mut matching: Vec<String> = releases
                        .into_iter()
                        .map(|r| r.split('_').next().unwrap_or("").to_string())
                        .filter(|r| r.starts_with(&format!("{ver}.")))
                        .collect();
                    matching.sort_by(|a, b| {
                        let n = |s: &str| -> Vec<i64> {
                            s.split('.').map(crate::ini::leading_number).collect()
                        };
                        n(a).cmp(&n(b))
                    });
                    if let Some(r) = matching.pop() {
                        exact = Some(r);
                        program = Some(format!("{prefix}/opt/{formula}/bin/php"));
                        break;
                    }
                }
            }
            let version = match &exact {
                Some(e) => Version {
                    branch: Some(ver.clone()),
                    exact: Some(e.clone()),
                    from: format!("the Homebrew folder {prefix}/Cellar"),
                },
                None => Version {
                    branch: Some(ver.clone()),
                    exact: None,
                    from: format!("the folder name {base}"),
                },
            };
            let fpm = format!("{base}/php-fpm.conf");
            v.push(Install {
                patched: Vec::new(),
                name: format!("PHP {ver} (Homebrew)"),
                packaging: Packaging::Upstream,
                version,
                fpm: fs.is_file(&fpm).then_some(fpm),
                sapis: vec![SapiConf {
                    sapi: Sapi::Shared,
                    ini: fs.is_file(&ini).then(|| ini.clone()),
                    ini_expected: ini,
                    scan_dir: Some(format!("{base}/conf.d")),
                    installed: program.is_some_and(|p| fs.is_file(&p)) || exact.is_some(),
                    // Homebrew's formula always installs php-fpm and php-cgi.
                    web: exact.is_some(),
                }],
            });
        }
    }
}

/// Layouts with the version in a folder name: Alpine (/etc/php83), Remi
/// (/etc/opt/remi/php83), cPanel (/opt/cpanel/ea-php83) and Plesk (/opt/plesk/php/8.3).
fn versioned(fs: &Fs, v: &mut Vec<Install>) {
    // Alpine: /etc/php83/php.ini, conf.d, php-fpm.conf; programs /usr/bin/php83, /usr/sbin/php-fpm83.
    // Alpine 3.15 and older used /etc/php7 and /etc/php8 (openSUSE's /etc/php8 has php.ini only
    // in its cli, fpm and apache2 folders, so the two do not mix).
    if let Ok(names) = fs.names("/etc") {
        for n in names.iter().filter(|n| {
            (n.len() == 4 || n.len() == 5)
                && n.starts_with("php")
                && n[3..].chars().all(|c| c.is_ascii_digit())
        }) {
            let digits = &n[3..];
            let branch = (digits.len() == 2).then(|| format!("{}.{}", &digits[..1], &digits[1..]));
            let base = format!("/etc/{n}");
            let ini = format!("{base}/php.ini");
            if !fs.is_file(&ini) {
                continue;
            }
            let installed = any(
                fs,
                &[
                    format!("/usr/bin/php{digits}"),
                    format!("/usr/sbin/php-fpm{digits}"),
                ],
            );
            let web = any(
                fs,
                &[
                    format!("/usr/sbin/php-fpm{digits}"),
                    format!("/usr/bin/php-cgi{digits}"),
                    format!("/usr/lib/apache2/mod_php{digits}.so"),
                ],
            );
            let fpm = format!("{base}/php-fpm.conf");
            v.push(Install {
                patched: Vec::new(),
                name: format!(
                    "PHP {} (Alpine packages)",
                    branch.as_deref().unwrap_or(digits)
                ),
                packaging: Packaging::Distro,
                version: Version {
                    from: match &branch {
                        Some(_) => format!("the folder name {base}"),
                        None => format!("only the major version is in the folder name {base}"),
                    },
                    branch,
                    exact: None,
                },
                fpm: fs.is_file(&fpm).then_some(fpm),
                sapis: vec![SapiConf {
                    sapi: Sapi::Shared,
                    ini: Some(ini.clone()),
                    ini_expected: ini,
                    scan_dir: Some(format!("{base}/conf.d")),
                    installed,
                    web,
                }],
            });
        }
    }
    let families: [(&str, &str, Packaging, &str, &str, &str); 3] = [
        (
            "/etc/opt/remi",
            "php",
            Packaging::Distro,
            "Remi packages",
            "php.d",
            "/opt/remi/{n}/root/usr/bin/php",
        ),
        (
            "/opt/cpanel",
            "ea-php",
            Packaging::Panel,
            "cPanel EasyApache",
            "root/etc/php.d",
            "/opt/cpanel/{n}/root/usr/bin/php",
        ),
        (
            "/opt/plesk/php",
            "",
            Packaging::Panel,
            "Plesk",
            "etc/php.d",
            "/opt/plesk/php/{n}/bin/php",
        ),
    ];
    for (parent, prefix, packaging, label, scan, program) in families {
        let Ok(names) = fs.names(parent) else {
            continue;
        };
        for n in names {
            let Some(rest) = n.strip_prefix(prefix) else {
                continue;
            };
            let branch = if rest.contains('.') {
                is_branch(rest).then(|| rest.to_string())
            } else if rest.len() == 2 && rest.chars().all(|c| c.is_ascii_digit()) {
                Some(format!("{}.{}", &rest[..1], &rest[1..]))
            } else {
                None
            };
            let Some(branch) = branch else { continue };
            let base = format!("{parent}/{n}");
            // Remi keeps settings in /etc/opt/remi/php83, cPanel under root/etc, Plesk under etc.
            let etc = match packaging {
                Packaging::Panel if prefix == "ea-php" => format!("{base}/root/etc"),
                Packaging::Panel => format!("{base}/etc"),
                _ => base.clone(),
            };
            let ini = format!("{etc}/php.ini");
            if !fs.is_file(&ini) {
                continue;
            }
            let scan_dir = format!("{base}/{scan}");
            let fpm = format!("{etc}/php-fpm.conf");
            v.push(Install {
                patched: Vec::new(),
                name: format!("PHP {branch} ({label})"),
                packaging,
                version: Version {
                    branch: Some(branch),
                    exact: None,
                    from: format!("the folder name {base}"),
                },
                fpm: fs.is_file(&fpm).then_some(fpm),
                sapis: vec![SapiConf {
                    sapi: Sapi::Shared,
                    ini: Some(ini.clone()),
                    ini_expected: ini,
                    scan_dir: Some(scan_dir),
                    installed: fs.is_file(&program.replace("{n}", &n)),
                    // Hosting panels' PHP serves their sites; Remi's needs php-fpm or php-cgi.
                    web: packaging == Packaging::Panel
                        || fs.is_file(&format!("/opt/remi/{n}/root/usr/sbin/php-fpm"))
                        || fs.is_file(&format!("/opt/remi/{n}/root/usr/bin/php-cgi")),
                }],
            });
        }
    }
}

/// Windows: PHP reads php.ini from the folder of php.exe (after PHPRC). Looks in the folders
/// on PATH that hold php.exe and in the usual install places.
fn windows(fs: &Fs, v: &mut Vec<Install>) {
    let mut dirs: Vec<String> = std::env::var("PATH")
        .unwrap_or_default()
        .split(';')
        .map(|d| d.trim().trim_end_matches('\\').to_string())
        .filter(|d| !d.is_empty() && fs.is_file(&fs.join(d, "php.exe")))
        .collect();
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    for fixed in ["xampp\\php", "php"] {
        dirs.push(format!("{drive}\\{fixed}"));
    }
    for (parent, starts) in [
        ("tools", "php"),
        ("laragon\\bin\\php", "php"),
        ("wamp64\\bin\\php", "php"),
        ("wamp\\bin\\php", "php"),
    ] {
        let parent = format!("{drive}\\{parent}");
        if let Ok(names) = fs.names(&parent) {
            dirs.extend(
                names
                    .into_iter()
                    .filter(|n| n.to_lowercase().starts_with(starts))
                    .map(|n| fs.join(&parent, &n)),
            );
        }
    }
    let mut seen = std::collections::HashSet::new();
    for d in dirs {
        if !seen.insert(d.to_lowercase()) || !fs.is_file(&fs.join(&d, "php.exe")) {
            continue;
        }
        let ini = fs.join(&d, "php.ini");
        let mut version = version_from_path(&d);
        if version.exact.is_none()
            && let Some(v) = file_version(&fs.join(&d, "php.exe"))
        {
            version = v;
        }
        v.push(Install {
            patched: Vec::new(),
            name: format!("PHP in {d}"),
            packaging: Packaging::Windows,
            version,
            fpm: None,
            sapis: vec![SapiConf {
                sapi: Sapi::Shared,
                ini: fs.is_file(&ini).then(|| ini.clone()),
                ini_expected: ini,
                scan_dir: None,
                installed: true,
                // php-cgi.exe (IIS, XAMPP) or Apache's module (php8apache2_4.dll).
                web: fs.is_file(&fs.join(&d, "php-cgi.exe"))
                    || fs.names(&d).is_ok_and(|names| {
                        names.iter().any(|n| {
                            let n = n.to_ascii_lowercase();
                            n.starts_with("php") && n.contains("apache") && n.ends_with(".dll")
                        })
                    }),
            }],
        });
    }
}

/// The version Windows records inside php.exe (PHP's builds set it to major.minor.release).
#[cfg(windows)]
fn file_version(path: &str) -> Option<Version> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };
    let w: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    // SAFETY: the buffer is sized by GetFileVersionInfoSizeW and outlives the pointer
    // VerQueryValueW returns into it; the fixed block is read unaligned.
    unsafe {
        let size = GetFileVersionInfoSizeW(w.as_ptr(), std::ptr::null_mut());
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let root: Vec<u16> = "\\".encode_utf16().chain(Some(0)).collect();
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if VerQueryValueW(data.as_ptr().cast(), root.as_ptr(), &mut ptr, &mut len) == 0
            || ptr.is_null()
            || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let f: VS_FIXEDFILEINFO = std::ptr::read_unaligned(ptr as *const VS_FIXEDFILEINFO);
        if f.dwSignature != 0xFEEF04BD {
            return None;
        }
        let (major, minor, release) = (
            f.dwFileVersionMS >> 16,
            f.dwFileVersionMS & 0xFFFF,
            f.dwFileVersionLS >> 16,
        );
        if !(5..=9).contains(&major) {
            return None;
        }
        Some(Version {
            branch: Some(format!("{major}.{minor}")),
            exact: Some(format!("{major}.{minor}.{release}")),
            from: format!("the version inside {path}"),
        })
    }
}

#[cfg(not(windows))]
fn file_version(_: &str) -> Option<Version> {
    None
}

/// "8.3" and the like.
fn is_branch(s: &str) -> bool {
    let mut parts = s.split('.');
    matches!((parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), None) if !a.is_empty() && !b.is_empty() && a.chars().all(|c| c.is_ascii_digit()) && b.chars().all(|c| c.is_ascii_digit()))
}

/// PHP's own version file: `#define PHP_VERSION "8.3.14"`.
fn exact_version(fs: &Fs, files: &[&str]) -> Version {
    for f in files {
        if let Ok(text) = fs.read(f)
            && let Some(v) = text.lines().find_map(|l| {
                let rest = l.trim().strip_prefix("#define PHP_VERSION ")?;
                Some(rest.trim().trim_matches('"').to_string())
            })
        {
            let branch = v.split('.').take(2).collect::<Vec<_>>().join(".");
            return Version {
                branch: is_branch(&branch).then_some(branch),
                exact: Some(v),
                from: format!("PHP's version file {f}"),
            };
        }
    }
    Version {
        branch: None,
        exact: None,
        from: "no version file: PHP's development headers are not installed".into(),
    }
}

/// A version in a folder or file name that is clearly PHP's: a folder named like "8.3"
/// (Debian, Plesk), or a name with "php" right before the number: "php83", "php8.3.14",
/// "php-8.3.14-Win32-vs16-x64", "ea-php83", "php@8.3". Other numbers ("/srv/app-5.6") are not
/// taken for a version. The last such part of the path counts.
pub fn version_from_path(path: &str) -> Version {
    let lower = path.to_lowercase();
    let mut best: Option<String> = None;
    for part in lower.split(['/', '\\']) {
        if is_branch(part) {
            best = Some(part.to_string());
            continue;
        }
        let Some(at) = part.find("php") else { continue };
        let rest = &part[at + 3..];
        let rest = rest.strip_prefix(['-', '@', '_']).unwrap_or(rest);
        let run: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let run = run.trim_end_matches('.');
        let nums: Vec<&str> = run.split('.').collect();
        let major_ok = |d: &str| matches!(d, "5" | "7" | "8" | "9");
        if (2..=3).contains(&nums.len()) && major_ok(nums[0]) && nums.iter().all(|n| !n.is_empty())
        {
            best = Some(run.to_string());
        } else if nums.len() == 1 && run.len() == 2 && major_ok(&run[..1]) {
            best = Some(format!("{}.{}", &run[..1], &run[1..]));
        }
    }
    match best {
        Some(v) => {
            let parts: Vec<&str> = v.split('.').collect();
            Version {
                branch: Some(format!("{}.{}", parts[0], parts[1])),
                exact: (parts.len() == 3).then(|| v.clone()),
                from: format!("the name {path}"),
            }
        }
        None => Version {
            branch: None,
            exact: None,
            from: "no version in the folder names".into(),
        },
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

    #[test]
    fn versions_in_names() {
        let v = version_from_path(r"C:\tools\php-8.3.14-Win32-vs16-x64");
        assert_eq!(
            (v.branch.as_deref(), v.exact.as_deref()),
            (Some("8.3"), Some("8.3.14"))
        );
        assert_eq!(
            version_from_path(r"C:\wamp64\bin\php\php8.2.13")
                .exact
                .as_deref(),
            Some("8.2.13")
        );
        assert_eq!(
            version_from_path(r"C:\tools\php83").branch.as_deref(),
            Some("8.3")
        );
        assert_eq!(
            version_from_path("/etc/php/8.2/fpm/php.ini")
                .branch
                .as_deref(),
            Some("8.2")
        );
        assert_eq!(version_from_path(r"C:\xampp\php").branch, None);
        // Not PHP's numbers, and names that are not ASCII.
        assert_eq!(version_from_path("/srv/app-5.6/php.ini").branch, None);
        assert_eq!(version_from_path("/home/u/v1.2/php.ini").branch, None);
        assert_eq!(
            version_from_path(r"C:\用户\Tools\php83").branch.as_deref(),
            Some("8.3")
        );
        assert_eq!(version_from_path("/données/7.4x/php.ini").branch, None);
        assert_eq!(
            version_from_path("/opt/cpanel/ea-php81/root/etc/php.ini")
                .branch
                .as_deref(),
            Some("8.1")
        );
        assert_eq!(version_from_path(r"D:\x64\php").branch, None);
    }

    #[test]
    fn debian_with_a_removed_package_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/php/8.3/cli/php.ini", "");
        write(r, "etc/php/8.3/fpm/php.ini", "");
        write(r, "etc/php/8.3/fpm/php-fpm.conf", "");
        write(r, "usr/bin/php8.3", "");
        write(r, "usr/sbin/php-fpm8.3", "");
        write(r, "etc/php/8.1/fpm/php.ini", ""); // php8.1-fpm removed, its settings kept
        let found = find(&Fs::under(r));
        let names: Vec<&str> = found.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "PHP 8.1 (Debian/Ubuntu packages)",
                "PHP 8.3 (Debian/Ubuntu packages)"
            ]
        );
        assert!(!found[0].sapis[0].installed);
        let s83: Vec<(Sapi, bool)> = found[1]
            .sapis
            .iter()
            .map(|s| (s.sapi, s.installed))
            .collect();
        assert_eq!(s83, [(Sapi::Cli, true), (Sapi::Fpm, true)]);
        assert_eq!(
            found[1].fpm.as_deref(),
            Some("/etc/php/8.3/fpm/php-fpm.conf")
        );
        assert_eq!(found[1].version.branch.as_deref(), Some("8.3"));
    }

    #[test]
    fn docker_image_without_php_ini() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "usr/local/etc/php/php.ini-production", "");
        write(
            r,
            "usr/local/etc/php/conf.d/docker-php-ext-sodium.ini",
            "extension=sodium\n",
        );
        write(r, "usr/local/etc/php-fpm.conf", "");
        write(r, "usr/local/sbin/php-fpm", "");
        write(
            r,
            "usr/local/include/php/main/php_version.h",
            "#define PHP_MAJOR_VERSION 8\n#define PHP_VERSION \"8.3.14\"\n",
        );
        let found = find(&Fs::under(r));
        assert_eq!(found.len(), 1);
        let d = &found[0];
        assert_eq!(d.packaging, Packaging::Upstream);
        assert_eq!(d.version.exact.as_deref(), Some("8.3.14"));
        assert_eq!(d.sapis[0].ini, None);
        assert_eq!(d.sapis[0].ini_expected, "/usr/local/etc/php/php.ini");
        assert!(d.sapis[0].installed);
    }

    #[test]
    fn homebrew_versions_from_the_cellar() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "opt/homebrew/etc/php/8.4/php.ini", "");
        write(r, "opt/homebrew/etc/php/8.4/php-fpm.conf", "");
        write(r, "opt/homebrew/etc/php/8.3/php.ini", "");
        write(r, "opt/homebrew/Cellar/php/8.4.28_1/bin/php", "");
        write(r, "opt/homebrew/Cellar/php/8.4.9/bin/php", "");
        write(r, "opt/homebrew/Cellar/php@8.3/8.3.37/bin/php", "");
        write(r, "usr/local/etc/php/8.2/php.ini", ""); // Intel Homebrew, not a Docker image
        let found = find(&Fs::under(r));
        let got: Vec<(&str, Option<&str>, bool)> = found
            .iter()
            .map(|i| (i.name.as_str(), i.version.exact.as_deref(), i.fpm.is_some()))
            .collect();
        assert_eq!(
            got,
            [
                ("PHP 8.3 (Homebrew)", Some("8.3.37"), false),
                ("PHP 8.4 (Homebrew)", Some("8.4.28"), true),
                ("PHP 8.2 (Homebrew)", None, false)
            ]
        );
        assert_eq!(found[1].packaging, Packaging::Upstream);
    }

    #[test]
    fn old_alpine_and_opensuse_folders_do_not_mix() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/php8/php.ini", ""); // Alpine 3.15
        write(r, "usr/bin/php8", "");
        write(r, "etc/php7/cli/php.ini", ""); // openSUSE
        write(r, "usr/bin/php7", "");
        let found = find(&Fs::under(r));
        let got: Vec<(&str, Option<&str>)> = found
            .iter()
            .map(|i| (i.name.as_str(), i.version.branch.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("PHP 7 (openSUSE packages)", None),
                ("PHP 8 (Alpine packages)", None)
            ]
        );
    }

    #[test]
    fn rhel_alpine_remi_panels_and_per_sapi_files() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/php.ini", "");
        write(r, "etc/php.d/10-opcache.ini", "");
        write(r, "etc/php-cli.ini", "");
        write(r, "usr/bin/php", "");
        write(r, "etc/php83/php.ini", "");
        write(r, "etc/php83/php-fpm.conf", "");
        write(r, "usr/sbin/php-fpm83", "");
        write(r, "etc/opt/remi/php82/php.ini", "");
        write(r, "opt/cpanel/ea-php81/root/etc/php.ini", "");
        write(r, "opt/plesk/php/8.4/etc/php.ini", "");
        write(r, "opt/plesk/php/8.4/bin/php", "");
        let found = find(&Fs::under(r));
        let names: Vec<&str> = found.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "PHP (RHEL, Fedora, Rocky, AlmaLinux packages)",
                "PHP 8.3 (Alpine packages)",
                "PHP 8.2 (Remi packages)",
                "PHP 8.1 (cPanel EasyApache)",
                "PHP 8.4 (Plesk)"
            ]
        );
        let rhel: Vec<Sapi> = found[0].sapis.iter().map(|s| s.sapi).collect();
        assert_eq!(rhel, [Sapi::Shared, Sapi::Cli]);
        // php-cli.ini replaces php.ini, but PHP still reads the scan folder after it.
        assert_eq!(found[0].sapis[1].scan_dir.as_deref(), Some("/etc/php.d"));
        // Only the command line is installed on that RHEL; Alpine has php-fpm83.
        assert!(!found[0].sapis[0].web && found[1].sapis[0].web);
        assert_eq!(found[1].fpm.as_deref(), Some("/etc/php83/php-fpm.conf"));
        assert!(
            found[1].sapis[0].installed
                && !found[2].sapis[0].installed
                && found[4].sapis[0].installed
        );
        assert_eq!(
            found[3].sapis[0].scan_dir.as_deref(),
            Some("/opt/cpanel/ea-php81/root/etc/php.d")
        );
    }
}

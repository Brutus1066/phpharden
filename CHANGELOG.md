# Changelog

## 0.1.0 (2026-12-12)

First release.

- Reads php.ini, the scan folder and PHP-FPM's configuration (with `include=` files and pools set up across several files) the way PHP does, with PHP's built-in defaults taken from its source.
- Finds PHP on Debian, Ubuntu, RHEL, Fedora, Rocky, AlmaLinux, Alpine, Arch, openSUSE, the official Docker image, Homebrew, Remi, cPanel, Plesk and Windows (XAMPP, Laragon, WampServer, PATH), and tells settings left behind by removed packages apart.
- Judges the command line, PHP-FPM, Apache mod_php and php-cgi each on their own, and each PHP-FPM pool with its own `php_value`/`php_admin_value` settings and how it is reached (network address, socket mode, user, allowed extensions).
- Every finding names the value, the file and line it comes from (or PHP's built-in default), why it matters and what to change.
- PHP's support dates are built in; versions come only from evidence (PHP's version file, `php.exe`, Homebrew, folder names).
- `audit`, `demo`, an interactive menu, `--root`, `--ini`/`--scan-dir`, `--fpm`, `--json`, `--report` (.md or .json), `--fail-on`.
- Read-only, no network connections. Exit codes: 0 nothing at or above `--fail-on`, 2 findings, 1 error.

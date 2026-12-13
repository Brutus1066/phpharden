# Changelog

## 0.2.0 (2026-12-13)

- New `--webroot DIR` (repeatable): judges the `.user.ini` files in a site's folders, one report section per folder that has one, with the file and line of each problem.
- Follows PHP's rules for them: each PHP-FPM pool and php-cgi is judged separately, a pool's `php_admin_value` cannot be changed, and lines PHP ignores (settings only php.ini may set, extensions, some run-time values) are listed as doing nothing.
- `auto_prepend_file` / `auto_append_file` set in a `.user.ini` are a medium finding, with whether the file exists.
- Folder links are not followed, and the search has limits; anything skipped is listed.
- An audit of a server with PHP-FPM or php-cgi without `--webroot` says that `.user.ini` files can change the results.
- The demo shows a `.user.ini` example.

## 0.1.0 (2026-12-12)

First release.

- Reads php.ini, the scan folder and PHP-FPM's configuration (with `include=` files and pools set up across several files) the way PHP does, with PHP's built-in defaults taken from its source.
- Finds PHP on Debian, Ubuntu, RHEL, Fedora, Rocky, AlmaLinux, Alpine, Arch, openSUSE, the official Docker image, Homebrew, Remi, cPanel, Plesk and Windows (XAMPP, Laragon, WampServer, PATH), and tells settings left behind by removed packages apart.
- Judges the command line, PHP-FPM, Apache mod_php and php-cgi each on their own, and each PHP-FPM pool with its own `php_value`/`php_admin_value` settings and how it is reached (network address, socket mode, user, allowed extensions).
- Every finding names the value, the file and line it comes from (or PHP's built-in default), why it matters and what to change.
- PHP's support dates are built in; versions come only from evidence (PHP's version file, `php.exe`, Homebrew, folder names).
- `audit`, `demo`, an interactive menu, `--root`, `--ini`/`--scan-dir`, `--fpm`, `--json`, `--report` (.md or .json), `--fail-on`.
- Read-only, no network connections. Exit codes: 0 nothing at or above `--fail-on`, 2 findings, 1 error.

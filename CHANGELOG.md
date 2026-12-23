# Changelog

## 1.0.0 (2026-12-23)

**Changed exit codes:** findings are now `1`, and "could not run" is `2`; it was the other way round. No PHP found, and settings files that cannot be read, are now `2` instead of a clean `0`.

New:

- `phpharden why SETTING`: the value each part of PHP uses, the file and line that decides it, and the earlier values it replaces. Also with `--json`.
- `phpharden fix`: the settings to change as ready lines, with the file each belongs in. What could break a site is left commented out. Nothing is written.
- `--ignore ID` leaves out a finding you accept. It stays counted in the report.
- PHP settings in Apache's and nginx's own files are judged, with a note for lines PHP ignores.
- Settings files that web scripts could change are found (Linux and macOS).
- New findings: PHP releases with bugs used in real attacks, Xdebug on a web server, `register_argc_argv`, `cgi.force_redirect`, `mysqli.default_pw`, no memory or time limit, `disable_functions` with gaps.
- FrankenPHP's Docker image is recognised.

Corrected:

- The settings reader is rewritten after PHP 8.4's own and checked against more than 26,000 answers from a real PHP. Constants, `${NAME:-fallback}`, quotes over several lines, and errors in the middle of a file are now read as PHP reads them.
- A syntax error in a settings file is a finding, not a remark.
- When a pool sets the same `php_value` twice, the first line counts, as in PHP-FPM. The last was used before.
- A pool's `disable_functions` adds to php.ini's list instead of replacing it.
- Built-in defaults follow the PHP version (they changed in 8.0, 8.5 and 8.6).
- A part of PHP whose php.ini cannot be read is no longer judged as if it had none.
- Reports no longer show passwords from `[PATH=]` and `[HOST=]` sections or `.user.ini` files, and control characters in settings are not sent to the terminal.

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

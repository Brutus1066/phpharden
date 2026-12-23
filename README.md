# PHPHarden

[![RepoShine 100/100](https://img.shields.io/badge/RepoShine-100%2F100-0b6e7a)](https://kindware.dev/reposhine/?repo=Brutus1066/phpharden) [![crates.io](https://img.shields.io/crates/v/phpharden)](https://crates.io/crates/phpharden)

How well is PHP set up on this server? PHPHarden reads PHP's settings files (php.ini, the extra `.ini` files in its scan folder, and every **PHP-FPM pool**) and shows, part by part, **what PHP really uses**, the **file and line** it comes from (or that it is PHP's built-in default), why it matters and **what to change**. `phpharden why SETTING` shows which file decides a value, and `phpharden fix` prints the lines to change. It knows the layouts of Debian, Ubuntu, RHEL, Fedora, Alpine, Arch, openSUSE, the official Docker image, Homebrew, Remi, cPanel, Plesk and Windows (XAMPP, Laragon, WampServer). It never runs PHP, shows no phpinfo page and changes nothing.

![PHPHarden showing a made-up server: a pool open on every network address, a socket any user can use, errors shown to visitors, PHP 8.2 near the end of its support, and a site's .user.ini that turns errors back on](https://raw.githubusercontent.com/Brutus1066/phpharden/main/docs/screenshot.png)

Output of `phpharden demo`, rendered as an image. The demo's server is made up.

## Install

Windows, in PowerShell (no administrator rights needed):

```
irm https://raw.githubusercontent.com/Brutus1066/phpharden/main/install.ps1 | iex
```

Linux and macOS:

```
curl -fsSL https://raw.githubusercontent.com/Brutus1066/phpharden/main/install.sh | sh
```

Or `cargo install phpharden --locked`, or download a binary from the releases page: Windows x64, Linux x64 and arm64 (static), macOS Apple silicon and Intel. Each release has a `SHA256SUMS.txt` and build attestations (`gh attestation verify FILE -R Brutus1066/phpharden`).

## Usage

```
phpharden                       # the menu (in a terminal), or an audit when output is redirected
phpharden audit                 # audit PHP on this computer
phpharden audit --all           # also findings for information, and every file read
sudo phpharden audit            # read settings files only root can read
phpharden audit --root /mnt/disk          # a Linux system's files under a folder (a mounted disk, a container's files)
phpharden audit --ini /etc/php.ini --scan-dir /etc/php.d   # one php.ini (and its scan folder)
phpharden audit --fpm /etc/php-fpm.conf   # one PHP-FPM configuration and its pools
phpharden audit --webroot /var/www/site   # also the .user.ini files in a site's folders (repeatable)
phpharden audit --json          # for scripts
phpharden audit --report php.md # also save a Markdown (.md) or JSON (.json) report
phpharden audit --ignore session.cookie_samesite   # leave out a finding you accept (repeatable, still counted)
phpharden why display_errors    # the value each part of PHP uses, which line decides it, and what it replaces
phpharden fix                   # the settings to change, as lines to save; writes nothing
phpharden demo                  # a made-up server, offline
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings at or above it, `2` the audit could not run or not everything could be judged (no PHP found, a settings file it may not read, a report it could not write). Findings win over an unreadable file. Up to 0.2.0, `1` and `2` were the other way round. `--fail-on` is `high` (the default), `medium`, `low` or `never`, so a CI job or a monitoring check can choose how strict to be.

To audit a container image, export its files and use `--root`: `docker create --name x IMAGE && docker export x | tar -x -C ./img && phpharden audit --root ./img`.

## What it looks at

Each part of PHP reads its own settings, so each is judged on its own:

| Part | What is judged |
|------|----------------|
| Command line (`php`) | Only what matters there: `allow_url_include`. Showing errors is normal on the command line. A shared php.ini on a system where no web part of PHP is installed (a `php:cli` image) is judged the same way. |
| PHP-FPM, Apache mod_php, php-cgi | Errors shown to visitors, error logging, `expose_php`, `allow_url_include`, assertions, arguments in stack traces, session cookie settings (HttpOnly, Secure, SameSite, strict mode, ids in URLs, id strength), `cgi.fix_pathinfo`, `phar.readonly`, `mail.add_x_header`, files run with every script (`auto_prepend_file`), `register_argc_argv`, `cgi.force_redirect`, a database password in `mysqli.default_pw`, no limit on memory or time, `disable_functions` that leaves some program runners open, and Xdebug (its debugger lets whoever it connects to run code). For information: `allow_url_fopen`, `open_basedir`, `disable_functions`, where sessions are kept. |
| Each PHP-FPM pool | Its own `php_value` / `php_admin_value` settings on top of php.ini, and how it is reached: listening on every network address (anyone who can reach the port can run code), a socket any local user can use (`listen.mode` 0666), running as root, `security.limit_extensions` empty or allowing non-PHP files, the status page, `clear_env`. |
| `.user.ini` files (with `--webroot`) | What a site's own files change for its folders: see below. |
| All pools of one PHP-FPM | Pools for different users sharing one OPcache without `opcache.validate_permission`, when OPcache is loaded (always from PHP 8.5, before that with a `zend_extension=opcache` line). |
| The PHP version | Out of PHP's security support, support ending within 90 days, or, for PHP's own builds (Docker, Homebrew, Windows), not the newest release of its branch, or a release with a bug that attackers use (from CISA's list). |
| The web server's own files | `php_value`, `php_flag` and their admin forms in Apache's files (with mod_php), and `fastcgi_param PHP_VALUE` / `PHP_ADMIN_VALUE` in nginx's (with PHP-FPM). They win over php.ini. Each line is judged on its own, and lines PHP ignores, such as `disable_functions` in Apache's files, are said to do nothing. |
| Who may change the settings | On Linux and macOS: a php.ini, scan folder or pool file that every user, or the user scripts run as, can change. |

What PHP uses is worked out the way PHP does it: its built-in defaults (taken from PHP's source, so a missing php.ini, as in the official Docker image, is judged correctly), then php.ini, then the scan folder's files in alphabetical order, then each pool's `php_value` settings and, after them, its `php_admin_value` settings, which therefore always win. If a pool sets the same one twice, the first line counts, and `disable_functions` in a pool adds to php.ini's list; both are what PHP-FPM really does. Defaults that differ between PHP versions follow the version found. PHP-FPM's `include=` files are followed, a pool set up across several files is put together (pool names match whatever their case, as in PHP-FPM), and `$pool` is replaced by the pool's name. A socket's `listen.mode` is judged as it is: `listen.acl_users` adds to it and does not replace it. A pool lists only what differs from its php.ini, so a server with many pools stays readable.

## `.user.ini` files

PHP-FPM and php-cgi read `.user.ini` files from a site's folders, so a site can change settings that php.ini made safe. With `--webroot DIR`, PHPHarden searches that folder (the site's document root) and reports each folder that has one, with what it changes on top of the folders above it.

- Each PHP-FPM pool and php-cgi is judged separately, with its own `user_ini.filename`. A setting fixed with `php_admin_value` cannot be changed by the file, and a finding that applies to some pools only says which.
- Lines PHP ignores are listed for information (`--all`) as doing nothing: settings only php.ini or the pool may set (such as `expose_php`), `extension=` lines, switching `zend.assertions` to or from -1, turning `phar.readonly` off and turning OPcache on.
- `auto_prepend_file` and `auto_append_file` are medium: security plugins use them, and so do some backdoors.
- Apache's mod_php does not read `.user.ini`. With only mod_php, the files are listed and not judged.
- Folder links are not followed (they can loop), and the search has limits; anything skipped is listed.

## How it decides

- Every finding names the setting, its value and where that value comes from: a file and line, a pool's `php_admin_value`, or PHP's built-in default.
- Unknown stays unknown. A value set from an environment variable (`${VAR}`) is reported as depending on how PHP is started, not judged. `[PATH=]` and `[HOST=]` sections are listed, not merged. A part of PHP whose settings files cannot be read is not judged, and the exit code says so. A file with a syntax error is read only up to the error, as PHP does, and the error is a finding.
- Passwords are not repeated: values of settings that hold one (`mysqli.default_pw`, `session.save_path` with a Redis password) are shown as set, without the value.
- Settings left behind by a removed package (the folder is there, the program is not) are said to be left behind, not judged, PHP-FPM's pools included.
- With `--fpm` alone, PHP's real php.ini is unknown, so only what each pool sets itself is judged.
- The version comes only from evidence: PHP's own version file, the version inside `php.exe`, Homebrew's folder, or a folder name that is clearly PHP's, such as `/etc/php/8.3` or `php-8.3.14`. Without any, it is "unknown". Distribution packages are judged by branch only: Debian, Ubuntu and RHEL patch their own packages, so their numbers cannot be compared with PHP's releases, and a branch PHP no longer supports is a "check that your distribution still patches it", not a certainty.
- Distribution changes to PHP's defaults are known where they matter: Debian's packages keep sessions in `/var/lib/php/sessions`, not the temporary folder.
- PHP's support dates are built in, with their date (shown in every report), because phpharden makes no network connections. A copy older than a year says so.

## What it does not look at

- Settings made by `ini_set()` in scripts or in `.htaccess` files, and web server files outside the packaged places (`/etc/apache2`, `/etc/httpd`, `/etc/nginx`). `.user.ini` files are read only with `--webroot`.
- The web server itself (whether it serves the FPM status page, whether port 9000 is reachable from outside). The findings say when that is the deciding question.
- Extensions other than OPcache and Xdebug, file permissions of the web folders, and the code of the sites.
- WampServer's Apache reads its own copy of the settings (`phpForApache.ini`), which is not read; use `--ini` for it.
- `PHPRC`, `PHP_INI_SCAN_DIR` and `XDEBUG_MODE` in PHP's environment, which change what PHP reads, and the control panels' own PHP selectors (LiteSpeed, CloudLinux).
- PHP installed in unusual places (use `--ini` and `--fpm`).

## Data and privacy

PHPHarden only reads settings files. It runs nothing, writes nothing except a report you ask for, and makes no network connections.

## Build from source

```
cargo build --release
cargo test
```

Rust 1.89 or newer. The tests use PHP's own `php.ini-production` and `php.ini-development`, 1,400 small settings files with the answers a real PHP 8.4 gave for them (all in `tests/data`), and made-up system folders; they never read this computer's PHP and never go online. In CI, `tests/real-php.py` also compares the values phpharden names with those PHP itself reports, in PHP's official Docker images from 8.2 to 8.6.

## Licence

MIT or Apache-2.0, at your choice.

"""Does phpharden name the values a real PHP uses?

    python3 tests/real-php.py PHPHARDEN PHP_FPM

Both are run on this system. For every setting phpharden has a built-in default for, `php-fpm -i`
(PHP's own answer) must agree with `phpharden why`. CI runs it in PHP's official Docker images, so
a default that changes in a PHP version is noticed.
"""

import json
import re
import subprocess
import sys

phpharden, fpm = sys.argv[1:]


def run(*command):
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout


def plain(value):
    v = value.strip().strip("\"'")
    low = v.lower()
    if low in ("on", "yes", "true"):
        return "1"
    if low in ("off", "no", "false", "none", "no value", "(empty)", "0", ""):
        return ""
    return v


real = {}
for line in run(fpm, "-i").splitlines():
    m = re.fullmatch(r"(\S+) => (.*) => (.*)", line)
    if m:
        real[m[1]] = m[3]  # the master value: php.ini and the scan folder, without a pool

source = open("src/config.rs", encoding="utf-8").read()
table = source[source.index("const DEFAULTS") :]
keys = re.findall(r'^    \("([\w.]+)",', table[: table.index("\n];")], re.M)

compared = 0
wrong = []
for key in keys:
    if key not in real:
        continue  # its extension is not in this PHP
    rows = [r for r in json.loads(run(phpharden, "why", key, "--json")) if not r["part"].startswith(("command", "PHP-FPM pool"))]
    used = rows[0].get("used") if rows else None
    if used is None or rows[0].get("depends_on"):
        wrong.append(f"{key}: phpharden gives no value, PHP uses {real[key]!r}")
        continue
    compared += 1
    if plain(used["value"]) != plain(real[key]):
        wrong.append(f"{key}: phpharden says {used['value']!r} ({used['source']}), PHP uses {real[key]!r}")

print(run(fpm, "-v").splitlines()[0])
print(f"{compared} settings compared, {len(wrong)} different")
print("\n".join(wrong))
sys.exit(1 if wrong or compared < 25 else 0)

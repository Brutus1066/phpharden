# Test data

`php.ini-production` and `php.ini-development` are PHP's own sample settings files, copied
unchanged from the PHP source (branch PHP-8.4, https://github.com/php/php-src). They are used to
check that phpharden reads real php.ini files the way PHP does. They are covered by the PHP
License 3.01 (https://www.php.net/license/3_01.txt); the copyright belongs to The PHP Group.

`ini-cases.jsonl` holds 1,400 small settings files made for phpharden's tests, each with what a
real PHP 8.4.29 read from it. `PHPHARDEN_INI_CASES` points the test at a bigger file of the same
kind.

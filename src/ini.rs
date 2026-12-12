//! Reads INI text the way PHP does (Zend/zend_ini_scanner.l, INI_SCANNER_NORMAL), for
//! php.ini, the scan folder's files and PHP-FPM's configuration, which uses the same reader.
//!
//! What matters here, from PHP's scanner:
//! - `;` starts a comment anywhere outside quotes. `#` is not a comment since PHP 7.
//! - Unquoted `true`, `on` and `yes` become "1"; `false`, `off`, `no`, `none` and `null`
//!   become "" (any case).
//! - Double quotes keep spaces and expand `${VAR}`. Single quotes are taken as they are.
//! - Unquoted words, quoted strings and `${VAR}` next to each other are joined; trailing
//!   spaces are dropped.
//! - `${VAR}` reads an environment variable. That depends on how PHP is started, so it is
//!   kept as unresolved instead of guessed.

/// Where a group of settings applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Section {
    /// Before any section, or a plain section such as `[PHP]` (all the same to php.ini).
    Global,
    /// A plain named section: a pool in PHP-FPM's files.
    Named(String),
    /// `[PATH=/var/www/site]`: only for requests to scripts under that path (CGI and FPM).
    Path(String),
    /// `[HOST=example.com]`: only for requests to that host name (CGI and FPM).
    Host(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub section: Section,
    /// As written, including any `[offset]`, such as `php_admin_value[display_errors]`.
    pub key: String,
    /// The value PHP gets, with booleans turned into "1" and "".
    pub value: String,
    /// The value as written, without the comment.
    pub raw: String,
    /// Environment variables used through `${VAR}`; when not empty the value is not known.
    pub unresolved: Vec<String>,
    /// 1-based line where the setting starts.
    pub line: usize,
}

#[derive(Debug, Default, Clone)]
pub struct Parsed {
    pub entries: Vec<Entry>,
    /// Lines PHP would not accept, with the reason. PHP stops reading a file at its first
    /// syntax error (it warns and keeps the values read so far), so the caller is told.
    pub problems: Vec<(usize, String)>,
}

pub fn parse(text: &str) -> Parsed {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Parsed::default();
    let mut section = Section::Global;
    let lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut i = 0;
    while i < lines.len() {
        let number = i + 1;
        let line = lines[i].trim_start();
        i += 1;
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                out.problems
                    .push((number, "a section name without its closing ]".into()));
                continue;
            };
            let name = rest[..end].trim();
            section = section_of(name);
            continue;
        }
        let Some(eq) = line.find('=') else {
            // A name on its own line: PHP gives it an empty value.
            let key = line.split(';').next().unwrap_or("").trim();
            if !key.is_empty() {
                out.entries.push(Entry {
                    section: section.clone(),
                    key: key.to_string(),
                    value: String::new(),
                    raw: String::new(),
                    unresolved: Vec::new(),
                    line: number,
                });
            }
            continue;
        };
        let key = line[..eq].trim().to_string();
        if key.is_empty() {
            out.problems
                .push((number, "a value without a setting name".into()));
            continue;
        }
        // A double-quoted value may go on over several lines.
        let mut rest = line[eq + 1..].to_string();
        while open_quote(&rest) && i < lines.len() {
            rest.push('\n');
            rest.push_str(lines[i]);
            i += 1;
        }
        match value(&rest) {
            Ok((value, raw, unresolved)) => out.entries.push(Entry {
                section: section.clone(),
                key,
                value,
                raw,
                unresolved,
                line: number,
            }),
            Err(why) => out.problems.push((number, why)),
        }
    }
    out
}

fn section_of(name: &str) -> Section {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("PATH=") {
        Section::Path(name[5..].trim().to_string())
    } else if upper.starts_with("HOST=") {
        Section::Host(name[5..].trim().to_string())
    } else if name.is_empty() {
        Section::Global
    } else {
        Section::Named(name.to_string())
    }
}

/// True when a double quote is opened and not closed (outside comments).
fn open_quote(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, ';') => return false,
            (None, '"' | '\'') => quote = Some(c),
            (Some('"'), '\\') => {
                chars.next();
            }
            (Some(q), c) if c == q => quote = None,
            _ => {}
        }
    }
    quote == Some('"')
}

/// The value after `=`: (value for PHP, as written, unresolved variables).
fn value(s: &str) -> Result<(String, String, Vec<String>), String> {
    let mut out = String::new();
    let mut unresolved = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    // Spaces between parts are kept, but not at the start or the end.
    let mut pending_space = String::new();
    let mut end_of_raw = chars.len();
    while i < chars.len() {
        let c = chars[i];
        match c {
            ';' => {
                end_of_raw = i;
                break;
            }
            ' ' | '\t' => {
                pending_space.push(c);
                i += 1;
                continue;
            }
            _ => {}
        }
        if !out.is_empty() || !unresolved.is_empty() {
            out.push_str(&pending_space);
        }
        pending_space.clear();
        match c {
            '"' => {
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        '\\' if i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\') => {
                            out.push(chars[i + 1]);
                            i += 2;
                        }
                        '$' if chars.get(i + 1) == Some(&'{') => {
                            let (name, next) = variable(&chars, i)?;
                            unresolved.push(name);
                            i = next;
                        }
                        ch => {
                            out.push(ch);
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return Err("a double quote that is never closed".into());
                }
            }
            '\'' => {
                let start = i + 1;
                let Some(len) = chars[start..].iter().position(|&ch| ch == '\'') else {
                    return Err("a single quote that is never closed".into());
                };
                out.extend(&chars[start..start + len]);
                i = start + len + 1;
            }
            '$' if chars.get(i + 1) == Some(&'{') => {
                let (name, next) = variable(&chars, i)?;
                unresolved.push(name);
                i = next;
            }
            _ => {
                // An unquoted word: up to a space, a quote, a comment or `${`.
                let start = i;
                while i < chars.len()
                    && !matches!(chars[i], ' ' | '\t' | ';' | '"' | '\'')
                    && !(chars[i] == '$' && chars.get(i + 1) == Some(&'{'))
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                out.push_str(keyword(&word).unwrap_or(&word));
            }
        }
    }
    let raw: String = chars[..end_of_raw]
        .iter()
        .collect::<String>()
        .trim()
        .to_string();
    Ok((out, raw, unresolved))
}

fn variable(chars: &[char], at: usize) -> Result<(String, usize), String> {
    let start = at + 2;
    let Some(len) = chars[start..].iter().position(|&c| c == '}') else {
        return Err("${ without its closing }".into());
    };
    let name: String = chars[start..start + len].iter().collect();
    // `${VAR:-default}` is not PHP syntax; the name is all of it, as PHP reads it.
    Ok((name, start + len + 1))
}

/// PHP's unquoted boolean and null words.
fn keyword(word: &str) -> Option<&'static str> {
    match word.to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" => Some("1"),
        "false" | "off" | "no" | "none" | "null" => Some(""),
        _ => None,
    }
}

/// PHP's own test for a boolean setting (zend_ini_parse_bool): "true", "yes" and "on" in any
/// case are true; anything else counts as its leading number, so "0", "" and "x" are false.
pub fn truthy(v: &str) -> bool {
    let t = v.trim();
    if ["true", "yes", "on"]
        .iter()
        .any(|w| t.eq_ignore_ascii_case(w))
    {
        return true;
    }
    leading_number(t) != 0
}

/// The number at the start of a value, as C's atoi reads it (0 when there is none).
pub fn leading_number(v: &str) -> i64 {
    let t = v.trim_start();
    let (sign, digits) = match t.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, t.strip_prefix('+').unwrap_or(t)),
    };
    let n: String = digits
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .take(18)
        .collect();
    n.parse::<i64>().map(|x| x * sign).unwrap_or(0)
}

/// A size such as "2M", "512K", "1G" or "8388608", in bytes (PHP's zend_atol).
pub fn size(v: &str) -> i64 {
    let t = v.trim();
    let n = leading_number(t);
    match t.chars().last().map(|c| c.to_ascii_lowercase()) {
        Some('k') => n.saturating_mul(1 << 10),
        Some('m') => n.saturating_mul(1 << 20),
        Some('g') => n.saturating_mul(1 << 30),
        _ => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Entry {
        let p = parse(text);
        assert!(p.problems.is_empty(), "{:?}", p.problems);
        p.entries.into_iter().next().unwrap()
    }

    #[test]
    fn booleans_comments_and_quotes() {
        assert_eq!(one("display_errors = Off").value, "");
        assert_eq!(one("display_errors = On ; comment").value, "1");
        assert_eq!(one("display_errors=yes").value, "1");
        assert_eq!(one("display_errors = stderr").value, "stderr");
        assert_eq!(one("x = None").value, "");
        assert_eq!(one("x = NULL").value, "");
        assert_eq!(
            one("x = online").value,
            "online",
            "a word that starts like a keyword stays"
        );
        assert_eq!(
            one("x = \"Off\"").value,
            "Off",
            "quoted words are not booleans"
        );
        assert_eq!(one("x = 'a;b'").value, "a;b");
        assert_eq!(one("x = \"a;b\" ; c").value, "a;b");
        assert_eq!(one("x = .php .phar   ").value, ".php .phar");
        assert_eq!(one("x = \"say \\\"hi\\\"\"").value, "say \"hi\"");
        assert_eq!(one("x =").value, "");
        let e = one("session.save_path = \"${HOME}/sessions\"");
        assert_eq!(e.value, "/sessions");
        assert_eq!(e.unresolved, ["HOME"]);
        assert_eq!(e.raw, "\"${HOME}/sessions\"");
    }

    #[test]
    fn sections_lines_and_problems() {
        let p = parse(
            "; top\n[PHP]\na = 1\n\n[PATH=/var/www/x]\na = 0\n[HOST=example.com]\nb = 2\n[www]\nuser = www-data\n#old = 1\nbad = \"open\n",
        );
        let keys: Vec<(&str, &Section, usize)> = p
            .entries
            .iter()
            .map(|e| (e.key.as_str(), &e.section, e.line))
            .collect();
        assert_eq!(keys[0], ("a", &Section::Named("PHP".into()), 3));
        assert_eq!(keys[1], ("a", &Section::Path("/var/www/x".into()), 6));
        assert_eq!(keys[2], ("b", &Section::Host("example.com".into()), 8));
        assert_eq!(keys[3], ("user", &Section::Named("www".into()), 10));
        assert_eq!(keys.len(), 4, "# lines are not settings PHP knows");
        assert_eq!(
            p.problems,
            [(12, "a double quote that is never closed".to_string())]
        );
    }

    #[test]
    fn multi_line_strings_and_offsets() {
        let p = parse("x = \"a\nb\"\nphp_admin_value[display_errors] = off\r\n");
        assert_eq!(p.entries[0].value, "a\nb");
        assert_eq!(p.entries[1].key, "php_admin_value[display_errors]");
        assert_eq!(p.entries[1].value, "");
        assert_eq!(p.entries[1].line, 3);
    }

    #[test]
    fn numbers_and_truth() {
        assert!(truthy("1") && truthy("On") && truthy("TRUE") && truthy("2"));
        assert!(!truthy("") && !truthy("0") && !truthy("off") && !truthy("stderr"));
        assert_eq!(size("2M"), 2 << 20);
        assert_eq!(size("512k"), 512 << 10);
        assert_eq!(size("100"), 100);
        assert_eq!(leading_number("-1"), -1);
        assert_eq!(leading_number("0660"), 660);
    }

    #[test]
    fn the_files_php_ships_are_read_without_problems() {
        for (name, text) in [
            (
                "php.ini-production",
                include_str!("../tests/data/php.ini-production"),
            ),
            (
                "php.ini-development",
                include_str!("../tests/data/php.ini-development"),
            ),
        ] {
            let p = parse(text);
            assert!(p.problems.is_empty(), "{name}: {:?}", p.problems);
            let get = |k: &str| {
                p.entries
                    .iter()
                    .rfind(|e| {
                        e.key == k && matches!(e.section, Section::Global | Section::Named(_))
                    })
                    .map(|e| e.value.clone())
            };
            let production = name.ends_with("production");
            assert_eq!(
                get("display_errors").as_deref(),
                Some(if production { "" } else { "1" }),
                "{name}"
            );
            assert_eq!(get("expose_php").as_deref(), Some("1"));
            assert_eq!(get("session.use_strict_mode").as_deref(), Some("0"));
            assert_eq!(
                get("zend.assertions").as_deref(),
                Some(if production { "-1" } else { "1" })
            );
        }
    }
}

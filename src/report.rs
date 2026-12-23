//! Prints an audit for people (colours when the terminal supports them; NO_COLOR and
//! redirected output are respected by anstream), as Markdown, or as JSON.

use crate::audit::{Audit, Part};
use crate::checks::{Finding, Severity};
use anstream::println;
use anstyle::{AnsiColor, Style};
use std::fmt::Write as _;

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const GREEN: Style = AnsiColor::BrightGreen.on_default().bold();
const RED: Style = AnsiColor::BrightRed.on_default().bold();
const YELLOW: Style = AnsiColor::BrightYellow.on_default().bold();
const BLUE: Style = AnsiColor::BrightBlue.on_default().bold();
const CYAN: Style = AnsiColor::BrightCyan.on_default();

const LOGO: [&str; 5] = [
    r" ____  _   _ ____  _   _               _            ",
    r"|  _ \| | | |  _ \| | | | __ _ _ __ __| | ___ _ __  ",
    r"| |_) | |_| | |_) | |_| |/ _` | '__/ _` |/ _ \ '_ \ ",
    r"|  __/|  _  |  __/|  _  | (_| | | | (_| |  __/ | | |",
    r"|_|   |_| |_|_|   |_| |_|\__,_|_|  \__,_|\___|_| |_|",
];
const GRADIENT: [AnsiColor; 5] = [
    AnsiColor::BrightMagenta,
    AnsiColor::Magenta,
    AnsiColor::BrightBlue,
    AnsiColor::Blue,
    AnsiColor::BrightCyan,
];

pub fn banner(subtitle: &str) {
    println!();
    for (line, colour) in LOGO.iter().zip(GRADIENT) {
        let style = colour.on_default().bold();
        println!("  {style}{}{style:#}", line.trim_end());
    }
    println!(
        "  {DIM}v{}  |  {subtitle}  |  kindware.dev{DIM:#}",
        env!("CARGO_PKG_VERSION")
    );
    println!();
}

fn style_of(s: Severity) -> Style {
    match s {
        Severity::High => RED,
        Severity::Medium => YELLOW,
        Severity::Low => BLUE,
        Severity::Info => DIM,
    }
}

/// The whole audit for the terminal. Info findings are shown only with `all`.
pub fn print(a: &Audit, all: bool) {
    println!("  {DIM}{:<10}{DIM:#} {}", "Audited", a.scope);
    if a.installs.is_empty() {
        println!();
        println!(
            "  {YELLOW}No PHP found.{YELLOW:#} phpharden looked in the usual places for Debian, Ubuntu, RHEL, Fedora,"
        );
        println!(
            "  Alpine, Arch, openSUSE, Docker images, Remi, cPanel, Plesk and Windows (XAMPP, Laragon, WampServer, PATH)."
        );
        println!(
            "  {DIM}Point it at files with --ini FILE (and --scan-dir DIR) or --fpm FILE.{DIM:#}"
        );
    }
    for i in &a.installs {
        println!();
        let version = match (&i.version.exact, &i.version.branch) {
            (Some(e), _) => format!("version {e}"),
            (None, Some(b)) => format!("branch {b}"),
            _ => "version unknown".into(),
        };
        let how = if i.version.exact.is_none() && i.version.branch.is_none() {
            ""
        } else {
            "from "
        };
        println!(
            "  {BOLD}{}{BOLD:#}  {DIM}{version} ({how}{}){DIM:#}",
            i.name, i.version.from
        );
        print_findings(&i.findings, all, "    ");
        for p in &i.parts {
            print_part(p, all);
        }
    }
    for p in &a.web_server {
        print_part(p, all);
    }
    println!();
    summary(a, all);
}

fn print_part(p: &Part, all: bool) {
    let shown: Vec<&Finding> = p
        .findings
        .iter()
        .filter(|f| all || f.severity != Severity::Info)
        .collect();
    let hidden = p.findings.len() - shown.len();
    println!();
    println!("    {CYAN}{}{CYAN:#}", p.title);
    if !p.files.is_empty() {
        let files = if all || p.files.len() <= 3 {
            p.files.join(", ")
        } else {
            format!(
                "{}, and {} more (--all lists them)",
                p.files[..2].join(", "),
                p.files.len() - 2
            )
        };
        println!("      {DIM}read: {files}{DIM:#}");
    }
    if let Some(n) = &p.note {
        println!("      {YELLOW}note:{YELLOW:#} {n}");
    }
    if !p.installed || (p.not_judged && p.findings.is_empty()) {
        return;
    }
    if shown.is_empty() {
        let more = if hidden > 0 {
            format!(
                "  {DIM}({} for information, --all shows them){DIM:#}",
                hidden
            )
        } else {
            String::new()
        };
        println!("      {GREEN}[OK]{GREEN:#} nothing to change{more}");
        return;
    }
    print_findings(&p.findings, all, "      ");
    if hidden > 0 {
        println!(
            "      {DIM}+ {} for information (--all shows them){DIM:#}",
            hidden
        );
    }
}

fn print_findings(v: &[Finding], all: bool, pad: &str) {
    for f in v.iter().filter(|f| all || f.severity != Severity::Info) {
        let st = style_of(f.severity);
        println!(
            "{pad}{st}{:<6}{st:#} {BOLD}{}{BOLD:#}",
            f.severity.label(),
            f.title
        );
        if let (Some(k), Some(v)) = (&f.setting, &f.value) {
            let src = f
                .source
                .as_deref()
                .map(|s| format!("  {DIM}({s}){DIM:#}"))
                .unwrap_or_default();
            println!("{pad}       {k} = {v}{src}");
        }
        for line in wrap(&f.why, WIDTH) {
            println!("{pad}       {DIM}{line}{DIM:#}");
        }
        for (i, line) in wrap(&f.fix, WIDTH - 5).iter().enumerate() {
            if i == 0 {
                println!("{pad}       {GREEN}fix:{GREEN:#} {line}");
            } else {
                println!("{pad}            {line}");
            }
        }
    }
}

/// The answer to `phpharden why SETTING`.
pub fn why(key: &str, rows: &[crate::why::Row]) {
    let mut php = "";
    for r in rows {
        if r.php != php {
            println!("  {BOLD}{}{BOLD:#}", r.php);
            php = &r.php;
        }
        println!("    {CYAN}{}{CYAN:#}", r.part);
        match &r.used {
            Some(p) => println!(
                "      {BOLD}{key} = {}{BOLD:#}  {DIM}({}){DIM:#}",
                p.value, p.source
            ),
            None => println!(
                "      {YELLOW}no file sets it{YELLOW:#}, and phpharden does not know PHP's own value for it"
            ),
        }
        if !r.depends_on.is_empty() {
            println!(
                "      {YELLOW}depends on{YELLOW:#} the environment PHP is started with: {}",
                r.depends_on.join(", ")
            );
        }
        for p in &r.replaces {
            println!("      {DIM}replaces {}  ({}){DIM:#}", p.value, p.source);
        }
        for p in &r.only_for {
            println!(
                "      only for some requests: {}  {DIM}({}){DIM:#}",
                p.value, p.source
            );
        }
    }
    println!();
}

/// Explanations are wrapped to this many characters (after the indent), so that they read
/// well in an 80 to 120 column terminal and in reports.
const WIDTH: usize = 92;

/// Splits text into lines of at most `width` characters at spaces (a longer word gets a
/// line of its own).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

pub fn summary(a: &Audit, all: bool) {
    let (h, m, l, n) = (
        a.count(Severity::High),
        a.count(Severity::Medium),
        a.count(Severity::Low),
        a.count(Severity::Info),
    );
    if let Some(hint) = webroot_hint(a) {
        println!("  {DIM}{hint}{DIM:#}");
    }
    if !a.gaps.is_empty() {
        println!("  {YELLOW}Could not read{YELLOW:#} ({}):", a.gaps.len());
        for g in a.gaps.iter().take(if all { usize::MAX } else { 6 }) {
            println!("    {DIM}{g}{DIM:#}");
        }
        if !all && a.gaps.len() > 6 {
            println!(
                "    {DIM}and {} more (--all lists them){DIM:#}",
                a.gaps.len() - 6
            );
        }
        println!();
    }
    let counts = format!(
        "{RED}{h} high{RED:#}, {YELLOW}{m} medium{YELLOW:#}, {BLUE}{l} low{BLUE:#}, {DIM}{n} for information{DIM:#}"
    );
    for (id, n) in &a.ignored {
        println!("  {DIM}{n} finding(s) left out: --ignore {id}{DIM:#}");
    }
    match a.worst() {
        _ if a.installs.is_empty() => println!("  {YELLOW}[??] NOTHING TO AUDIT{YELLOW:#}"),
        None | Some(Severity::Low | Severity::Info) if a.incomplete() => {
            println!("  {YELLOW}[??] NOT ALL COULD BE JUDGED{YELLOW:#}  {counts}")
        }
        Some(Severity::High) => println!("  {RED}[!!] FIX THESE{RED:#}  {counts}"),
        Some(Severity::Medium) => println!("  {YELLOW}[!]  WORTH FIXING{YELLOW:#}  {counts}"),
        _ => println!("  {GREEN}[OK] WELL SET UP{GREEN:#}  {counts}"),
    }
    println!(
        "  {DIM}Read-only: phpharden did not run PHP or change anything. PHP support dates from {}.{DIM:#}",
        a.support_data
    );
}

/// Said when PHP serves web pages here and no web folder was given: .user.ini files there
/// can change what this report shows.
fn webroot_hint(a: &Audit) -> Option<&'static str> {
    let web = a.installs.iter().flat_map(|i| &i.parts).any(|p| {
        p.installed && matches!(p.sapi, crate::layout::Sapi::Fpm | crate::layout::Sapi::Cgi)
    });
    (a.webroots.is_empty() && web).then_some(
        ".user.ini files in web folders can change these settings for a site: add --webroot DIR to judge them too.",
    )
}

/// A Markdown report with every finding, Info included.
pub fn markdown(a: &Audit) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# PHPHarden report\n");
    let _ = writeln!(s, "- Audited: {}", a.scope);
    let _ = writeln!(s, "- When: {}", a.collected_at);
    let _ = writeln!(
        s,
        "- phpharden {} (PHP support dates from {})",
        a.version, a.support_data
    );
    let _ = writeln!(
        s,
        "- Findings: {} high, {} medium, {} low, {} for information\n",
        a.count(Severity::High),
        a.count(Severity::Medium),
        a.count(Severity::Low),
        a.count(Severity::Info)
    );
    if a.installs.is_empty() {
        let _ = writeln!(s, "No PHP found.\n");
    }
    for i in &a.installs {
        let _ = writeln!(s, "## {}\n", i.name);
        let version = i
            .version
            .exact
            .clone()
            .or(i.version.branch.clone())
            .unwrap_or_else(|| "unknown".into());
        let how = if i.version.exact.is_none() && i.version.branch.is_none() {
            ""
        } else {
            "from "
        };
        let _ = writeln!(s, "Version: {version} ({how}{})\n", i.version.from);
        md_findings(&mut s, &i.findings);
        for p in &i.parts {
            let _ = writeln!(s, "### {}\n", p.title);
            if !p.files.is_empty() {
                let _ = writeln!(
                    s,
                    "Files read: {}\n",
                    p.files
                        .iter()
                        .map(|f| format!("`{f}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if let Some(n) = &p.note {
                let _ = writeln!(s, "> {n}\n");
            }
            if p.installed && p.findings.is_empty() {
                let _ = writeln!(s, "Nothing to change.\n");
            }
            md_findings(&mut s, &p.findings);
        }
    }
    for p in &a.web_server {
        let _ = writeln!(s, "## {}\n", p.title);
        if p.findings.is_empty() {
            let _ = writeln!(s, "Nothing to change.\n");
        }
        md_findings(&mut s, &p.findings);
    }
    for (id, n) in &a.ignored {
        let _ = writeln!(s, "{n} finding(s) left out with `--ignore {id}`.\n");
    }
    if let Some(hint) = webroot_hint(a) {
        let _ = writeln!(s, "{hint}\n");
    }
    if !a.gaps.is_empty() {
        let _ = writeln!(s, "## Could not read\n");
        for g in &a.gaps {
            let _ = writeln!(s, "- {}", g.replace('|', "\\|"));
        }
        let _ = writeln!(s);
    }
    let _ = writeln!(
        s,
        "Read-only: phpharden did not run PHP or change anything."
    );
    s
}

fn md_findings(s: &mut String, v: &[Finding]) {
    for f in v {
        let _ = writeln!(s, "- **{}** {}", f.severity.label(), f.title);
        if let (Some(k), Some(val)) = (&f.setting, &f.value) {
            let src = f
                .source
                .as_deref()
                .map(|x| format!(" ({x})"))
                .unwrap_or_default();
            let _ = writeln!(s, "  - `{k} = {}`{src}", val.replace('`', "'"));
        }
        let _ = writeln!(s, "  - {}", f.why);
        let _ = writeln!(s, "  - Fix: {}", f.fix);
    }
    if !v.is_empty() {
        let _ = writeln!(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping() {
        assert_eq!(wrap("a bb ccc dddd", 6), ["a bb", "ccc", "dddd"]);
        assert_eq!(
            wrap("averyveryverylongword x", 5),
            ["averyveryverylongword", "x"]
        );
        assert!(wrap("", 10).is_empty());
    }

    #[test]
    fn markdown_has_every_finding() {
        let a = crate::demo::audit();
        let md = markdown(&a);
        let n = a.all_findings().count();
        assert_eq!(
            md.matches("\n- **").count() + usize::from(md.starts_with("- **")),
            n
        );
        assert!(md.contains("display_errors = On"));
    }
}

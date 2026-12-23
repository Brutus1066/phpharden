//! The interactive menu: numbered choices, one line of input each. It needs no special
//! terminal support, so it works the same in PowerShell, cmd and any Linux shell.

use crate::{OutputArgs, audit_all, demo, fix_here, report_file, why_here};
use anstream::{print, println};
use anstyle::{AnsiColor, Style};
use phpharden::report;
use std::io::{BufRead, Write};
use std::path::PathBuf;

const KEY: Style = AnsiColor::BrightMagenta.on_default().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::BrightRed.on_default().bold();

#[derive(Clone, Copy)]
enum Choice {
    Audit,
    AuditAll,
    Why,
    Fix,
    Report,
    Demo,
}

const ITEMS: [(Choice, &str); 6] = [
    (Choice::Audit, "Audit PHP on this computer"),
    (
        Choice::AuditAll,
        "Audit, showing everything (information and every file)",
    ),
    (
        Choice::Why,
        "Why does a setting have its value? (which file decides)",
    ),
    (Choice::Fix, "Show ready lines that fix what was found"),
    (Choice::Report, "Audit and save a Markdown report"),
    (Choice::Demo, "Demo with a made-up server (offline)"),
];

/// One line from the user; `None` at end of input.
fn ask(prompt: &str) -> Option<String> {
    print!("  {KEY}{prompt}{KEY:#} ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

pub fn run() -> Result<i32, String> {
    report::banner("how well PHP is set up");
    loop {
        for (i, (_, text)) in ITEMS.iter().enumerate() {
            println!("   {KEY}[{}]{KEY:#} {text}", i + 1);
        }
        println!("   {KEY}[q]{KEY:#} Quit");
        println!();
        let Some(answer) = ask("choose >") else { break };
        if answer.eq_ignore_ascii_case("q") {
            break;
        }
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| ITEMS.get(n.checked_sub(1)?));
        let Some(&(choice, _)) = picked else {
            println!("  {DIM}Type a number from the list, or q.{DIM:#}\n");
            continue;
        };
        let done = match choice {
            Choice::Audit => audit_all(false),
            Choice::AuditAll => audit_all(true),
            Choice::Why => match ask("setting, such as display_errors >") {
                Some(s) if !s.is_empty() => why_here(&s),
                _ => Ok(0),
            },
            Choice::Fix => fix_here(),
            Choice::Report => {
                let day = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
                let name = format!("phpharden-report-{day}.md");
                report_file(std::path::absolute(&name).unwrap_or_else(|_| PathBuf::from(name)))
            }
            Choice::Demo => demo(OutputArgs::default()),
        };
        if let Err(e) = done {
            println!("  {RED}error:{RED:#} {e}");
        }
        println!();
    }
    println!();
    Ok(0)
}

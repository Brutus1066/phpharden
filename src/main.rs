use clap::{Args, Parser, Subcommand, ValueEnum};
use phpharden::audit::{self, Audit, Target};
use phpharden::checks::Severity;
use phpharden::report;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

mod menu;

/// How well is PHP set up on this server? PHPHarden reads PHP's settings files (php.ini, the
/// scan folder, PHP-FPM pools) and shows, part by part, what PHP really uses, where it comes
/// from and what to change. Read-only: it never runs PHP, shows no phpinfo page and changes
/// nothing.
#[derive(Parser)]
#[command(name = "phpharden", version, after_help = EXIT_HELP, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    audit: AuditArgs,
}

const EXIT_HELP: &str = "Exit codes: 0 nothing at or above --fail-on (high by default), 1 findings at or above it, 2 could not run or could not read everything.";

#[derive(Subcommand)]
enum Command {
    /// The interactive menu (also shown when run in a terminal with no arguments).
    Menu,
    /// Audit PHP's settings (the default).
    Audit(AuditArgs),
    /// Which value a setting really has in each part of PHP, and which file decides it.
    Why {
        /// The setting, as php.ini names it, such as display_errors.
        setting: String,
        #[command(flatten)]
        what: WhatArgs,
        /// Print JSON instead of a report.
        #[arg(long)]
        json: bool,
    },
    /// Print the settings to change as ready lines, with where each belongs. Writes nothing.
    Fix {
        #[command(flatten)]
        what: WhatArgs,
        /// Leave out a finding by its id. Can be given more than once.
        #[arg(long, value_name = "ID")]
        ignore: Vec<String>,
    },
    /// Show an example with a made-up server, offline.
    Demo {
        #[command(flatten)]
        out: OutputArgs,
    },
}

/// Which PHP to look at.
#[derive(Args, Clone, Default)]
pub struct WhatArgs {
    /// Audit a Linux system's files under this folder (a mounted disk, a container's files)
    /// instead of this computer.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["ini", "fpm"])]
    root: Option<PathBuf>,
    /// Audit this php.ini only (with --scan-dir for its extra .ini files).
    #[arg(long, value_name = "FILE")]
    ini: Option<String>,
    /// The folder of extra .ini files read after --ini (conf.d, php.d).
    #[arg(long, value_name = "DIR", requires = "ini")]
    scan_dir: Option<String>,
    /// Audit this PHP-FPM file (php-fpm.conf, with its includes) and its pools.
    #[arg(long, value_name = "FILE")]
    fpm: Option<String>,
}

#[derive(Args, Clone, Default)]
pub struct AuditArgs {
    #[command(flatten)]
    what: WhatArgs,
    /// A web site's document root: also judge the .user.ini files in it and its folders.
    /// Can be given more than once. With --root, the path is inside that folder.
    #[arg(long, value_name = "DIR")]
    webroot: Vec<String>,
    #[command(flatten)]
    out: OutputArgs,
    /// Leave out a finding by its id (shown by --json). Can be given more than once.
    #[arg(long, value_name = "ID")]
    ignore: Vec<String>,
    /// Exit 1 when there is a finding of this level or worse.
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,
}

#[derive(Args, Clone, Default)]
pub struct OutputArgs {
    /// Print JSON instead of a report.
    #[arg(long)]
    json: bool,
    /// Show everything: findings for information and every file read.
    #[arg(long)]
    all: bool,
    /// Also write the report to a file: .md (Markdown) or .json.
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum FailOn {
    #[default]
    High,
    Medium,
    Low,
    /// Never exit 1.
    Never,
}

impl FailOn {
    fn limit(self) -> Option<Severity> {
        match self {
            FailOn::High => Some(Severity::High),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::Low => Some(Severity::Low),
            FailOn::Never => None,
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 2 } else { 0 });
        }
    };
    let bare = std::env::args_os().len() == 1
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    let result = match cli.command {
        None if bare => menu::run(),
        Some(Command::Menu) => menu::run(),
        None => run_audit(cli.audit),
        Some(Command::Audit(a)) => run_audit(a),
        Some(Command::Why {
            setting,
            what,
            json,
        }) => why(&setting, &what, json),
        Some(Command::Fix { what, ignore }) => fix(&what, &ignore),
        Some(Command::Demo { out }) => demo(out),
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            anstream::eprintln!(
                "{}error:{} {e}",
                anstyle::AnsiColor::BrightRed.on_default().bold().render(),
                anstyle::Reset.render()
            );
            ExitCode::from(2)
        }
    }
}

fn today() -> jiff::civil::Date {
    // The UTC date: a day either way does not change any support date judgement.
    jiff::tz::Offset::UTC
        .to_datetime(jiff::Timestamp::now())
        .date()
}

fn target(a: &WhatArgs) -> Target {
    match (&a.root, &a.ini, &a.fpm) {
        (Some(r), _, _) => Target::Root(r.clone()),
        (None, None, None) => Target::ThisComputer,
        _ => Target::Files {
            ini: a.ini.clone(),
            scan_dir: a.scan_dir.clone(),
            fpm: a.fpm.clone(),
        },
    }
}

fn check_report_name(out: &OutputArgs) -> Result<(), String> {
    if let Some(p) = &out.report {
        let ext = p
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if ext != "md" && ext != "json" {
            return Err(format!(
                "{}: the report must end in .md or .json",
                p.display()
            ));
        }
    }
    Ok(())
}

pub fn run_audit(a: AuditArgs) -> Result<i32, String> {
    check_report_name(&a.out)?;
    let mut result = audit::audit_with(&target(&a.what), &a.webroot, today())?;
    result.ignore(&a.ignore);
    show(&result, &a.out, a.fail_on, "how well PHP is set up")
}

fn why(setting: &str, what: &WhatArgs, json: bool) -> Result<i32, String> {
    let result = audit::audit(&target(what), today())?;
    let rows = phpharden::why::rows(&result, setting.trim());
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        report::banner("which value PHP really uses");
        if rows.is_empty() {
            println!("  No PHP found.\n");
        }
        report::why(setting.trim(), &rows);
        for g in &result.gaps {
            println!("  could not read {g}");
        }
    }
    Ok(if result.incomplete() { 2 } else { 0 })
}

fn fix(what: &WhatArgs, ignore: &[String]) -> Result<i32, String> {
    let mut result = audit::audit(&target(what), today())?;
    result.ignore(ignore);
    if result.installs.is_empty() {
        return Err("no PHP found; name its files with --ini and --fpm".into());
    }
    print!("{}", phpharden::fix::text(&result));
    for g in &result.gaps {
        anstream::eprintln!("could not read {g}");
    }
    Ok(if result.incomplete() { 2 } else { 0 })
}

fn show(result: &Audit, out: &OutputArgs, fail_on: FailOn, subtitle: &str) -> Result<i32, String> {
    if out.json {
        println!(
            "{}",
            serde_json::to_string_pretty(result).map_err(|e| e.to_string())?
        );
    } else {
        report::banner(subtitle);
        report::print(result, out.all);
    }
    let mut code = match (fail_on.limit(), result.worst()) {
        (Some(limit), Some(worst)) if worst <= limit => 1,
        // Nothing bad was seen, but not everything could be: that is not a clean result.
        _ if result.incomplete() => 2,
        _ => 0,
    };
    if let Some(p) = &out.report {
        let text = if p
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            serde_json::to_string_pretty(result).map_err(|e| e.to_string())? + "\n"
        } else {
            report::markdown(result)
        };
        match std::fs::write(p, text) {
            Ok(()) if !out.json => {
                let shown = std::path::absolute(p).unwrap_or_else(|_| p.clone());
                anstream::println!("  Report saved to {}", shown.display());
            }
            Ok(()) => {}
            Err(e) => {
                anstream::eprintln!("error: could not write {}: {e}", p.display());
                code = 2;
            }
        }
    }
    if !out.json {
        println!();
    }
    Ok(code)
}

pub fn demo(out: OutputArgs) -> Result<i32, String> {
    check_report_name(&out)?;
    show(
        &phpharden::demo::audit(),
        &out,
        FailOn::High,
        "demo with a made-up server",
    )
}

pub fn fix_here() -> Result<i32, String> {
    fix(&WhatArgs::default(), &[])
}

pub fn why_here(setting: &str) -> Result<i32, String> {
    why(setting, &WhatArgs::default(), false)
}

pub fn report_file(path: PathBuf) -> Result<i32, String> {
    run_audit(AuditArgs {
        out: OutputArgs {
            report: Some(path),
            ..OutputArgs::default()
        },
        ..AuditArgs::default()
    })
}

pub fn audit_all(all: bool) -> Result<i32, String> {
    run_audit(AuditArgs {
        out: OutputArgs {
            all,
            ..OutputArgs::default()
        },
        ..AuditArgs::default()
    })
}

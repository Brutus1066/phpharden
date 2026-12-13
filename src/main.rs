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

const EXIT_HELP: &str = "Exit codes: 0 nothing at or above --fail-on (high by default), 2 findings at or above it, 1 error.";

#[derive(Subcommand)]
enum Command {
    /// The interactive menu (also shown when run in a terminal with no arguments).
    Menu,
    /// Audit PHP's settings (the default).
    Audit(AuditArgs),
    /// Show an example with a made-up server, offline.
    Demo {
        #[command(flatten)]
        out: OutputArgs,
    },
}

#[derive(Args, Clone, Default)]
pub struct AuditArgs {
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
    /// A web site's document root: also judge the .user.ini files in it and its folders.
    /// Can be given more than once. With --root, the path is inside that folder.
    #[arg(long, value_name = "DIR")]
    webroot: Vec<String>,
    #[command(flatten)]
    out: OutputArgs,
    /// Exit 2 when there is a finding of this level or worse.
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
    /// Always exit 0 when the audit ran.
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
    // Usage errors exit 1: 2 means "findings".
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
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
            ExitCode::from(1)
        }
    }
}

fn today() -> jiff::civil::Date {
    // The UTC date: a day either way does not change any support date judgement.
    jiff::tz::Offset::UTC
        .to_datetime(jiff::Timestamp::now())
        .date()
}

fn target(a: &AuditArgs) -> Target {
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
    let result = audit::audit_with(&target(&a), &a.webroot, today())?;
    show(&result, &a.out, a.fail_on, "how well PHP is set up")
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
        (Some(limit), Some(worst)) if worst <= limit => 2,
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
            // The audit's own answer still counts: findings stay 2, otherwise 1.
            Err(e) => {
                anstream::eprintln!("error: could not write {}: {e}", p.display());
                code = code.max(1);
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

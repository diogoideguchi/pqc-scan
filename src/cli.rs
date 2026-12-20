use crate::model::{Category, FailOnLevel, Severity};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "pqc-scan",
    version,
    about = "Static scanner for Post-Quantum Cryptography (PQC) readiness in CI/CD pipelines"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan a directory or file for non-PQC / vulnerable cryptography
    Scan(ScanArgs),
    /// Inspect, validate, or export rule packages
    Rules(RulesCommand),
    /// Manage scan baselines
    Baseline(BaselineCommand),
    /// Show binary version, embedded ruleset version, and target triple
    Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Table,
    Sarif,
    Cbom,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Target directory or file to scan
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Primary output format
    #[arg(short = 'f', long = "format")]
    pub format: Option<OutputFormat>,

    /// Write primary output to a file instead of stdout
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Write an additional SARIF 2.1.0 report to this path
    #[arg(long = "sarif-out")]
    pub sarif_out: Option<PathBuf>,

    /// Write an additional CycloneDX 1.6 CBOM report to this path
    #[arg(long = "cbom-out")]
    pub cbom_out: Option<PathBuf>,

    /// Write an additional native JSON report to this path
    #[arg(long = "json-out")]
    pub json_out: Option<PathBuf>,

    /// Path to configuration file (default: auto-discover pqc-scan.toml / XDG)
    #[arg(long = "config")]
    pub config: Option<PathBuf>,

    /// Additional directory containing YAML rule files (repeatable)
    #[arg(long = "rules-dir")]
    pub rules_dir: Vec<PathBuf>,

    /// Disable embedded default rules (use only --rules-dir / config extra_dirs)
    #[arg(long = "no-default-rules")]
    pub no_default_rules: bool,

    /// Path to baseline JSON file; matching findings are suppressed
    #[arg(long = "baseline")]
    pub baseline: Option<PathBuf>,

    /// Exit with code 1 if any non-suppressed finding has severity >= this level
    #[arg(long = "fail-on")]
    pub fail_on: Option<FailOnLevel>,

    /// Minimum severity to include in output
    #[arg(long = "min-severity")]
    pub min_severity: Option<Severity>,

    /// Additional glob patterns to exclude (repeatable)
    #[arg(long = "exclude")]
    pub exclude: Vec<String>,

    /// Include hidden files and directories (still skips .git/)
    #[arg(long = "include-hidden")]
    pub include_hidden: bool,

    /// Do not respect .gitignore rules
    #[arg(long = "no-gitignore")]
    pub no_gitignore: bool,

    /// Control ANSI color output in table format
    #[arg(long = "color", default_value = "auto")]
    pub color: ColorChoice,

    /// Number of worker threads (default: automatic)
    #[arg(long = "threads")]
    pub threads: Option<usize>,

    /// Suppress informational logs on stderr
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Disable optional AST scanner even when compiled with --features ast
    #[arg(long = "no-ast")]
    pub no_ast: bool,
}

#[derive(Debug, Args)]
pub struct RulesCommand {
    #[command(subcommand)]
    pub action: RulesAction,
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    /// List active rules (embedded + external + config overrides)
    List(RulesListArgs),
    /// Validate syntax, schema, regexes, and duplicate IDs in a rules directory or file
    Validate {
        /// Path to a YAML file or directory of rule files
        path: PathBuf,
    },
    /// Export embedded default rules to a directory for customization
    Export {
        /// Destination directory
        #[arg(long = "out")]
        out: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct RulesListArgs {
    #[arg(long = "config")]
    pub config: Option<PathBuf>,

    #[arg(long = "rules-dir")]
    pub rules_dir: Vec<PathBuf>,

    #[arg(long = "no-default-rules")]
    pub no_default_rules: bool,

    #[arg(long = "category")]
    pub category: Option<Category>,

    #[arg(long = "severity")]
    pub severity: Option<Severity>,
}

#[derive(Debug, Args)]
pub struct BaselineCommand {
    #[command(subcommand)]
    pub action: BaselineAction,
}

#[derive(Debug, Subcommand)]
pub enum BaselineAction {
    /// Generate a baseline file from current findings
    Generate(BaselineGenerateArgs),
}

#[derive(Debug, Args)]
pub struct BaselineGenerateArgs {
    /// Target directory or file to scan
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output path for baseline JSON file
    #[arg(long = "out")]
    pub out: PathBuf,

    #[arg(long = "config")]
    pub config: Option<PathBuf>,

    #[arg(long = "rules-dir")]
    pub rules_dir: Vec<PathBuf>,

    #[arg(long = "no-default-rules")]
    pub no_default_rules: bool,

    #[arg(long = "exclude")]
    pub exclude: Vec<String>,

    #[arg(long = "include-hidden")]
    pub include_hidden: bool,

    #[arg(long = "no-gitignore")]
    pub no_gitignore: bool,

    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,
}

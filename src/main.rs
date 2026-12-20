mod baseline;
mod cli;
mod config;
mod model;
mod output;
mod rules;
mod scanners;
mod walker;

use anyhow::Result;
use clap::Parser;
use cli::{BaselineAction, Cli, Commands, OutputFormat, RulesAction};
use model::{ScanReport, ScanStats};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("pqc-scan: error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Scan(args) => run_scan(args),
        Commands::Rules(cmd) => run_rules(cmd.action),
        Commands::Baseline(cmd) => run_baseline(cmd.action),
        Commands::Version => run_version(),
    }
}

fn run_version() -> Result<u8> {
    let meta = rules::embedded_metadata()?;
    let target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    let features = if cfg!(feature = "ast") {
        "ast"
    } else {
        "default"
    };
    println!(
        "pqc-scan {} (ruleset {}, target {}, features: {})",
        TOOL_VERSION, meta.version, target, features
    );
    Ok(0)
}

fn run_rules(action: RulesAction) -> Result<u8> {
    match action {
        RulesAction::List(args) => {
            let mut cfg = config::load_config(args.config.as_deref(), Path::new("."))?;
            if args.no_default_rules {
                cfg.use_default_rules = false;
            }
            cfg.extra_rules_dirs.extend(args.rules_dir);

            let ruleset = rules::load_ruleset(
                cfg.use_default_rules,
                &cfg.extra_rules_dirs,
                &cfg.disable_rules,
                &cfg.severity_overrides,
            )?;

            println!(
                "{:<14}  {:<8}  {:<12}  {:<7}  TITLE",
                "ID", "SEVERITY", "CATEGORY", "ENABLED"
            );
            println!(
                "{}  {}  {}  {}  {}",
                "-".repeat(14),
                "-".repeat(8),
                "-".repeat(12),
                "-".repeat(7),
                "-".repeat(40)
            );
            for rule in &ruleset.rules {
                let def = rule.def();
                if let Some(cat) = args.category {
                    if def.category != cat {
                        continue;
                    }
                }
                if let Some(sev) = args.severity {
                    if def.severity != sev {
                        continue;
                    }
                }
                println!(
                    "{:<14}  {:<8}  {:<12}  {:<7}  {}",
                    def.id,
                    def.severity.as_upper(),
                    def.category.as_str(),
                    if def.enabled { "yes" } else { "no" },
                    def.title
                );
            }
            Ok(0)
        }
        RulesAction::Validate { path } => {
            let loaded = rules::load_external_package(&path)?;
            println!(
                "Valid ruleset package at {}: {} rules verified.",
                path.display(),
                loaded.len()
            );
            Ok(0)
        }
        RulesAction::Export { out } => {
            let count = rules::export_default_rules(&out)?;
            println!(
                "Exported {} embedded rule files to {}.",
                count,
                out.display()
            );
            Ok(0)
        }
    }
}

fn run_baseline(action: BaselineAction) -> Result<u8> {
    match action {
        BaselineAction::Generate(args) => {
            let mut cfg = config::load_config(args.config.as_deref(), &args.path)?;
            if args.no_default_rules {
                cfg.use_default_rules = false;
            }
            cfg.extra_rules_dirs.extend(args.rules_dir);
            cfg.exclude.extend(args.exclude);
            if args.include_hidden {
                cfg.include_hidden = true;
            }
            if args.no_gitignore {
                cfg.respect_gitignore = false;
            }

            let ruleset = rules::load_ruleset(
                cfg.use_default_rules,
                &cfg.extra_rules_dirs,
                &cfg.disable_rules,
                &cfg.severity_overrides,
            )?;

            let files = walker::collect_files(&walker::WalkOptions {
                target: &args.path,
                excludes: &cfg.exclude,
                respect_gitignore: cfg.respect_gitignore,
                include_hidden: cfg.include_hidden,
                max_file_size_bytes: cfg.max_file_size_bytes,
                quiet: args.quiet,
            })?;

            let findings = scanners::run_scanners(&files, &ruleset, args.quiet, true);
            let count = baseline::save_baseline(&args.out, &ruleset.metadata.version, &findings)?;
            if !args.quiet {
                eprintln!(
                    "pqc-scan: baseline generated at {} with {} fingerprints.",
                    args.out.display(),
                    count
                );
            }
            Ok(0)
        }
    }
}

fn run_scan(args: cli::ScanArgs) -> Result<u8> {
    let start = Instant::now();

    if let Some(threads) = args.threads {
        if threads > 0 {
            let _ = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build_global();
        }
    }

    let mut cfg = config::load_config(args.config.as_deref(), &args.path)?;

    // Apply CLI overrides (highest precedence)
    if let Some(fmt) = args.format {
        cfg.format = fmt;
    }
    if let Some(fo) = args.fail_on {
        cfg.fail_on = fo;
    }
    if let Some(ms) = args.min_severity {
        cfg.min_severity = ms;
    }
    if args.no_default_rules {
        cfg.use_default_rules = false;
    }
    cfg.extra_rules_dirs.extend(args.rules_dir);
    cfg.exclude.extend(args.exclude);
    if args.include_hidden {
        cfg.include_hidden = true;
    }
    if args.no_gitignore {
        cfg.respect_gitignore = false;
    }

    let ruleset = rules::load_ruleset(
        cfg.use_default_rules,
        &cfg.extra_rules_dirs,
        &cfg.disable_rules,
        &cfg.severity_overrides,
    )?;

    let files = walker::collect_files(&walker::WalkOptions {
        target: &args.path,
        excludes: &cfg.exclude,
        respect_gitignore: cfg.respect_gitignore,
        include_hidden: cfg.include_hidden,
        max_file_size_bytes: cfg.max_file_size_bytes,
        quiet: args.quiet,
    })?;

    let raw_findings = scanners::run_scanners(&files, &ruleset, args.quiet, !args.no_ast);

    // Apply baseline if provided
    let (after_baseline, suppressed_count) = if let Some(ref baseline_path) = args.baseline {
        let fps = baseline::load_baseline(baseline_path)?;
        baseline::apply_baseline(raw_findings, &fps)
    } else {
        (raw_findings, 0)
    };

    // Filter by min_severity
    let active_findings: Vec<_> = after_baseline
        .into_iter()
        .filter(|f| f.severity >= cfg.min_severity)
        .collect();

    let component_name = cfg.component_name.unwrap_or_else(|| {
        let canon = args
            .path
            .canonicalize()
            .unwrap_or_else(|_| args.path.clone());
        canon
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "repository".to_string())
    });
    let component_version = cfg.component_version.unwrap_or_else(|| "0.0.0".to_string());

    let report = ScanReport {
        tool_version: TOOL_VERSION.to_string(),
        ruleset_version: ruleset.metadata.version.clone(),
        target_path: args.path.display().to_string(),
        component_name,
        component_version,
        stats: ScanStats {
            files_scanned: files.len(),
            duration_ms: start.elapsed().as_millis(),
            suppressed_by_baseline: suppressed_count,
        },
        findings: active_findings,
    };

    // Primary output
    let use_color = output::should_use_color(args.color, args.output.is_some());
    let primary_rendered = output::render_format(cfg.format, &report, &ruleset, use_color)?;
    if let Some(ref out_path) = args.output {
        output::write_output_file(out_path, &primary_rendered)?;
    } else {
        print!("{primary_rendered}");
    }

    // Parallel extra outputs
    if let Some(ref sarif_path) = args.sarif_out {
        let rendered = output::render_format(OutputFormat::Sarif, &report, &ruleset, false)?;
        output::write_output_file(sarif_path, &rendered)?;
    }
    if let Some(ref cbom_path) = args.cbom_out {
        let rendered = output::render_format(OutputFormat::Cbom, &report, &ruleset, false)?;
        output::write_output_file(cbom_path, &rendered)?;
    }
    if let Some(ref json_path) = args.json_out {
        let rendered = output::render_format(OutputFormat::Json, &report, &ruleset, false)?;
        output::write_output_file(json_path, &rendered)?;
    }

    let should_fail = report
        .findings
        .iter()
        .any(|f| cfg.fail_on.triggered_by(f.severity));

    Ok(if should_fail { 1 } else { 0 })
}

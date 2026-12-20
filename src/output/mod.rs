pub mod cbom;
pub mod json;
pub mod sarif;
pub mod table;

use crate::cli::{ColorChoice, OutputFormat};
use crate::model::ScanReport;
use crate::rules::LoadedRuleset;
use anyhow::{Context, Result};
use std::fs;
use std::io::IsTerminal;
use std::path::Path;

pub fn should_use_color(choice: ColorChoice, writing_to_file: bool) -> bool {
    if writing_to_file {
        return false;
    }
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
        }
    }
}

pub fn render_format(
    format: OutputFormat,
    report: &ScanReport,
    ruleset: &LoadedRuleset,
    use_color: bool,
) -> Result<String> {
    match format {
        OutputFormat::Table => Ok(table::render_table(report, use_color)),
        OutputFormat::Sarif => sarif::render_sarif(report, ruleset),
        OutputFormat::Cbom => cbom::render_cbom(report),
        OutputFormat::Json => json::render_json(report),
    }
}

pub fn write_output_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create output directory {}", parent.display())
            })?;
        }
    }
    fs::write(path, content)
        .with_context(|| format!("failed to write output file {}", path.display()))?;
    Ok(())
}

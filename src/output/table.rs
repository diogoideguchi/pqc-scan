use crate::model::{ScanReport, Severity};
use owo_colors::OwoColorize;
use std::fmt::Write;

pub fn render_table(report: &ScanReport, use_color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "pqc-scan {} (ruleset {}) — scanned {} files in {}ms",
        report.tool_version,
        report.ruleset_version,
        report.stats.files_scanned,
        report.stats.duration_ms
    );
    let _ = writeln!(out);

    let mut counts = [0usize; 5]; // critical, high, medium, low, info
    for f in &report.findings {
        match f.severity {
            Severity::Critical => counts[0] += 1,
            Severity::High => counts[1] += 1,
            Severity::Medium => counts[2] += 1,
            Severity::Low => counts[3] += 1,
            Severity::Info => counts[4] += 1,
        }
    }

    if !report.findings.is_empty() {
        let sev_w = 8usize;
        let rule_w = report
            .findings
            .iter()
            .map(|f| f.rule_id.len())
            .max()
            .unwrap_or(4)
            .max(12);
        let loc_w = report
            .findings
            .iter()
            .map(|f| format!("{}:{}:{}", f.file_path, f.line, f.column).len())
            .max()
            .unwrap_or(8)
            .max(8);

        let _ = writeln!(
            out,
            "{:<sev_w$}  {:<rule_w$}  {:<loc_w$}  MESSAGE",
            "SEVERITY", "RULE", "LOCATION"
        );
        let _ = writeln!(
            out,
            "{}  {}  {}  {}",
            "-".repeat(sev_w),
            "-".repeat(rule_w),
            "-".repeat(loc_w),
            "-".repeat(47)
        );

        for f in &report.findings {
            let loc = format!("{}:{}:{}", f.file_path, f.line, f.column);
            let sev_padded = format!("{:<sev_w$}", f.severity.as_upper());
            let sev_display = if use_color {
                match f.severity {
                    Severity::Critical => format!("{}", sev_padded.bright_red().bold()),
                    Severity::High => format!("{}", sev_padded.red().bold()),
                    Severity::Medium => format!("{}", sev_padded.yellow().bold()),
                    Severity::Low => format!("{}", sev_padded.cyan()),
                    Severity::Info => format!("{}", sev_padded.dimmed()),
                }
            } else {
                sev_padded
            };
            let _ = writeln!(
                out,
                "{}  {:<rule_w$}  {:<loc_w$}  {}",
                sev_display, f.rule_id, loc, f.message
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "Summary: {} findings ({} critical, {} high, {} medium, {} low, {} info) | {} suppressed by baseline",
        report.findings.len(),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
        report.stats.suppressed_by_baseline
    );

    out
}

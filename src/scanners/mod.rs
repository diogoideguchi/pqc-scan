#[cfg(feature = "ast")]
pub mod ast_scanner;
pub mod cert_scanner;
pub mod dep_scanner;
pub mod regex_scanner;

use crate::model::Finding;
use crate::rules::LoadedRuleset;
use crate::walker::ScannedFile;
use rayon::prelude::*;

/// Extensible scanner trait (used by regex, dep, cert, and optional AST scanners).
pub trait Scanner: Send + Sync {
    #[allow(dead_code)]
    fn name(&self) -> &'static str;
    fn scan_file(&self, file: &ScannedFile, ruleset: &LoadedRuleset, quiet: bool) -> Vec<Finding>;
}

pub fn run_scanners(
    files: &[ScannedFile],
    ruleset: &LoadedRuleset,
    quiet: bool,
    enable_ast: bool,
) -> Vec<Finding> {
    #[allow(unused_mut)]
    let mut scanners: Vec<Box<dyn Scanner>> = vec![
        Box::new(regex_scanner::RegexScanner),
        Box::new(dep_scanner::DepScanner),
        Box::new(cert_scanner::CertScanner),
    ];

    #[cfg(feature = "ast")]
    if enable_ast {
        scanners.push(Box::new(ast_scanner::AstScanner));
    }
    #[cfg(not(feature = "ast"))]
    let _ = enable_ast;

    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map_iter(|file| {
            let mut file_findings = Vec::new();
            for scanner in &scanners {
                file_findings.extend(scanner.scan_file(file, ruleset, quiet));
            }
            file_findings
        })
        .collect();

    // Deterministic ordering: highest severity first, then path, line, column, rule_id
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    findings
}

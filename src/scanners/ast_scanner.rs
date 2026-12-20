use crate::model::{
    compute_fingerprint, AssetType, Category, Confidence, CryptoMeta, Finding, PqcStatus, Severity,
};
use crate::rules::LoadedRuleset;
use crate::scanners::regex_scanner::is_inline_suppressed;
use crate::scanners::Scanner;
use crate::walker::ScannedFile;
use tree_sitter::{Node, Parser};

pub struct AstScanner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AstLanguage {
    Go,
    Python,
}

impl AstLanguage {
    fn from_path(rel_path: &str) -> Option<Self> {
        let lower = rel_path.to_ascii_lowercase();
        if lower.ends_with(".go") {
            Some(AstLanguage::Go)
        } else if lower.ends_with(".py") {
            Some(AstLanguage::Python)
        } else {
            None
        }
    }
}

impl Scanner for AstScanner {
    fn name(&self) -> &'static str {
        "ast"
    }

    fn scan_file(&self, file: &ScannedFile, ruleset: &LoadedRuleset, quiet: bool) -> Vec<Finding> {
        if file.is_binary {
            return Vec::new();
        }
        let Some(lang) = AstLanguage::from_path(&file.rel_path) else {
            return Vec::new();
        };
        let Ok(source) = std::str::from_utf8(&file.bytes) else {
            return Vec::new();
        };

        let mut parser = Parser::new();
        let set_res = match lang {
            AstLanguage::Go => parser.set_language(&tree_sitter_go::LANGUAGE.into()),
            AstLanguage::Python => parser.set_language(&tree_sitter_python::LANGUAGE.into()),
        };
        if let Err(err) = set_res {
            if !quiet {
                eprintln!(
                    "pqc-scan: warning: AST parser init failed for {}: {err}",
                    file.rel_path
                );
            }
            return Vec::new();
        }

        let Some(tree) = parser.parse(source, None) else {
            return Vec::new();
        };

        let lines: Vec<&str> = source.lines().collect();
        let mut findings = Vec::new();
        let mut ctx = WalkCtx {
            lang,
            source,
            lines: &lines,
            rel_path: &file.rel_path,
            ruleset,
            findings: &mut findings,
        };
        walk_node(tree.root_node(), &mut ctx);
        findings
    }
}

struct WalkCtx<'a> {
    lang: AstLanguage,
    source: &'a str,
    lines: &'a [&'a str],
    rel_path: &'a str,
    ruleset: &'a LoadedRuleset,
    findings: &'a mut Vec<Finding>,
}

fn walk_node(node: Node<'_>, ctx: &mut WalkCtx<'_>) {
    match ctx.lang {
        AstLanguage::Go => {
            if node.kind() == "call_expression" {
                inspect_go_call(node, ctx);
            }
        }
        AstLanguage::Python => {
            if node.kind() == "call" {
                inspect_python_call(node, ctx);
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        // Never descend into comments or string literals
        if matches!(
            child.kind(),
            "comment" | "interpreted_string_literal" | "raw_string_literal" | "string"
        ) {
            continue;
        }
        walk_node(child, ctx);
    }
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn inspect_go_call(node: Node<'_>, ctx: &mut WalkCtx<'_>) {
    let Some(func_node) = node.child_by_field_name("function") else {
        return;
    };
    let func_text = node_text(func_node, ctx.source).trim();

    if func_text.ends_with("rsa.GenerateKey") || func_text.ends_with("rsa.GenerateMultiPrimeKey") {
        let bits = node
            .child_by_field_name("arguments")
            .and_then(|args| find_first_int_literal(args, ctx.source, "int_literal"));
        emit_ast_rsa_keygen(node, func_text, bits, ctx);
    } else if func_text.ends_with("ecdsa.GenerateKey") {
        emit_ast_ecdsa_keygen(node, func_text, ctx);
    }
}

fn inspect_python_call(node: Node<'_>, ctx: &mut WalkCtx<'_>) {
    let Some(func_node) = node.child_by_field_name("function") else {
        return;
    };
    let func_text = node_text(func_node, ctx.source).trim();

    if func_text.ends_with("rsa.generate_private_key") || func_text == "generate_private_key" {
        let bits = node
            .child_by_field_name("arguments")
            .and_then(|args| extract_python_key_size(args, ctx.source));
        emit_ast_rsa_keygen(node, func_text, bits, ctx);
    } else if func_text == "hashlib.md5" || func_text == "hashlib.sha1" {
        emit_ast_weak_hash(node, func_text, ctx);
    }
}

fn find_first_int_literal(node: Node<'_>, source: &str, int_kind: &str) -> Option<usize> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == int_kind {
            if let Ok(val) = node_text(child, source).replace('_', "").parse::<usize>() {
                if val >= 512 {
                    return Some(val);
                }
            }
        }
        if let Some(found) = find_first_int_literal(child, source, int_kind) {
            return Some(found);
        }
    }
    None
}

fn extract_python_key_size(args_node: Node<'_>, source: &str) -> Option<usize> {
    let mut cursor = args_node.walk();
    for child in args_node.children(&mut cursor) {
        if child.kind() == "keyword_argument" {
            let name = child
                .child_by_field_name("name")
                .map(|n| node_text(n, source))
                .unwrap_or("");
            if name == "key_size" {
                if let Some(val_node) = child.child_by_field_name("value") {
                    if let Ok(val) = node_text(val_node, source)
                        .replace('_', "")
                        .parse::<usize>()
                    {
                        return Some(val);
                    }
                }
            }
        }
    }
    find_first_int_literal(args_node, source, "integer")
}

fn emit_ast_rsa_keygen(node: Node<'_>, callee: &str, bits: Option<usize>, ctx: &mut WalkCtx<'_>) {
    let rule_id = "PQC-AST-001";
    if ctx.ruleset.is_rule_disabled(rule_id) {
        return;
    }
    let pos = node.start_position();
    let line_num = pos.row + 1;
    let col_num = pos.column + 1;
    let raw_line = ctx.lines.get(pos.row).copied().unwrap_or("");
    let prev_line = if pos.row > 0 {
        ctx.lines.get(pos.row - 1).copied()
    } else {
        None
    };
    if is_inline_suppressed(rule_id, raw_line, prev_line) {
        return;
    }

    let default_sev = match bits {
        Some(b) if b < 2048 => Severity::Critical,
        _ => Severity::High,
    };
    let severity = ctx.ruleset.effective_severity(rule_id, default_sev);

    let (alg, param_set, msg) = match bits {
        Some(b) => (
            format!("RSA-{b}"),
            Some(b.to_string()),
            format!("AST: geração de chave RSA {b}-bit detectada em `{callee}`"),
        ),
        None => (
            "RSA".to_string(),
            None,
            format!("AST: geração de chave RSA detectada em `{callee}`"),
        ),
    };

    let fp = compute_fingerprint(rule_id, ctx.rel_path, raw_line);
    ctx.findings.push(Finding {
        rule_id: rule_id.to_string(),
        title: "Geração de chave RSA detectada via AST".to_string(),
        category: Category::Asymmetric,
        severity,
        confidence: Confidence::High,
        file_path: ctx.rel_path.to_string(),
        line: line_num,
        column: col_num,
        snippet: raw_line.trim().to_string(),
        message: msg,
        remediation:
            "Substitua a geração de chaves RSA por algoritmos pós-quânticos (ML-KEM / ML-DSA) ou criptografia simétrica moderna."
                .to_string(),
        cwe: Some("CWE-327".to_string()),
        references: vec!["https://csrc.nist.gov/projects/post-quantum-cryptography".to_string()],
        crypto: CryptoMeta {
            asset_type: AssetType::Algorithm,
            primitive: "pke".to_string(),
            algorithm: alg,
            parameter_set: param_set,
            classical_security_level: bits.map(|b| if b < 2048 { 80 } else { 112 }),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: None,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

fn emit_ast_ecdsa_keygen(node: Node<'_>, callee: &str, ctx: &mut WalkCtx<'_>) {
    let rule_id = "PQC-AST-002";
    if ctx.ruleset.is_rule_disabled(rule_id) {
        return;
    }
    let pos = node.start_position();
    let line_num = pos.row + 1;
    let col_num = pos.column + 1;
    let raw_line = ctx.lines.get(pos.row).copied().unwrap_or("");
    let prev_line = if pos.row > 0 {
        ctx.lines.get(pos.row - 1).copied()
    } else {
        None
    };
    if is_inline_suppressed(rule_id, raw_line, prev_line) {
        return;
    }

    let severity = ctx.ruleset.effective_severity(rule_id, Severity::High);
    let fp = compute_fingerprint(rule_id, ctx.rel_path, raw_line);
    ctx.findings.push(Finding {
        rule_id: rule_id.to_string(),
        title: "Geração de chave ECDSA detectada via AST".to_string(),
        category: Category::Asymmetric,
        severity,
        confidence: Confidence::High,
        file_path: ctx.rel_path.to_string(),
        line: line_num,
        column: col_num,
        snippet: raw_line.trim().to_string(),
        message: format!("AST: geração de chave ECDSA detectada em `{callee}`"),
        remediation: "Planeje migração de ECDSA para ML-DSA (FIPS 204).".to_string(),
        cwe: Some("CWE-327".to_string()),
        references: vec!["https://csrc.nist.gov/pubs/fips/204/final".to_string()],
        crypto: CryptoMeta {
            asset_type: AssetType::Algorithm,
            primitive: "signature".to_string(),
            algorithm: "ECDSA".to_string(),
            parameter_set: None,
            classical_security_level: Some(128),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: None,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

fn emit_ast_weak_hash(node: Node<'_>, callee: &str, ctx: &mut WalkCtx<'_>) {
    let rule_id = "PQC-AST-003";
    if ctx.ruleset.is_rule_disabled(rule_id) {
        return;
    }
    let pos = node.start_position();
    let line_num = pos.row + 1;
    let col_num = pos.column + 1;
    let raw_line = ctx.lines.get(pos.row).copied().unwrap_or("");
    let prev_line = if pos.row > 0 {
        ctx.lines.get(pos.row - 1).copied()
    } else {
        None
    };
    if is_inline_suppressed(rule_id, raw_line, prev_line) {
        return;
    }

    let alg = if callee.ends_with("md5") {
        "MD5"
    } else {
        "SHA-1"
    };
    let severity = ctx.ruleset.effective_severity(rule_id, Severity::High);
    let fp = compute_fingerprint(rule_id, ctx.rel_path, raw_line);
    ctx.findings.push(Finding {
        rule_id: rule_id.to_string(),
        title: format!("Chamada de hash fraco ({alg}) detectada via AST"),
        category: Category::Hash,
        severity,
        confidence: Confidence::High,
        file_path: ctx.rel_path.to_string(),
        line: line_num,
        column: col_num,
        snippet: raw_line.trim().to_string(),
        message: format!("AST: chamada direta `{callee}(...)` ({alg})"),
        remediation: "Substitua por SHA-256, SHA-384 ou SHA-3.".to_string(),
        cwe: Some("CWE-328".to_string()),
        references: vec!["https://csrc.nist.gov/projects/hash-functions".to_string()],
        crypto: CryptoMeta {
            asset_type: AssetType::Algorithm,
            primitive: "hash".to_string(),
            algorithm: alg.to_string(),
            parameter_set: None,
            classical_security_level: Some(0),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: None,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::load_ruleset;
    use std::collections::HashMap;

    #[test]
    fn ast_extracts_rsa_bits_and_ignores_comments_and_strings() {
        let ruleset = load_ruleset(true, &[], &[], &HashMap::new()).unwrap();
        let go_src = r#"
package main

func demo() {
    // rsa.GenerateKey(rand.Reader, 1024) - comment should be ignored
    msg := "rsa.GenerateKey(rand.Reader, 1024)"
    _ = msg
    rsa.GenerateKey(rand.Reader, 1024)
    rsa.GenerateKey(rand.Reader, 2048)
}
"#;
        let file = ScannedFile {
            rel_path: "main.go".to_string(),
            is_cert_candidate: false,
            is_binary: false,
            bytes: go_src.as_bytes().to_vec(),
        };
        let findings = AstScanner.scan_file(&file, &ruleset, true);
        assert_eq!(findings.len(), 2, "only real AST calls should be reported");
        assert_eq!(findings[0].rule_id, "PQC-AST-001");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].crypto.algorithm, "RSA-1024");
        assert_eq!(findings[1].severity, Severity::High);
        assert_eq!(findings[1].crypto.algorithm, "RSA-2048");
    }

    #[test]
    fn ast_python_extracts_key_size_and_ignores_strings() {
        let ruleset = load_ruleset(true, &[], &[], &HashMap::new()).unwrap();
        let py_src = r#"
# rsa.generate_private_key(public_exponent=65537, key_size=1024)
doc = "hashlib.md5(b'fake')"
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
h = hashlib.md5(b"real")
"#;
        let file = ScannedFile {
            rel_path: "crypto.py".to_string(),
            is_cert_candidate: false,
            is_binary: false,
            bytes: py_src.as_bytes().to_vec(),
        };
        let findings = AstScanner.scan_file(&file, &ruleset, true);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "PQC-AST-001");
        assert_eq!(findings[0].crypto.algorithm, "RSA-2048");
        assert_eq!(findings[1].rule_id, "PQC-AST-003");
        assert_eq!(findings[1].crypto.algorithm, "MD5");
    }
}

use crate::model::{compute_fingerprint, Finding};
use crate::rules::{CompiledRegexRule, LoadedRuleset};
use crate::scanners::Scanner;
use crate::walker::ScannedFile;

pub struct RegexScanner;

impl Scanner for RegexScanner {
    fn name(&self) -> &'static str {
        "regex"
    }

    fn scan_file(&self, file: &ScannedFile, ruleset: &LoadedRuleset, _quiet: bool) -> Vec<Finding> {
        if file.is_binary {
            return Vec::new();
        }
        let text = match std::str::from_utf8(&file.bytes) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let matching_rules: Vec<&CompiledRegexRule> = ruleset
            .regex_rules()
            .filter(|r| rule_matches_path(r, &file.rel_path))
            .collect();

        if matching_rules.is_empty() {
            return Vec::new();
        }

        let lines: Vec<&str> = text.lines().collect();
        let mut findings = Vec::new();

        for (idx, line) in lines.iter().enumerate() {
            let prev_line = if idx > 0 { Some(lines[idx - 1]) } else { None };
            let line_num = idx + 1;

            for rule in &matching_rules {
                if is_inline_suppressed(&rule.def.id, line, prev_line) {
                    continue;
                }
                if rule.exclude_patterns.iter().any(|re| re.is_match(line)) {
                    continue;
                }

                for pat in &rule.patterns {
                    if let Some(m) = pat.find(line) {
                        let col = line[..m.start()].chars().count() + 1;
                        let matched_text = m.as_str().trim();
                        let message = if matched_text.is_empty() {
                            rule.def.title.clone()
                        } else {
                            format!("{} ({})", rule.def.title, matched_text)
                        };
                        let fp = compute_fingerprint(&rule.def.id, &file.rel_path, line);
                        findings.push(Finding {
                            rule_id: rule.def.id.clone(),
                            title: rule.def.title.clone(),
                            category: rule.def.category,
                            severity: rule.def.severity,
                            confidence: rule.def.confidence,
                            file_path: file.rel_path.clone(),
                            line: line_num,
                            column: col,
                            snippet: line.trim().to_string(),
                            message,
                            remediation: rule.def.remediation.trim().to_string(),
                            cwe: rule.def.cwe.clone(),
                            references: rule.def.references.clone(),
                            crypto: rule.def.crypto.clone(),
                            cert_details: None,
                            fingerprint: fp,
                            suppressed_by_baseline: false,
                        });
                        // One match per rule per line is enough
                        break;
                    }
                }
            }
        }

        findings
    }
}

fn rule_matches_path(rule: &CompiledRegexRule, rel_path: &str) -> bool {
    if let Some(ref ex) = rule.exclude_globs {
        if ex.is_match(rel_path) {
            return false;
        }
    }
    if let Some(ref inc) = rule.file_globs {
        if inc.is_match(rel_path) {
            return true;
        }
        // Also check basename for root-level files if glob starts with **/
        if let Some(file_name) = rel_path.rsplit('/').next() {
            if inc.is_match(file_name) {
                return true;
            }
        }
        return false;
    }
    true
}

/// Checks for `pqc-scan:ignore-all` or `pqc-scan:ignore <RULE_ID>` on the current or previous line.
pub fn is_inline_suppressed(rule_id: &str, line: &str, prev_line: Option<&str>) -> bool {
    if line_suppresses_rule(line, rule_id) {
        return true;
    }
    if let Some(prev) = prev_line {
        if line_suppresses_rule(prev, rule_id) {
            return true;
        }
    }
    false
}

fn line_suppresses_rule(line: &str, rule_id: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("pqc-scan:ignore-all") {
        return true;
    }
    if let Some(pos) = lower.find("pqc-scan:ignore") {
        let after = &line[pos + "pqc-scan:ignore".len()..];
        // Ignore if followed immediately by non-whitespace/non-colon (e.g. ignore-foo)
        if let Some(first) = after.chars().next() {
            if !first.is_whitespace() && first != ':' && first != '=' {
                return false;
            }
        }
        let tokens = after
            .trim_start_matches([':', '=', ' ', '\t'])
            .split(|c: char| {
                c.is_whitespace()
                    || c == ','
                    || c == ';'
                    || c == '*'
                    || c == '/'
                    || c == '<'
                    || c == '>'
            })
            .filter(|t| !t.is_empty());
        for tok in tokens {
            if tok.eq_ignore_ascii_case(rule_id) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_suppression_same_and_previous_line() {
        assert!(is_inline_suppressed(
            "PQC-ASYM-001",
            "key, _ := rsa.GenerateKey(rand.Reader, 2048) // pqc-scan:ignore PQC-ASYM-001",
            None
        ));
        assert!(is_inline_suppressed(
            "PQC-ASYM-001",
            "key, _ := rsa.GenerateKey(rand.Reader, 2048)",
            Some("// pqc-scan:ignore PQC-ASYM-001 legacy interop")
        ));
        assert!(is_inline_suppressed(
            "PQC-SYM-001",
            "cipher = AES128 # pqc-scan:ignore-all",
            None
        ));
        assert!(is_inline_suppressed(
            "PQC-SQL-001",
            "public_key VARCHAR(512) -- pqc-scan:ignore PQC-SQL-001",
            None
        ));
        assert!(!is_inline_suppressed(
            "PQC-ASYM-002",
            "key := rsa.GenerateKey() // pqc-scan:ignore PQC-ASYM-001",
            None
        ));
    }
}

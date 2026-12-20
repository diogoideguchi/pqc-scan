use crate::model::{compute_fingerprint, Finding};
use crate::rules::{normalize_semver, LoadedRuleset};
use crate::scanners::regex_scanner::is_inline_suppressed;
use crate::scanners::Scanner;
use crate::walker::ScannedFile;
use regex::Regex;
use std::sync::OnceLock;

pub struct DepScanner;

#[derive(Debug, Clone)]
struct DetectedDep {
    ecosystem: String,
    package: String,
    version: String,
    line: usize,
    raw_line: String,
}

impl Scanner for DepScanner {
    fn name(&self) -> &'static str {
        "dependency"
    }

    fn scan_file(&self, file: &ScannedFile, ruleset: &LoadedRuleset, _quiet: bool) -> Vec<Finding> {
        if file.is_binary {
            return Vec::new();
        }
        let text = match std::str::from_utf8(&file.bytes) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let file_name = file.rel_path.rsplit('/').next().unwrap_or(&file.rel_path);
        let lower_name = file_name.to_ascii_lowercase();

        let deps = if lower_name == "dockerfile"
            || lower_name.starts_with("dockerfile.")
            || lower_name.ends_with(".dockerfile")
        {
            parse_dockerfile(text)
        } else if lower_name == "go.mod" {
            parse_go_mod(text)
        } else if lower_name == "cargo.toml" {
            parse_cargo_toml(text)
        } else if lower_name == "package.json" {
            parse_package_json(text)
        } else if lower_name == "requirements.txt"
            || (lower_name.contains("requirements") && lower_name.ends_with(".txt"))
        {
            parse_requirements_txt(text)
        } else if lower_name == "pom.xml" {
            parse_pom_xml(text)
        } else {
            return Vec::new();
        };

        if deps.is_empty() {
            return Vec::new();
        }

        let lines: Vec<&str> = text.lines().collect();
        let mut findings = Vec::new();

        for dep in deps {
            let Ok(detected_ver) = normalize_semver(&dep.version) else {
                continue;
            };
            let prev_line = if dep.line >= 2 {
                lines.get(dep.line - 2).copied()
            } else {
                None
            };

            for rule in ruleset.dep_rules() {
                if rule.ecosystem != dep.ecosystem || rule.package != dep.package {
                    continue;
                }
                if detected_ver >= rule.min_safe_version {
                    continue;
                }
                if is_inline_suppressed(&rule.def.id, &dep.raw_line, prev_line) {
                    continue;
                }

                let message = format!(
                    "{}: {} {} < {} ({})",
                    rule.def.title,
                    dep.package,
                    dep.version,
                    rule.min_safe_version_raw,
                    dep.ecosystem
                );
                let fp = compute_fingerprint(&rule.def.id, &file.rel_path, &dep.raw_line);
                findings.push(Finding {
                    rule_id: rule.def.id.clone(),
                    title: rule.def.title.clone(),
                    category: rule.def.category,
                    severity: rule.def.severity,
                    confidence: rule.def.confidence,
                    file_path: file.rel_path.clone(),
                    line: dep.line,
                    column: 1,
                    snippet: dep.raw_line.trim().to_string(),
                    message,
                    remediation: rule.def.remediation.trim().to_string(),
                    cwe: rule.def.cwe.clone(),
                    references: rule.def.references.clone(),
                    crypto: rule.def.crypto.clone(),
                    cert_details: None,
                    fingerprint: fp,
                    suppressed_by_baseline: false,
                });
            }
        }

        findings
    }
}

fn parse_dockerfile(text: &str) -> Vec<DetectedDep> {
    static FROM_RE: OnceLock<Regex> = OnceLock::new();
    static OPENSSL_PIN_RE: OnceLock<Regex> = OnceLock::new();

    let from_re = FROM_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?([a-zA-Z0-9._/\-]+):([0-9][a-zA-Z0-9._\-]*)",
        )
        .unwrap()
    });
    let openssl_re = OPENSSL_PIN_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:openssl|libssl3?)\s*(?:==|=|-)\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?[a-zA-Z0-9.\-]*)")
            .unwrap()
    });

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(cap) = from_re.captures(line) {
            let full_image = cap[1].to_ascii_lowercase();
            let image_name = full_image
                .rsplit('/')
                .next()
                .unwrap_or(&full_image)
                .to_string();
            let tag = cap[2].to_string();

            out.push(DetectedDep {
                ecosystem: "docker_base".to_string(),
                package: image_name.clone(),
                version: tag.clone(),
                line: line_num,
                raw_line: line.to_string(),
            });

            if image_name == "golang" || image_name == "go" {
                out.push(DetectedDep {
                    ecosystem: "go".to_string(),
                    package: "go".to_string(),
                    version: tag,
                    line: line_num,
                    raw_line: line.to_string(),
                });
            }
        }

        for cap in openssl_re.captures_iter(line) {
            out.push(DetectedDep {
                ecosystem: "openssl".to_string(),
                package: "openssl".to_string(),
                version: cap[1].to_string(),
                line: line_num,
                raw_line: line.to_string(),
            });
        }
    }
    out
}

fn parse_go_mod(text: &str) -> Vec<DetectedDep> {
    static GO_VER_RE: OnceLock<Regex> = OnceLock::new();
    static GO_REQ_RE: OnceLock<Regex> = OnceLock::new();

    let go_ver_re =
        GO_VER_RE.get_or_init(|| Regex::new(r"^\s*go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b").unwrap());
    let go_req_re = GO_REQ_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:require\s+)?([a-zA-Z0-9._/\-]+)\s+v([0-9]+\.[0-9]+(?:\.[0-9]+)?[^\s]*)")
            .unwrap()
    });

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(cap) = go_ver_re.captures(line) {
            out.push(DetectedDep {
                ecosystem: "go".to_string(),
                package: "go".to_string(),
                version: cap[1].to_string(),
                line: line_num,
                raw_line: line.to_string(),
            });
        } else if let Some(cap) = go_req_re.captures(line) {
            out.push(DetectedDep {
                ecosystem: "go".to_string(),
                package: cap[1].to_ascii_lowercase(),
                version: cap[2].to_string(),
                line: line_num,
                raw_line: line.to_string(),
            });
        }
    }
    out
}

fn parse_cargo_toml(text: &str) -> Vec<DetectedDep> {
    static SIMPLE_DEP_RE: OnceLock<Regex> = OnceLock::new();
    static TABLE_DEP_RE: OnceLock<Regex> = OnceLock::new();

    let simple_re = SIMPLE_DEP_RE
        .get_or_init(|| Regex::new(r#"^\s*([a-zA-Z0-9_\-]+)\s*=\s*"([^"]+)""#).unwrap());
    let table_re = TABLE_DEP_RE.get_or_init(|| {
        Regex::new(r#"^\s*([a-zA-Z0-9_\-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)""#).unwrap()
    });

    let mut out = Vec::new();
    let mut in_deps_section = false;

    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed.trim_matches(['[', ']']).trim();
            in_deps_section = section == "dependencies"
                || section == "dev-dependencies"
                || section == "build-dependencies"
                || section.ends_with(".dependencies");
            continue;
        }
        if !in_deps_section {
            continue;
        }

        let cap = simple_re.captures(line).or_else(|| table_re.captures(line));
        if let Some(c) = cap {
            let pkg = c[1].to_ascii_lowercase();
            let ver = clean_version_constraint(&c[2]);
            if !ver.is_empty() {
                out.push(DetectedDep {
                    ecosystem: "cargo".to_string(),
                    package: pkg,
                    version: ver,
                    line: line_num,
                    raw_line: line.to_string(),
                });
            }
        }
    }
    out
}

fn parse_package_json(text: &str) -> Vec<DetectedDep> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    for key in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = val.get(key).and_then(|v| v.as_object()) {
            for (pkg, ver_val) in obj {
                if let Some(ver_str) = ver_val.as_str() {
                    let cleaned = clean_version_constraint(ver_str);
                    if !cleaned.is_empty() {
                        pairs.push((pkg.to_ascii_lowercase(), cleaned));
                    }
                }
            }
        }
    }

    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (pkg, ver) in pairs {
        let needle = format!("\"{pkg}\"");
        let (line_num, raw_line) = lines
            .iter()
            .enumerate()
            .find(|(_, l)| l.to_ascii_lowercase().contains(&needle))
            .map(|(i, l)| (i + 1, (*l).to_string()))
            .unwrap_or((1, format!("\"{pkg}\": \"{ver}\"")));

        out.push(DetectedDep {
            ecosystem: "npm".to_string(),
            package: pkg,
            version: ver,
            line: line_num,
            raw_line,
        });
    }
    out
}

fn parse_requirements_txt(text: &str) -> Vec<DetectedDep> {
    static REQ_RE: OnceLock<Regex> = OnceLock::new();
    let req_re = REQ_RE.get_or_init(|| {
        Regex::new(
            r"^\s*([a-zA-Z0-9._\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)\s*([0-9][a-zA-Z0-9._\-]*)",
        )
        .unwrap()
    });

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        if let Some(cap) = req_re.captures(line) {
            out.push(DetectedDep {
                ecosystem: "pypi".to_string(),
                package: cap[1].to_ascii_lowercase(),
                version: cap[2].to_string(),
                line: line_num,
                raw_line: line.to_string(),
            });
        }
    }
    out
}

fn parse_pom_xml(text: &str) -> Vec<DetectedDep> {
    static ARTIFACT_RE: OnceLock<Regex> = OnceLock::new();
    static VERSION_RE: OnceLock<Regex> = OnceLock::new();

    let artifact_re = ARTIFACT_RE
        .get_or_init(|| Regex::new(r"<artifactId>\s*([^<\s]+)\s*</artifactId>").unwrap());
    let version_re =
        VERSION_RE.get_or_init(|| Regex::new(r"<version>\s*([^<\s]+)\s*</version>").unwrap());

    let mut out = Vec::new();
    let mut in_dep = false;
    let mut current_artifact: Option<String> = None;
    let mut current_version: Option<(String, usize, String)> = None;

    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        if line.contains("<dependency>") {
            in_dep = true;
            current_artifact = None;
            current_version = None;
        }
        if in_dep {
            if let Some(cap) = artifact_re.captures(line) {
                current_artifact = Some(cap[1].to_ascii_lowercase());
            }
            if let Some(cap) = version_re.captures(line) {
                let ver = cap[1].to_string();
                if !ver.starts_with("${") {
                    current_version = Some((ver, line_num, line.to_string()));
                }
            }
        }
        if line.contains("</dependency>") {
            if let (Some(art), Some((ver, ln, raw))) =
                (current_artifact.take(), current_version.take())
            {
                out.push(DetectedDep {
                    ecosystem: "maven".to_string(),
                    package: art,
                    version: ver,
                    line: ln,
                    raw_line: raw,
                });
            }
            in_dep = false;
        }
    }
    out
}

fn clean_version_constraint(raw: &str) -> String {
    raw.trim()
        .trim_start_matches(['^', '~', '=', '>', '<', ' ', 'v', 'V'])
        .split([' ', ',', '|'])
        .next()
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dockerfile_and_go_mod() {
        let df = "FROM alpine:3.18\nRUN apk add openssl=3.0.13-r0\n";
        let deps = parse_dockerfile(df);
        assert!(deps
            .iter()
            .any(|d| d.ecosystem == "docker_base" && d.package == "alpine" && d.version == "3.18"));
        assert!(deps.iter().any(|d| d.ecosystem == "openssl"
            && d.package == "openssl"
            && d.version == "3.0.13-r0"));

        let gomod = "module example.com/app\n\ngo 1.22.5\n";
        let gdeps = parse_go_mod(gomod);
        assert!(gdeps
            .iter()
            .any(|d| d.ecosystem == "go" && d.package == "go" && d.version == "1.22.5"));
    }
}

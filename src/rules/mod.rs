pub mod schema;

use crate::model::Severity;
use anyhow::{anyhow, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use include_dir::{include_dir, Dir};
use regex::Regex;
use schema::{RuleDef, RuleFile, RuleMatch, RulesetMetadata};
use semver::Version;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

static EMBEDDED_RULES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/rules");

#[derive(Debug, Clone)]
pub struct CompiledRegexRule {
    pub def: RuleDef,
    pub file_globs: Option<GlobSet>,
    pub exclude_globs: Option<GlobSet>,
    pub patterns: Vec<Regex>,
    pub exclude_patterns: Vec<Regex>,
}

#[derive(Debug, Clone)]
pub struct CompiledDepRule {
    pub def: RuleDef,
    pub ecosystem: String,
    pub package: String,
    pub min_safe_version: Version,
    pub min_safe_version_raw: String,
}

#[derive(Debug, Clone)]
pub enum CompiledRule {
    Regex(CompiledRegexRule),
    DepVersion(CompiledDepRule),
}

impl CompiledRule {
    pub fn def(&self) -> &RuleDef {
        match self {
            CompiledRule::Regex(r) => &r.def,
            CompiledRule::DepVersion(d) => &d.def,
        }
    }

    pub fn def_mut(&mut self) -> &mut RuleDef {
        match self {
            CompiledRule::Regex(r) => &mut r.def,
            CompiledRule::DepVersion(d) => &mut d.def,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedRuleset {
    pub metadata: RulesetMetadata,
    pub rules: Vec<CompiledRule>,
    pub disabled_ids: HashSet<String>,
    pub severity_overrides: HashMap<String, Severity>,
}

impl LoadedRuleset {
    pub fn regex_rules(&self) -> impl Iterator<Item = &CompiledRegexRule> {
        self.rules.iter().filter_map(|r| match r {
            CompiledRule::Regex(rr) if rr.def.enabled => Some(rr),
            _ => None,
        })
    }

    pub fn dep_rules(&self) -> impl Iterator<Item = &CompiledDepRule> {
        self.rules.iter().filter_map(|r| match r {
            CompiledRule::DepVersion(dr) if dr.def.enabled => Some(dr),
            _ => None,
        })
    }

    pub fn is_rule_disabled(&self, id: &str) -> bool {
        self.disabled_ids.contains(id)
    }

    pub fn effective_severity(&self, id: &str, default_sev: Severity) -> Severity {
        self.severity_overrides
            .get(id)
            .copied()
            .unwrap_or(default_sev)
    }
}

pub fn embedded_metadata() -> Result<RulesetMetadata> {
    let file = EMBEDDED_RULES_DIR
        .get_file("metadata.yaml")
        .ok_or_else(|| anyhow!("embedded rules/metadata.yaml not found"))?;
    let content = file
        .contents_utf8()
        .ok_or_else(|| anyhow!("embedded rules/metadata.yaml is not valid UTF-8"))?;
    let meta: RulesetMetadata =
        serde_yaml_ng::from_str(content).context("failed to parse embedded rules/metadata.yaml")?;
    Ok(meta)
}

pub fn normalize_semver(raw: &str) -> Result<Version> {
    let cleaned = raw.trim().trim_start_matches('v').trim_start_matches('V');
    // Strip distro/build suffixes like -r0, -alpine, +build, or trailing letters (e.g. 1.1.1w)
    let core = cleaned
        .split(['-', '+', '_'])
        .next()
        .unwrap_or(cleaned)
        .trim_end_matches(|c: char| c.is_ascii_alphabetic());

    if let Ok(v) = Version::parse(core) {
        return Ok(Version::new(v.major, v.minor, v.patch));
    }

    let parts: Vec<&str> = core.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.len() > 3 {
        anyhow::bail!("invalid semver version: {raw}");
    }
    let major: u64 = parts[0]
        .parse()
        .with_context(|| format!("invalid major version in {raw}"))?;
    let minor: u64 = if parts.len() >= 2 {
        parts[1]
            .parse()
            .with_context(|| format!("invalid minor version in {raw}"))?
    } else {
        0
    };
    let patch: u64 = if parts.len() >= 3 {
        parts[2]
            .parse()
            .with_context(|| format!("invalid patch version in {raw}"))?
    } else {
        0
    };
    Ok(Version::new(major, minor, patch))
}

fn build_globset(globs: &[String], rule_id: &str, field: &str) -> Result<Option<GlobSet>> {
    if globs.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for g in globs {
        let glob = Glob::new(g)
            .with_context(|| format!("rule {rule_id}: invalid glob '{g}' in {field}"))?;
        builder.add(glob);
    }
    Ok(Some(builder.build()?))
}

pub fn compile_rule(def: RuleDef) -> Result<CompiledRule> {
    if def.id.trim().is_empty() {
        anyhow::bail!("rule id cannot be empty");
    }
    if def.title.trim().is_empty() {
        anyhow::bail!("rule {}: title cannot be empty", def.id);
    }

    match &def.matcher {
        RuleMatch::Regex {
            file_globs,
            exclude_globs,
            patterns,
            exclude_patterns,
        } => {
            if patterns.is_empty() {
                anyhow::bail!(
                    "rule {}: regex rule must specify at least one pattern",
                    def.id
                );
            }
            let file_globs = build_globset(file_globs, &def.id, "file_globs")?;
            let exclude_globs = build_globset(exclude_globs, &def.id, "exclude_globs")?;
            let mut compiled_patterns = Vec::with_capacity(patterns.len());
            for p in patterns {
                let re = Regex::new(p)
                    .with_context(|| format!("rule {}: invalid regex pattern '{p}'", def.id))?;
                compiled_patterns.push(re);
            }
            let mut compiled_excludes = Vec::with_capacity(exclude_patterns.len());
            for p in exclude_patterns {
                let re = Regex::new(p)
                    .with_context(|| format!("rule {}: invalid exclude_pattern '{p}'", def.id))?;
                compiled_excludes.push(re);
            }
            Ok(CompiledRule::Regex(CompiledRegexRule {
                def,
                file_globs,
                exclude_globs,
                patterns: compiled_patterns,
                exclude_patterns: compiled_excludes,
            }))
        }
        RuleMatch::DepVersion {
            ecosystem,
            package,
            min_safe_version,
        } => {
            if ecosystem.trim().is_empty() || package.trim().is_empty() {
                anyhow::bail!(
                    "rule {}: dep_version rule requires non-empty ecosystem and package",
                    def.id
                );
            }
            let ver = normalize_semver(min_safe_version).with_context(|| {
                format!(
                    "rule {}: invalid min_safe_version '{}'",
                    def.id, min_safe_version
                )
            })?;
            Ok(CompiledRule::DepVersion(CompiledDepRule {
                ecosystem: ecosystem.to_ascii_lowercase(),
                package: package.to_ascii_lowercase(),
                min_safe_version: ver,
                min_safe_version_raw: min_safe_version.clone(),
                def,
            }))
        }
    }
}

fn load_embedded_rules() -> Result<Vec<CompiledRule>> {
    let default_dir = EMBEDDED_RULES_DIR
        .get_dir("default")
        .ok_or_else(|| anyhow!("embedded rules/default directory not found"))?;
    let mut files: Vec<_> = default_dir.files().collect();
    files.sort_by_key(|f| f.path());

    let mut seen_ids = HashSet::new();
    let mut compiled = Vec::new();
    for file in files {
        let path = file.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yaml" && ext != "yml" {
            continue;
        }
        let content = file
            .contents_utf8()
            .ok_or_else(|| anyhow!("embedded rule file {} is not UTF-8", path.display()))?;
        let rf: RuleFile = serde_yaml_ng::from_str(content)
            .with_context(|| format!("failed to parse embedded rule file {}", path.display()))?;
        for rule in rf.rules {
            if !seen_ids.insert(rule.id.clone()) {
                anyhow::bail!(
                    "duplicate rule id '{}' in embedded ruleset ({})",
                    rule.id,
                    path.display()
                );
            }
            compiled.push(compile_rule(rule)?);
        }
    }
    Ok(compiled)
}

fn collect_yaml_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        anyhow::bail!("rules path does not exist: {}", path.display());
    }
    let mut out = Vec::new();
    collect_yaml_recursive(path, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_yaml_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read rules directory {}", dir.display()))?
    {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_yaml_recursive(&p, out)?;
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if (ext == "yaml" || ext == "yml") && fname != "metadata.yaml" {
                out.push(p);
            }
        }
    }
    Ok(())
}

pub fn load_external_package(path: &Path) -> Result<Vec<CompiledRule>> {
    let files = collect_yaml_files(path)?;
    if files.is_empty() {
        anyhow::bail!("no YAML rule files found in {}", path.display());
    }
    let mut seen_ids = HashSet::new();
    let mut compiled = Vec::new();
    for file in files {
        let content = fs::read_to_string(&file)
            .with_context(|| format!("failed to read rule file {}", file.display()))?;
        let rf: RuleFile = serde_yaml_ng::from_str(&content)
            .with_context(|| format!("failed to parse YAML rule file {}", file.display()))?;
        for rule in rf.rules {
            if !seen_ids.insert(rule.id.clone()) {
                anyhow::bail!(
                    "duplicate rule id '{}' inside rule package {} (file {})",
                    rule.id,
                    path.display(),
                    file.display()
                );
            }
            compiled.push(compile_rule(rule)?);
        }
    }
    Ok(compiled)
}

pub fn load_ruleset(
    use_default: bool,
    extra_dirs: &[PathBuf],
    disable: &[String],
    severity_overrides: &HashMap<String, Severity>,
) -> Result<LoadedRuleset> {
    let metadata = embedded_metadata()?;
    let mut rules_by_id: HashMap<String, CompiledRule> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    if use_default {
        for rule in load_embedded_rules()? {
            let id = rule.def().id.clone();
            order.push(id.clone());
            rules_by_id.insert(id, rule);
        }
    }

    for dir in extra_dirs {
        for rule in load_external_package(dir)? {
            let id = rule.def().id.clone();
            if !rules_by_id.contains_key(&id) {
                order.push(id.clone());
            }
            // External rules with the same ID override embedded rules
            rules_by_id.insert(id, rule);
        }
    }

    let disabled_ids: HashSet<String> = disable.iter().cloned().collect();
    let mut rules = Vec::with_capacity(order.len());
    for id in order {
        if let Some(mut rule) = rules_by_id.remove(&id) {
            if disabled_ids.contains(&id) {
                rule.def_mut().enabled = false;
            }
            if let Some(&sev) = severity_overrides.get(&id) {
                rule.def_mut().severity = sev;
            }
            rules.push(rule);
        }
    }

    Ok(LoadedRuleset {
        metadata,
        rules,
        disabled_ids,
        severity_overrides: severity_overrides.clone(),
    })
}

pub fn export_default_rules(out_dir: &Path) -> Result<usize> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;

    let mut count = 0usize;
    if let Some(meta) = EMBEDDED_RULES_DIR.get_file("metadata.yaml") {
        fs::write(out_dir.join("metadata.yaml"), meta.contents())?;
        count += 1;
    }

    if let Some(default_dir) = EMBEDDED_RULES_DIR.get_dir("default") {
        let target_default = out_dir.join("default");
        fs::create_dir_all(&target_default)?;
        for file in default_dir.files() {
            if let Some(name) = file.path().file_name() {
                fs::write(target_default.join(name), file.contents())?;
                count += 1;
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn embedded_rules_load_and_compile() {
        let rs = load_ruleset(true, &[], &[], &HashMap::new()).unwrap();
        assert!(rs.rules.len() >= 25, "expected at least 25 embedded rules");
        assert_eq!(rs.metadata.name, "pqc-default");
    }

    #[test]
    fn duplicate_rule_id_in_same_package_fails() {
        let dir = tempdir().unwrap();
        let yaml = r#"
ruleset:
  name: dup-test
  version: "1.0.0"
rules:
  - id: PQC-TEST-001
    title: "Rule A"
    category: asymmetric
    severity: high
    confidence: high
    description: "desc"
    remediation: "fix"
    crypto:
      asset_type: algorithm
      primitive: pke
      algorithm: RSA
      pqc_status: vulnerable
    match:
      kind: regex
      patterns: ['RSA']
  - id: PQC-TEST-001
    title: "Rule B"
    category: asymmetric
    severity: high
    confidence: high
    description: "desc"
    remediation: "fix"
    crypto:
      asset_type: algorithm
      primitive: pke
      algorithm: RSA
      pqc_status: vulnerable
    match:
      kind: regex
      patterns: ['RSA']
"#;
        fs::write(dir.path().join("dup.yaml"), yaml).unwrap();
        let err = load_external_package(dir.path()).unwrap_err();
        assert!(err.to_string().contains("duplicate rule id"));
    }

    #[test]
    fn external_rule_overrides_embedded() {
        let dir = tempdir().unwrap();
        let yaml = r#"
ruleset:
  name: custom
  version: "1.0.0"
rules:
  - id: PQC-ASYM-001
    title: "Custom RSA override"
    category: asymmetric
    severity: critical
    confidence: high
    description: "custom"
    remediation: "custom"
    crypto:
      asset_type: algorithm
      primitive: pke
      algorithm: RSA
      pqc_status: vulnerable
    match:
      kind: regex
      patterns: ['CUSTOM_RSA']
"#;
        fs::write(dir.path().join("override.yaml"), yaml).unwrap();
        let rs = load_ruleset(true, &[dir.path().to_path_buf()], &[], &HashMap::new()).unwrap();
        let r = rs
            .rules
            .iter()
            .find(|r| r.def().id == "PQC-ASYM-001")
            .unwrap();
        assert_eq!(r.def().title, "Custom RSA override");
        assert_eq!(r.def().severity, Severity::Critical);
    }

    #[test]
    fn semver_normalization() {
        assert_eq!(normalize_semver("3.5").unwrap(), Version::new(3, 5, 0));
        assert_eq!(normalize_semver("v1.24").unwrap(), Version::new(1, 24, 0));
        assert_eq!(
            normalize_semver("3.0.13-r0").unwrap(),
            Version::new(3, 0, 13)
        );
        assert_eq!(normalize_semver("1.1.1w").unwrap(), Version::new(1, 1, 1));
    }
}

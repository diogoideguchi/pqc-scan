use crate::cli::OutputFormat;
use crate::model::{FailOnLevel, Severity};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FileConfig {
    #[serde(default)]
    pub scan: ScanFileConfig,
    #[serde(default)]
    pub rules: RulesFileConfig,
    #[serde(default)]
    pub output: OutputFileConfig,
    #[serde(default)]
    pub cbom: CbomFileConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScanFileConfig {
    pub exclude: Option<Vec<String>>,
    pub respect_gitignore: Option<bool>,
    pub max_file_size_bytes: Option<u64>,
    pub include_hidden: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RulesFileConfig {
    pub use_default: Option<bool>,
    pub extra_dirs: Option<Vec<PathBuf>>,
    pub disable: Option<Vec<String>>,
    pub severity_overrides: Option<HashMap<String, Severity>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OutputFileConfig {
    pub default_format: Option<OutputFormat>,
    pub fail_on: Option<FailOnLevel>,
    pub min_severity: Option<Severity>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CbomFileConfig {
    pub component_name: Option<String>,
    pub component_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub exclude: Vec<String>,
    pub respect_gitignore: bool,
    pub max_file_size_bytes: u64,
    pub include_hidden: bool,
    pub use_default_rules: bool,
    pub extra_rules_dirs: Vec<PathBuf>,
    pub disable_rules: Vec<String>,
    pub severity_overrides: HashMap<String, Severity>,
    pub format: OutputFormat,
    pub fail_on: FailOnLevel,
    pub min_severity: Severity,
    pub component_name: Option<String>,
    pub component_version: Option<String>,
}

impl Default for EffectiveConfig {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            respect_gitignore: true,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            include_hidden: false,
            use_default_rules: true,
            extra_rules_dirs: Vec::new(),
            disable_rules: Vec::new(),
            severity_overrides: HashMap::new(),
            format: OutputFormat::Table,
            fail_on: FailOnLevel::None,
            min_severity: Severity::Info,
            component_name: None,
            component_version: None,
        }
    }
}

impl EffectiveConfig {
    pub fn apply_file(&mut self, cfg: FileConfig, base_dir: Option<&Path>) {
        if let Some(ex) = cfg.scan.exclude {
            self.exclude.extend(ex);
        }
        if let Some(rg) = cfg.scan.respect_gitignore {
            self.respect_gitignore = rg;
        }
        if let Some(max) = cfg.scan.max_file_size_bytes {
            self.max_file_size_bytes = max;
        }
        if let Some(ih) = cfg.scan.include_hidden {
            self.include_hidden = ih;
        }

        if let Some(ud) = cfg.rules.use_default {
            self.use_default_rules = ud;
        }
        if let Some(dirs) = cfg.rules.extra_dirs {
            for d in dirs {
                let resolved = if d.is_relative() {
                    if let Some(base) = base_dir {
                        base.join(&d)
                    } else {
                        d
                    }
                } else {
                    d
                };
                self.extra_rules_dirs.push(resolved);
            }
        }
        if let Some(dis) = cfg.rules.disable {
            self.disable_rules.extend(dis);
        }
        if let Some(ov) = cfg.rules.severity_overrides {
            self.severity_overrides.extend(ov);
        }

        if let Some(fmt) = cfg.output.default_format {
            self.format = fmt;
        }
        if let Some(fo) = cfg.output.fail_on {
            self.fail_on = fo;
        }
        if let Some(ms) = cfg.output.min_severity {
            self.min_severity = ms;
        }

        if let Some(name) = cfg.cbom.component_name {
            self.component_name = Some(name);
        }
        if let Some(ver) = cfg.cbom.component_version {
            self.component_version = Some(ver);
        }
    }
}

fn load_toml_file(path: &Path) -> Result<FileConfig> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    let parsed: FileConfig = toml::from_str(&content)
        .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
    Ok(parsed)
}

fn xdg_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Some(PathBuf::from(xdg).join("pqc-scan").join("config.toml"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return Some(
                PathBuf::from(home)
                    .join(".config")
                    .join("pqc-scan")
                    .join("config.toml"),
            );
        }
    }
    None
}

fn discover_repo_config(target_path: &Path) -> Option<PathBuf> {
    let search_dir = if target_path.is_dir() {
        target_path
    } else {
        target_path.parent().unwrap_or_else(|| Path::new("."))
    };

    for candidate in ["pqc-scan.toml", ".pqc-scan.toml"] {
        let p = search_dir.join(candidate);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        if cwd != search_dir {
            for candidate in ["pqc-scan.toml", ".pqc-scan.toml"] {
                let p = cwd.join(candidate);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Loads configuration following precedence:
/// CLI flags (applied by caller) > explicit/repo pqc-scan.toml > XDG config > internal defaults.
pub fn load_config(explicit_config: Option<&Path>, target_path: &Path) -> Result<EffectiveConfig> {
    let mut effective = EffectiveConfig::default();

    // 1. XDG config (lowest file precedence)
    if let Some(xdg_path) = xdg_config_path() {
        if xdg_path.is_file() {
            let cfg = load_toml_file(&xdg_path)?;
            effective.apply_file(cfg, xdg_path.parent());
        }
    }

    // 2. Explicit --config or auto-discovered repo config
    if let Some(explicit) = explicit_config {
        if !explicit.is_file() {
            anyhow::bail!("config file not found: {}", explicit.display());
        }
        let cfg = load_toml_file(explicit)?;
        effective.apply_file(cfg, explicit.parent());
    } else if let Some(repo_cfg) = discover_repo_config(target_path) {
        let cfg = load_toml_file(&repo_cfg)?;
        effective.apply_file(cfg, repo_cfg.parent());
    }

    Ok(effective)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn repo_config_overrides_defaults() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("pqc-scan.toml");
        fs::write(
            &cfg_path,
            r#"
[scan]
exclude = ["**/generated/**"]
max_file_size_bytes = 1048576

[rules]
disable = ["PQC-SQL-001"]

[rules.severity_overrides]
"PQC-HASH-002" = "low"

[output]
default_format = "sarif"
fail_on = "high"

[cbom]
component_name = "payments-api"
component_version = "2.1.0"
"#,
        )
        .unwrap();

        let cfg = load_config(Some(&cfg_path), dir.path()).unwrap();
        assert_eq!(cfg.max_file_size_bytes, 1_048_576);
        assert_eq!(cfg.format, OutputFormat::Sarif);
        assert_eq!(cfg.fail_on, FailOnLevel::High);
        assert_eq!(cfg.disable_rules, vec!["PQC-SQL-001"]);
        assert_eq!(
            cfg.severity_overrides.get("PQC-HASH-002"),
            Some(&Severity::Low)
        );
        assert_eq!(cfg.component_name.as_deref(), Some("payments-api"));
        assert_eq!(cfg.component_version.as_deref(), Some("2.1.0"));
    }
}

use crate::model::{Category, Confidence, CryptoMeta, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RulesetMetadata {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub released: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleFile {
    pub ruleset: RulesetHeader,
    pub rules: Vec<RuleDef>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RulesetHeader {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleDef {
    pub id: String,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub description: String,
    pub remediation: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub cwe: Option<String>,
    pub crypto: CryptoMeta,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleMatch {
    Regex {
        #[serde(default)]
        file_globs: Vec<String>,
        #[serde(default)]
        exclude_globs: Vec<String>,
        patterns: Vec<String>,
        #[serde(default)]
        exclude_patterns: Vec<String>,
    },
    DepVersion {
        ecosystem: String,
        package: String,
        min_safe_version: String,
    },
}

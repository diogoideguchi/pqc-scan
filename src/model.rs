use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn as_upper(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("invalid severity: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum FailOnLevel {
    Critical,
    High,
    Medium,
    Low,
    None,
}

impl FailOnLevel {
    pub fn threshold(&self) -> Option<Severity> {
        match self {
            FailOnLevel::Critical => Some(Severity::Critical),
            FailOnLevel::High => Some(Severity::High),
            FailOnLevel::Medium => Some(Severity::Medium),
            FailOnLevel::Low => Some(Severity::Low),
            FailOnLevel::None => None,
        }
    }

    pub fn triggered_by(&self, severity: Severity) -> bool {
        match self.threshold() {
            Some(min) => severity >= min,
            None => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Asymmetric,
    Symmetric,
    Hash,
    Tls,
    Kdf,
    Dependency,
    Certificate,
    Schema,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Asymmetric => "asymmetric",
            Category::Symmetric => "symmetric",
            Category::Hash => "hash",
            Category::Tls => "tls",
            Category::Kdf => "kdf",
            Category::Dependency => "dependency",
            Category::Certificate => "certificate",
            Category::Schema => "schema",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssetType {
    Algorithm,
    Certificate,
    Protocol,
    Library,
}

impl AssetType {
    pub fn cbom_asset_type(&self) -> &'static str {
        match self {
            AssetType::Algorithm => "algorithm",
            AssetType::Certificate => "certificate",
            AssetType::Protocol => "protocol",
            AssetType::Library => "related-crypto-material",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PqcStatus {
    Vulnerable,
    Partial,
    Safe,
    Unknown,
}

impl PqcStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PqcStatus::Vulnerable => "vulnerable",
            PqcStatus::Partial => "partial",
            PqcStatus::Safe => "safe",
            PqcStatus::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoMeta {
    pub asset_type: AssetType,
    pub primitive: String,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_security_level: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_quantum_security_level: Option<u32>,
    pub pqc_status: PqcStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertDetails {
    pub subject_name: String,
    pub issuer_name: String,
    pub not_valid_before: String,
    pub not_valid_after: String,
    pub signature_algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub file_path: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub message: String,
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    pub crypto: CryptoMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_details: Option<CertDetails>,
    pub fingerprint: String,
    #[serde(default)]
    pub suppressed_by_baseline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub duration_ms: u128,
    pub suppressed_by_baseline: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool_version: String,
    pub ruleset_version: String,
    pub target_path: String,
    pub component_name: String,
    pub component_version: String,
    pub stats: ScanStats,
    pub findings: Vec<Finding>,
}

pub fn normalize_snippet(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn compute_fingerprint(rule_id: &str, relative_path: &str, raw_line: &str) -> String {
    let normalized = normalize_snippet(raw_line);
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(relative_path.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_ignores_indentation_and_extra_whitespace() {
        let fp1 = compute_fingerprint(
            "PQC-ASYM-001",
            "src/main.go",
            "  rsa.GenerateKey(rand, 2048)",
        );
        let fp2 = compute_fingerprint(
            "PQC-ASYM-001",
            "src/main.go",
            "\t\trsa.GenerateKey(rand,   2048)  ",
        );
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
    }

    #[test]
    fn severity_ordering_and_fail_on() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);

        assert!(FailOnLevel::High.triggered_by(Severity::High));
        assert!(FailOnLevel::High.triggered_by(Severity::Critical));
        assert!(!FailOnLevel::High.triggered_by(Severity::Medium));
        assert!(!FailOnLevel::None.triggered_by(Severity::Critical));
    }
}

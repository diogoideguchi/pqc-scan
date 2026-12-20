use crate::model::Finding;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub ruleset_version: String,
    pub fingerprints: Vec<String>,
}

pub fn save_baseline(path: &Path, ruleset_version: &str, findings: &[Finding]) -> Result<usize> {
    let mut fps: Vec<String> = findings
        .iter()
        .map(|f| f.fingerprint.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    fps.sort();

    let count = fps.len();
    let payload = BaselineFile {
        version: 1,
        ruleset_version: ruleset_version.to_string(),
        fingerprints: fps,
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent directory {}", parent.display())
            })?;
        }
    }

    let json = serde_json::to_string_pretty(&payload)?;
    fs::write(path, format!("{json}\n"))
        .with_context(|| format!("failed to write baseline file {}", path.display()))?;
    Ok(count)
}

pub fn load_baseline(path: &Path) -> Result<HashSet<String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read baseline file {}", path.display()))?;
    let parsed: BaselineFile = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse baseline JSON {}", path.display()))?;
    if parsed.version != 1 {
        anyhow::bail!(
            "unsupported baseline version {} in {} (expected 1)",
            parsed.version,
            path.display()
        );
    }
    Ok(parsed.fingerprints.into_iter().collect())
}

pub fn apply_baseline(
    findings: Vec<Finding>,
    baseline_fps: &HashSet<String>,
) -> (Vec<Finding>, usize) {
    let mut active = Vec::with_capacity(findings.len());
    let mut suppressed = 0usize;
    for mut f in findings {
        if baseline_fps.contains(&f.fingerprint) {
            f.suppressed_by_baseline = true;
            suppressed += 1;
        } else {
            active.push(f);
        }
    }
    (active, suppressed)
}

use crate::model::{Finding, ScanReport};
use crate::rules::LoadedRuleset;
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const TOOL_INFO_URI: &str = "https://github.com/diogoideguchi/pqc-scan";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
struct SarifDriver {
    name: &'static str,
    version: String,
    #[serde(rename = "informationUri")]
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
struct SarifRule {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: SarifMessage,
    #[serde(rename = "fullDescription")]
    full_description: SarifMessage,
    help: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: SarifDefaultConfig,
    properties: SarifRuleProperties,
}

#[derive(Serialize)]
struct SarifDefaultConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifRuleProperties {
    tags: Vec<String>,
}

#[derive(Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    partial_fingerprints: HashMap<&'static str, String>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
struct SarifRegion {
    #[serde(rename = "startLine")]
    start_line: usize,
    #[serde(rename = "startColumn")]
    start_column: usize,
}

pub fn render_sarif(report: &ScanReport, ruleset: &LoadedRuleset) -> Result<String> {
    let mut rules_map: BTreeMap<String, SarifRule> = BTreeMap::new();

    // Add active YAML rules from the loaded ruleset
    for rule in &ruleset.rules {
        let def = rule.def();
        if !def.enabled {
            continue;
        }
        let mut tags = vec![
            "pqc".to_string(),
            "cryptography".to_string(),
            def.category.as_str().to_string(),
        ];
        if let Some(ref cwe) = def.cwe {
            tags.push(cwe.clone());
        }
        rules_map.insert(
            def.id.clone(),
            SarifRule {
                id: def.id.clone(),
                name: def.id.clone(),
                short_description: SarifMessage {
                    text: def.title.clone(),
                },
                full_description: SarifMessage {
                    text: def.description.trim().to_string(),
                },
                help: SarifMessage {
                    text: def.remediation.trim().to_string(),
                },
                default_configuration: SarifDefaultConfig {
                    level: def.severity.sarif_level(),
                },
                properties: SarifRuleProperties { tags },
            },
        );
    }

    // Ensure every finding's ruleId (including built-in PQC-CERT-*) is present in driver.rules
    for f in &report.findings {
        rules_map
            .entry(f.rule_id.clone())
            .or_insert_with(|| rule_from_finding(f));
    }

    let results: Vec<SarifResult> = report
        .findings
        .iter()
        .map(|f| {
            let mut partial_fingerprints = HashMap::new();
            partial_fingerprints.insert("primaryLocationLineHash", f.fingerprint.clone());
            SarifResult {
                rule_id: f.rule_id.clone(),
                level: f.severity.sarif_level(),
                message: SarifMessage {
                    text: f.message.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: f.file_path.clone(),
                        },
                        region: SarifRegion {
                            start_line: f.line.max(1),
                            start_column: f.column.max(1),
                        },
                    },
                }],
                partial_fingerprints,
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "pqc-scan",
                    version: report.tool_version.clone(),
                    information_uri: TOOL_INFO_URI,
                    rules: rules_map.into_values().collect(),
                },
            },
            results,
        }],
    };

    let json = serde_json::to_string_pretty(&log)?;
    Ok(format!("{json}\n"))
}

fn rule_from_finding(f: &Finding) -> SarifRule {
    let mut tags = vec![
        "pqc".to_string(),
        "cryptography".to_string(),
        f.category.as_str().to_string(),
    ];
    if let Some(ref cwe) = f.cwe {
        tags.push(cwe.clone());
    }
    SarifRule {
        id: f.rule_id.clone(),
        name: f.rule_id.clone(),
        short_description: SarifMessage {
            text: f.title.clone(),
        },
        full_description: SarifMessage {
            text: f.message.clone(),
        },
        help: SarifMessage {
            text: f.remediation.clone(),
        },
        default_configuration: SarifDefaultConfig {
            level: f.severity.sarif_level(),
        },
        properties: SarifRuleProperties { tags },
    }
}

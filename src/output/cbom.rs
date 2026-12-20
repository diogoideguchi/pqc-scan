use crate::model::{AssetType, Finding, ScanReport};
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Serialize)]
struct CycloneDxBom {
    #[serde(rename = "bomFormat")]
    bom_format: &'static str,
    #[serde(rename = "specVersion")]
    spec_version: &'static str,
    #[serde(rename = "serialNumber")]
    serial_number: String,
    version: u32,
    metadata: CbomMetadata,
    components: Vec<CbomComponent>,
}

#[derive(Serialize)]
struct CbomMetadata {
    timestamp: String,
    tools: CbomTools,
    component: CbomRootComponent,
}

#[derive(Serialize)]
struct CbomTools {
    components: Vec<CbomToolComponent>,
}

#[derive(Serialize)]
struct CbomToolComponent {
    #[serde(rename = "type")]
    component_type: &'static str,
    name: &'static str,
    version: String,
}

#[derive(Serialize)]
struct CbomRootComponent {
    #[serde(rename = "type")]
    component_type: &'static str,
    name: String,
    version: String,
}

#[derive(Serialize)]
struct CbomComponent {
    #[serde(rename = "type")]
    component_type: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    name: String,
    #[serde(rename = "cryptoProperties")]
    crypto_properties: CbomCryptoProperties,
    evidence: CbomEvidence,
    properties: Vec<CbomProperty>,
}

#[derive(Serialize)]
struct CbomCryptoProperties {
    #[serde(rename = "assetType")]
    asset_type: &'static str,
    #[serde(
        rename = "algorithmProperties",
        skip_serializing_if = "Option::is_none"
    )]
    algorithm_properties: Option<CbomAlgorithmProperties>,
    #[serde(
        rename = "certificateProperties",
        skip_serializing_if = "Option::is_none"
    )]
    certificate_properties: Option<CbomCertificateProperties>,
}

#[derive(Serialize)]
struct CbomAlgorithmProperties {
    primitive: String,
    #[serde(
        rename = "parameterSetIdentifier",
        skip_serializing_if = "Option::is_none"
    )]
    parameter_set_identifier: Option<String>,
    #[serde(
        rename = "classicalSecurityLevel",
        skip_serializing_if = "Option::is_none"
    )]
    classical_security_level: Option<u32>,
    #[serde(
        rename = "nistQuantumSecurityLevel",
        skip_serializing_if = "Option::is_none"
    )]
    nist_quantum_security_level: Option<u32>,
}

#[derive(Serialize)]
struct CbomCertificateProperties {
    #[serde(rename = "subjectName")]
    subject_name: String,
    #[serde(rename = "issuerName")]
    issuer_name: String,
    #[serde(rename = "notValidBefore")]
    not_valid_before: String,
    #[serde(rename = "notValidAfter")]
    not_valid_after: String,
    #[serde(rename = "signatureAlgorithmRef")]
    signature_algorithm_ref: String,
}

#[derive(Serialize)]
struct CbomEvidence {
    occurrences: Vec<CbomOccurrence>,
}

#[derive(Serialize)]
struct CbomOccurrence {
    location: String,
    line: usize,
}

#[derive(Serialize)]
struct CbomProperty {
    name: String,
    value: String,
}

pub fn render_cbom(report: &ScanReport) -> Result<String> {
    // Deduplicate crypto assets by (rule_id, algorithm, file_path for certs else global)
    let mut grouped: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in &report.findings {
        let key = if f.crypto.asset_type == AssetType::Certificate {
            format!("{}|{}|{}", f.rule_id, f.crypto.algorithm, f.file_path)
        } else {
            format!("{}|{}", f.rule_id, f.crypto.algorithm)
        };
        grouped.entry(key).or_default().push(f);
    }

    let mut components = Vec::with_capacity(grouped.len());
    for (idx, (_, group)) in grouped.into_iter().enumerate() {
        let first = group[0];
        let bom_ref = format!("crypto-{}-{}", first.rule_id.to_ascii_lowercase(), idx + 1);

        let algorithm_properties = if first.crypto.asset_type == AssetType::Algorithm {
            Some(CbomAlgorithmProperties {
                primitive: first.crypto.primitive.clone(),
                parameter_set_identifier: first.crypto.parameter_set.clone(),
                classical_security_level: first.crypto.classical_security_level,
                nist_quantum_security_level: first.crypto.nist_quantum_security_level,
            })
        } else {
            None
        };

        let certificate_properties =
            first
                .cert_details
                .as_ref()
                .map(|d| CbomCertificateProperties {
                    subject_name: d.subject_name.clone(),
                    issuer_name: d.issuer_name.clone(),
                    not_valid_before: d.not_valid_before.clone(),
                    not_valid_after: d.not_valid_after.clone(),
                    signature_algorithm_ref: d.signature_algorithm.clone(),
                });

        let occurrences: Vec<CbomOccurrence> = group
            .iter()
            .map(|f| CbomOccurrence {
                location: f.file_path.clone(),
                line: f.line,
            })
            .collect();

        let mut properties = vec![
            CbomProperty {
                name: "pqc-scan:status".to_string(),
                value: first.crypto.pqc_status.as_str().to_string(),
            },
            CbomProperty {
                name: "pqc-scan:rule_id".to_string(),
                value: first.rule_id.clone(),
            },
            CbomProperty {
                name: "pqc-scan:severity".to_string(),
                value: first.severity.as_str().to_string(),
            },
            CbomProperty {
                name: "pqc-scan:category".to_string(),
                value: first.category.as_str().to_string(),
            },
        ];

        if let Some(ref d) = first.cert_details {
            if let Some(bits) = d.key_bits {
                properties.push(CbomProperty {
                    name: "pqc-scan:key_bits".to_string(),
                    value: bits.to_string(),
                });
            }
            if let Some(ref curve) = d.curve {
                properties.push(CbomProperty {
                    name: "pqc-scan:curve".to_string(),
                    value: curve.clone(),
                });
            }
        }

        components.push(CbomComponent {
            component_type: "cryptographic-asset",
            bom_ref,
            name: first.crypto.algorithm.clone(),
            crypto_properties: CbomCryptoProperties {
                asset_type: first.crypto.asset_type.cbom_asset_type(),
                algorithm_properties,
                certificate_properties,
            },
            evidence: CbomEvidence { occurrences },
            properties,
        });
    }

    let bom = CycloneDxBom {
        bom_format: "CycloneDX",
        spec_version: "1.6",
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: CbomMetadata {
            timestamp: Utc::now().to_rfc3339(),
            tools: CbomTools {
                components: vec![CbomToolComponent {
                    component_type: "application",
                    name: "pqc-scan",
                    version: report.tool_version.clone(),
                }],
            },
            component: CbomRootComponent {
                component_type: "application",
                name: report.component_name.clone(),
                version: report.component_version.clone(),
            },
        },
        components,
    };

    let json = serde_json::to_string_pretty(&bom)?;
    Ok(format!("{json}\n"))
}

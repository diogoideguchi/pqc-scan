use crate::model::{
    compute_fingerprint, AssetType, Category, CertDetails, Confidence, CryptoMeta, Finding,
    PqcStatus, Severity,
};
use crate::rules::LoadedRuleset;
use crate::scanners::Scanner;
use crate::walker::ScannedFile;
use x509_parser::der_parser::oid;
use x509_parser::prelude::*;
use x509_parser::public_key::{PublicKey, RSAPublicKey};

pub struct CertScanner;

const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_X25519: &str = "1.3.101.110";
const OID_X448: &str = "1.3.101.111";

impl Scanner for CertScanner {
    fn name(&self) -> &'static str {
        "certificate"
    }

    fn scan_file(&self, file: &ScannedFile, ruleset: &LoadedRuleset, quiet: bool) -> Vec<Finding> {
        if !file.is_cert_candidate {
            return Vec::new();
        }

        let mut findings = Vec::new();

        // 1. Try PEM blocks first if file looks like UTF-8 text with BEGIN markers
        if let Ok(text) = std::str::from_utf8(&file.bytes) {
            if text.contains("-----BEGIN ") {
                match ::pem::parse_many(text) {
                    Ok(blocks) if !blocks.is_empty() => {
                        for block in blocks {
                            let tag = block.tag();
                            match tag {
                                "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
                                    match parse_x509_certificate(block.contents()) {
                                        Ok((_, cert)) => {
                                            inspect_x509_cert(
                                                &cert,
                                                &file.rel_path,
                                                ruleset,
                                                &mut findings,
                                            );
                                        }
                                        Err(err) => {
                                            warn_invalid_cert(
                                                &file.rel_path,
                                                &err.to_string(),
                                                quiet,
                                            );
                                        }
                                    }
                                }
                                "PUBLIC KEY" => {
                                    match SubjectPublicKeyInfo::from_der(block.contents()) {
                                        Ok((_, spki)) => {
                                            inspect_spki(
                                                &spki,
                                                None,
                                                &file.rel_path,
                                                ruleset,
                                                &mut findings,
                                            );
                                        }
                                        Err(err) => {
                                            warn_invalid_cert(
                                                &file.rel_path,
                                                &err.to_string(),
                                                quiet,
                                            );
                                        }
                                    }
                                }
                                "RSA PUBLIC KEY" => {
                                    match RSAPublicKey::from_der(block.contents()) {
                                        Ok((_, rsa)) => {
                                            emit_rsa_finding(
                                                rsa.key_size(),
                                                None,
                                                &file.rel_path,
                                                ruleset,
                                                &mut findings,
                                            );
                                        }
                                        Err(err) => {
                                            warn_invalid_cert(
                                                &file.rel_path,
                                                &err.to_string(),
                                                quiet,
                                            );
                                        }
                                    }
                                }
                                other => {
                                    // Encrypted private keys or other PEM blocks: log warning only
                                    if !quiet {
                                        eprintln!(
                                            "pqc-scan: warning [PQC-CERT-005]: skipping unsupported PEM block '{}' in {}",
                                            other, file.rel_path
                                        );
                                    }
                                }
                            }
                        }
                        return findings;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn_invalid_cert(&file.rel_path, &err.to_string(), quiet);
                        return findings;
                    }
                }
            }
        }

        // 2. Fallback: raw DER X.509 certificate or SPKI
        if let Ok((_, cert)) = parse_x509_certificate(&file.bytes) {
            inspect_x509_cert(&cert, &file.rel_path, ruleset, &mut findings);
        } else if let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(&file.bytes) {
            inspect_spki(&spki, None, &file.rel_path, ruleset, &mut findings);
        } else {
            warn_invalid_cert(
                &file.rel_path,
                "unrecognized or corrupted certificate/public key format",
                quiet,
            );
        }

        findings
    }
}

fn warn_invalid_cert(rel_path: &str, reason: &str, quiet: bool) {
    if !quiet {
        eprintln!("pqc-scan: warning [PQC-CERT-005]: invalid certificate/key {rel_path}: {reason}");
    }
}

fn inspect_x509_cert(
    cert: &X509Certificate<'_>,
    rel_path: &str,
    ruleset: &LoadedRuleset,
    out: &mut Vec<Finding>,
) {
    let details = CertDetails {
        subject_name: cert.subject().to_string(),
        issuer_name: cert.issuer().to_string(),
        not_valid_before: cert.validity().not_before.to_rfc2822().unwrap_or_default(),
        not_valid_after: cert.validity().not_after.to_rfc2822().unwrap_or_default(),
        signature_algorithm: cert.signature_algorithm.algorithm.to_id_string(),
        key_bits: None,
        curve: None,
    };

    inspect_spki(
        cert.public_key(),
        Some(details.clone()),
        rel_path,
        ruleset,
        out,
    );

    // PQC-CERT-004: expired certificate
    if !ruleset.is_rule_disabled("PQC-CERT-004") {
        let now_ts = chrono::Utc::now().timestamp();
        let not_after_ts = cert.validity().not_after.timestamp();
        if not_after_ts < now_ts {
            let sev = ruleset.effective_severity("PQC-CERT-004", Severity::Medium);
            let snippet = format!("X.509 expired notAfter={}", details.not_valid_after);
            let fp = compute_fingerprint("PQC-CERT-004", rel_path, &snippet);
            out.push(Finding {
                rule_id: "PQC-CERT-004".to_string(),
                title: "Certificado X.509 expirado".to_string(),
                category: Category::Certificate,
                severity: sev,
                confidence: Confidence::High,
                file_path: rel_path.to_string(),
                line: 1,
                column: 1,
                snippet,
                message: format!(
                    "Certificado X.509 expirado (subject: {}, notAfter: {})",
                    details.subject_name, details.not_valid_after
                ),
                remediation: "Renove ou remova certificados expirados do repositório.".to_string(),
                cwe: Some("CWE-298".to_string()),
                references: vec!["https://cwe.mitre.org/data/definitions/298.html".to_string()],
                crypto: CryptoMeta {
                    asset_type: AssetType::Certificate,
                    primitive: "unknown".to_string(),
                    algorithm: "X.509".to_string(),
                    parameter_set: None,
                    classical_security_level: None,
                    nist_quantum_security_level: None,
                    pqc_status: PqcStatus::Unknown,
                },
                cert_details: Some(details),
                fingerprint: fp,
                suppressed_by_baseline: false,
            });
        }
    }
}

fn inspect_spki(
    spki: &SubjectPublicKeyInfo<'_>,
    details: Option<CertDetails>,
    rel_path: &str,
    ruleset: &LoadedRuleset,
    out: &mut Vec<Finding>,
) {
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    if matches!(
        alg_oid.as_str(),
        OID_ED25519 | OID_ED448 | OID_X25519 | OID_X448
    ) {
        let alg_name = match alg_oid.as_str() {
            OID_ED25519 => "Ed25519",
            OID_ED448 => "Ed448",
            OID_X25519 => "X25519",
            _ => "X448",
        };
        emit_ed_x_finding(alg_name, details, rel_path, ruleset, out);
        return;
    }

    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            emit_rsa_finding(rsa.key_size(), details, rel_path, ruleset, out);
        }
        Ok(PublicKey::EC(_)) => {
            let curve = extract_ec_curve_name(spki);
            emit_ec_finding(&curve, details, rel_path, ruleset, out);
        }
        Ok(PublicKey::DSA(_)) => {
            emit_rsa_or_dsa_legacy("DSA", details, rel_path, ruleset, out);
        }
        _ => {}
    }
}

fn extract_ec_curve_name(spki: &SubjectPublicKeyInfo<'_>) -> String {
    if let Some(params) = &spki.algorithm.parameters {
        if let Ok(curve_oid) = params.as_oid() {
            if curve_oid == oid!(1.2.840 .10045 .3 .1 .7) {
                return "P-256".to_string();
            } else if curve_oid == oid!(1.3.132 .0 .34) {
                return "P-384".to_string();
            } else if curve_oid == oid!(1.3.132 .0 .35) {
                return "P-521".to_string();
            } else if curve_oid == oid!(1.3.132 .0 .10) {
                return "secp256k1".to_string();
            }
            return curve_oid.to_id_string();
        }
    }
    "unknown-curve".to_string()
}

fn emit_rsa_finding(
    bits: usize,
    mut details: Option<CertDetails>,
    rel_path: &str,
    ruleset: &LoadedRuleset,
    out: &mut Vec<Finding>,
) {
    if ruleset.is_rule_disabled("PQC-CERT-001") {
        return;
    }
    if let Some(ref mut d) = details {
        d.key_bits = Some(bits);
    }
    let sev = ruleset.effective_severity("PQC-CERT-001", Severity::High);
    let kind_label = if details.is_some() {
        "Certificado"
    } else {
        "Chave pública"
    };
    let snippet = format!("{kind_label} RSA {bits}-bit");
    let fp = compute_fingerprint("PQC-CERT-001", rel_path, &snippet);
    let classical_bits = match bits {
        0..=1024 => 80,
        1025..=2048 => 112,
        2049..=3072 => 128,
        _ => 152,
    };

    out.push(Finding {
        rule_id: "PQC-CERT-001".to_string(),
        title: "Certificado ou chave pública RSA detectado".to_string(),
        category: Category::Certificate,
        severity: sev,
        confidence: Confidence::High,
        file_path: rel_path.to_string(),
        line: 1,
        column: 1,
        snippet,
        message: format!("{kind_label} RSA {bits}-bit (não pós-quântico)"),
        remediation:
            "Inventarie este certificado/chave no CBOM e planeje migração para certificados com assinatura ML-DSA ou híbridos."
                .to_string(),
        cwe: Some("CWE-327".to_string()),
        references: vec!["https://csrc.nist.gov/projects/post-quantum-cryptography".to_string()],
        crypto: CryptoMeta {
            asset_type: if details.is_some() {
                AssetType::Certificate
            } else {
                AssetType::Algorithm
            },
            primitive: "pke".to_string(),
            algorithm: format!("RSA-{bits}"),
            parameter_set: Some(bits.to_string()),
            classical_security_level: Some(classical_bits),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: details,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

fn emit_ec_finding(
    curve: &str,
    mut details: Option<CertDetails>,
    rel_path: &str,
    ruleset: &LoadedRuleset,
    out: &mut Vec<Finding>,
) {
    if ruleset.is_rule_disabled("PQC-CERT-002") {
        return;
    }
    if let Some(ref mut d) = details {
        d.curve = Some(curve.to_string());
    }
    let sev = ruleset.effective_severity("PQC-CERT-002", Severity::High);
    let kind_label = if details.is_some() {
        "Certificado"
    } else {
        "Chave pública"
    };
    let snippet = format!("{kind_label} ECDSA/ECDH ({curve})");
    let fp = compute_fingerprint("PQC-CERT-002", rel_path, &snippet);

    out.push(Finding {
        rule_id: "PQC-CERT-002".to_string(),
        title: "Certificado ou chave pública ECDSA/ECDH detectado".to_string(),
        category: Category::Certificate,
        severity: sev,
        confidence: Confidence::High,
        file_path: rel_path.to_string(),
        line: 1,
        column: 1,
        snippet,
        message: format!("{kind_label} ECDSA/ECDH curva {curve} (não pós-quântico)"),
        remediation:
            "Inventarie este certificado/chave EC e planeje transição para ML-DSA (assinaturas) ou ML-KEM (troca de chaves)."
                .to_string(),
        cwe: Some("CWE-327".to_string()),
        references: vec!["https://csrc.nist.gov/pubs/fips/204/final".to_string()],
        crypto: CryptoMeta {
            asset_type: if details.is_some() {
                AssetType::Certificate
            } else {
                AssetType::Algorithm
            },
            primitive: "signature".to_string(),
            algorithm: format!("ECDSA-{curve}"),
            parameter_set: Some(curve.to_string()),
            classical_security_level: Some(128),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: details,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

fn emit_ed_x_finding(
    alg_name: &str,
    details: Option<CertDetails>,
    rel_path: &str,
    ruleset: &LoadedRuleset,
    out: &mut Vec<Finding>,
) {
    if ruleset.is_rule_disabled("PQC-CERT-003") {
        return;
    }
    let sev = ruleset.effective_severity("PQC-CERT-003", Severity::Medium);
    let kind_label = if details.is_some() {
        "Certificado"
    } else {
        "Chave pública"
    };
    let snippet = format!("{kind_label} {alg_name}");
    let fp = compute_fingerprint("PQC-CERT-003", rel_path, &snippet);

    out.push(Finding {
        rule_id: "PQC-CERT-003".to_string(),
        title: "Certificado ou chave pública Ed25519/Ed448/X25519 detectado".to_string(),
        category: Category::Certificate,
        severity: sev,
        confidence: Confidence::High,
        file_path: rel_path.to_string(),
        line: 1,
        column: 1,
        snippet,
        message: format!("{kind_label} {alg_name} (seguro classicamente, porém não pós-quântico)"),
        remediation: "Mantenha no CBOM e planeje migração futura para ML-DSA ou ML-KEM."
            .to_string(),
        cwe: Some("CWE-327".to_string()),
        references: vec!["https://csrc.nist.gov/projects/post-quantum-cryptography".to_string()],
        crypto: CryptoMeta {
            asset_type: if details.is_some() {
                AssetType::Certificate
            } else {
                AssetType::Algorithm
            },
            primitive: "signature".to_string(),
            algorithm: alg_name.to_string(),
            parameter_set: None,
            classical_security_level: Some(128),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: details,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

fn emit_rsa_or_dsa_legacy(
    alg_name: &str,
    details: Option<CertDetails>,
    rel_path: &str,
    ruleset: &LoadedRuleset,
    out: &mut Vec<Finding>,
) {
    if ruleset.is_rule_disabled("PQC-CERT-001") {
        return;
    }
    let sev = ruleset.effective_severity("PQC-CERT-001", Severity::High);
    let snippet = format!("Certificado {alg_name}");
    let fp = compute_fingerprint("PQC-CERT-001", rel_path, &snippet);
    out.push(Finding {
        rule_id: "PQC-CERT-001".to_string(),
        title: format!("Certificado {alg_name} detectado"),
        category: Category::Certificate,
        severity: sev,
        confidence: Confidence::High,
        file_path: rel_path.to_string(),
        line: 1,
        column: 1,
        snippet,
        message: format!("Certificado {alg_name} (legado e não pós-quântico)"),
        remediation: "Substitua o certificado legado e planeje migração para PQC.".to_string(),
        cwe: Some("CWE-327".to_string()),
        references: vec!["https://csrc.nist.gov/projects/post-quantum-cryptography".to_string()],
        crypto: CryptoMeta {
            asset_type: AssetType::Certificate,
            primitive: "signature".to_string(),
            algorithm: alg_name.to_string(),
            parameter_set: None,
            classical_security_level: Some(80),
            nist_quantum_security_level: Some(0),
            pqc_status: PqcStatus::Vulnerable,
        },
        cert_details: details,
        fingerprint: fp,
        suppressed_by_baseline: false,
    });
}

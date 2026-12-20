# Especificação Técnica — `pqc-scan` (v0.1)

**Status:** Pronto para implementação  
**Linguagem:** Rust (edition `2021` ou `2024`, verificar `rustc --version` no WSL)  
**Alvo primário:** Linux (`x86_64-unknown-linux-gnu` em dev/CI e `x86_64-unknown-linux-musl` para binário estático distribuível)  
**Foco:** Análise **estática** de código-fonte, Dockerfiles, manifestos de dependências, infraestrutura como código (IaC), configurações TLS e certificados/chaves embutidos.

---

## 1. Objetivo e Escopo

O `pqc-scan` é uma CLI única, rápida e sem dependências de runtime (sem OpenSSL dinâmico no host) para detectar uso de criptografia vulnerável ou não preparada para a era pós-quântica (PQC) durante o build em pipelines **GitHub Actions** e **GitLab CI**.

### 1.1 O que o MVP (`v0.1`) faz
1. Varre um diretório local (respeitando `.gitignore` e padrões de exclusão configuráveis).
2. Executa um conjunto de regras **atualizável e configurável** (regras padrão embutidas no binário + suporte a pacotes externos em YAML/TOML + overrides por repositório).
3. Detecta problemas em quatro frentes estáticas:
   - **Código-fonte:** uso de RSA, ECDSA, ECDH, DSA, AES-128, DES/3DES, MD5, SHA-1, JWT assimétricos (`RS256`, `ES256`, `PS256`, etc.), `RSA-OAEP`, KMS `RSAES_OAEP_*`, e heurísticas em SQL migrations para colunas pequenas (`public_key`, `signature`, `certificate`).
   - **Dockerfiles e manifestos de dependências:** imagens base e versões de bibliotecas/runtimes criptográficos conhecidos (`openssl`, `boringssl`, `openjdk`/`jdk`, `golang`/`go`, `node`, `python`, `cryptography`, `bouncycastle`, etc.) comparados contra versões mínimas configuráveis em regra.
   - **Infraestrutura e configurações:** `nginx.conf`, Kubernetes YAML, Helm templates/values, Terraform `.tf`, Envoy YAML (`ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, annotations TLS, KMS/S3/RDS encryption settings).
   - **Certificados e chaves embutidas:** arquivos `.pem`, `.crt`, `.cer`, `.der`, `.pub` analisados em Rust puro (sem invocar binário `openssl`) para extrair algoritmo real, tamanho da chave e validade.
4. Gera saídas em três formatos de primeira classe:
   - **Tabela** (terminal legível com cores automáticas e resumo por severidade/categoria).
   - **SARIF 2.1.0** (compatível com GitHub Code Scanning e integrações GitLab).
   - **CycloneDX 1.6 CBOM (JSON)** (*Cryptography Bill of Materials*) para importação em repositório central / dashboards.
5. Suporta **modo baseline** (gerar baseline e ignorar dívida técnica conhecida no PR, falhando apenas em achados novos).
6. Retorna *exit codes* determinísticos para uso em CI.

### 1.2 Não-objetivos do `v0.1` (fora de escopo)
- **Varredura dinâmica / de rede:** sem conexões TLS ativas, sem probe em endpoints ou containers em execução.
- **AST completo via `tree-sitter`:** no `v0.1`, regras de código usam engine de regex multi-linha + filtros de caminho/extensão + filtros de contexto (`exclude_patterns`) + supressão inline. Deixar trait/interface aberta (`Scanner`) para plugs AST em `v0.2`.
- **Download HTTP automático de regras em toda execução:** no `v0.1`, o carregamento de regras externas é **offline/local** (`--rules-dir`, XDG dir, ou `pqc-scan rules update --from <path|url>` opcional atrás de subcomando explícito; se não quiser puxar stack HTTP no `v0.1`, implementar `rules validate`, `rules list`, `rules export` e deixar `rules update --from-archive <tar.gz|zip>` local). Manter zero dependência de rede durante `pqc-scan scan`.
- **Análise binária de ELF/JAR compilado** e parsing de `.jks`/`.pfx`/`.p12` com senha (ficam para `v0.2`).

---

## 2. Experiência de CLI e Contrato

### 2.1 Subcomandos

```text
pqc-scan scan [PATH] [OPTIONS]       # Comando principal (PATH default: ".")
pqc-scan rules list [OPTIONS]        # Lista regras ativas (embutidas + externas + overrides)
pqc-scan rules validate <PATH>       # Valida sintaxe, schema e regex de um pacote de regras
pqc-scan rules export --out <DIR>    # Exporta regras padrão embutidas para edição/fork
pqc-scan baseline generate [PATH] --out <FILE>
pqc-scan version                     # Versão do binário, versão do ruleset embutido e target
```

> **Atalho:** se nenhum subcomando for informado e o usuário passar apenas um path ou flags de scan, opcionalmente exigir subcomando explícito `scan` (mais simples e previsível com `clap`).

### 2.2 Flags de `pqc-scan scan`

| Flag | Tipo / Default | Descrição |
|---|---|---|
| `PATH` | positional, `.` | Diretório ou arquivo alvo. |
| `-f, --format` | `table` \| `sarif` \| `cbom` \| `json`, default `table` | Formato da saída principal (`stdout` se `--output` não for informado). |
| `-o, --output` | path, opcional | Escreve a saída principal em arquivo. |
| `--sarif-out` | path, opcional | Gera SARIF 2.1.0 adicional em paralelo à saída principal. |
| `--cbom-out` | path, opcional | Gera CycloneDX 1.6 CBOM adicional em paralelo. |
| `--json-out` | path, opcional | Gera relatório JSON nativo adicional em paralelo. |
| `--config` | path, opcional | Arquivo de configuração (default auto-discover: `./pqc-scan.toml`, `./.pqc-scan.toml`, `$XDG_CONFIG_HOME/pqc-scan/config.toml`). |
| `--rules-dir` | path (repetível) | Diretório extra contendo regras `.yaml`/`.yml`. |
| `--no-default-rules` | bool, `false` | Desabilita regras embutidas (usa apenas `--rules-dir`). |
| `--baseline` | path, opcional | Arquivo JSON de baseline; achados presentes no baseline são suprimidos. |
| `--fail-on` | `critical` \| `high` \| `medium` \| `low` \| `none`, default `none` | Sai com código `1` se houver achado **não suprimido** com severidade `>=` valor. |
| `--min-severity` | `critical` \| `high` \| `medium` \| `low` \| `info`, default `info` | Filtra achados abaixo dessa severidade. |
| `--exclude` | glob (repetível) | Globs adicionais para ignorar. |
| `--include-hidden` | bool, `false` | Inclui arquivos/pastas ocultos (ex.: `.github/` pode precisar ser incluído via flag ou config explícita — **ver nota abaixo**). |
| `--no-gitignore` | bool, `false` | Não aplica regras de `.gitignore`. |
| `--color` | `auto` \| `always` \| `never`, default `auto` | Controle de cores ANSI na tabela. |
| `--threads` | usize, default auto | Número de threads (`rayon`). |
| `-q, --quiet` | bool, `false` | Suprime logs informativos em `stderr`. |

> **Nota sobre diretórios ocultos:** muitos repositórios guardam manifests ou workflows relevantes em `.github/` ou `.gitlab/`. Padrão recomendado: ignorar `.git/` sempre, respeitar `.gitignore`, e **não** ignorar arquivos como `.gitlab-ci.yml`, `.env.example` ou `.github/` apenas por começarem com ponto. Se usar `ignore::WalkBuilder`, configurar `hidden(false)` ou filtrar explicitamente apenas `.git/`, `node_modules/`, `target/`, `vendor/`, `.venv/`, `dist/`, `build/` por padrão (configurável em `pqc-scan.toml`).

### 2.3 Exit Codes
- `0`: scan concluído sem erros e nenhum achado atingiu `--fail-on` (ou `--fail-on none`).
- `1`: scan concluído, mas há pelo menos um achado não suprimido com severidade `>= --fail-on`.
- `2`: erro de configuração, regra inválida, path inexistente ou falha de I/O fatal.

> Logs de progresso, avisos de arquivo binário pulado ou certificado corrompido devem ir sempre para `stderr`, nunca para `stdout`, para não corromper pipes (`--format sarif | jq`).

---

## 3. Configuração (`pqc-scan.toml`)

```toml
[scan]
exclude = [
  "**/testdata/**",
  "**/fixtures/**",
  "**/*.min.js",
  "**/*.lock.bak"
]
respect_gitignore = true
max_file_size_bytes = 5242880  # 5 MiB

[rules]
use_default = true
extra_dirs = ["./.pqc-rules"]
disable = ["PQC-SQL-001"]

# Sobrescrever severidade de regras específicas
[rules.severity_overrides]
"PQC-HASH-002" = "low"

[output]
default_format = "table"
fail_on = "high"

[cbom]
component_name = "my-service"
component_version = "0.1.0"
```

Precedência (maior para menor): **CLI flags > `pqc-scan.toml` do repo > `$XDG_CONFIG_HOME/pqc-scan/config.toml` > defaults internos**.

---

## 4. Engine de Regras Atualizável

### 4.1 Estrutura de arquivos
Regras ficam em arquivos YAML com extensão `.yaml` ou `.yml`. As regras padrão ficam dentro do repositório em `rules/default/*.yaml` e são **embutidas no binário** em compile-time (usando `include_str!` ou `include_dir`) para funcionar 100% offline.

Estrutura sugerida:
```text
rules/
  metadata.yaml          # versão semver do ruleset (ex.: 2026.12.0) e data
  default/
    asymmetric.yaml      # RSA, ECDSA, ECDH, DSA, JWT RS*/ES*/PS*, KMS wrapping
    symmetric-hash.yaml  # AES-128, DES/3DES, RC4, MD5, SHA-1
    tls-config.yaml      # Nginx, Envoy, K8s Ingress, Terraform
    deps-runtimes.yaml   # OpenSSL, BoringSSL, Go, JDK, Node, Python libs
    sql-schemas.yaml     # heurísticas de colunas pequenas para chaves/assinaturas
```

### 4.2 Schema YAML de uma regra

```yaml
ruleset:
  name: pqc-default
  version: "2026.12.0"

rules:
  - id: PQC-ASYM-001
    title: "Uso de RSA detectado"
    category: asymmetric          # asymmetric | symmetric | hash | tls | kdf | dependency | certificate | schema
    severity: high                # critical | high | medium | low | info
    confidence: medium            # high | medium | low
    enabled: true
    description: >
      RSA é vulnerável ao algoritmo de Shor em computadores quânticos relevantes.
      Planeje migração para ML-KEM (troca de chaves) ou ML-DSA/SLH-DSA (assinaturas).
    remediation: >
      Para TLS, habilite troca híbrida (ex.: X25519MLKEM768).
      Para novas assinaturas ou envelopes, avalie ML-DSA ou KMS simétrico.
    references:
      - "https://csrc.nist.gov/projects/post-quantum-cryptography"
    cwe: "CWE-327"
    crypto:                       # Metadados usados diretamente no CycloneDX CBOM
      asset_type: algorithm       # algorithm | certificate | protocol | library
      primitive: pke              # pke | signature | key-agree | kem | block-cipher | hash | mac | kdf | unknown
      algorithm: RSA
      classical_security_level: 112
      nist_quantum_security_level: 0
      pqc_status: vulnerable      # vulnerable | partial | safe | unknown
    match:
      kind: regex                 # regex | dep_version
      file_globs:
        - "**/*.go"
        - "**/*.py"
        - "**/*.rs"
        - "**/*.js"
        - "**/*.ts"
        - "**/*.java"
        - "**/*.cs"
        - "**/*.c"
        - "**/*.h"
        - "**/*.cpp"
      exclude_globs:
        - "**/*_test.go"
        - "**/*.spec.ts"
      patterns:
        - '(?i)\b(RSA_generate_key|generate_private_key|KeyPairGenerator\.getInstance\("RSA"\)|crypto/rsa|RSA-OAEP|RSAES_OAEP)\b'
      exclude_patterns:
        - '(?i)^\s*(//|#|/\*|\*)'   # ignora comentários simples de linha
```

Exemplo para regra `kind: dep_version` (usada pelo `dep_scanner`):
```yaml
  - id: PQC-DEP-001
    title: "OpenSSL anterior à versão 3.5"
    category: dependency
    severity: medium
    confidence: high
    enabled: true
    description: "Versões do OpenSSL anteriores a 3.5 não trazem suporte nativo padrão a ML-KEM/ML-DSA."
    remediation: "Atualize o pacote/imagem base para OpenSSL >= 3.5.0."
    crypto:
      asset_type: library
      primitive: unknown
      algorithm: TLS
      pqc_status: vulnerable
    match:
      kind: dep_version
      ecosystem: openssl          # openssl | go | cargo | npm | pypi | maven | docker_base
      package: openssl
      min_safe_version: "3.5.0"   # comparação via semver (normalizar versões parciais como "3.5" -> "3.5.0")
```

**Regras de precedência e duplicidade:**
- IDs duplicados **dentro do mesmo pacote/diretório** devem falhar em `rules validate` (exit code `2`).
- Uma regra carregada via `--rules-dir` com o mesmo `id` de uma regra embutida **sobrescreve** a regra embutida.

### 4.3 Supressão inline
Permitir que o desenvolvedor suprima um falso positivo pontual com justificativa:
- `pqc-scan:ignore PQC-ASYM-001` (na mesma linha ou na linha imediatamente anterior)
- `pqc-scan:ignore-all` (na linha)
- Suportar formatos de comentário comuns (`//`, `#`, `--`, `/* */`, `<!-- -->`).

### 4.4 Regras de `dep_version` e `certificate`
- **`dep_version`:** o scanner de dependências/Dockerfiles parseia arquivos estruturados conhecidos (`go.mod`, `Cargo.toml`, `package.json`, `requirements.txt`, `pom.xml`, `Dockerfile*`), normaliza `(ecosystem, package, version)` e compara contra `min_safe_version` definida na regra.
  - Ex.: `openssl < 3.5.0` → `medium`/`high` ("OpenSSL anterior a 3.5 não tem suporte nativo padrão a ML-KEM/ML-DSA").
  - Ex.: imagem base `FROM alpine:3.18` ou `python:3.9` (apenas como `info`/`low` configurável, sem afirmar que toda imagem antiga é falha crítica).
- **`certificate`:** scanner dedicado para `.pem`, `.crt`, `.cer`, `.der`, `.pub` usando crates em Rust puro (`pem` + `x509-parser`). No `v0.1`, suporta certificados X.509 (PEM/DER) e chaves públicas PEM (`BEGIN PUBLIC KEY` / `BEGIN RSA PUBLIC KEY`); chaves privadas criptografadas ou formatos não reconhecidos (ex.: OpenSSH `ssh-rsa` em `.pub` se não parseado no MVP) emitem apenas aviso em `stderr` e não quebram o scan. Reporta com IDs fixos documentados:
  - `PQC-CERT-001`: certificado/chave pública **RSA** (`high`) — inclui tamanho da chave (`bits`) no achado e no CBOM.
  - `PQC-CERT-002`: certificado/chave pública **ECDSA / ECDH** (`high`) — inclui curva (`P-256`, `P-384`, etc.).
  - `PQC-CERT-003`: certificado/chave pública **Ed25519 / Ed448 / X25519** (`medium` — seguro hoje contra ataques clássicos, porém não é PQC).
  - `PQC-CERT-004`: certificado **expirado** (`medium`, útil como bônus informativo, com flag/config para desabilitar se quiser).
  - `PQC-CERT-005`: arquivo de certificado/chave inválido ou corrompido (apenas warning em `stderr`, não quebra o scan).

### 4.5 Pacote mínimo de regras padrão (`v0.1`)
Entregar pelo menos **20–25 regras bem calibradas** (baixo ruído) cobrindo:
- **Assimétricas:** RSA (APIs Go/Python/Java/Node/Rust/OpenSSL C), ECDSA, ECDH, DSA, JWT `RS256/RS384/RS512/ES256/ES384/PS256`, KMS `RSAES_OAEP_SHA_1` / `RSAES_OAEP_SHA_256` / `RSA_2048`.
- **Simétricas e Hash:** AES-128 (`AES-128`, `aes128`, `AES128`), DES/3DES, RC4, MD5, SHA-1.
- **TLS / Infra:** `ssl_protocols` com TLSv1.0/1.1/1.2 sem 1.3, `ssl_ecdh_curve` sem `X25519MLKEM768` (severidade `info`/`low`), `tls.minVersion` antiga em YAML/Terraform/Nginx/Envoy, S3/RDS encryption `AES128` ou sem especificação explícita (quando aplicável).
- **Dependências / Dockerfiles:** `openssl` < 3.5.0, `go` < 1.24 (suporte ML-KEM na stdlib), `cryptography` (Python), `bouncycastle` (Java), `jsonwebtoken`/JWT libs.
- **SQL Migrations:** `CREATE TABLE`/`ALTER TABLE` com colunas `public_key`, `signature`, `cert`, `certificate` usando `VARCHAR(n)` com `n < 2048` (severidade `low`, confiança `low`).

---

## 5. Formatos de Saída

### 5.1 Tabela (`--format table`)
Exemplo visual:
```text
pqc-scan 0.1.0 (ruleset 2026.12.0) — scanned 142 files in 38ms

SEVERITY  RULE          LOCATION                       MESSAGE
--------  ------------  -----------------------------  -----------------------------------------------
HIGH      PQC-ASYM-001  src/auth/jwt.go:42:12          Uso de RSA detectado (crypto/rsa)
HIGH      PQC-CERT-001  deploy/certs/server.crt:1:1    Certificado RSA 2048-bit (não pós-quântico)
MEDIUM    PQC-SYM-001   src/crypto/box.py:19:5         AES-128 detectado; prefira AES-256
LOW       PQC-SQL-001   migrations/004_keys.sql:8:3    Coluna public_key VARCHAR(512) pode ser pequena

Summary: 4 findings (0 critical, 2 high, 1 medium, 1 low, 0 info) | 0 suppressed by baseline
```

### 5.2 SARIF 2.1.0 (`--format sarif` ou `--sarif-out`)
Requisitos obrigatórios para compatibilidade com **GitHub Code Scanning** e **GitLab**:
- `"version": "2.1.0"`
- `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`
- `runs[0].tool.driver`: `name` (`"pqc-scan"`), `version`, `informationUri`, `rules[]` (apenas regras referenciadas ou todas ativas, com `id`, `name`, `shortDescription`, `fullDescription`, `help`, `defaultConfiguration.level`, `properties.tags`).
- Mapeamento de severidade SARIF:
  - `critical` / `high` → `"error"`
  - `medium` → `"warning"`
  - `low` / `info` → `"note"`
- Cada `result` deve conter: `ruleId`, `level`, `message.text`, `locations[0].physicalLocation` com `artifactLocation.uri` (caminho relativo com `/` POSIX) e `region` (`startLine`, `startColumn` **1-based**), e `partialFingerprints.primaryLocationLineHash` para deduplicação no GitHub/GitLab.

### 5.3 CycloneDX 1.6 CBOM (`--format cbom` ou `--cbom-out`)
Estrutura JSON compatível com o padrão **CycloneDX 1.6** para inventário criptográfico:
- `"bomFormat": "CycloneDX"`
- `"specVersion": "1.6"`
- `"serialNumber": "urn:uuid:<uuid-v4>"`
- `"version": 1`
- `"metadata"`: `timestamp` (RFC 3339 UTC), `tools.components[]` (`pqc-scan` + versão), `component` (nome/versão do serviço via config ou nome do diretório).
- `"components"`: cada ativo criptográfico encontrado (deduplicado por algoritmo/certificado/biblioteca + lista de ocorrências em `evidence.occurrences[]`), com `"type": "cryptographic-asset"` e objeto `"cryptoProperties"`:
  - `assetType`: `"algorithm"` | `"certificate"` | `"protocol"` | `"related-crypto-material"`
  - Para algoritmos: `algorithmProperties` (`primitive`, `parameterSetIdentifier` quando conhecido, `classicalSecurityLevel`, `nistQuantumSecurityLevel`).
  - Para certificados: `certificateProperties` (`subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`).
  - Para propriedades PQC extras: usar `properties[]` com namespace `pqc-scan:*` (ex.: `pqc-scan:status`, `pqc-scan:rule_id`, `pqc-scan:severity`).

### 5.4 Baseline JSON (`baseline generate` / `--baseline`)
Cada achado recebe um **fingerprint estável**: SHA-256 de `rule_id | relative_path | normalized_line_snippet`, onde `normalized_line_snippet` é a linha com `trim()` e sequências de espaços/tabs colapsadas em um único espaço (evitando que mudanças de indentação invalidem o baseline).
- `pqc-scan baseline generate . --out .pqc-baseline.json` salva `{ "version": 1, "ruleset_version": "...", "fingerprints": [...] }`.
- Durante `pqc-scan scan --baseline .pqc-baseline.json`, achados cujo fingerprint existe no arquivo são marcados como suprimidos (não contam para `--fail-on`, nem aparecem como `result` ativo no SARIF; contabilizados no resumo da tabela).

---

## 6. Arquitetura Rust Recomendada

Single crate (simples de manter e compilar no `v0.1`):

```text
pqc-scan/
├── Cargo.toml
├── Cargo.lock
├── SPEC.md
├── AGENT_PROMPT.md
├── README.md
├── rules/
│   ├── metadata.yaml
│   └── default/
│       ├── asymmetric.yaml
│       ├── symmetric-hash.yaml
│       ├── tls-config.yaml
│       ├── deps-runtimes.yaml
│       └── sql-schemas.yaml
├── src/
│   ├── main.rs              # entrypoint, parse CLI, exit codes
│   ├── cli.rs               # definições clap
│   ├── config.rs            # carregamento e merge de pqc-scan.toml + XDG
│   ├── model.rs             # Finding, Severity, CryptoMeta, ScanResult, Fingerprint
│   ├── rules/
│   │   ├── mod.rs           # loader (embutido + externo + overrides + validação)
│   │   └── schema.rs        # structs serde para YAML de regras
│   ├── walker.rs            # caminhada paralela (ignore + filtro de tamanho/binário)
│   ├── scanners/
│   │   ├── mod.rs           # trait Scanner + orquestração
│   │   ├── regex_scanner.rs # código-fonte, IaC, TLS configs, SQL migrations + inline ignore
│   │   ├── dep_scanner.rs   # Dockerfile, go.mod, Cargo.toml, package.json, requirements.txt, pom.xml
│   │   └── cert_scanner.rs  # X.509 / PEM / DER / public keys via x509-parser + pem
│   ├── baseline.rs          # geração e filtro por fingerprint
│   └── output/
│       ├── mod.rs
│       ├── table.rs
│       ├── sarif.rs
│       ├── cbom.rs
│       └── json.rs
├── ci-examples/
│   ├── github-actions.yml
│   └── gitlab-ci.yml
└── tests/
    ├── fixtures/            # mini-repo com Go, Python, Dockerfile, nginx.conf, SQL, cert RSA/EC self-signed
    └── integration.rs       # testes ponta a ponta (table, sarif, cbom, baseline, exit codes)
```

### Crates recomendadas (todas puras em Rust — fáceis de compilar para `musl`)
- `clap` (`derive`) — CLI
- `serde`, `serde_json`, `serde_yaml_ng` (ou `serde_yml` — evitar `serde_yaml` arquivado, ou checar disponibilidade no crates.io), `toml` — config, regras e outputs
- `ignore` — caminhada respeitando `.gitignore`
- `globset` — matching de `file_globs` / `exclude_globs`
- `regex` — engine de regras (precompiladas com `RegexSet` ou `Regex` por regra)
- `rayon` — paralelismo por arquivo
- `semver` — comparação de versões em `dep_scanner`
- `pem` + `x509-parser` — parsing de certificados/chaves sem OpenSSL C
- `sha2` + `hex` — fingerprints estáveis
- `uuid` (`v4`) — `serialNumber` do CycloneDX CBOM
- `chrono` (`serde`) — timestamps RFC 3339
- `anyhow` / `thiserror` — tratamento de erros
- `comfy-table` ou formatação tabular própria com `owo-colors` / `anstream` — tabela limpa com suporte a `--color`
- `include_dir` — embutir `rules/` no binário em compile-time

> **Atenção:** não adicionar `openssl-sys`, `reqwest` ou qualquer crate que exija bibliotecas C dinâmicas no `v0.1`, garantindo compilação estática tranquila no Linux (`musl`).

---

## 7. Build Linux / WSL

Comandos esperados no ambiente WSL:
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
# Opcional se o target musl estiver instalado:
# cargo build --release --target x86_64-unknown-linux-musl
```

---

## 8. Integração CI/CD (exemplos a gerar em `ci-examples/`)

- **GitHub Actions (`ci-examples/github-actions.yml`):**
  - Executa `pqc-scan scan . --format table --sarif-out pqc-scan.sarif --cbom-out cbom.json --fail-on high`.
  - Sobe `pqc-scan.sarif` via `github/codeql-action/upload-sarif@v3` (`if: always()`).
  - Sobe `cbom.json` via `actions/upload-artifact@v4`.
- **GitLab CI (`ci-examples/gitlab-ci.yml`):**
  - Executa `pqc-scan scan . --format table --sarif-out pqc-scan.sarif --cbom-out cbom.json --fail-on high`.
  - Publica `cbom.json` via `artifacts: reports: cyclonedx: cbom.json` (e também em `artifacts: paths:` se desejado) e `pqc-scan.sarif` em `artifacts: paths:` com `when: always` (não usar `reports: sarif:`, pois não é uma chave nativa do GitLab CI).

---

## 9. Critérios de Aceite (`v0.1`)

1. `cargo build --release`, `cargo clippy --all-targets -- -D warnings` e `cargo test` passam sem erros nem warnings.
2. O binário roda **100% offline** usando as regras embutidas e também carrega/valida regras externas (`--rules-dir`, `rules validate`, `rules export`, `rules list`).
3. Nas fixtures de teste (`tests/fixtures/`), o scanner detecta corretamente:
   - RSA/ECDSA/JWT `RS256`/KMS `RSAES_OAEP_SHA_256` em código-fonte;
   - `AES-128` e `MD5`/`SHA-1`;
   - `ssl_protocols` antigo em `nginx.conf`;
   - coluna `VARCHAR(512)` para `public_key` em SQL migration;
   - versão antiga de `openssl` / `go` em `Dockerfile` e `go.mod`;
   - certificado `.pem` RSA-2048 gerado para teste (sem depender do binário `openssl` no runtime);
   - supressão inline (`pqc-scan:ignore ...`).
4. Saída `sarif` é JSON válido conforme estrutura SARIF 2.1.0 (`version`, `$schema`, `runs[0].tool.driver.rules`, `results` com `startLine >= 1` e `partialFingerprints`).
5. Saída `cbom` é JSON válido conforme estrutura CycloneDX 1.6 (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `serialNumber`, `metadata`, `components[]` com `type: "cryptographic-asset"` e `cryptoProperties`).
6. Modo baseline (`baseline generate` + `scan --baseline`) suprime corretamente os achados conhecidos e retorna exit code `0`; um novo achado `high` não presente no baseline faz o comando retornar exit code `1` com `--fail-on high`.
7. Logs/warnings vão apenas para `stderr`, mantendo `stdout` limpo para `--format sarif | cbom | json`.
8. Nenhuma dependência C dinâmica (sem `openssl-sys`).

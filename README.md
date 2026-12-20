# pqc-scan

CLI estática em **Rust** para detectar uso de criptografia vulnerável ou não preparada para a era **pós-quântica (PQC)** em código-fonte, Dockerfiles, manifestos de dependências, configurações TLS/IaC, migrations SQL e certificados/chaves X.509 embutidos.

Projetado para rodar **100% offline** em terminais Linux, **GitHub Actions** e **GitLab CI**, sem dependências dinâmicas de C (`openssl-sys` ou OpenSSL do host), com suporte opcional a análise AST (`--features ast`) e imagem de container pronta para pipelines.

---

## O que o `pqc-scan` detecta

- **Código-fonte:** RSA, ECDSA, ECDH/DH, DSA, Ed25519, RSA PKCS#1 v1.5, JWT assimétricos (`RS256`/`ES256`/`PS256`), chaves KMS RSA/ECC, AES-128, DES/3DES, RC4, AES-ECB, MD5, SHA-1.
- **Dependências & Dockerfiles:** verificação semver em `Dockerfile*`, `go.mod`, `Cargo.toml`, `package.json`, `requirements.txt` e `pom.xml` (ex.: `openssl < 3.5.0`, `go < 1.24`, `bouncycastle < 1.79`, `cryptography`, `rustls`).
- **TLS & IaC:** Nginx, Envoy, Kubernetes YAML e Terraform (`ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `minVersion`, criptografia `AES128`).
- **Certificados & Chaves Públicas:** parsing em Rust puro (`pem` + `x509-parser`) para `.pem`, `.crt`, `.cer`, `.der`, `.pub`, extraindo algoritmo real, tamanho da chave RSA em bits, curva EC e expiração (`PQC-CERT-001`..`005`).
- **SQL Migrations:** heurísticas de colunas `VARCHAR(<2048)` / `CHAR` / `VARBINARY` para `public_key`, `signature` e `certificate`.
- **AST opcional (`--features ast`):** usa `tree-sitter` (Go e Python) para inspecionar chamadas reais (extraindo tamanho exato de chaves RSA e ignorando comentários e strings literais).

---

## Build

### Pré-requisitos
- Rust stable (`rustup` / `cargo` >= 1.85)
- Para build estático `musl`: `musl-tools` e target `x86_64-unknown-linux-musl`
- Para container: Docker ou Podman

### 1. Build padrão (Rust puro, sem dependências C)

```bash
git clone https://github.com/diogoideguchi/pqc-scan.git
cd pqc-scan

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
# Binário gerado em: target/release/pqc-scan
```

### 2. Build com scanner AST opcional (`tree-sitter`)

```bash
cargo clippy --all-targets --features ast -- -D warnings
cargo test --features ast
cargo build --release --features ast
```

### 3. Build estático para Linux (`musl`)

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
# Binário estático em: target/x86_64-unknown-linux-musl/release/pqc-scan
```

### 4. Build do Container (Docker)

```bash
# Imagem padrão (Alpine minimalista, Rust puro)
docker build -t pqc-scan:latest .

# Imagem com AstScanner (tree-sitter) habilitado
docker build --build-arg FEATURES=ast -t pqc-scan:latest-ast .
```

---

## Uso no Terminal

### Varredura básica

```bash
# Escanear o diretório atual (saída em tabela com cores automáticas)
pqc-scan scan .

# Escanear um diretório específico e falhar (exit code 1) em achados HIGH ou CRITICAL
pqc-scan scan ./meu-servico --fail-on high

# Filtrar por severidade mínima
pqc-scan scan . --min-severity medium
```

### Formatos de saída (Tabela, SARIF 2.1.0, CycloneDX 1.6 CBOM, JSON)

```bash
# Gerar SARIF 2.1.0 no stdout (logs/avisos vão apenas para stderr)
pqc-scan scan . --format sarif > pqc-scan.sarif

# Gerar CycloneDX 1.6 CBOM no stdout
pqc-scan scan . --format cbom > cbom.json

# Gerar tabela no terminal + SARIF + CBOM + JSON em paralelo
pqc-scan scan . \
  --format table \
  --sarif-out pqc-scan.sarif \
  --cbom-out cbom.json \
  --json-out report.json \
  --fail-on high
```

### Modo Baseline (ignorar dívida técnica conhecida)

```bash
# 1. Gerar baseline com os achados atuais
pqc-scan baseline generate . --out .pqc-baseline.json

# 2. Rodar o scan contra o baseline (só falha em achados NOVOS >= high)
pqc-scan scan . --baseline .pqc-baseline.json --fail-on high
```

### Supressão inline

Suporte a comentários `//`, `#`, `--`, `/* */` e `<!-- -->` na mesma linha ou na linha imediatamente anterior:

```go
// pqc-scan:ignore PQC-ASYM-001 interoperabilidade legada
key, _ := rsa.GenerateKey(rand.Reader, 2048)
```

```python
cipher = "AES-128-GCM"  # pqc-scan:ignore-all
```

### Gerenciamento de regras

```bash
# Listar regras ativas (embutidas + externas + overrides)
pqc-scan rules list

# Exportar regras padrão embutidas para customização
pqc-scan rules export --out ./minhas-regras

# Validar sintaxe, schema, regex e duplicidade de IDs
pqc-scan rules validate ./minhas-regras

# Escanear usando regras externas (mesmo ID sobrescreve regra embutida)
pqc-scan scan . --rules-dir ./minhas-regras

# Ver versão, ruleset embutido e features compiladas
pqc-scan version
```

### Executando via Container no terminal

```bash
docker run --rm -v "$PWD:/workspace" pqc-scan:latest scan . --fail-on high
```

### Exit codes

| Código | Significado |
|---|---|
| `0` | Scan concluído sem achados que atinjam `--fail-on` (ou `--fail-on none`). |
| `1` | Scan concluído com ao menos um achado não suprimido com severidade `>= --fail-on`. |
| `2` | Erro de configuração, regra inválida, caminho inexistente ou falha fatal de I/O. |

---

## Configuração (`pqc-scan.toml`)

Precedência (maior para menor): **CLI flags > `./pqc-scan.toml` (ou `./.pqc-scan.toml`) > `$XDG_CONFIG_HOME/pqc-scan/config.toml` > defaults internos**.

```toml
[scan]
exclude = ["**/testdata/**", "**/fixtures/**", "**/*.min.js"]
respect_gitignore = true
max_file_size_bytes = 5242880

[rules]
use_default = true
extra_dirs = ["./.pqc-rules"]
disable = ["PQC-SQL-001"]

[rules.severity_overrides]
"PQC-HASH-002" = "low"

[output]
default_format = "table"
fail_on = "high"

[cbom]
component_name = "my-service"
component_version = "0.1.0"
```

---

## Uso em Pipelines CI/CD

### GitHub Actions

Exemplo completo em [`ci-examples/github-actions.yml`](./ci-examples/github-actions.yml):

```yaml
name: PQC Readiness Scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  pqc-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run pqc-scan
        run: |
          docker run --rm \
            -v "${{ github.workspace }}:/workspace" \
            -w /workspace \
            ghcr.io/diogoideguchi/pqc-scan:latest \
            scan . \
              --format table \
              --sarif-out pqc-scan.sarif \
              --cbom-out cbom.json \
              --fail-on high

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pqc-scan.sarif

      - name: Upload CycloneDX CBOM
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: pqc-cbom
          path: cbom.json
```

> Para usar a variante com AST (`tree-sitter`), troque a imagem para `ghcr.io/diogoideguchi/pqc-scan:latest-ast`.

### GitLab CI

Exemplo completo em [`ci-examples/gitlab-ci.yml`](./ci-examples/gitlab-ci.yml):

```yaml
stages:
  - security

pqc_scan:
  stage: security
  image:
    name: ghcr.io/diogoideguchi/pqc-scan:latest
    entrypoint: [""]
  script:
    - pqc-scan scan . --format table --sarif-out pqc-scan.sarif --cbom-out cbom.json --fail-on high
  artifacts:
    when: always
    paths:
      - pqc-scan.sarif
      - cbom.json
    reports:
      cyclonedx: cbom.json
```

### Workflows deste repositório

- [`.github/workflows/ci.yml`](./.github/workflows/ci.yml): roda `cargo fmt --check`, `cargo clippy` e `cargo test` (build padrão + `--features ast`), compila binário estático `musl` e valida o build da imagem Docker.
- [`.github/workflows/release.yml`](./.github/workflows/release.yml): ao criar uma tag `v*` (ex.: `v0.1.0`), publica o binário estático no GitHub Releases e envia as imagens `ghcr.io/diogoideguchi/pqc-scan:<versão>` e `<versão>-ast` para o GHCR.

---

## Licença e Citação

Este projeto é distribuído sob a **Apache License 2.0** — uma licença permissiva que permite uso comercial, modificação e redistribuição, **exigindo atribuição/citação** ao autor original (preservando os arquivos [`LICENSE`](./LICENSE) e [`NOTICE`](./NOTICE), conforme Seção 4 da licença).

### Como citar

Se você utilizar ou incorporar o `pqc-scan` em seus projetos, pipelines ou publicações, cite:

```text
pqc-scan — Static Post-Quantum Cryptography (PQC) Readiness Scanner
Copyright 2026 Diogo Ideguchi — https://github.com/diogoideguchi/pqc-scan
Licensed under the Apache License, Version 2.0.
```

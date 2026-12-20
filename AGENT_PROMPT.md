# Prompt para iniciar o desenvolvimento do `pqc-scan` (WSL)

Copie e cole o bloco abaixo em uma nova sessão do agente (Helium ou Neon em esforço médio) dentro de `/mnt/c/Users/idegu/Projects/pqc-scan` no WSL:

---

```text
Você vai implementar a versão v0.1 do `pqc-scan`, uma CLI estática em Rust para detectar uso de criptografia vulnerável ou não preparada para pós-quântica (PQC) em pipelines CI/CD (GitHub Actions e GitLab CI), com foco em ambientes Linux.

Antes de escrever código:
1. Leia `SPEC.md` por completo — ela é a fonte de verdade para arquitetura, CLI, schema de regras, formatos de saída e critérios de aceite.
2. Verifique o ambiente WSL (`rustc --version`, `cargo --version`).

Plano de execução esperado:
1. Faça o scaffold do projeto Rust conforme a seção 6 da `SPEC.md`, usando apenas crates puras em Rust (sem `openssl-sys`, `reqwest` ou libs C dinâmicas). Use uma crate YAML mantida (ex.: `serde_yaml_ng` ou `serde_yml`).
2. Crie o pacote de regras padrão em `rules/metadata.yaml` e `rules/default/*.yaml` (pelo menos 20–25 regras bem calibradas cobrindo código-fonte, simétricos/hashes, TLS/IaC, dependências/Dockerfiles e SQL migrations) e embuta no binário com `include_dir`.
3. Implemente:
   - CLI (`clap`): `scan`, `rules list`, `rules validate`, `rules export`, `baseline generate`, `version`
   - Configuração (`pqc-scan.toml` + XDG + precedência CLI > repo > XDG > defaults)
   - Walker paralelo respeitando `.gitignore`, exclusões padrão (sem esconder `.github/` ou `.gitlab-ci.yml`), limite de tamanho e skip de binários
   - Scanners: `regex_scanner` (com supressão inline `pqc-scan:ignore`), `dep_scanner` (`Dockerfile*`, `go.mod`, `Cargo.toml`, `package.json`, `requirements.txt`, `pom.xml` com comparação `semver`) e `cert_scanner` (`.pem`, `.crt`, `.cer`, `.der`, `.pub` via `pem` + `x509-parser`)
   - Baseline por fingerprint SHA-256 estável
   - Saídas: `table` (color auto), `sarif` (2.1.0), `cbom` (CycloneDX 1.6) e `json` nativo — além das flags `--sarif-out`, `--cbom-out`, `--json-out` em paralelo
   - Exit codes determinísticos (`0`, `1`, `2`) com logs exclusivamente em `stderr`
4. Crie os exemplos de pipeline em `ci-examples/github-actions.yml` e `ci-examples/gitlab-ci.yml`, além de atualizar o `README.md` com instruções de uso, instalação e build estático Linux (`musl`).
5. Crie `tests/fixtures/` com exemplos realistas (Go, Python, Dockerfile, `go.mod`, `nginx.conf`, SQL migration e um certificado RSA-2048 de teste em PEM) e escreva testes unitários e de integração (`tests/integration.rs`) cobrindo todos os critérios de aceite da seção 9 da `SPEC.md`.

Critério de conclusão:
- `cargo fmt --check` passa
- `cargo clippy --all-targets -- -D warnings` passa
- `cargo test` passa
- `cargo build --release` compila sem erros
- Se `x86_64-unknown-linux-musl` estiver disponível, valide também o build estático (caso contrário, apenas documente o comando no README sem falhar a entrega).

Ao final, apresente um resumo curto do que foi implementado, quais comandos você executou para validar e qualquer limitação conhecida para v0.2.
```

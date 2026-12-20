# syntax=docker/dockerfile:1

ARG RUST_VERSION=1.86

FROM rust:${RUST_VERSION}-alpine AS builder

# Optional Cargo features (e.g. --build-arg FEATURES=ast)
ARG FEATURES=""

RUN apk add --no-cache musl-dev gcc

WORKDIR /src

# Cache dependency compilation
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src rules/default \
    && echo "fn main() {}" > src/main.rs \
    && echo "name: placeholder" > rules/metadata.yaml \
    && cargo build --release --features "${FEATURES}" || true

# Copy full source and embedded rules
COPY src ./src
COPY rules ./rules

RUN touch src/main.rs \
    && cargo build --release --locked --features "${FEATURES}" \
    && strip target/release/pqc-scan

FROM alpine:3.21 AS runtime

LABEL org.opencontainers.image.title="pqc-scan" \
      org.opencontainers.image.description="Static Post-Quantum Cryptography (PQC) readiness scanner for CI/CD" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN addgroup -g 10001 -S pqc \
    && adduser -u 10001 -S -G pqc pqc

COPY --from=builder /src/target/release/pqc-scan /usr/local/bin/pqc-scan

USER pqc
WORKDIR /workspace

ENTRYPOINT ["pqc-scan"]
CMD ["--help"]

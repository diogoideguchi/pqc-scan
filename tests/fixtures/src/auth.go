package auth

import (
	"crypto/ecdsa"
	"crypto/rsa"
)

func SignToken() string {
	alg := "RS256"
	return alg
}

func LegacySuppressed() {
	// pqc-scan:ignore PQC-ASYM-001 legacy partner interop
	_ = "RSA-OAEP"
}

var (
	_ *rsa.PrivateKey
	_ *ecdsa.PrivateKey
)

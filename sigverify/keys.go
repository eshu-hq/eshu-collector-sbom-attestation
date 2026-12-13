// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
)

// ParsePublicKeys decodes every PEM "PUBLIC KEY" block in raw (PKIX, as
// `cosign generate-key-pair` writes cosign.pub) into a verifier key. ECDSA,
// Ed25519, and RSA keys are accepted. At least one key is required.
func ParsePublicKeys(raw []byte) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unsupported PEM block %q: want PUBLIC KEY", block.Type)
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		if err := checkKeyType(key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM PUBLIC KEY block found")
	}
	return keys, nil
}

func checkKeyType(key crypto.PublicKey) error {
	switch typed := key.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
		return nil
	case *rsa.PublicKey:
		if typed.N.BitLen() < 2048 {
			return fmt.Errorf("rsa public key is %d bits; at least 2048 required", typed.N.BitLen())
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", key)
	}
}

// verifySignature reports whether sig is a valid signature by key over
// message. ECDSA hashes with the curve's matching SHA-2 size; RSA accepts
// PKCS#1 v1.5 or PSS with SHA-256; Ed25519 signs the message directly.
func verifySignature(key crypto.PublicKey, message, sig []byte) bool {
	switch typed := key.(type) {
	case *ecdsa.PublicKey:
		digest := ecdsaDigest(typed.Curve, message)
		return ecdsa.VerifyASN1(typed, digest, sig)
	case ed25519.PublicKey:
		return ed25519.Verify(typed, message, sig)
	case *rsa.PublicKey:
		sum := sha256.Sum256(message)
		if rsa.VerifyPKCS1v15(typed, crypto.SHA256, sum[:], sig) == nil {
			return true
		}
		return rsa.VerifyPSS(typed, crypto.SHA256, sum[:], sig, nil) == nil
	default:
		return false
	}
}

func ecdsaDigest(curve elliptic.Curve, message []byte) []byte {
	var h hash.Hash
	switch curve {
	case elliptic.P384():
		h = sha512.New384()
	case elliptic.P521():
		h = sha512.New()
	default:
		h = sha256.New()
	}
	h.Write(message)
	return h.Sum(nil)
}

// KeyFingerprint names a public key by the SHA-256 of its PKIX DER encoding,
// formatted "sha256:<hex>". It identifies the accepted verifier key in
// results without carrying the key itself.
func KeyFingerprint(key crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hexString(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return hex.EncodeToString(raw)
}

func sameKey(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if eq, ok := a.(equaler); ok {
		return eq.Equal(b)
	}
	return false
}

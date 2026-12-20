package triage

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// SignatureFile is the detached cryptographic signature stored beside
// manifest.json when a bundle is signed with an Ed25519 key.
const SignatureFile = "manifest.sig"

// Signature holds a detached Ed25519 signature over manifest.json.
type Signature struct {
	Algorithm      string    `json:"algorithm"`
	KeyFingerprint string    `json:"key_fingerprint"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	SignatureB64   string    `json:"signature_base64"`
	SignedUTC      time.Time `json:"signed_utc"`
}

// GenerateKeyPair creates a new Ed25519 keypair and writes the PKCS#8 private
// key (0600) and PKIX public key (0644) to privPath and pubPath. It returns
// the SHA-256 hex fingerprint of the public key DER bytes.
func GenerateKeyPair(privPath, pubPath string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil { //nolint:gosec // public key file is intended to be readable
		return "", err
	}
	fp := sha256.Sum256(pubDER)
	return hex.EncodeToString(fp[:]), nil
}

// SignBundle signs manifest.json in dir using the Ed25519 private key at
// privKeyPath and writes manifest.sig (0400).
func SignBundle(dir, privKeyPath string) (*Signature, error) {
	priv, pubDER, err := loadPrivateKey(privKeyPath)
	if err != nil {
		return nil, err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	sum := sha256.Sum256(manifestBytes)
	fp := sha256.Sum256(pubDER)
	sigBytes := ed25519.Sign(priv, manifestBytes)
	sig := &Signature{
		Algorithm:      "ed25519",
		KeyFingerprint: hex.EncodeToString(fp[:]),
		ManifestSHA256: hex.EncodeToString(sum[:]),
		SignatureB64:   base64.StdEncoding.EncodeToString(sigBytes),
		SignedUTC:      time.Now().UTC(),
	}
	data, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, SignatureFile)
	_ = os.Chmod(p, 0o600)
	if err := os.WriteFile(p, append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o400); err != nil {
		return nil, err
	}
	return sig, nil
}

// VerifySignature checks manifest.sig against manifest.json using the Ed25519
// public key at pubKeyPath.
func VerifySignature(dir, pubKeyPath string) (*Signature, error) {
	pub, pubDER, err := loadPublicKey(pubKeyPath)
	if err != nil {
		return nil, err
	}
	sigData, err := os.ReadFile(filepath.Join(dir, SignatureFile)) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", SignatureFile, err)
	}
	var sig Signature
	if err := json.Unmarshal(sigData, &sig); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", SignatureFile, err)
	}
	if sig.Algorithm != "ed25519" {
		return nil, fmt.Errorf("unsupported signature algorithm %q", sig.Algorithm)
	}
	fp := sha256.Sum256(pubDER)
	if sig.KeyFingerprint != "" && sig.KeyFingerprint != hex.EncodeToString(fp[:]) {
		return nil, fmt.Errorf("public key fingerprint mismatch: signature was made by %s", sig.KeyFingerprint)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	sum := sha256.Sum256(manifestBytes)
	if sig.ManifestSHA256 != hex.EncodeToString(sum[:]) {
		return nil, errors.New("manifest.json SHA-256 does not match manifest.sig")
	}
	rawSig, err := base64.StdEncoding.DecodeString(sig.SignatureB64)
	if err != nil {
		return nil, fmt.Errorf("decoding signature: %w", err)
	}
	if !ed25519.Verify(pub, manifestBytes, rawSig) {
		return nil, errors.New("ed25519 signature verification failed: manifest.json was modified after signing")
	}
	return &sig, nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, []byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // key path chosen by caller
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, nil, fmt.Errorf("%s: not a PEM file", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s: expected Ed25519 private key", path)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return priv, pubDER, nil
}

func loadPublicKey(path string) (ed25519.PublicKey, []byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // key path chosen by caller
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, nil, fmt.Errorf("%s: not a PEM file", path)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s: expected Ed25519 public key", path)
	}
	return pub, blk.Bytes, nil
}

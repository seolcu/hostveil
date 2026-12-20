package triage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// TimestampFile is the RFC 3161 DER-encoded TimeStampResp stored beside
// manifest.json when --tsa is supplied.
const TimestampFile = "manifest.tsr"

var (
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
)

// RFC 3161 ASN.1 structures.
type tsaMessageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type tsaTimeStampReq struct {
	Version        int
	MessageImprint tsaMessageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional"`
}

type tsaPKIStatusInfo struct {
	Status int
}

type tsaTimeStampResp struct {
	Status         tsaPKIStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo cmsEncapContentInfo
}

type cmsEncapContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte `asn1:"explicit,optional,tag:0"`
}

type rfc3161TSTInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint tsaMessageImprint
	SerialNumber   *big.Int
	GenTime        time.Time `asn1:"generalized"`
}

// TimestampInfo summarizes a verified RFC 3161 timestamp token.
type TimestampInfo struct {
	GenTimeUTC     time.Time `json:"gen_time_utc"`
	SerialNumber   string    `json:"serial_number"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	ClockSkewSec   float64   `json:"clock_skew_sec"`
}

// BuildTimestampRequest constructs a DER-encoded RFC 3161 TimeStampReq for
// the given SHA-256 digest (32 bytes).
func BuildTimestampRequest(digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("expected %d-byte SHA-256 digest, got %d", sha256.Size, len(digest))
	}
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, err
	}
	nonce := new(big.Int).SetBytes(nonceBytes)
	req := tsaTimeStampReq{
		Version: 1,
		MessageImprint: tsaMessageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oidSHA256,
				Parameters: asn1.NullRawValue,
			},
			HashedMessage: digest,
		},
		Nonce:   nonce,
		CertReq: true,
	}
	return asn1.Marshal(req)
}

// TimestampBundle requests an RFC 3161 trusted timestamp over manifest.json
// from tsaURL, writes manifest.tsr (0400), and verifies the returned token.
func TimestampBundle(ctx context.Context, dir, tsaURL string) (*TimestampInfo, error) {
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	sum := sha256.Sum256(manifestBytes)
	derReq, err := BuildTimestampRequest(sum[:])
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tsaURL, bytes.NewReader(derReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contacting TSA %s: %w", tsaURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TSA %s returned HTTP %d", tsaURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, TimestampFile)
	_ = os.Chmod(p, 0o600)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o400); err != nil {
		return nil, err
	}
	return VerifyTimestamp(dir)
}

// VerifyTimestamp parses manifest.tsr in dir and verifies that its RFC 3161
// TSTInfo MessageImprint matches the current SHA-256 of manifest.json.
func VerifyTimestamp(dir string) (*TimestampInfo, error) {
	tsrBytes, err := os.ReadFile(filepath.Join(dir, TimestampFile)) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", TimestampFile, err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	sum := sha256.Sum256(manifestBytes)

	var resp tsaTimeStampResp
	if _, err := asn1.Unmarshal(tsrBytes, &resp); err != nil {
		return nil, fmt.Errorf("parsing RFC 3161 TimeStampResp: %w", err)
	}
	if resp.Status.Status != 0 && resp.Status.Status != 1 {
		return nil, fmt.Errorf("TSA rejected timestamp request (PKIStatus=%d)", resp.Status.Status)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return nil, errors.New("TimeStampResp contains no TimeStampToken")
	}

	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(resp.TimeStampToken.FullBytes, &ci); err != nil {
		return nil, fmt.Errorf("parsing CMS ContentInfo: %w", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("unexpected CMS ContentType %s", ci.ContentType)
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("parsing CMS SignedData: %w", err)
	}
	if !sd.EncapContentInfo.ContentType.Equal(oidTSTInfo) {
		return nil, fmt.Errorf("unexpected EncapContentInfo OID %s", sd.EncapContentInfo.ContentType)
	}
	var tst rfc3161TSTInfo
	if _, err := asn1.Unmarshal(sd.EncapContentInfo.Content, &tst); err != nil {
		return nil, fmt.Errorf("parsing TSTInfo: %w", err)
	}
	if !tst.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) {
		return nil, fmt.Errorf("unsupported TSA hash OID %s", tst.MessageImprint.HashAlgorithm.Algorithm)
	}
	if !bytes.Equal(tst.MessageImprint.HashedMessage, sum[:]) {
		return nil, errors.New("RFC 3161 TSTInfo MessageImprint does not match manifest.json SHA-256")
	}

	info := &TimestampInfo{
		GenTimeUTC:     tst.GenTime.UTC(),
		SerialNumber:   tst.SerialNumber.String(),
		ManifestSHA256: hex.EncodeToString(sum[:]),
	}
	if b, err := openBundle(dir); err == nil && !b.m.FinishedUTC.IsZero() {
		info.ClockSkewSec = b.m.FinishedUTC.Sub(tst.GenTime.UTC()).Seconds()
	}
	return info, nil
}

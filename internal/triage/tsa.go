package triage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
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
	// The optional fields after this one are left unread; tokenHasNonce
	// finds the nonce.
}

// TimestampInfo summarizes a verified RFC 3161 timestamp token.
type TimestampInfo struct {
	GenTimeUTC     time.Time `json:"gen_time_utc"`
	SerialNumber   string    `json:"serial_number"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	ClockSkewSec   float64   `json:"clock_skew_sec"`
	// Signer is the subject of the certificate that signed the token, and
	// Trusted whether that certificate chains to a root the caller trusts.
	Signer  string `json:"signer"`
	Trusted bool   `json:"trusted"`

	token []byte
	chain error
}

// BuildTimestampRequest constructs a DER-encoded RFC 3161 TimeStampReq for
// the given SHA-256 digest (32 bytes) and returns it with its nonce.
func BuildTimestampRequest(digest []byte) ([]byte, *big.Int, error) {
	if len(digest) != sha256.Size {
		return nil, nil, fmt.Errorf("expected %d-byte SHA-256 digest, got %d", sha256.Size, len(digest))
	}
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, nil, err
	}
	nonce := new(big.Int).SetBytes(nonceBytes)
	der, err := asn1.Marshal(tsaTimeStampReq{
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
	})
	return der, nonce, err
}

// TimestampBundle requests an RFC 3161 timestamp over manifest.json from
// tsaURL, checks the returned token's signature and nonce, and writes it to
// manifest.tsr (0400). Trust in the authority is checked when the bundle is
// verified, where the caller can name the authority's root.
func TimestampBundle(ctx context.Context, dir, tsaURL string) (*TimestampInfo, error) {
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	digest := sha256.Sum256(manifestBytes)
	derReq, nonce, err := BuildTimestampRequest(digest[:])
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
	info, err := parseTimestamp(body, digest[:], nil)
	if err != nil {
		return nil, fmt.Errorf("TSA %s returned an unusable token: %w", tsaURL, err)
	}
	if !tokenHasNonce(info.token, nonce) {
		return nil, fmt.Errorf("TSA %s answered a different request: the nonce does not match", tsaURL)
	}
	p := filepath.Join(dir, TimestampFile)
	_ = os.Chmod(p, 0o600)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o400); err != nil {
		return nil, err
	}
	info.skew(dir)
	return info, nil
}

// VerifyTimestamp checks manifest.tsr in dir: the authority's signature over
// the token, the token's hash against manifest.json, and the signing
// certificate's chain against the PEM roots in caFile, or the system's when
// caFile is empty. A token that fails any of these is an error; a bundle's
// author can write an unsigned or self-signed one.
func VerifyTimestamp(dir, caFile string) (*TimestampInfo, error) {
	tsrBytes, err := os.ReadFile(filepath.Join(dir, TimestampFile)) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", TimestampFile, err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) //nolint:gosec // bundle directory chosen by caller
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	var roots *x509.CertPool
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile) //nolint:gosec // CA path chosen by caller
		if err != nil {
			return nil, err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%s: no PEM certificate found", caFile)
		}
	}
	digest := sha256.Sum256(manifestBytes)
	info, err := parseTimestamp(tsrBytes, digest[:], roots)
	if err != nil {
		return nil, err
	}
	if !info.Trusted {
		hint := "name the authority's root certificate with --tsa-ca"
		if caFile != "" {
			hint = "it was not issued under " + caFile
		}
		return nil, fmt.Errorf("the token is signed by %q, which is not a trusted timestamp authority (%w); %s", info.Signer, info.chain, hint)
	}
	info.skew(dir)
	return info, nil
}

// skew records how far the host's clock was ahead of the authority's when
// collection ended.
func (i *TimestampInfo) skew(dir string) {
	if b, err := openBundle(dir); err == nil && !b.m.FinishedUTC.IsZero() {
		i.ClockSkewSec = b.m.FinishedUTC.Sub(i.GenTimeUTC).Seconds()
	}
}

// parseTimestamp reads a TimeStampResp, checks its signature and that it
// covers digest, and records whether the signer chains to roots (the
// system's when nil).
func parseTimestamp(der, digest []byte, roots *x509.CertPool) (*TimestampInfo, error) {
	var resp tsaTimeStampResp
	if _, err := asn1.Unmarshal(der, &resp); err != nil {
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
	signed, err := parseSigned(ci.Content.Bytes)
	if err != nil {
		return nil, err
	}
	var tst rfc3161TSTInfo
	if _, err := asn1.Unmarshal(signed.content, &tst); err != nil {
		return nil, fmt.Errorf("parsing TSTInfo: %w", err)
	}
	if !tst.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) {
		return nil, fmt.Errorf("unsupported TSA hash OID %s", tst.MessageImprint.HashAlgorithm.Algorithm)
	}
	if !bytes.Equal(tst.MessageImprint.HashedMessage, digest) {
		return nil, errors.New("RFC 3161 TSTInfo MessageImprint does not match manifest.json SHA-256")
	}
	info := &TimestampInfo{
		GenTimeUTC:     tst.GenTime.UTC(),
		SerialNumber:   tst.SerialNumber.String(),
		ManifestSHA256: hex.EncodeToString(digest),
		Signer:         signerName(signed.signer),
		token:          signed.content,
	}
	if !timestampingOnly(signed.signer) {
		return nil, fmt.Errorf("the token is signed by %q, whose certificate is not issued for timestamping", info.Signer)
	}
	inter := x509.NewCertPool()
	for _, c := range signed.certs {
		inter.AddCert(c)
	}
	// The chain is checked as of the time the token states: a timestamp
	// outlives the certificate that made it.
	_, info.chain = signed.signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   tst.GenTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	info.Trusted = info.chain == nil
	return info, nil
}

// signerName is the certificate's common name with its organization. The full
// subject of a timestamp authority can run to several lines.
func signerName(c *x509.Certificate) string {
	if len(c.Subject.Organization) > 0 {
		return c.Subject.CommonName + " (" + c.Subject.Organization[0] + ")"
	}
	return c.Subject.CommonName
}

// tokenHasNonce reports whether a TSTInfo repeats nonce. The nonce is the
// only INTEGER after the first five fields.
func tokenHasNonce(tst []byte, nonce *big.Int) bool {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(tst, &seq); err != nil {
		return false
	}
	fields, err := rawValues(seq.Bytes)
	if err != nil || len(fields) < 6 {
		return false
	}
	for _, f := range fields[5:] {
		if f.Class == asn1.ClassUniversal && f.Tag == asn1.TagInteger {
			var n *big.Int
			_, err := asn1.Unmarshal(f.FullBytes, &n)
			return err == nil && n.Cmp(nonce) == 0
		}
	}
	return false
}

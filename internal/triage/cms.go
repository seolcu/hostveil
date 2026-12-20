package triage

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	_ "crypto/sha1" //nolint:gosec // RFC 3161 tokens name their signer by SHA-1 in the v1 attribute
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

var (
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningCert   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}

	oidRSA       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidExtKeyUse = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// cmsHashes are the digests a token's signature may use. SHA-1 is absent: a
// timestamp made with it can be forged, so it is refused.
var cmsHashes = []struct {
	digest, rsa, ecdsa asn1.ObjectIdentifier
	hash               crypto.Hash
}{
	{oidSHA256, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, crypto.SHA256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, crypto.SHA384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, crypto.SHA512},
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

// cmsSigned is the part of a CMS SignedData a timestamp token needs.
type cmsSigned struct {
	content []byte // the TSTInfo bytes the signature covers
	certs   []*x509.Certificate
	signer  *x509.Certificate // the certificate that made the signature
}

// parseSigned reads a CMS SignedData holding a TSTInfo and checks its
// signature with the certificate the token carries. It proves that certificate
// signed these bytes; whether the certificate is trusted is the caller's
// question.
func parseSigned(der []byte) (*cmsSigned, error) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return nil, fmt.Errorf("parsing CMS SignedData: %w", err)
	}
	fields, err := rawValues(seq.Bytes)
	if err != nil || len(fields) < 4 {
		return nil, errors.New("the CMS SignedData is incomplete: it carries no signature")
	}
	var encap cmsEncapContentInfo
	if _, err := asn1.Unmarshal(fields[2].FullBytes, &encap); err != nil {
		return nil, fmt.Errorf("parsing EncapsulatedContentInfo: %w", err)
	}
	if !encap.ContentType.Equal(oidTSTInfo) {
		return nil, fmt.Errorf("unexpected EncapContentInfo OID %s", encap.ContentType)
	}
	s := &cmsSigned{content: encap.Content}
	var signers asn1.RawValue
	for _, f := range fields[3:] {
		switch {
		case f.Class == asn1.ClassContextSpecific && f.Tag == 0:
			s.certs, err = x509.ParseCertificates(f.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parsing the token's certificates: %w", err)
			}
		case f.Class == asn1.ClassUniversal && f.Tag == asn1.TagSet:
			signers = f
		}
	}
	infos, err := rawValues(signers.Bytes)
	if err != nil || len(infos) != 1 {
		return nil, fmt.Errorf("the token carries %d signatures, want exactly 1", len(infos))
	}
	if err := s.checkSigner(infos[0].Bytes); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *cmsSigned) checkSigner(der []byte) error {
	f, err := rawValues(der)
	if err != nil || len(f) < 6 {
		return errors.New("the token's SignerInfo is incomplete")
	}
	// version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature
	for _, c := range s.certs {
		if matchesSigner(c, f[1]) {
			s.signer = c
			break
		}
	}
	if s.signer == nil {
		return errors.New("the token does not carry its signer's certificate")
	}
	if f[3].Class != asn1.ClassContextSpecific || f[3].Tag != 0 {
		return errors.New("the token has no signed attributes, which RFC 3161 requires")
	}
	var digestAlg, sigAlg pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(f[2].FullBytes, &digestAlg); err != nil {
		return fmt.Errorf("parsing the digest algorithm: %w", err)
	}
	if _, err := asn1.Unmarshal(f[4].FullBytes, &sigAlg); err != nil {
		return fmt.Errorf("parsing the signature algorithm: %w", err)
	}

	var hash crypto.Hash
	var isRSA, isECDSA bool
	for _, h := range cmsHashes {
		if h.digest.Equal(digestAlg.Algorithm) {
			hash = h.hash
			isRSA = sigAlg.Algorithm.Equal(oidRSA) || sigAlg.Algorithm.Equal(h.rsa)
			isECDSA = sigAlg.Algorithm.Equal(h.ecdsa)
		}
	}
	if hash == 0 {
		return fmt.Errorf("unsupported digest algorithm %s", digestAlg.Algorithm)
	}

	attrs, err := rawValues(f[3].Bytes)
	if err != nil {
		return fmt.Errorf("parsing the signed attributes: %w", err)
	}
	if err := s.checkAttributes(attrs, hash); err != nil {
		return err
	}

	// The signature covers the attributes as a SET, while the token stores
	// them under an implicit [0] tag (RFC 5652, section 5.4).
	signed := bytes.Clone(f[3].FullBytes)
	signed[0] = asn1.TagSet | 0x20
	digest := sum(hash, signed)
	switch pub := s.signer.PublicKey.(type) {
	case *rsa.PublicKey:
		if !isRSA {
			return fmt.Errorf("unsupported signature algorithm %s", sigAlg.Algorithm)
		}
		if err := rsa.VerifyPKCS1v15(pub, hash, digest, f[5].Bytes); err != nil {
			return errors.New("the timestamp authority's signature does not match the token")
		}
	case *ecdsa.PublicKey:
		if !isECDSA {
			return fmt.Errorf("unsupported signature algorithm %s", sigAlg.Algorithm)
		}
		if !ecdsa.VerifyASN1(pub, digest, f[5].Bytes) {
			return errors.New("the timestamp authority's signature does not match the token")
		}
	default:
		return fmt.Errorf("unsupported signer key type %T", pub)
	}
	return nil
}

// checkAttributes checks what the signed attributes say about the content
// and the signer: the content's type and digest, and the signing
// certificate's own hash.
func (s *cmsSigned) checkAttributes(attrs []asn1.RawValue, hash crypto.Hash) error {
	var typeOK, digestOK, certOK bool
	for _, raw := range attrs {
		var a cmsAttribute
		if _, err := asn1.Unmarshal(raw.FullBytes, &a); err != nil {
			return fmt.Errorf("parsing a signed attribute: %w", err)
		}
		switch {
		case a.Type.Equal(oidAttrContentType):
			var t asn1.ObjectIdentifier
			_, err := asn1.Unmarshal(a.Values.Bytes, &t)
			typeOK = err == nil && t.Equal(oidTSTInfo)
		case a.Type.Equal(oidAttrMessageDigest):
			var d []byte
			_, err := asn1.Unmarshal(a.Values.Bytes, &d)
			digestOK = err == nil && bytes.Equal(d, sum(hash, s.content))
		case a.Type.Equal(oidAttrSigningCert):
			certOK = certOK || s.namesSigner(a.Values.Bytes, crypto.SHA1)
		case a.Type.Equal(oidAttrSigningCertV2):
			certOK = certOK || s.namesSigner(a.Values.Bytes, crypto.SHA256)
		}
	}
	switch {
	case !typeOK:
		return errors.New("the signed content type is not a timestamp")
	case !digestOK:
		return errors.New("the signed digest does not match the timestamp's content")
	case !certOK:
		return errors.New("the token does not name the certificate that signed it")
	}
	return nil
}

// namesSigner reads a SigningCertificate attribute and reports whether its
// first entry is the hash of the signer's certificate. V2 may name another
// hash before the value; V1 is always SHA-1.
func (s *cmsSigned) namesSigner(der []byte, hash crypto.Hash) bool {
	var signing, certs, first asn1.RawValue
	if _, err := asn1.Unmarshal(der, &signing); err != nil {
		return false
	}
	if _, err := asn1.Unmarshal(signing.Bytes, &certs); err != nil {
		return false
	}
	if _, err := asn1.Unmarshal(certs.Bytes, &first); err != nil {
		return false
	}
	fields, err := rawValues(first.Bytes)
	if err != nil || len(fields) == 0 {
		return false
	}
	if fields[0].Tag == asn1.TagSequence && hash != crypto.SHA1 {
		var alg pkix.AlgorithmIdentifier
		if _, err := asn1.Unmarshal(fields[0].FullBytes, &alg); err != nil {
			return false
		}
		known := false
		for _, h := range cmsHashes {
			if h.digest.Equal(alg.Algorithm) {
				hash, known = h.hash, true
			}
		}
		fields = fields[1:]
		if !known || len(fields) == 0 {
			return false
		}
	}
	return fields[0].Tag == asn1.TagOctetString && bytes.Equal(fields[0].Bytes, sum(hash, s.signer.Raw))
}

func matchesSigner(c *x509.Certificate, sid asn1.RawValue) bool {
	if sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 {
		return len(c.SubjectKeyId) > 0 && bytes.Equal(c.SubjectKeyId, sid.Bytes)
	}
	var is cmsIssuerAndSerial
	if _, err := asn1.Unmarshal(sid.FullBytes, &is); err != nil {
		return false
	}
	return bytes.Equal(c.RawIssuer, is.Issuer.FullBytes) && c.SerialNumber.Cmp(is.Serial) == 0
}

// timestampingOnly reports whether a certificate is issued for timestamping
// and nothing else, with the extension marked critical (RFC 3161, section 2.3).
func timestampingOnly(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(c.UnknownExtKeyUsage) > 0 {
		return false
	}
	for _, e := range c.Extensions {
		if e.Id.Equal(oidExtKeyUse) {
			return e.Critical
		}
	}
	return false
}

func sum(h crypto.Hash, b []byte) []byte {
	w := h.New()
	_, _ = w.Write(b)
	return w.Sum(nil)
}

// rawValues splits the concatenated DER values in b.
func rawValues(b []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for len(b) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(b, &v)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		b = rest
	}
	return out, nil
}

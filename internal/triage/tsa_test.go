package triage

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testTSA is a timestamp authority with its own root, able to answer
// requests and to make the bad tokens a forger would.
type testTSA struct {
	caPEM string // path of the root
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
}

func newTestTSA(t *testing.T, eku ...x509.ExtKeyUsage) *testTSA {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test tsa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	var ids []asn1.ObjectIdentifier
	for _, u := range eku {
		ids = append(ids, map[x509.ExtKeyUsage]asn1.ObjectIdentifier{
			x509.ExtKeyUsageTimeStamping: {1, 3, 6, 1, 5, 5, 7, 3, 8},
			x509.ExtKeyUsageServerAuth:   {1, 3, 6, 1, 5, 5, 7, 3, 1},
		}[u])
	}
	ekuDER, _ := asn1.Marshal(ids)
	tmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtKeyUse, Critical: true, Value: ekuDER}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testTSA{caPEM: p, cert: cert, key: key}
}

func der(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wrap(class, tag int, parts ...[]byte) asn1.RawValue {
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	return asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: all}
}

// tokenOpts bends one property of an otherwise valid token.
type tokenOpts struct {
	nonce      *big.Int
	noSigner   bool // leave the signature out
	swapTST    bool // replace the content after signing
	breakSig   bool
	noESSCert  bool
	otherNonce bool
}

func (a *testTSA) response(t *testing.T, digest []byte, at time.Time, o tokenOpts) []byte {
	t.Helper()
	tst := func(h []byte) []byte {
		nonce := o.nonce
		if nonce == nil {
			nonce = big.NewInt(7)
		}
		if o.otherNonce {
			nonce = big.NewInt(8)
		}
		return der(t, struct {
			Version int
			Policy  asn1.ObjectIdentifier
			Imprint tsaMessageImprint
			Serial  *big.Int
			GenTime time.Time `asn1:"generalized"`
			Nonce   *big.Int
		}{1, asn1.ObjectIdentifier{1, 2, 3, 4}, tsaMessageImprint{pkix.AlgorithmIdentifier{Algorithm: oidSHA256}, h}, big.NewInt(12345), at.UTC().Truncate(time.Second), nonce})
	}
	content := tst(digest)
	if o.swapTST {
		content = tst(make([]byte, 32))
	}
	contentSum := sha256.Sum256(content)
	certSum := sha256.Sum256(a.cert.Raw)
	attr := func(oid asn1.ObjectIdentifier, v []byte) []byte {
		return der(t, wrap(0, asn1.TagSequence, der(t, oid), der(t, wrap(0, asn1.TagSet, v))))
	}
	essCert := der(t, wrap(0, asn1.TagSequence, der(t, wrap(0, asn1.TagSequence, der(t, wrap(0, asn1.TagSequence, der(t, certSum[:])))))))
	attrs := [][]byte{attr(oidAttrContentType, der(t, oidTSTInfo)), attr(oidAttrMessageDigest, der(t, contentSum[:]))}
	if !o.noESSCert {
		attrs = append(attrs, attr(oidAttrSigningCertV2, essCert))
	}
	toSign := sha256.Sum256(der(t, wrap(0, asn1.TagSet, attrs...)))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, toSign[:])
	if err != nil {
		t.Fatal(err)
	}
	if o.breakSig {
		sig, _ = ecdsa.SignASN1(rand.Reader, a.key, contentSum[:])
	}
	if o.swapTST {
		content = tst(digest)
	}
	alg := der(t, pkix.AlgorithmIdentifier{Algorithm: oidSHA256})
	ecdsaSHA256 := der(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}})
	signer := der(t, wrap(0, asn1.TagSequence, der(t, 1),
		der(t, cmsIssuerAndSerial{asn1.RawValue{FullBytes: a.cert.RawIssuer}, a.cert.SerialNumber}),
		alg, der(t, wrap(asn1.ClassContextSpecific, 0, attrs...)), ecdsaSHA256, der(t, sig)))
	fields := [][]byte{der(t, 3), der(t, wrap(0, asn1.TagSet, alg)), der(t, cmsEncapContentInfo{oidTSTInfo, content})}
	if !o.noSigner {
		fields = append(fields, der(t, wrap(asn1.ClassContextSpecific, 0, a.cert.Raw)), der(t, wrap(0, asn1.TagSet, signer)))
	}
	ci := der(t, wrap(0, asn1.TagSequence, der(t, oidSignedData), der(t, wrap(asn1.ClassContextSpecific, 0, der(t, wrap(0, asn1.TagSequence, fields...))))))
	return der(t, wrap(0, asn1.TagSequence, der(t, tsaPKIStatusInfo{0}), ci))
}

func tsaBundle(t *testing.T) (dir string, digest []byte) {
	t.Helper()
	dir = t.TempDir()
	fakeBundle(t, dir, map[string]string{"artifacts/0001-uname.txt": "Linux testhost 6.8.0\n"},
		[]Artifact{{Name: "uname", Path: "artifacts/0001-uname.txt", Phase: 1, Kind: "command"}})
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return dir, sum[:]
}

func TestTimestampRoundTrip(t *testing.T) {
	dir, _ := tsaBundle(t)
	tsa := newTestTSA(t, x509.ExtKeyUsageTimeStamping)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req tsaTimeStampReq
		if _, err := asn1.Unmarshal(body, &req); err != nil {
			t.Error(err)
		}
		_, _ = w.Write(tsa.response(t, req.MessageImprint.HashedMessage, time.Now(), tokenOpts{nonce: req.Nonce}))
	}))
	defer srv.Close()
	if _, err := TimestampBundle(context.Background(), dir, srv.URL); err != nil {
		t.Fatalf("TimestampBundle: %v", err)
	}
	info, err := VerifyTimestamp(dir, tsa.caPEM)
	if err != nil {
		t.Fatalf("VerifyTimestamp: %v", err)
	}
	if !info.Trusted || info.SerialNumber != "12345" || !strings.Contains(info.Signer, "test tsa") {
		t.Errorf("unexpected info: %+v", info)
	}
	if v, err := Verify(dir); err != nil || !v.OK() {
		t.Errorf("manifest.tsr must not count as an unlisted file: %+v %v", v, err)
	}

	mp := filepath.Join(dir, "manifest.json")
	_ = os.Chmod(mp, 0o600)
	_ = os.WriteFile(mp, []byte(`{"forged":true}`), 0o600)
	if _, err := VerifyTimestamp(dir, tsa.caPEM); err == nil || !strings.Contains(err.Error(), "MessageImprint") {
		t.Errorf("a changed manifest must fail, got %v", err)
	}
}

func TestTimestampRefusesAnotherRequestsAnswer(t *testing.T) {
	dir, digest := tsaBundle(t)
	tsa := newTestTSA(t, x509.ExtKeyUsageTimeStamping)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tsa.response(t, digest, time.Now(), tokenOpts{otherNonce: true}))
	}))
	defer srv.Close()
	if _, err := TimestampBundle(context.Background(), dir, srv.URL); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("want a nonce error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, TimestampFile)); err == nil {
		t.Error("a refused token was stored")
	}
}

// v3.41.0 compared the token's hash with the manifest and stopped there, so
// anyone who could rewrite the manifest could also write a token for it.
func TestForgedTimestampsAreRefused(t *testing.T) {
	good := newTestTSA(t, x509.ExtKeyUsageTimeStamping)
	stranger := newTestTSA(t, x509.ExtKeyUsageTimeStamping)
	web := newTestTSA(t, x509.ExtKeyUsageServerAuth)
	for _, tc := range []struct {
		name string
		tsa  *testTSA
		ca   string
		opts tokenOpts
		at   time.Time
		want string
	}{
		{"unsigned", good, good.caPEM, tokenOpts{noSigner: true}, time.Now(), "no signature"},
		{"broken signature", good, good.caPEM, tokenOpts{breakSig: true}, time.Now(), "does not match the token"},
		{"content swapped after signing", good, good.caPEM, tokenOpts{swapTST: true}, time.Now(), "signed digest"},
		{"signer not named", good, good.caPEM, tokenOpts{noESSCert: true}, time.Now(), "name the certificate"},
		{"signed by the forger's own authority", stranger, good.caPEM, tokenOpts{}, time.Now(), "not a trusted timestamp authority"},
		{"no root given", good, "", tokenOpts{}, time.Now(), "--tsa-ca"},
		{"a web server's certificate", web, web.caPEM, tokenOpts{}, time.Now(), "not issued for timestamping"},
		{"dated before the certificate existed", good, good.caPEM, tokenOpts{}, time.Now().AddDate(-6, 0, 0), "not a trusted timestamp authority"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, digest := tsaBundle(t)
			if err := os.WriteFile(filepath.Join(dir, TimestampFile), tc.tsa.response(t, digest, tc.at, tc.opts), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyTimestamp(dir, tc.ca); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func FuzzParseTimestamp(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = parseTimestamp(b, make([]byte, 32), x509.NewCertPool()) })
}

package triage

import (
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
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

func TestSignAndVerifyBundle(t *testing.T) {
	dir := t.TempDir()
	keyDir := t.TempDir()
	priv := filepath.Join(keyDir, "triage.key")
	pub := filepath.Join(keyDir, "triage.pub")

	fp, err := GenerateKeyPair(priv, pub)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if len(fp) != 64 {
		t.Fatalf("unexpected fingerprint length: %q", fp)
	}

	// Build a minimal valid bundle.
	if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}
	artPath := filepath.Join(dir, "artifacts", "0001-uname.txt")
	if err := os.WriteFile(artPath, []byte("Linux testhost 6.8.0\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	sum, _ := hashFile(artPath)
	m := &Manifest{
		Tool:        "hostveil triage",
		Version:     "test",
		Host:        "testhost",
		Operator:    "alice",
		StartedUTC:  time.Now().UTC(),
		FinishedUTC: time.Now().UTC(),
		Since:       time.Now().UTC().Add(-24 * time.Hour),
		Artifacts: []Artifact{{
			Name:   "uname",
			Path:   "artifacts/0001-uname.txt",
			Phase:  1,
			Kind:   "command",
			SHA256: sum,
			Size:   21,
		}},
	}
	if err := writeManifest(dir, m); err != nil {
		t.Fatal(err)
	}

	sig, err := SignBundle(dir, priv)
	if err != nil {
		t.Fatalf("SignBundle: %v", err)
	}
	if sig.KeyFingerprint != fp {
		t.Fatalf("fingerprint mismatch: %s vs %s", sig.KeyFingerprint, fp)
	}

	// Verify must pass and must not flag manifest.sig as EXTRA.
	v, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !v.OK() {
		t.Fatalf("Verify failed: mismatch=%v missing=%v extra=%v", v.Mismatch, v.Missing, v.Extra)
	}
	if _, err := VerifySignature(dir, pub); err != nil {
		t.Fatalf("VerifySignature failed on valid bundle: %v", err)
	}

	// Simulate an attacker who modifies an artifact AND recomputes manifest.json.
	// Plain Verify passes because the manifest was forged, while VerifySignature catches it.
	_ = os.Chmod(artPath, 0o600)
	if err := os.WriteFile(artPath, []byte("Linux forged 6.8.0\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	newSum, _ := hashFile(artPath)
	m.Artifacts[0].SHA256 = newSum
	m.Artifacts[0].Size = 19
	if err := writeManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	if v2, err := Verify(dir); err != nil || !v2.OK() {
		t.Fatalf("expected forged manifest to pass plain Verify, got ok=%v err=%v", v2.OK(), err)
	}
	if _, err := VerifySignature(dir, pub); err == nil {
		t.Fatal("expected VerifySignature to reject forged manifest.json")
	}

	// Wrong public key must also be rejected.
	_, pub2 := filepath.Join(keyDir, "other.key"), filepath.Join(keyDir, "other.pub")
	if _, err := GenerateKeyPair(filepath.Join(keyDir, "other.key"), pub2); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySignature(dir, pub2); err == nil {
		t.Fatal("expected VerifySignature to reject wrong public key")
	}
}

func TestExportCASEUCO(t *testing.T) {
	dir := t.TempDir()
	b := fakeBundle(t, dir, map[string]string{
		"artifacts/0001-lsmod.txt":       "Module Size Used by\next4 100 1\n",
		"artifacts/0002-sys-modules.tsv": "ext4\tlive\nhidden_rk\tlive\n",
	}, []Artifact{
		{Name: "lsmod", Path: "artifacts/0001-lsmod.txt", Phase: 1, Kind: "command"},
		{Name: "sys-modules", Path: "artifacts/0002-sys-modules.tsv", Phase: 1, Kind: "sysfs"},
	})
	_ = b

	data, err := ExportCASEUCO(dir)
	if err != nil {
		t.Fatalf("ExportCASEUCO: %v", err)
	}
	var doc struct {
		Context map[string]string `json:"@context"`
		Graph   []map[string]any  `json:"@graph"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid JSON-LD: %v", err)
	}
	if doc.Context["case-investigation"] == "" || doc.Context["uco-observable"] == "" {
		t.Fatalf("missing CASE/UCO context namespaces: %v", doc.Context)
	}
	raw := string(data)
	for _, want := range []string{
		"case-investigation:InvestigativeAction",
		"case-investigation:ProvenanceRecord",
		"uco-observable:File",
		"triage.kernel.module-hidden",
		"mitre-attack:T1014",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("CASE/UCO export missing %q", want)
		}
	}
}

func TestKernelCrossViewAndEBPF(t *testing.T) {
	dir := t.TempDir()
	fakeBundle(t, dir, map[string]string{
		"artifacts/0001-lsmod.txt":        "Module Size Used by\next4 100 1\nwireguard 200 0\n",
		"artifacts/0002-sys-modules.tsv":  "ext4\tlive\nwireguard\tlive\ndiamorphine\tlive\n",
		"artifacts/0003-bpftool-prog.txt": `[{"id":42,"type":"kprobe","name":"hide_pid","tag":"aabbccdd","uid":0},{"id":43,"type":"cgroup_skb","name":"sd_fw","tag":"11223344","uid":0}]`,
	}, []Artifact{
		{Name: "lsmod", Path: "artifacts/0001-lsmod.txt", Phase: 1, Kind: "command"},
		{Name: "sys-modules", Path: "artifacts/0002-sys-modules.tsv", Phase: 1, Kind: "sysfs"},
		{Name: "bpftool-prog", Path: "artifacts/0003-bpftool-prog.txt", Phase: 1, Kind: "command"},
	})
	res, _, err := Analyze(dir)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var gotHidden, gotBPF bool
	for _, in := range res.Indicators {
		switch in.ID {
		case "triage.kernel.module-hidden":
			gotHidden = true
			if in.Verdict != Compromise {
				t.Errorf("expected Compromise for module-hidden, got %s", in.Verdict)
			}
			if !strings.Contains(in.Detail, "diamorphine") {
				t.Errorf("expected hidden module name in detail: %s", in.Detail)
			}
		case "triage.kernel.ebpf-suspicious":
			gotBPF = true
			if in.Verdict != Suspicious {
				t.Errorf("expected Suspicious for ebpf-suspicious, got %s", in.Verdict)
			}
		}
	}
	if !gotHidden {
		t.Error("did not detect hidden kernel module via /sys/module cross-view")
	}
	if !gotBPF {
		t.Error("did not detect kprobe eBPF program")
	}
}

func TestUserlandRootkitCrossViewAndLDPreload(t *testing.T) {
	dir := t.TempDir()
	fakeBundle(t, dir, map[string]string{
		"artifacts/0001-ps.txt":              "  1   0 root 100 /sbin/init\n 42   1 root  50 /usr/sbin/sshd\n",
		"artifacts/0002-proc-pids.tsv":       "1\t100\t/sbin/init\n42\t50\t/usr/sbin/sshd\n999\t30\t/tmp/.hidden_miner\n",
		"artifacts/0003-proc-ld-preload.tsv": "999\t/tmp/libprocesshider.so\n",
	}, []Artifact{
		{Name: "ps", Path: "artifacts/0001-ps.txt", Phase: 1, Kind: "command"},
		{Name: "proc-pids", Path: "artifacts/0002-proc-pids.tsv", Phase: 1, Kind: "procfs"},
		{Name: "proc-ld-preload", Path: "artifacts/0003-proc-ld-preload.tsv", Phase: 1, Kind: "procfs"},
	})
	res, _, err := Analyze(dir)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var gotHidden, gotPreload bool
	for _, in := range res.Indicators {
		switch in.ID {
		case "triage.process.hidden-pid":
			gotHidden = true
			if in.Verdict != Compromise {
				t.Errorf("expected Compromise for hidden-pid, got %s", in.Verdict)
			}
		case "triage.process.ld-preload-env":
			gotPreload = true
			if in.Verdict != Compromise {
				t.Errorf("expected Compromise for ld-preload-env, got %s", in.Verdict)
			}
		}
	}
	if !gotHidden {
		t.Error("did not detect hidden PID via /proc vs ps cross-view")
	}
	if !gotPreload {
		t.Error("did not detect LD_PRELOAD in /proc/<pid>/environ")
	}
}

func TestRFC3161TimestampRoundTrip(t *testing.T) {
	dir := t.TempDir()
	fakeBundle(t, dir, map[string]string{
		"artifacts/0001-uname.txt": "Linux testhost 6.8.0\n",
	}, []Artifact{
		{Name: "uname", Path: "artifacts/0001-uname.txt", Phase: 1, Kind: "command"},
	})

	genTime := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req tsaTimeStampReq
		if _, err := asn1.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tst := rfc3161TSTInfo{
			Version:        1,
			Policy:         asn1.ObjectIdentifier{1, 2, 3, 4},
			MessageImprint: req.MessageImprint,
			SerialNumber:   big.NewInt(12345),
			GenTime:        genTime,
		}
		tstBytes, _ := asn1.Marshal(tst)
		sd := cmsSignedData{
			Version: 3,
			DigestAlgorithms: asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSet,
				IsCompound: true,
			},
			EncapContentInfo: cmsEncapContentInfo{
				ContentType: oidTSTInfo,
				Content:     tstBytes,
			},
		}
		sdBytes, _ := asn1.Marshal(sd)
		ci := cmsContentInfo{
			ContentType: oidSignedData,
			Content: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      sdBytes,
			},
		}
		ciBytes, _ := asn1.Marshal(ci)
		resp := tsaTimeStampResp{
			Status: tsaPKIStatusInfo{Status: 0},
			TimeStampToken: asn1.RawValue{
				FullBytes: ciBytes,
			},
		}
		out, _ := asn1.Marshal(resp)
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	info, err := TimestampBundle(context.Background(), dir, srv.URL)
	if err != nil {
		t.Fatalf("TimestampBundle: %v", err)
	}
	if info.SerialNumber != "12345" || !info.GenTimeUTC.Equal(genTime) {
		t.Fatalf("unexpected TSA info: %+v", info)
	}
	// Verify must not flag manifest.tsr as EXTRA.
	if v, err := Verify(dir); err != nil || !v.OK() {
		t.Fatalf("Verify failed with manifest.tsr: ok=%v extra=%v err=%v", v.OK(), v.Extra, err)
	}
	// Tampering manifest.json must break VerifyTimestamp.
	mp := filepath.Join(dir, "manifest.json")
	_ = os.Chmod(mp, 0o600)
	_ = os.WriteFile(mp, []byte(`{"forged":true}`), 0o400)
	if _, err := VerifyTimestamp(dir); err == nil {
		t.Fatal("expected VerifyTimestamp to fail after manifest.json tampering")
	}
	_ = pkix.AlgorithmIdentifier{}
}

func fakeBundle(t *testing.T, dir string, files map[string]string, arts []Artifact) *Manifest {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	for i := range arts {
		full := filepath.Join(dir, arts[i].Path)
		sum, _ := hashFile(full)
		st, _ := os.Stat(full)
		arts[i].SHA256 = sum
		if st != nil {
			arts[i].Size = st.Size()
		}
	}
	m := &Manifest{
		Tool:        "hostveil triage",
		Version:     "test",
		Host:        "testhost",
		Operator:    "alice",
		StartedUTC:  time.Now().UTC(),
		FinishedUTC: time.Now().UTC(),
		Since:       time.Now().UTC().Add(-24 * time.Hour),
		Artifacts:   arts,
	}
	if err := writeManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	return m
}

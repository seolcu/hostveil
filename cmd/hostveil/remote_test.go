package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

func TestRunRemoteScanParsesReportOnExitOne(t *testing.T) {
	want := model.Report{
		Score: model.ScoreBreakdown{Overall: 65, Applicable: true},
		Domains: []model.DomainResult{
			{Source: model.SourceSSH, State: model.ScanDone},
		},
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}

	prev := remoteRunner
	t.Cleanup(func() { remoteRunner = prev })
	// A remote scan with High findings exits 1 and still prints valid JSON.
	r := checktest.New().Fail(errors.New("exit status 1"), "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", "admin@vps-01", "hostveil scan --json")
	remoteRunner = &outputErrRunner{out: raw, err: errors.New("exit status 1"), fallback: r}

	got, err := runRemoteScan(context.Background(), "admin@vps-01", "", "")
	if err != nil {
		t.Fatalf("runRemoteScan: %v", err)
	}
	if got.Score.Overall != 65 || len(got.Domains) != 1 {
		t.Fatalf("unexpected report: %+v", got)
	}
}

func TestRunRemoteScanSendsADomainListAsOneArgument(t *testing.T) {
	prev := remoteRunner
	t.Cleanup(func() { remoteRunner = prev })
	r := checktest.New().Script(`{"score":{"overall":65,"applicable":true}}`, "ssh", "-o", "BatchMode=yes",
		"-o", "ConnectTimeout=15", "--", "vps", "hostveil scan --json --only ssh,firewall")
	remoteRunner = r
	if _, err := runRemoteScan(context.Background(), "vps", "ssh, firewall", ""); err != nil {
		t.Fatal(err)
	}
}

func TestRunRemoteScanRejectsFlagInjection(t *testing.T) {
	if _, err := runRemoteScan(context.Background(), "-oProxyCommand=evil", "", ""); err == nil {
		t.Fatal("expected error for leading-dash target")
	}
}

type outputErrRunner struct {
	out      []byte
	err      error
	fallback *checktest.Runner
}

func (o *outputErrRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return o.out, o.err
}

func (o *outputErrRunner) LookPath(name string) (string, error) {
	return o.fallback.LookPath(name)
}

package platform

import (
	"context"
	"testing"
)

func TestParseVPNAddresses(t *testing.T) {
	sample := []byte(`1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0\       valid_lft forever preferred_lft forever
3: tailscale0    inet 100.64.12.34/32 scope global tailscale0\       valid_lft forever preferred_lft forever
3: tailscale0    inet6 fd7a:115c:a1e0::1234/128 scope global\       valid_lft forever preferred_lft forever
3: tailscale0    inet6 fe80::1/64 scope link\       valid_lft forever preferred_lft forever
4: wg0    inet 10.8.0.1/24 scope global wg0\       valid_lft forever preferred_lft forever
5: wt0    inet 100.90.1.5/16 scope global wt0\       valid_lft forever preferred_lft forever
`)
	got := ParseVPNAddresses(sample)
	if got["100.64.12.34"] != "tailscale0" {
		t.Fatalf("expected tailscale0 for 100.64.12.34, got %q", got["100.64.12.34"])
	}
	if got["fd7a:115c:a1e0::1234"] != "tailscale0" {
		t.Fatalf("expected tailscale0 for IPv6 ULA, got %q", got["fd7a:115c:a1e0::1234"])
	}
	if got["10.8.0.1"] != "wg0" {
		t.Fatalf("expected wg0 for 10.8.0.1, got %q", got["10.8.0.1"])
	}
	if got["100.90.1.5"] != "wt0" {
		t.Fatalf("expected wt0 for 100.90.1.5, got %q", got["100.90.1.5"])
	}
	if _, ok := got["192.168.1.50"]; ok {
		t.Fatalf("LAN address eth0 must not be classified as VPN")
	}
	if _, ok := got["127.0.0.1"]; ok {
		t.Fatalf("loopback must not be classified as VPN")
	}
	if _, ok := got["fe80::1"]; ok {
		t.Fatalf("link-local must not be classified as VPN")
	}
}

func TestVPNAddressesNilRunner(t *testing.T) {
	if got := VPNAddresses(context.Background(), nil); got != nil {
		t.Fatalf("expected nil for nil runner, got %v", got)
	}
}

func TestParseCloudflaredConfig(t *testing.T) {
	cfg := []byte(`
tunnel: abcdef-1234
credentials-file: /etc/cloudflared/abcdef.json
ingress:
  - hostname: db.example.com
    service: tcp://127.0.0.1:5432
  - hostname: admin.example.com
    service: http://localhost:9000
    originRequest:
      access:
        required: true
        teamName: myteam
  - service: http_status:404
`)
	routes, err := ParseCloudflaredConfig(cfg)
	if err != nil {
		t.Fatalf("ParseCloudflaredConfig: %v", err)
	}
	if len(routes) != 2 {
		t.Fatalf("expected 2 routes, got %d: %+v", len(routes), routes)
	}
	if routes[0].Hostname != "db.example.com" || routes[0].AccessRequired {
		t.Fatalf("unexpected route[0]: %+v", routes[0])
	}
	if routes[1].Hostname != "admin.example.com" || !routes[1].AccessRequired {
		t.Fatalf("unexpected route[1]: %+v", routes[1])
	}
}

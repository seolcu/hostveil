package platform

import (
	"context"
	"net"
	"strings"

	"gopkg.in/yaml.v3"
)

// vpnIfacePrefixes names Linux interface prefixes of VPN overlays. A socket bound
// to an address on one of them is reachable only over the VPN.
var vpnIfacePrefixes = []string{
	"tailscale",
	"wg",
	"wt",     // NetBird
	"zt",     // ZeroTier
	"nebula", // Nebula
	"headscale",
	"tun",
	"utun",
}

// IsVPNInterface reports whether iface is a known VPN overlay interface name.
func IsVPNInterface(iface string) bool {
	low := strings.ToLower(strings.TrimSpace(iface))
	for _, p := range vpnIfacePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// VPNAddressesArgv is the exact command VPNAddresses runs.
func VPNAddressesArgv() []string { return []string{"ip", "-o", "addr", "show"} }

// VPNAddresses maps each IP address on a VPN interface to the interface's name.
// It returns nil when `ip` is absent or fails.
func VPNAddresses(ctx context.Context, r CommandRunner) map[string]string {
	if r == nil {
		return nil
	}
	argv := VPNAddressesArgv()
	out, err := r.Run(ctx, argv[0], argv[1:]...)
	if err != nil {
		return nil
	}
	return ParseVPNAddresses(out)
}

// ParseVPNAddresses parses `ip -o addr show` output into IP -> VPN interface.
func ParseVPNAddresses(out []byte) map[string]string {
	var res map[string]string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		// Expected shape: "<idx>: <iface> <inet|inet6> <addr/prefix> ..."
		if len(fields) < 4 {
			continue
		}
		iface := strings.TrimSuffix(fields[1], ":")
		if idx := strings.IndexByte(iface, '@'); idx >= 0 {
			iface = iface[:idx]
		}
		if !IsVPNInterface(iface) {
			continue
		}
		if fields[2] != "inet" && fields[2] != "inet6" {
			continue
		}
		addrStr := fields[3]
		if slash := strings.IndexByte(addrStr, '/'); slash >= 0 {
			addrStr = addrStr[:slash]
		}
		ip := net.ParseIP(addrStr)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		if res == nil {
			res = map[string]string{}
		}
		res[ip.String()] = iface
	}
	return res
}

// TunnelRoute is one ingress rule parsed from a cloudflared configuration.
type TunnelRoute struct {
	Hostname       string
	Service        string
	AccessRequired bool
}

type cloudflaredConfig struct {
	Ingress []struct {
		Hostname      string `yaml:"hostname"`
		Service       string `yaml:"service"`
		OriginRequest struct {
			Access struct {
				Required bool `yaml:"required"`
			} `yaml:"access"`
		} `yaml:"originRequest"`
	} `yaml:"ingress"`
}

// ParseCloudflaredConfig extracts ingress routes from a cloudflared YAML file.
func ParseCloudflaredConfig(data []byte) ([]TunnelRoute, error) {
	var cfg cloudflaredConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	var routes []TunnelRoute
	for _, entry := range cfg.Ingress {
		if strings.TrimSpace(entry.Hostname) == "" || strings.TrimSpace(entry.Service) == "" {
			continue
		}
		routes = append(routes, TunnelRoute{
			Hostname:       strings.TrimSpace(entry.Hostname),
			Service:        strings.TrimSpace(entry.Service),
			AccessRequired: entry.OriginRequest.Access.Required,
		})
	}
	return routes, nil
}

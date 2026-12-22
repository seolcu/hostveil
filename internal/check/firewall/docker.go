package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// defaultDaemonConfig is where the Docker daemon reads its options.
const defaultDaemonConfig = "/etc/docker/daemon.json"

// checkDockerBypass reports container ports that are reachable from the network
// while a host firewall is active.
//
// Docker publishes a port through nat/PREROUTING and the filter table's DOCKER
// chain, both traversed before the INPUT rules of ufw and firewalld, so `ufw deny
// 6379` does not close a container's `-p 6379:6379`.
//
// It reports nothing when no port is published to a non-loopback address, when
// DOCKER-USER already carries filter rules, or when "iptables": false in
// daemon.json keeps Docker from writing rules.
func checkDockerBypass(ctx context.Context, r platform.CommandRunner, daemonConfig, fwName string) ([]model.Finding, error) {
	if ok, _ := platform.DockerReachable(ctx, r); !ok {
		return nil, nil
	}
	if dockerIptablesDisabled(daemonConfig) {
		return nil, nil
	}

	published, err := publishedPorts(ctx, r)
	if err != nil || len(published) == 0 {
		return nil, err
	}

	// Without DOCKER-USER it is unknown whether the operator closed this, and
	// claiming the bypass could accuse a correctly configured host.
	mitigated, err := dockerUserChainFiltered(ctx, r)
	if err != nil {
		return nil, &check.PartialError{
			Reason: "cannot read the DOCKER-USER firewall chain; whether container ports bypass " + fwName + " " +
				"was not checked; re-run with sudo",
		}
	}
	if mitigated {
		return nil, nil
	}

	list := describePorts(published)
	how := "Publish the ports on 127.0.0.1 only (`-p 127.0.0.1:6379:6379`, or `ports: " +
		"[\"127.0.0.1:6379:6379\"]` in Compose) and connect over an SSH tunnel or a VPN. Or add the " +
		"ufw-docker rules to /etc/ufw/after.rules, so that ufw also applies to container ports. " +
		"Published ports: " + list + "."
	if fwName == "firewalld" {
		how = "Publish the ports on 127.0.0.1 only (`-p 127.0.0.1:6379:6379`, or `ports: " +
			"[\"127.0.0.1:6379:6379\"]` in Compose) and connect over an SSH tunnel or a VPN. Or filter " +
			"outside traffic in the DOCKER-USER chain with firewalld direct rules. Published ports: " + list + "."
	}
	return []model.Finding{
		model.NewFinding("firewall.docker-bypass", "Container ports bypass "+fwName,
			model.SeverityHigh, model.SourceFirewall, model.RemediationReview,
			model.WithDescription(fwName+" is on, but Docker adds its own rules in front of it and "+
				"lets traffic to container ports through. Rules you add in "+fwName+" for these "+
				"ports have no effect. Anyone on a network this host is connected to can reach them, "+
				"and with a public IP that includes the internet."),
			model.WithHowToFix(how),
			model.WithEvidence("published", list),
			model.WithEvidence("firewall", fwName),
		),
	}, nil
}

// dockerIptablesDisabled reports whether daemon.json turns off Docker's iptables
// management. An unreadable or absent file means the default, which is on.
func dockerIptablesDisabled(path string) bool {
	data, err := os.ReadFile(path) //nolint:gosec // operator-controlled daemon config, read-only
	if err != nil {
		return false
	}
	var cfg struct {
		Iptables *bool `json:"iptables"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return false
	}
	return cfg.Iptables != nil && !*cfg.Iptables
}

// publishedPort is one container port or port range reachable from off-host.
type publishedPort struct {
	container string
	port      int
	endPort   int
}

// publishedPorts lists container ports mapped to a non-loopback host address.
func publishedPorts(ctx context.Context, r platform.CommandRunner) ([]publishedPort, error) {
	out, err := r.Run(ctx, "docker", "ps", "--format", "{{.Names}}\t{{.Ports}}")
	if err != nil {
		return nil, &check.PartialError{
			Reason: "cannot list running containers; whether container ports bypass the firewall was " +
				"not checked",
		}
	}

	seen := map[publishedPort]bool{}
	var ports []publishedPort
	for _, line := range strings.Split(string(out), "\n") {
		name, portSpec, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		for _, item := range strings.Split(portSpec, ",") {
			hostSide, _, mapped := strings.Cut(strings.TrimSpace(item), "->")
			if !mapped {
				continue
			}
			lastColon := strings.LastIndexByte(hostSide, ':')
			if lastColon < 0 {
				continue
			}
			ipStr := strings.Trim(strings.TrimSpace(hostSide[:lastColon]), "[]")
			if isLoopbackAddr(ipStr) {
				continue
			}
			loStr, hiStr, isRange := strings.Cut(strings.TrimSpace(hostSide[lastColon+1:]), "-")
			lo, err := strconv.Atoi(loStr)
			if err != nil {
				continue
			}
			hi := lo
			if isRange {
				hi, err = strconv.Atoi(hiStr)
				if err != nil || hi < lo {
					continue
				}
			}
			// A container on both IPv4 and IPv6 lists the same port twice.
			p := publishedPort{container: name, port: lo, endPort: hi}
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	return ports, nil
}

func isLoopbackAddr(addr string) bool {
	if strings.EqualFold(addr, "localhost") {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// dockerUserChainFiltered reports whether DOCKER-USER carries any rule beyond
// Docker's default. It is the documented chain for host policy on container
// traffic.
func dockerUserChainFiltered(ctx context.Context, r platform.CommandRunner) (bool, error) {
	if !platform.Has(r, "iptables") {
		return false, fmt.Errorf("iptables not installed")
	}
	out, err := r.Run(ctx, "iptables", "-S", "DOCKER-USER")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		switch line = strings.TrimSpace(line); {
		case line == "", strings.HasPrefix(line, "-N "):
			continue // chain declaration
		case line == "-A DOCKER-USER -j RETURN":
			continue // Docker's default, which filters nothing
		default:
			return true, nil
		}
	}
	return false, nil
}

// describePorts renders the ports in a stable order, so the finding does not
// change between scans.
func describePorts(ports []publishedPort) string {
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].port != ports[j].port {
			return ports[i].port < ports[j].port
		}
		if ports[i].endPort != ports[j].endPort {
			return ports[i].endPort < ports[j].endPort
		}
		return ports[i].container < ports[j].container
	})
	parts := make([]string, len(ports))
	for i, p := range ports {
		if p.endPort > p.port {
			parts[i] = fmt.Sprintf("%d-%d (%s)", p.port, p.endPort, p.container)
		} else {
			parts[i] = fmt.Sprintf("%d (%s)", p.port, p.container)
		}
	}
	return strings.Join(parts, ", ")
}

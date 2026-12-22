package main

import (
	"fmt"
	"net"
	"strings"
)

// sshHint builds the ssh port-forward an operator runs on their own machine to
// reach a dashboard listening on this host's loopback interface. It returns ""
// when this is not an SSH session.
//
// The host comes from SSH_CONNECTION, because that is the address the client
// reached. The hostname and interface addresses may not be routable from there.
func sshHint(getenv func(string) string, addr string) string {
	// "<client ip> <client port> <server ip> <server port>", set by sshd.
	fields := strings.Fields(getenv("SSH_CONNECTION"))
	if len(fields) < 4 {
		return ""
	}
	serverIP, serverPort := fields[2], fields[3]
	if net.ParseIP(serverIP) == nil {
		return ""
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}

	// SUDO_USER first: serve auto-elevates, so USER is root by now, and most
	// hosts refuse a root login.
	user := firstNonEmpty(getenv("SUDO_USER"), getenv("USER"), getenv("LOGNAME"))

	dest := serverIP
	if strings.Contains(serverIP, ":") {
		dest = "[" + serverIP + "]"
	}
	if user != "" {
		dest = user + "@" + dest
	}

	cmd := "ssh -N"
	if serverPort != "22" {
		cmd += " -p " + serverPort
	}
	return fmt.Sprintf("%s -L %s:127.0.0.1:%s %s", cmd, port, port, dest)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

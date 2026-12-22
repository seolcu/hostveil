package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/ui/web"
)

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func cmdServe(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var addr string
	fs.StringVar(&addr, "addr", "127.0.0.1:8787", "address to bind the dashboard to")
	themeID := fs.String("theme", "", "color theme ("+themeList()+")")
	addWithFlag(fs)
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}

	// The starting palette. A choice made in the browser's own picker is
	// remembered per browser and overrides it.
	t, err := resolveTheme(*themeID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 2
	}

	// Binding elsewhere does not expose the dashboard: it answers only requests
	// whose Host is a loopback name, which is the DNS-rebinding defence. A
	// port-forward still works, because the browser sends localhost.
	if !isLoopbackAddr(addr) {
		fmt.Fprintf(os.Stderr,
			"hostveil: bound to %s, but the dashboard still answers only requests addressed to localhost.\n"+
				"That works through a port-forward (the browser sends localhost either way) and refuses\n"+
				"anything that reaches this machine by IP or hostname. For remote access prefer an SSH\n"+
				"tunnel: ssh -L 8787:127.0.0.1:8787 you@this-host\n", addr)
	}

	// Construction does no I/O. With no provider reachable, /api/explain returns
	// the deterministic explanation and a note.
	srv := web.New(buildEngineWithAI(true), addr, web.Opts{Theme: t.ID})
	startUpdateCheck(ctx)
	// Before the URL, so that the URL is the last thing on screen.
	if note := updateNotice(); note != "" {
		fmt.Println(note + "\n")
	}
	// The first scan runs before the listener opens and can take minutes, so
	// the URL is not announced as live.
	fmt.Printf("Hostveil is scanning the host; the dashboard opens on %s when it finishes.\n", addr)
	// Over SSH, 127.0.0.1 in the operator's browser is their own machine.
	where := "Then open this exact URL"
	if hint := sshHint(os.Getenv, addr); hint != "" {
		fmt.Printf("\nYou are connected over SSH, so that address is this machine. Your own computer is a different one.\n"+
			"Run this on your own machine and leave it open:\n\n  %s\n", hint)
		where = "\nThen open this exact URL there"
	}
	fmt.Printf("%s; it carries the access token for this run:\n  %s\n", where, srv.URL())
	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	return 0
}

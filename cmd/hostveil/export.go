package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/seolcu/hostveil/internal/core"
)

func validExportFormat(id string) bool {
	for _, f := range core.ExportFormats() {
		if f.ID == id {
			return true
		}
	}
	return false
}

func cmdExport(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	var (
		format string
		output string
		only   string
		skip   string
	)
	fs.StringVar(&format, "format", "", "export format: json, sarif or markdown (required)")
	fs.StringVar(&output, "output", "", "write to FILE instead of stdout")
	fs.StringVar(&only, "only", "", "scan only these domains (comma-separated); a partial scan is not saved as the last-scan baseline")
	fs.StringVar(&skip, "skip", "", "scan every domain except these (comma-separated); a partial scan is not saved as the last-scan baseline")
	addWithFlag(fs)
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if format == "" {
		fmt.Fprintln(os.Stderr, "hostveil: --format is required (json, sarif, markdown)")
		return 2
	}
	if !validExportFormat(format) {
		fmt.Fprintf(os.Stderr, "hostveil: unknown export format %q (want json, sarif or markdown)\n", format)
		return 2
	}
	scanOpts, errMsg := scanSelection(only, skip)
	if errMsg != "" {
		fmt.Fprintln(os.Stderr, "hostveil:", errMsg)
		return 2
	}
	maybeElevate("export") // on success the process is replaced and does not return

	engine := newEngine()
	startUpdateCheck(ctx)
	report := scanWithProgress(ctx, engine, scanOpts)

	data, _, _, err := engine.Export(report, format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 2
	}

	if output != "" {
		if err := writeReport(output, data); err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
	} else {
		fmt.Print(string(data))
		if len(data) > 0 && data[len(data)-1] != '\n' {
			fmt.Println()
		}
	}
	return exitCode(report)
}

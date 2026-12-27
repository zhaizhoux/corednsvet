package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/corednsvet/internal/analyzer"
	"github.com/zhaizhoux/corednsvet/internal/report"
)

var version = "0.1.0"

const demoCorefile = `.:53 {
    debug
    prometheus :9153
    transfer {
        to *
    }
    tsig {
        secret demo-key. example-base64-placeholder-secret==
    }
    forward . 8.8.8.8 1.1.1.1 {
        tls_insecure_skip_verify
    }
    forward internal.local tls://10.0.0.53 {
        policy sequential
    }
    proxy legacy.local 10.0.0.2
}
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("corednsvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on severity >= threshold: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. CD012,CD014)")
	demo := fs.Bool("demo", false, "Run against a built-in insecure Corefile")
	listRules := fs.Bool("list-rules", false, "List all built-in rules and exit")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: corednsvet [flags] [file_or_dir ...]\n\n")
		fmt.Fprintf(stderr, "Audit CoreDNS Corefiles for open recursion, AXFR leaks, DoT/TLS & loop-safety risks.\n")
		fmt.Fprintf(stderr, "Pass '-' to read a Corefile from stdin.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "corednsvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			fmt.Fprintf(stdout, "%-6s %-8s %-14s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, r.Title)
		}
		return 0
	}

	opts := analyzer.Options{Ignore: parseIgnoreList(*ignore)}

	var (
		res analyzer.Result
		err error
	)

	if *demo {
		res, err = analyzer.AnalyzeContent("demo/Corefile", demoCorefile, opts)
	} else {
		targets := fs.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}
		if len(targets) == 1 && targets[0] == "-" {
			data, readErr := io.ReadAll(stdin)
			if readErr != nil {
				fmt.Fprintf(stderr, "corednsvet: failed to read stdin: %v\n", readErr)
				return 2
			}
			res, err = analyzer.AnalyzeContent("stdin/Corefile", string(data), opts)
		} else {
			res, err = analyzer.AnalyzePaths(targets, opts)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "corednsvet: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "corednsvet: unsupported format %q (use table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "corednsvet: failed to write output: %v\n", err)
		return 2
	}

	sev := parseSeverity(*failOn)
	if sev == "invalid" {
		fmt.Fprintf(stderr, "corednsvet: invalid -fail-on value %q (use critical, high, medium, low, none)\n", *failOn)
		return 2
	}
	if sev != "" && res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseIgnoreList(raw string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			m[id] = true
		}
	}
	return m
}

func parseSeverity(raw string) analyzer.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "":
		return ""
	case "critical":
		return analyzer.SeverityCritical
	case "high":
		return analyzer.SeverityHigh
	case "medium":
		return analyzer.SeverityMedium
	case "low":
		return analyzer.SeverityLow
	default:
		return "invalid"
	}
}

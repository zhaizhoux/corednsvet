package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/corednsvet/internal/analyzer"
)

func TestWriteFormats(t *testing.T) {
	sample := analyzer.Result{
		FilesScanned: 1,
		Scores: []analyzer.FileScore{
			{File: "Corefile", Score: 55, Grade: "WEAK", Findings: 2},
		},
		Findings: []analyzer.Finding{
			{
				RuleID:   "CD001",
				RuleName: "OpenDNSRecursion",
				Severity: analyzer.SeverityCritical,
				Category: "dns-abuse",
				CWE:      "CWE-406",
				File:     "Corefile",
				Line:     10,
				Message:  "Open DNS recursion",
				Fix:      "Add acl block",
			},
			{
				RuleID:   "CD014",
				RuleName: "DeprecatedPluginUsed",
				Severity: analyzer.SeverityLow,
				Category: "hygiene",
				File:     "Corefile",
				Line:     16,
				Message:  "Deprecated proxy plugin",
				Fix:      "Use forward",
			},
		},
	}

	var tb bytes.Buffer
	if err := WriteTable(&tb, sample); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "CD001") || !strings.Contains(tb.String(), "hardening score 55/100") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}

	var jb bytes.Buffer
	if err := WriteJSON(&jb, sample); err != nil {
		t.Fatal(err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Summary.Critical != 1 || parsed.Summary.Low != 1 {
		t.Fatalf("unexpected JSON summary: %+v", parsed.Summary)
	}

	var sb bytes.Buffer
	if err := WriteSARIF(&sb, sample, "0.1.0"); err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sb.Bytes(), &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}

func TestWriteTableEmptyAndPass(t *testing.T) {
	var empty bytes.Buffer
	if err := WriteTable(&empty, analyzer.Result{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(empty.String(), "No Corefile configurations found") {
		t.Fatalf("unexpected empty output: %s", empty.String())
	}

	var pass bytes.Buffer
	err := WriteTable(&pass, analyzer.Result{
		FilesScanned: 1,
		Scores:       []analyzer.FileScore{{File: "Corefile", Score: 100, Grade: "HARDENED"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pass.String(), "PASS") {
		t.Fatalf("unexpected pass output: %s", pass.String())
	}
}

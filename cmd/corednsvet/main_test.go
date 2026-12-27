package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIDemoListVersionStdin(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "corednsvet 0.1.0") {
		t.Fatalf("unexpected version output: code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := run([]string{"--list-rules"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "CD014") {
		t.Fatalf("unexpected list-rules output: code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := run([]string{"--demo"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected demo default fail-on high to return 1, got %d", code)
	}

	out.Reset()
	if code := run([]string{"--demo", "--format", "sarif", "--fail-on", "none"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected sarif exit 0, got code=%d", code)
	}

	out.Reset()
	clean := "example.internal:53 {\n  errors\n  health\n  ready\n  loop\n  cache 30\n}\n"
	if code := run([]string{"-"}, strings.NewReader(clean), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "PASS") {
		t.Fatalf("expected stdin clean exit 0, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--format", "yaml", "--demo"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for bad format, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--fail-on", "bogus", "--demo"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for bad fail-on, got %d", code)
	}
}

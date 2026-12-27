package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const hardenedCorefile = `.:53 {
    errors
    health {
        lameduck 5s
    }
    ready
    loop
    cache 30
    reload
    loadbalance
    prometheus 127.0.0.1:9153
    acl {
        allow net 10.0.0.0/8 192.168.0.0/16
        block
    }
    tsig {
        secret prod.key. {$TSIG_SECRET}
    }
    transfer {
        to 10.0.0.2
    }
    forward . tls://1.1.1.1 tls://9.9.9.9 {
        tls_servername cloudflare-dns.com
        max_concurrent 1000
    }
}
`

const insecureCorefile = `.:53 {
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

func TestAnalyzeHardenedCorefileClean(t *testing.T) {
	res, err := AnalyzeContent("Corefile", hardenedCorefile, Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings on hardened Corefile, got %d: %+v", len(res.Findings), res.Findings)
	}
	if len(res.Scores) != 1 || res.Scores[0].Score != 100 || res.Scores[0].Grade != "HARDENED" {
		t.Fatalf("unexpected score: %+v", res.Scores)
	}
}

func TestAnalyzeInsecureCorefileAllRules(t *testing.T) {
	res, err := AnalyzeContent("Corefile", insecureCorefile, Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.RuleID] = true
	}
	expected := []string{
		"CD001", "CD002", "CD003", "CD004", "CD005", "CD006", "CD007",
		"CD008", "CD009", "CD010", "CD011", "CD012", "CD013", "CD014",
	}
	for _, id := range expected {
		if !seen[id] {
			t.Errorf("expected rule %s to trigger, findings=%+v", id, res.Findings)
		}
	}
	if !res.ShouldFail(SeverityCritical) || !res.ShouldFail(SeverityHigh) {
		t.Fatalf("expected ShouldFail true")
	}
}

func TestSuppressionAndSingleLineForward(t *testing.T) {
	src := `example.internal:53 {
    errors
    health
    ready
    loop
    cache 30
    # corednsvet:ignore CD005,CD010
    forward . tls://1.1.1.1
    debug # corednsvet:ignore
}
`
	res, err := AnalyzeContent("Corefile", src, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected all findings suppressed, got %+v", res.Findings)
	}
}

func TestAnalyzePathsRecursive(t *testing.T) {
	dir := t.TempDir()
	dnsDir := filepath.Join(dir, "k8s", "coredns")
	vendorDir := filepath.Join(dir, "vendor")
	if err := os.MkdirAll(dnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dnsDir, "Corefile"), []byte(hardenedCorefile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendorDir, "Corefile"), []byte(insecureCorefile), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 clean file scanned, got files=%d findings=%d", res.FilesScanned, len(res.Findings))
	}
}

func TestGradeForScore(t *testing.T) {
	if GradeForScore(95) != "HARDENED" || GradeForScore(70) != "MODERATE" || GradeForScore(45) != "WEAK" || GradeForScore(5) != "CRITICAL" {
		t.Fatalf("unexpected GradeForScore mapping")
	}
}

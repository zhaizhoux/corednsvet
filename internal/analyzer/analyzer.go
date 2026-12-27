package analyzer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options configures analysis behavior.
type Options struct {
	Ignore map[string]bool
}

// Finding represents a single issue detected in a Corefile.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore holds the 0-100 hardening score for one scanned file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"`
	Grade    string `json:"grade"`
	Findings int    `json:"findings"`
}

// Summary aggregates findings by severity.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Result is the complete output of a corednsvet scan.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summarize computes per-severity finding counts.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		s.Total++
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
	}
	return s
}

// ShouldFail returns true if any finding meets or exceeds minSeverity.
func (r Result) ShouldFail(minSeverity Severity) bool {
	threshold := SeverityRank(minSeverity)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// GradeForScore maps a 0-100 score to a human-readable security grade.
func GradeForScore(score int) string {
	switch {
	case score >= 85:
		return "HARDENED"
	case score >= 65:
		return "MODERATE"
	case score >= 40:
		return "WEAK"
	default:
		return "CRITICAL"
	}
}

var reIgnoreComment = regexp.MustCompile(`corednsvet:ignore(?:\s+([A-Za-z0-9_,\s-]+))?`)

// AnalyzePaths scans all given files and directories recursively for CoreDNS Corefiles.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	files, err := collectTargets(paths)
	if err != nil {
		return Result{}, err
	}
	res := Result{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, fmt.Errorf("read %s: %w", f, err)
		}
		fileRes, err := AnalyzeContent(f, string(data), opts)
		if err != nil {
			return Result{}, err
		}
		res.FilesScanned += fileRes.FilesScanned
		res.Findings = append(res.Findings, fileRes.Findings...)
		res.Scores = append(res.Scores, fileRes.Scores...)
	}
	return res, nil
}

func isCorefile(name string) bool {
	low := strings.ToLower(name)
	return low == "corefile" || strings.HasPrefix(low, "corefile.") || strings.HasSuffix(low, ".corefile")
}

func collectTargets(paths []string) ([]string, error) {
	seen := make(map[string]bool)
	var targets []string
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true,
		"dist": true, "build": true, "target": true,
	}

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", p, err)
		}
		if !info.IsDir() {
			clean := filepath.Clean(p)
			if !seen[clean] {
				seen[clean] = true
				targets = append(targets, clean)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if skipDirs[d.Name()] && path != p {
					return filepath.SkipDir
				}
				return nil
			}
			if isCorefile(d.Name()) {
				clean := filepath.Clean(path)
				if !seen[clean] {
					seen[clean] = true
					targets = append(targets, clean)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(targets)
	return targets, nil
}

type serverBlock struct {
	zone        string
	startLine   int
	isWildcard  bool
	hasACL      bool
	hasForward  bool
	forwardLine int
	forwardSup  map[string]bool
	hasLoop     bool
	hasHealth   bool
	hasReady    bool
	hasCache    bool
	hasErrors   bool
}

type pluginBlock struct {
	name          string
	startLine     int
	usesTLS       bool
	hasServerName bool
	hasMaxConc    bool
	suppress      map[string]bool
}

// AnalyzeContent audits a CoreDNS Corefile and returns findings and a 0-100 score.
func AnalyzeContent(filename, content string, opts Options) (Result, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	var findings []Finding
	prevSuppress := map[string]bool{}

	var curServer *serverBlock
	var curPlugin *pluginBlock
	braceDepth := 0

	emit := func(ruleID string, line int, msg string, suppress map[string]bool) {
		if opts.Ignore[ruleID] || suppress["*"] || suppress[ruleID] {
			return
		}
		rule, ok := ruleByID[ruleID]
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     filename,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	finalizePlugin := func(pb *pluginBlock) {
		if pb == nil {
			return
		}
		if pb.name == "forward" {
			if pb.usesTLS && !pb.hasServerName {
				emit("CD005", pb.startLine, "`forward` uses `tls://` upstream without `tls_servername` verification", pb.suppress)
			}
			if !pb.hasMaxConc {
				emit("CD010", pb.startLine, "`forward` block omits `max_concurrent` concurrency limit", pb.suppress)
			}
		}
	}

	finalizeServer := func(sb *serverBlock) {
		if sb == nil {
			return
		}
		if sb.isWildcard && sb.hasForward && !sb.hasACL {
			emit("CD001", sb.forwardLine, fmt.Sprintf("Wildcard server block %q forwards queries without an `acl` restriction", sb.zone), sb.forwardSup)
		}
		if !sb.hasLoop {
			emit("CD007", sb.startLine, fmt.Sprintf("Server block %q omits `loop` plugin (risks infinite forwarding loop)", sb.zone), nil)
		}
		if !sb.hasHealth || !sb.hasReady {
			missing := "health and ready"
			if sb.hasHealth {
				missing = "ready"
			} else if sb.hasReady {
				missing = "health"
			}
			emit("CD008", sb.startLine, fmt.Sprintf("Server block %q omits %s probe plugin", sb.zone, missing), nil)
		}
		if !sb.hasCache {
			emit("CD009", sb.startLine, fmt.Sprintf("Server block %q omits `cache` plugin", sb.zone), nil)
		}
		if !sb.hasErrors {
			emit("CD013", sb.startLine, fmt.Sprintf("Server block %q omits `errors` plugin", sb.zone), nil)
		}
	}

	for idx, raw := range lines {
		lineNo := idx + 1
		inlineSuppress := parseSuppressions(raw)
		code := stripHashComment(raw)
		trimmed := strings.TrimSpace(code)

		suppress := mergeSuppressions(prevSuppress, inlineSuppress)
		if trimmed == "" {
			if len(inlineSuppress) > 0 {
				prevSuppress = inlineSuppress
			} else if strings.TrimSpace(raw) == "" {
				prevSuppress = map[string]bool{}
			}
			continue
		}
		prevSuppress = map[string]bool{}

		opens := strings.Count(trimmed, "{")
		closes := strings.Count(trimmed, "}")

		// Tokenize without trailing/leading braces.
		cleanForTokens := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(trimmed, "}"), "{"))
		fields := strings.Fields(cleanForTokens)

		// Opening a top-level server block.
		if braceDepth == 0 && opens > 0 && len(fields) > 0 {
			zone := fields[0]
			curServer = &serverBlock{
				zone:       zone,
				startLine:  lineNo,
				isWildcard: isWildcardZone(zone),
			}
			braceDepth += opens - closes
			if braceDepth <= 0 {
				finalizeServer(curServer)
				curServer = nil
				braceDepth = 0
			}
			continue
		}

		// Inside a server block (depth >= 1).
		if curServer != nil && len(fields) > 0 {
			directive := strings.ToLower(fields[0])
			args := fields[1:]

			if braceDepth == 1 {
				switch directive {
				case "acl":
					curServer.hasACL = true
				case "loop":
					curServer.hasLoop = true
				case "health":
					curServer.hasHealth = true
				case "ready":
					curServer.hasReady = true
				case "cache":
					curServer.hasCache = true
				case "errors":
					curServer.hasErrors = true
				case "debug":
					emit("CD011", lineNo, "`debug` plugin enabled in Corefile (floods production logs)", suppress)
				case "proxy", "federation":
					emit("CD014", lineNo, fmt.Sprintf("Deprecated/removed `%s` plugin used (use `forward` instead)", directive), suppress)
				case "prometheus":
					if len(args) == 0 || isWildcardAddr(args[0]) {
						addr := ":9153"
						if len(args) > 0 {
							addr = args[0]
						}
						emit("CD012", lineNo, fmt.Sprintf("`prometheus` metrics exposed on wildcard address %q", addr), suppress)
					}
				case "forward":
					curServer.hasForward = true
					curServer.forwardLine = lineNo
					curServer.forwardSup = suppress
					usesTLS, hasPlain := inspectForwardUpstreams(args)
					if hasPlain {
						emit("CD004", lineNo, "`forward` uses plaintext upstream DNS resolver instead of `tls://` or `https://`", suppress)
					}
					if opens > 0 {
						curPlugin = &pluginBlock{
							name:      "forward",
							startLine: lineNo,
							usesTLS:   usesTLS,
							suppress:  suppress,
						}
					} else {
						// Single-line forward without block.
						if usesTLS {
							emit("CD005", lineNo, "`forward` uses `tls://` upstream without `tls_servername` verification", suppress)
						}
						emit("CD010", lineNo, "`forward` omits `max_concurrent` concurrency limit", suppress)
					}
				case "transfer":
					if opens > 0 {
						curPlugin = &pluginBlock{name: "transfer", startLine: lineNo, suppress: suppress}
					}
				case "tsig":
					if opens > 0 {
						curPlugin = &pluginBlock{name: "tsig", startLine: lineNo, suppress: suppress}
					}
					checkCorefileSecretLine(directive, args, lineNo, suppress, emit)
				default:
					if opens > 0 {
						curPlugin = &pluginBlock{name: directive, startLine: lineNo, suppress: suppress}
					}
					checkCorefileSecretLine(directive, args, lineNo, suppress, emit)
					if isInsecureTLSLine(directive, args) {
						emit("CD006", lineNo, fmt.Sprintf("TLS certificate verification disabled via `%s`", strings.Join(fields, " ")), suppress)
					}
				}
			} else if braceDepth >= 2 {
				// Inside a nested plugin block (e.g. forward {}, transfer {}, tsig {}, etcd {}).
				if curPlugin != nil {
					switch curPlugin.name {
					case "forward":
						if directive == "tls_servername" && len(args) > 0 {
							curPlugin.hasServerName = true
						}
						if directive == "max_concurrent" && len(args) > 0 {
							curPlugin.hasMaxConc = true
						}
					case "transfer":
						if directive == "to" {
							for _, target := range args {
								if target == "*" {
									emit("CD002", lineNo, "`transfer` permits unrestricted AXFR zone transfer (`to *`)", suppress)
								}
							}
						}
					}
				}
				checkCorefileSecretLine(directive, args, lineNo, suppress, emit)
				if isInsecureTLSLine(directive, args) {
					emit("CD006", lineNo, fmt.Sprintf("TLS certificate verification disabled via `%s`", strings.Join(fields, " ")), suppress)
				}
			}
		}

		// Apply brace transitions.
		prevDepth := braceDepth
		braceDepth += opens - closes
		if braceDepth < 0 {
			braceDepth = 0
		}
		if prevDepth >= 2 && braceDepth < 2 && curPlugin != nil {
			finalizePlugin(curPlugin)
			curPlugin = nil
		}
		if prevDepth >= 1 && braceDepth == 0 && curServer != nil {
			finalizeServer(curServer)
			curServer = nil
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	score := 100
	for _, f := range findings {
		score -= SeverityWeight(f.Severity)
	}
	if score < 0 {
		score = 0
	}

	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores: []FileScore{
			{
				File:     filename,
				Score:    score,
				Grade:    GradeForScore(score),
				Findings: len(findings),
			},
		},
	}, nil
}

func isWildcardZone(zone string) bool {
	z := strings.TrimSpace(zone)
	return z == "." || strings.HasPrefix(z, ".:")
}

func isWildcardAddr(addr string) bool {
	a := strings.TrimSpace(addr)
	return strings.HasPrefix(a, ":") || strings.HasPrefix(a, "0.0.0.0:") || strings.HasPrefix(a, "[::]:") || a == "0.0.0.0"
}

func inspectForwardUpstreams(args []string) (usesTLS bool, hasPlain bool) {
	// `forward <from> <to...>`
	if len(args) < 2 {
		return false, false
	}
	for _, u := range args[1:] {
		low := strings.ToLower(u)
		if strings.HasPrefix(low, "tls://") {
			usesTLS = true
			continue
		}
		if strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "grpc://") {
			continue
		}
		if strings.HasPrefix(low, "127.") || strings.HasPrefix(low, "localhost") || strings.HasPrefix(low, "[::1]") || low == "::1" {
			continue
		}
		hasPlain = true
	}
	return usesTLS, hasPlain
}

func isInsecureTLSLine(directive string, args []string) bool {
	if directive == "insecure" || directive == "tls_insecure_skip_verify" {
		return true
	}
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "insecure" || low == "tls_insecure_skip_verify" {
			return true
		}
	}
	return false
}

func checkCorefileSecretLine(directive string, args []string, lineNo int, suppress map[string]bool, emit func(string, int, string, map[string]bool)) {
	switch directive {
	case "secret", "password", "aws_secret_access_key":
		if len(args) > 0 {
			val := args[len(args)-1]
			if !isEnvPlaceholder(val) {
				emit("CD003", lineNo, fmt.Sprintf("Hardcoded credential in `%s` directive (use `{$ENV_VAR}` or mounted secrets file)", directive), suppress)
			}
		}
	case "credentials":
		// e.g. route53 `credentials <access_key_id> <secret_access_key>`
		if len(args) >= 2 && !isEnvPlaceholder(args[1]) {
			emit("CD003", lineNo, "Hardcoded cloud credentials in `credentials` directive", suppress)
		}
	}
}

func isEnvPlaceholder(val string) bool {
	v := strings.Trim(strings.TrimSpace(val), `"'`)
	if v == "" {
		return true
	}
	return strings.HasPrefix(v, "{$") || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") || strings.Contains(v, "{{")
}

func stripHashComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '#' {
			return line[:i]
		}
	}
	return line
}

func parseSuppressions(raw string) map[string]bool {
	res := map[string]bool{}
	m := reIgnoreComment.FindStringSubmatch(raw)
	if m == nil {
		return res
	}
	list := strings.TrimSpace(m[1])
	if list == "" {
		res["*"] = true
		return res
	}
	for _, part := range strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			res[id] = true
		}
	}
	return res
}

func mergeSuppressions(a, b map[string]bool) map[string]bool {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

package analyzer

// Severity represents the impact level of a corednsvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Rule describes a built-in CoreDNS security and reliability rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Rules is the canonical ordered list of 14 built-in corednsvet rules.
var Rules = []Rule{
	{
		ID:          "CD001",
		Name:        "OpenDNSRecursion",
		Severity:    SeverityCritical,
		Category:    "dns-abuse",
		CWE:         "CWE-406",
		Title:       "Wildcard `.` server block forwards queries without an `acl` restriction (open resolver)",
		Description: "An unrestricted root `.` `forward` block can be abused for DNS amplification DDoS attacks or internal metadata exfiltration.",
		Fix:         "Add an `acl` plugin block allowing only trusted internal CIDRs and blocking all other sources.",
	},
	{
		ID:          "CD002",
		Name:        "UnrestrictedZoneTransfer",
		Severity:    SeverityCritical,
		Category:    "dns-leak",
		CWE:         "CWE-200",
		Title:       "`transfer` allows unrestricted AXFR zone transfer (`to *`)",
		Description: "Allowing `transfer { to * }` lets any host download the complete internal DNS zone table.",
		Fix:         "Restrict `transfer { to <secondary-ip> }` to explicit authorized secondary DNS server IPs.",
	},
	{
		ID:          "CD003",
		Name:        "HardcodedCorefileSecret",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded TSIG key, password, or cloud secret committed in Corefile",
		Description: "Literal secrets in `Corefile` (`secret`, `password`, `credentials`, `aws_secret_access_key`) leak DNS signing keys and cloud credentials.",
		Fix:         "Inject secrets via CoreDNS environment interpolation (`{$DNS_SECRET}`) or mounted secret files (`secrets ...`).",
	},
	{
		ID:          "CD004",
		Name:        "PlaintextUpstreamForward",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "`forward` sends DNS queries to upstream resolver over plaintext UDP/TCP",
		Description: "Unencrypted DNS forwarding exposes internal hostnames to passive network sniffing and DNS response spoofing.",
		Fix:         "Use DNS-over-TLS (`tls://1.1.1.1`) or DNS-over-HTTPS (`https://...`) with explicit `tls_servername`.",
	},
	{
		ID:          "CD005",
		Name:        "MissingDoTServerName",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "`forward` with `tls://` omits `tls_servername` (breaks TLS certificate verification)",
		Description: "Without `tls_servername`, CoreDNS cannot verify the upstream DoT resolver's TLS certificate SAN against an IP address.",
		Fix:         "Add `tls_servername <resolver.hostname>` inside the `forward { ... }` block.",
	},
	{
		ID:          "CD006",
		Name:        "TLSInsecureSkipVerify",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "Plugin disables TLS certificate verification (`insecure` / `tls_insecure_skip_verify`)",
		Description: "Disabling certificate validation on upstream/etcd/Kubernetes connections allows man-in-the-middle spoofing.",
		Fix:         "Remove `insecure` / `tls_insecure_skip_verify` and supply a valid CA bundle via `tls`.",
	},
	{
		ID:          "CD007",
		Name:        "MissingLoopPlugin",
		Severity:    SeverityHigh,
		Category:    "availability",
		CWE:         "CWE-835",
		Title:       "Server block omits `loop` plugin (forwarding loops cause infinite crash loops)",
		Description: "Without `loop`, a misconfigured `/etc/resolv.conf` or upstream loop causes CoreDNS to saturate CPU and crash.",
		Fix:         "Enable the `loop` plugin inside each server block.",
	},
	{
		ID:          "CD008",
		Name:        "MissingHealthOrReadyProbes",
		Severity:    SeverityHigh,
		Category:    "availability",
		Title:       "Server block omits `health` or `ready` probe plugin",
		Description: "Kubernetes and load balancers rely on `health` (`:8080/health`) and `ready` (`:8181/ready`) to route traffic away from unhealthy DNS pods.",
		Fix:         "Add both `health` and `ready` plugins to the CoreDNS server block.",
	},
	{
		ID:          "CD009",
		Name:        "MissingCachePlugin",
		Severity:    SeverityHigh,
		Category:    "dos-protection",
		CWE:         "CWE-400",
		Title:       "Server block omits `cache` plugin (amplifies upstream and API-server load)",
		Description: "Running CoreDNS without `cache` forwards every lookup directly to upstream resolvers or the Kubernetes API server.",
		Fix:         "Add `cache 30` (or tune TTL/capacity) to the server block.",
	},
	{
		ID:          "CD010",
		Name:        "ForwardUnboundedConcurrency",
		Severity:    SeverityMedium,
		Category:    "dos-protection",
		CWE:         "CWE-400",
		Title:       "`forward` block omits `max_concurrent` upstream query limit",
		Description: "Without `max_concurrent`, sudden DNS query bursts can exhaust file descriptors and memory on CoreDNS pods.",
		Fix:         "Set `max_concurrent 1000` (tuned to pod memory/FD limits) inside the `forward { ... }` block.",
	},
	{
		ID:          "CD011",
		Name:        "DebugPluginEnabled",
		Severity:    SeverityMedium,
		Category:    "observability",
		CWE:         "CWE-532",
		Title:       "`debug` plugin enabled in Corefile (verbose logging & sensitive query exposure)",
		Description: "Enabling `debug` floods production log pipelines and may record internal DNS topology and client IPs.",
		Fix:         "Remove `debug` from production Corefiles and rely on structured metrics and `errors`.",
	},
	{
		ID:          "CD012",
		Name:        "PrometheusWildcardExposure",
		Severity:    SeverityMedium,
		Category:    "exposure",
		CWE:         "CWE-200",
		Title:       "`prometheus` metrics listener binds to `0.0.0.0` or wildcard `:9153`",
		Description: "Binding Prometheus metrics to all interfaces exposes internal cluster DNS metrics to untrusted networks.",
		Fix:         "Bind `prometheus` to an explicit internal/loopback interface (e.g. `prometheus 127.0.0.1:9153`).",
	},
	{
		ID:          "CD013",
		Name:        "MissingErrorsPlugin",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Server block omits `errors` plugin (DNS resolution failures go unlogged)",
		Description: "Without the `errors` plugin, SERVFAIL and upstream timeout errors are silently dropped.",
		Fix:         "Add `errors` inside each CoreDNS server block.",
	},
	{
		ID:          "CD014",
		Name:        "DeprecatedPluginUsed",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Deprecated or removed `proxy` / `federation` plugin referenced",
		Description: "The `proxy` plugin was removed in CoreDNS 1.4+ in favor of `forward`, and `federation` was removed in 1.7+.",
		Fix:         "Replace `proxy` with `forward` and remove legacy `federation` blocks.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// SeverityWeight returns numeric score deduction per finding severity.
func SeverityWeight(s Severity) int {
	switch s {
	case SeverityCritical:
		return 25
	case SeverityHigh:
		return 15
	case SeverityMedium:
		return 7
	case SeverityLow:
		return 2
	default:
		return 0
	}
}

// SeverityRank returns an ordering integer (higher = more severe).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

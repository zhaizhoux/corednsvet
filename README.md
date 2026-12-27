# corednsvet

Fast, zero-dependency **CoreDNS (`Corefile`)** open-recursion, AXFR zone-leak, DNS-over-TLS (`tls_servername`), and Kubernetes reliability linter — built in pure Go 1.22+ with a 0–100 hardening score and Table / JSON / SARIF 2.1.0 output.

## Why corednsvet?

- **Zero dependencies, sub-5ms runs**: Single static Go binary using only the standard library — audits CoreDNS Corefiles offline in CI/CD before DNS misconfigurations reach production clusters.
- **14 high-signal CoreDNS rules (`CD001`–`CD014`)**: Catches open DNS recursion (`.` forwarding without `acl`), unrestricted AXFR zone transfer (`transfer { to * }`), hardcoded TSIG/cloud secrets, plaintext upstream `forward` without `tls://`/`https://`, `tls://` forwarding missing `tls_servername`, `insecure` / `tls_insecure_skip_verify`, missing `loop` (infinite crash-loop protection), missing `health`/`ready` probes, missing `cache`, unbounded `forward` concurrency (missing `max_concurrent`), `debug` enabled in production, wildcard `prometheus :9153`/`0.0.0.0`, missing `errors`, and removed `proxy`/`federation` plugins.
- **0–100 Hardening Score & GitHub Code Scanning SARIF 2.1.0**: Supports `--fail-on`, inline `# corednsvet:ignore` suppressions, and stdin (`-`).
- **One-command demo**: Run `corednsvet --demo` with no files needed to inspect all 14 checks.

## Quick Start

```bash
go install github.com/zhaizhoux/corednsvet/cmd/corednsvet@latest

# Try immediately with built-in insecure Corefile demo
corednsvet --demo

# Audit all Corefiles in a repository recursively
corednsvet ./k8s

# Emit SARIF 2.1.0 for GitHub Code Scanning
corednsvet --format sarif --fail-on high ./k8s > corednsvet.sarif

# Pipe from stdin
cat Corefile | corednsvet -
```

## Sample Output (`corednsvet --demo --fail-on none`)

```text
DNS   demo/Corefile — hardening score 0/100 [CRITICAL] (15 issue(s))

CRITICAL CD002  demo/Corefile:5  `transfer` permits unrestricted AXFR zone transfer (`to *`)
         fix: Restrict `transfer { to <secondary-ip> }` to explicit authorized secondary DNS server IPs.
CRITICAL CD003  demo/Corefile:8  Hardcoded credential in `secret` directive (use `{$ENV_VAR}` or mounted secrets file)
         fix: Inject secrets via CoreDNS environment interpolation (`{$DNS_SECRET}`) or mounted secret files (`secrets ...`).
CRITICAL CD004  demo/Corefile:10  `forward` uses plaintext upstream DNS resolver instead of `tls://` or `https://`
         fix: Use DNS-over-TLS (`tls://1.1.1.1`) or DNS-over-HTTPS (`https://...`) with explicit `tls_servername`.
CRITICAL CD001  demo/Corefile:13  Wildcard server block ".:53" forwards queries without an `acl` restriction
         fix: Add an `acl` plugin block allowing only trusted internal CIDRs and blocking all other sources.
HIGH     CD007  demo/Corefile:1  Server block ".:53" omits `loop` plugin (risks infinite forwarding loop)
         fix: Enable the `loop` plugin inside each server block.
HIGH     CD008  demo/Corefile:1  Server block ".:53" omits health and ready probe plugin
         fix: Add both `health` and `ready` plugins to the CoreDNS server block.
HIGH     CD009  demo/Corefile:1  Server block ".:53" omits `cache` plugin
         fix: Add `cache 30` (or tune TTL/capacity) to the server block.
HIGH     CD006  demo/Corefile:11  TLS certificate verification disabled via `tls_insecure_skip_verify`
         fix: Remove `insecure` / `tls_insecure_skip_verify` and supply a valid CA bundle via `tls`.
HIGH     CD005  demo/Corefile:13  `forward` uses `tls://` upstream without `tls_servername` verification
         fix: Add `tls_servername <resolver.hostname>` inside the `forward { ... }` block.
MEDIUM   CD013  demo/Corefile:1  Server block ".:53" omits `errors` plugin
         fix: Add `errors` inside each CoreDNS server block.
MEDIUM   CD011  demo/Corefile:2  `debug` plugin enabled in Corefile (floods production logs)
         fix: Remove `debug` from production Corefiles and rely on structured metrics and `errors`.
MEDIUM   CD012  demo/Corefile:3  `prometheus` metrics exposed on wildcard address ":9153"
         fix: Bind `prometheus` to an explicit internal/loopback interface (e.g. `prometheus 127.0.0.1:9153`).
MEDIUM   CD010  demo/Corefile:10  `forward` block omits `max_concurrent` concurrency limit
         fix: Set `max_concurrent 1000` (tuned to pod memory/FD limits) inside the `forward { ... }` block.
MEDIUM   CD010  demo/Corefile:13  `forward` block omits `max_concurrent` concurrency limit
         fix: Set `max_concurrent 1000` (tuned to pod memory/FD limits) inside the `forward { ... }` block.
LOW      CD014  demo/Corefile:16  Deprecated/removed `proxy` plugin used (use `forward` instead)
         fix: Replace `proxy` with `forward` and remove legacy `federation` blocks.

Summary: 1 file(s) scanned, 15 issue(s) (critical=4 high=5 medium=5 low=1)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `CD001` | CRITICAL | dns-abuse | CWE-406 | Wildcard `.` server block forwards queries without an `acl` restriction (open resolver) |
| `CD002` | CRITICAL | dns-leak | CWE-200 | `transfer` allows unrestricted AXFR zone transfer (`to *`) |
| `CD003` | CRITICAL | secrets | CWE-798 | Hardcoded TSIG key, password, or cloud secret committed in Corefile |
| `CD004` | CRITICAL | tls | CWE-319 | `forward` sends DNS queries to upstream resolver over plaintext UDP/TCP |
| `CD005` | HIGH | tls | CWE-295 | `forward` with `tls://` omits `tls_servername` (breaks TLS certificate verification) |
| `CD006` | HIGH | tls | CWE-295 | Plugin disables TLS certificate verification (`insecure` / `tls_insecure_skip_verify`) |
| `CD007` | HIGH | availability | CWE-835 | Server block omits `loop` plugin (forwarding loops cause infinite crash loops) |
| `CD008` | HIGH | availability | — | Server block omits `health` or `ready` probe plugin |
| `CD009` | HIGH | dos-protection | CWE-400 | Server block omits `cache` plugin (amplifies upstream and API-server load) |
| `CD010` | MEDIUM | dos-protection | CWE-400 | `forward` block omits `max_concurrent` upstream query limit |
| `CD011` | MEDIUM | observability | CWE-532 | `debug` plugin enabled in Corefile (verbose logging & sensitive query exposure) |
| `CD012` | MEDIUM | exposure | CWE-200 | `prometheus` metrics listener binds to `0.0.0.0` or wildcard `:9153` |
| `CD013` | MEDIUM | reliability | — | Server block omits `errors` plugin (DNS resolution failures go unlogged) |
| `CD014` | LOW | hygiene | — | Deprecated or removed `proxy` / `federation` plugin referenced |

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).

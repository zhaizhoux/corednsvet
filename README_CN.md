# corednsvet

零外部依赖的 **CoreDNS（`Corefile`）** 开放递归、AXFR 域传送泄露、DoT/TLS 证书校验与环路防护静态审计 CLI，纯 Go 1.22+ 标准库实现，内置 0–100 加固评分，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **零依赖离线秒级审计**：单文件静态二进制，在 Kubernetes CoreDNS ConfigMap 上线前拦截放大攻击与循环崩溃隐患。
- **14 条高信号规则（`CD001`–`CD014`）**：检测无 `acl` 限制的开放递归、`transfer { to * }`、硬编码 TSIG/云凭据、明文 UDP 上游转发、DoT 缺失 `tls_servername`、`tls_insecure_skip_verify`、缺失 `loop`/`health`/`ready`/`cache`/`errors` 插件、`forward` 无 `max_concurrent` 上限、生产开启 `debug`、`prometheus` 暴露 `0.0.0.0` 及已移除的 `proxy`/`federation` 插件。
- **CI 原生与行内抑制**：支持 `--format sarif` 对接 GitHub Code Scanning、`--fail-on` 门禁与 `# corednsvet:ignore`。

## 快速开始

```bash
go install github.com/zhaizhoux/corednsvet/cmd/corednsvet@latest
corednsvet --demo
corednsvet --format sarif --fail-on high ./k8s > corednsvet.sarif
```

## 开源协议

[MIT](LICENSE) — 完整规则表见 [README.md](README.md)。

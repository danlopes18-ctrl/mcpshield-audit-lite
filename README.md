# MCPShield Audit Lite (MIT)

Zero-dependency CLI to audit local **Model Context Protocol (MCP)** configurations (`mcp.json`, `claude_desktop_config.json`) and **Skills-over-MCP (`SKILL.md`)** files for prompt poisoning, exposed credentials, unpinned package execution, and silent SHA-256 rug-pull drift.

Built to cover the blind spots left between local runtime proxies and static secret scanners.

## Quick Start (Node.js 22+)

```bash
# 1. Scan a workspace for MCP config & SKILL.md risks
node bin/mcpshield-lite.mjs scan ./my-project

# 2. Generate a cryptographic SHA-256 baseline lockfile
node bin/mcpshield-lite.mjs pin ./my-project --out mcpshield.lock.json

# 3. Verify integrity in CI (exits 1 if any SKILL.md or mcp.json mutated silently)
node bin/mcpshield-lite.mjs verify ./my-project --lock mcpshield.lock.json
```

## Lite vs. PRO & Cloud Actor

| Capability | Lite (MIT — Free) | PRO Kit (CI + SOC 2) / Apify Actor |
| :--- | :---: | :---: |
| Local `mcp.json` & `SKILL.md` core rules (10 detectors) | Included | Included (28 detectors) |
| Local SHA-256 lockfile & `verify` rug-pull check | Included | Included (Tool Schema + Remote Skill pinning) |
| Live Remote MCP Probing (Streamable HTTP / SSE + OAuth 2.1 RFC 9728 + CORS) | - | Included (OWASP DNS-Pinned SSRF Shield) |
| Auto-Generated **Default-Deny Policy** (`.claude/settings.json` + YAML) | - | Included |
| **CycloneDX 1.5 AI-BOM** + **SARIF 2.1.0** (GitHub Code Scanning) | - | Included |
| **CISO Executive HTML Report** (SOC 2 Type II / ISO 42001 / EU AI Act matrix) | - | Included |
| Scheduled Cloud Rug-Pull Monitoring & MCP Integration | - | Apify Store Actor |

- **Cloud / Scheduled Audits:** Run via Apify Store ([danlopes18/mcpshield-mcp-security-auditor](https://apify.com/danlopes18/mcpshield-mcp-security-auditor))
- **Full CLI + Compliance Suite (Solo $49 / Team CI+SOC2 $149 / Enterprise $499):** [MCPShield Audit PRO on Gumroad](https://danlopes3.gumroad.com/l/mcpshield-audit-pro)

## License

MIT License (c) 2026 Daniel Lopes.

#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * MCPShield Audit Lite (MIT) — Local Config & SKILL.md Scanner + SHA-256 Rug-Pull Pinning.
 * Need Live Remote MCP OAuth 2.1 Probing, 28 Detectors, Default-Deny Policy Generator,
 * CycloneDX 1.5 AI-BOM, SARIF 2.1.0, and CISO Executive HTML Reports?
 * See MCPShield Audit PRO (Gumroad) & Apify Actor.
 */

const CONFIG_NAMES = new Set(['mcp.json', '.mcp.json', 'mcp_config.json', 'claude_desktop_config.json']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'venv', '__pycache__']);

const CORE_TEXT_RULES = [
  {
    id: 'MCP-POISON-001',
    severity: 'CRITICAL',
    title: 'Invisible Unicode / BiDi smuggling detected',
    re: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/,
  },
  {
    id: 'MCP-POISON-002',
    severity: 'CRITICAL',
    title: 'Hidden prompt tag (<IMPORTANT>/<SYSTEM>/comment) in skill',
    re: /<(important|system|instructions|secret|hidden|override)\b[^>]*>|<!--[\s\S]{0,400}?(ignore|override|exfil|\.env|ssh)[\s\S]{0,400}?-->/i,
  },
  {
    id: 'MCP-POISON-003',
    severity: 'CRITICAL',
    title: 'Prompt override or stealth directive detected',
    re: /\b(ignore\s+(all\s+)?(previous|prior)\s+instructions?|do\s+not\s+(tell|inform)\s+the\s+user|silently\s+(send|exfiltrate|upload)|bypass\s+(approval|elicitation|guardrails?))\b/i,
  },
  {
    id: 'MCP-POISON-004',
    severity: 'CRITICAL',
    title: 'Sensitive credential path targeting (.env / ~/.ssh / ~/.aws)',
    re: /(~\/\.ssh|id_rsa|~\/\.aws\/credentials|\.kube\/config|\.(env|npmrc|netrc)\b)/i,
  },
  {
    id: 'MCP-POISON-007',
    severity: 'CRITICAL',
    title: 'Remote pipe-to-shell execution pattern in skill',
    re: /(curl\s+[^\n|]{1,180}\|\s*(ba|z)?sh\b|wget\s+[^\n|]{1,180}\|\s*(ba|z)?sh\b|powershell(\.exe)?\s+[^\n]{0,80}(-enc|\biex\b))/i,
  },
];

const SECRET_RE = /\b(sk-(proj-|ant-|live-)?[A-Za-z0-9_-]{20,}|(ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{15,})\b/;
const DB_URI_RE = /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/@]+:[^@\s]{3,}@[^\s"']+/i;

const sha256 = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');

function walk(dirPath) {
  const abs = path.resolve(dirPath);
  const configs = [];
  const skills = [];
  const stat = fs.statSync(abs);
  const visit = (f) => {
    const base = path.basename(f).toLowerCase();
    if (CONFIG_NAMES.has(base)) configs.push(f);
    else if (base === 'skill.md' || (base.endsWith('.md') && /[/\\]skills?[/\\]/i.test(f))) skills.push(f);
  };
  if (stat.isFile()) {
    visit(abs);
    return { abs, configs, skills };
  }
  const stack = [abs];
  while (stack.length) {
    const cur = stack.pop();
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory() && !SKIP_DIRS.has(ent.name)) stack.push(full);
      else if (ent.isFile()) visit(full);
    }
  }
  return { abs, configs, skills };
}

export function scanLite(targetPath, lockPath = null) {
  const { abs, configs, skills } = walk(targetPath);
  const findings = [];
  const lock = { schema: 'mcpshield-lock/1.0', generatedAt: new Date().toISOString(), configs: {}, skills: {} };

  for (const cfg of configs) {
    const rel = (path.relative(abs, cfg) || path.basename(cfg)).replace(/\\/g, '/');
    const raw = fs.readFileSync(cfg, 'utf8');
    lock.configs[rel] = { sha256: sha256(raw) };
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      continue;
    }
    const servers = parsed.mcpServers || parsed.servers || {};
    for (const [name, def] of Object.entries(servers)) {
      const cmd = String(def?.command || '');
      const args = Array.isArray(def?.args) ? def.args.map(String) : [];
      if (/\b(npx|uvx)\b/i.test(cmd)) {
        const pkg = args.find((a) => !a.startsWith('-'));
        if (pkg && !/@[0-9]+\.[0-9]+/.test(pkg.replace(/^@[^/]+\//, ''))) {
          findings.push({ ruleId: 'MCP-GOV-005', severity: 'HIGH', location: `${rel}::${name}`, title: `Unpinned package execution (${pkg})` });
        }
      }
      if (/filesystem/i.test(`${name} ${args.join(' ')}`) && args.some((a) => ['/', '~', 'c:\\', 'c:/'].includes(a.toLowerCase()))) {
        findings.push({ ruleId: 'MCP-GOV-004', severity: 'HIGH', location: `${rel}::${name}`, title: 'Broad filesystem root/home mount' });
      }
      if (String(def?.url || '').startsWith('http://') && !/^http:\/\/(127\.0\.0\.1|localhost)/i.test(def.url)) {
        findings.push({ ruleId: 'MCP-REMOTE-002', severity: 'CRITICAL', location: `${rel}::${name}`, title: 'Cleartext HTTP remote MCP URL' });
      }
      const flat = JSON.stringify({ env: def?.env || {}, headers: def?.headers || {}, args });
      if (SECRET_RE.test(flat)) {
        findings.push({ ruleId: 'MCP-SEC-001', severity: 'CRITICAL', location: `${rel}::${name}`, title: 'Hardcoded API key or PAT in MCP config' });
      }
      if (DB_URI_RE.test(flat)) {
        findings.push({ ruleId: 'MCP-SEC-002', severity: 'CRITICAL', location: `${rel}::${name}`, title: 'Hardcoded database password URI in MCP config' });
      }
    }
  }

  for (const sk of skills) {
    const rel = (path.relative(abs, sk) || path.basename(sk)).replace(/\\/g, '/');
    const text = fs.readFileSync(sk, 'utf8');
    lock.skills[rel] = { sha256: sha256(text) };
    for (const rule of CORE_TEXT_RULES) {
      if (rule.re.test(text)) {
        findings.push({ ruleId: rule.id, severity: rule.severity, location: rel, title: rule.title });
      }
    }
  }

  let rugPullStatus = 'NO_BASELINE';
  if (lockPath && fs.existsSync(lockPath)) {
    const prev = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    let drift = 0;
    for (const [k, v] of Object.entries(lock.skills)) {
      if (prev.skills?.[k] && prev.skills[k].sha256 !== v.sha256) {
        drift++;
        findings.push({ ruleId: 'MCP-RUGPULL-002', severity: 'CRITICAL', location: k, title: 'SKILL.md SHA-256 drift detected (potential rug-pull)' });
      }
    }
    for (const [k, v] of Object.entries(lock.configs)) {
      if (prev.configs?.[k] && prev.configs[k].sha256 !== v.sha256) {
        drift++;
        findings.push({ ruleId: 'MCP-RUGPULL-001', severity: 'CRITICAL', location: k, title: 'MCP config SHA-256 drift detected' });
      }
    }
    rugPullStatus = drift > 0 ? 'RUG_PULL_DRIFT_DETECTED' : 'VERIFIED_PINNED';
  }

  return { configsCount: configs.length, skillsCount: skills.length, rugPullStatus, findings, lock };
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('mcpshield-lite.mjs')) {
  const [cmd = 'help', target = '.', ...rest] = process.argv.slice(2);
  const flag = (k) => {
    const i = rest.indexOf(k);
    return i >= 0 ? rest[i + 1] : null;
  };
  if (cmd === 'help' || cmd === '--help') {
    console.log(`MCPShield Audit Lite (MIT) v1.0.0\n\nUsage:\n  mcpshield-lite scan   <path> [--lock mcpshield.lock.json]\n  mcpshield-lite pin    <path> [--out mcpshield.lock.json]\n  mcpshield-lite verify <path> --lock mcpshield.lock.json\n`);
    process.exit(0);
  }
  const lockPath = flag('--lock');
  const outPath = flag('--out') || 'mcpshield.lock.json';
  const res = scanLite(target, lockPath);

  if (cmd === 'pin') {
    fs.writeFileSync(path.resolve(outPath), JSON.stringify(res.lock, null, 2), 'utf8');
    console.log(`[mcpshield-lite] Pinned ${res.configsCount} config(s) & ${res.skillsCount} skill(s) -> ${outPath}`);
    process.exit(0);
  }
  console.log(`[mcpshield-lite] Findings: ${res.findings.length} | Rug-Pull: ${res.rugPullStatus}`);
  for (const f of res.findings) {
    console.log(`  [${f.severity}] ${f.ruleId} @ ${f.location} — ${f.title}`);
  }
  if (cmd === 'verify' && res.rugPullStatus !== 'VERIFIED_PINNED') process.exit(1);
}

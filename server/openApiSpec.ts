export function buildOpenApiSpec() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'GARUDA v10 Zenith — Tactical Network Guardian API',
      version: '10.0.0',
      description:
        'Production Node.js 22 / TypeScript SOC backend featuring ACID SQLite WAL with versioned migrations, 30-day retention pruning & PostgreSQL DATABASE_URL support, 7-layer universal device fingerprinting (40,554 IEEE OUI + active SSDP/UPnP/mDNS/NetBIOS/rDNS + passive TTL/HTTP-UA/TLS-SNI), in-process Binary L2–L7 PCAP + zero-dep OS socket/DNS fallback + 60s rolling PCAP evidence ring buffer, 26-Vector MITRE ATT&CK 2026 Threat Engine, persisted IsolationForest + LOF + Welford/MAD/EWMA/CUSUM ML with ADWIN/Page-Hinkley concept-drift recalibration, 15-Rule YARA + SHA-256 process binary reputation + ETag/TTL abuse.ch threat-intel cache, Timed CIDR OS Firewall with background reaper & pre-lockdown 1-click rollback, RFC 6962 Inclusion & Consistency Proofs + SQL-persisted Web3 EVM retry queue, RFC 6238 TOTP MFA, SIEM CEF Export, and AWS Security Hub SigV4 Dispatcher.',
    },
    servers: [{ url: '/', description: 'Current GARUDA Backend Server' }],
    tags: [
      { name: 'System, Database & SIEM' },
      { name: 'Universal Device Fingerprinting' },
      { name: '26-Vector MITRE Threat Engine' },
      { name: 'Live L2–L7 Binary PCAP IDS' },
      { name: 'Active OS Firewall & MITM Shield' },
      { name: 'Host Malware, YARA-14 & Threat Intel' },
      { name: 'Behavioral ML (IF + LOF + EWMA)' },
      { name: 'RFC 6962 Ledger, Proofs & Web3 EVM' },
      { name: 'Cloud, AWS SigV4 & Diagnostics' },
      { name: 'Authentication, RBAC & TOTP MFA' },
    ],
    paths: {
      '/api/health': { get: { tags: ['System, Database & SIEM'], summary: 'Service health, SQLite WAL status, 14 YARA rules, 26 MITRE vectors, and live IDS status' } },
      '/api/capabilities': { get: { tags: ['System, Database & SIEM'], summary: 'Active sensor, SQLite WAL, firewall, 3-model ML, RFC 6962 ledger, and AWS SigV4 capabilities' } },
      '/api/database/status': { get: { tags: ['System, Database & SIEM'], summary: 'ACID SQLite WAL integrity check, versioned migrations, 30-day retention policy, and PostgreSQL status' } },
      '/api/database/prune': { post: { tags: ['System, Database & SIEM'], summary: 'Run telemetry retention pruning (default 30 days) on resolved alerts, audit, and firewall logs (Admin)' } },
      '/api/database/postgres-probe': { get: { tags: ['System, Database & SIEM'], summary: 'Probe optional PostgreSQL DATABASE_URL TCP reachability with zero-downtime SQLite fallback' } },
      '/api/siem/cef': { get: { tags: ['System, Database & SIEM'], summary: 'Export live security alerts in ArcSight/Splunk/QRadar CEF (Common Event Format)' } },
      '/api/snapshot': { get: { tags: ['System, Database & SIEM'], summary: 'Full real-time security snapshot (devices, alerts, IDS, ML, ledger, firewall, advisor)' } },
      '/api/scan': { post: { tags: ['Universal Device Fingerprinting'], summary: 'Trigger active 7-layer LAN discovery (ARP + SSDP/UPnP + mDNS + NetBIOS + rDNS)' } },
      '/api/devices/fingerprint': { post: { tags: ['Universal Device Fingerprinting'], summary: 'Resolve company, exact device model name, OS, and confidence across 7 layers including TTL/HTTP-UA/TLS-SNI' } },
      '/api/devices/{mac}/trust': { post: { tags: ['Universal Device Fingerprinting'], summary: 'Mark device Safe/Unverified and reinforce ML baseline (Admin/Analyst)' } },
      '/api/devices/{mac}/rename': { patch: { tags: ['Universal Device Fingerprinting'], summary: 'Assign custom label to a LAN device (Admin/Analyst)' } },
      '/api/threats/catalog': { get: { tags: ['26-Vector MITRE Threat Engine'], summary: 'List all 26 MITRE ATT&CK 2026 threat vectors and 15 YARA rules' } },
      '/api/threats/inspect': { post: { tags: ['26-Vector MITRE Threat Engine'], summary: 'Inspect network, Wi-Fi, DNS, web, cloud SSRF, endpoint, IoT, or AI telemetry across all 26 vectors' } },
      '/api/ids/status': { get: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'Live L2–L7 packet capture status, zero-dep socket/DNS fallback counters, and 60s PCAP ring buffer metrics' } },
      '/api/ids/start': { post: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'Start live tcpdump/tshark or zero-dep OS socket/DNS fallback IDS sensor (Admin/Analyst)' } },
      '/api/ids/stop': { post: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'Stop live packet capture sensor (Admin)' } },
      '/api/ids/ingest-packets': { post: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'Stream structured L2–L7 packet frames into stateful IDS correlation & 60s rolling PCAP ring buffer' } },
      '/api/ids/ingest-pcap': { post: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'Decode raw binary .pcap capture (Ethernet/VLAN/ARP/IPv4/TCP/UDP/DNS/TLS-JA3/HTTP) in-process' } },
      '/api/ids/evidence': { get: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'List forensic .pcap evidence captures auto-flushed from the 60-second ring buffer to data/evidence/' } },
      '/api/ids/evidence/flush': { post: { tags: ['Live L2–L7 Binary PCAP IDS'], summary: 'Manually flush the 60-second rolling PCAP ring buffer to data/evidence/ (Admin/Analyst)' } },
      '/api/firewall/block': { post: { tags: ['Active OS Firewall & MITM Shield'], summary: 'Actively block IPv4 or CIDR subnet with optional auto-expiring ttl_preset (15m/1h/24h) or ttl_minutes (Admin)' } },
      '/api/firewall/unblock': { post: { tags: ['Active OS Firewall & MITM Shield'], summary: 'Remove OS firewall IPv4 or CIDR block rule (Admin)' } },
      '/api/firewall/rules': { get: { tags: ['Active OS Firewall & MITM Shield'], summary: 'List active OS kernel firewall rules, timed auto-expiring quarantines, and latest pre-lockdown snapshot' } },
      '/api/firewall/lockdown': { post: { tags: ['Active OS Firewall & MITM Shield'], summary: 'Toggle 1-click Public Wi-Fi Emergency Lockdown (auto-captures pre-lockdown snapshot) (Admin)' } },
      '/api/firewall/rollback': { post: { tags: ['Active OS Firewall & MITM Shield'], summary: '1-click safe rollback of Emergency Lockdown using the latest persisted pre-lockdown snapshot (Admin)' } },
      '/api/mitm/pin-gateway': { post: { tags: ['Active OS Firewall & MITM Shield'], summary: 'Pin static router IP-to-MAC ARP entry against MITM spoofing (Admin)' } },
      '/api/malware/scan': { post: { tags: ['Host Malware, YARA-14 & Threat Intel'], summary: 'Run confined 15-rule YARA + Shannon-entropy scan + SHA-256 process binary hashing & reputation verification' } },
      '/api/threat-intel/status': { get: { tags: ['Host Malware, YARA-14 & Threat Intel'], summary: 'Inspect locally cached abuse.ch Feodo/URLhaus/ThreatFox IOC feeds, ETags, and remaining TTL' } },
      '/api/threat-intel/sync': { post: { tags: ['Host Malware, YARA-14 & Threat Intel'], summary: 'Sync live abuse.ch Feodo, URLhaus & ThreatFox IOCs with ETag (HTTP 304) and local TTL cache' } },
      '/api/ml/metrics': { get: { tags: ['Behavioral ML (IF + LOF + EWMA)'], summary: 'Return live 3-model ensemble holdout Precision, Recall, F1, and baseline telemetry' } },
      '/api/ml/analyze-domain': { post: { tags: ['Behavioral ML (IF + LOF + EWMA)'], summary: 'Score domain Shannon entropy & DGA botnet probability' } },
      '/api/ml/retrain': { post: { tags: ['Behavioral ML (IF + LOF + EWMA)'], summary: 'Retrain IsolationForest + LOF + Welford/MAD/EWMA/CUSUM ensemble (Admin/Analyst)' } },
      '/api/ledger/verify': { get: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Cryptographically verify Ed25519 signatures and RFC 6962 Merkle chain integrity' } },
      '/api/ledger/proof/{blockIndex}': { get: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Generate verifiable RFC 6962 Merkle inclusion proof for any ledger block' } },
      '/api/ledger/consistency': { get: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Generate verifiable RFC 6962 §2.1.2 append-only consistency proof (?old_size=1&new_size=N)' } },
      '/api/ledger/seal': { post: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Seal signed posture attestation block into Ed25519 ledger (Admin/Analyst)' } },
      '/api/ledger/anchor': { post: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Sign RFC 6962 Merkle root, encode GarudaAttestation.sol ABI calldata, and enqueue for Web3 EVM (Admin/Analyst)' } },
      '/api/ledger/anchor-queue': { get: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Inspect Web3 EVM anchor queue status and exponential backoff schedule' } },
      '/api/ledger/anchor-retry': { post: { tags: ['RFC 6962 Ledger, Proofs & Web3 EVM'], summary: 'Trigger EVM JSON-RPC retry processing for pending Merkle roots (Admin/Analyst)' } },
      '/api/v5/aws/asff-preview': { post: { tags: ['Cloud, AWS SigV4 & Diagnostics'], summary: 'Generate AWS Security Hub ASFF finding and dispatch via native SigV4 HTTPS when credentials are set' } },
      '/api/v5/aws/vpc-flow-analyze': { post: { tags: ['Cloud, AWS SigV4 & Diagnostics'], summary: 'Analyze AWS VPC Flow Logs for port sweeps and suspicious C2 egress' } },
      '/api/v6/campaigns': { get: { tags: ['Cloud, AWS SigV4 & Diagnostics'], summary: 'Correlate multi-stage Purple-Team attack campaigns across alerts, devices, firewall, and ledger' } },
      '/api/doctor/diagnose': { get: { tags: ['Cloud, AWS SigV4 & Diagnostics'], summary: 'Run real DNS-over-HTTPS, kernel ARP, and listening TCP socket diagnostics' } },
      '/api/export/backend.zip': { get: { tags: ['System, Database & SIEM'], summary: 'Download standalone production backend-only ZIP archive' } },
      '/api/auth/login': { post: { tags: ['Authentication, RBAC & TOTP MFA'], summary: 'Authenticate with local admin/analyst/viewer credentials (HS256 JWT)' } },
      '/api/auth/mfa/setup': { post: { tags: ['Authentication, RBAC & TOTP MFA'], summary: 'Generate 160-bit Base32 RFC 6238 TOTP secret and otpauth:// URI' } },
      '/api/auth/mfa/verify': { post: { tags: ['Authentication, RBAC & TOTP MFA'], summary: 'Verify 6-digit RFC 6238 TOTP code using constant-time HMAC-SHA1 validation' } },
      '/api/auth/me': { get: { tags: ['Authentication, RBAC & TOTP MFA'], summary: 'Return verified caller identity (Firebase RS256 or Local JWT)' } },
    },
  };
}

export function renderInteractiveDocsHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>GARUDA v10 Zenith — OpenAPI 3.1 Interactive Console</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #090d16; color: #e2e8f0; margin: 0; padding: 28px; line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 26px; color: #f8fafc; }
  p.sub { margin: 0 0 20px; color: #94a3b8; font-size: 14px; }
  .tester { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; margin-bottom: 24px; }
  .tester h2 { margin: 0 0 12px; font-size: 15px; color: #38bdf8; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  select, input, textarea, button { background: #020617; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 8px 10px; font-size: 13px; font-family: ui-monospace, SFMono-Regular, monospace; }
  input.url { flex: 1; min-width: 240px; }
  input.token { flex: 1; min-width: 220px; }
  textarea { width: 100%; min-height: 76px; box-sizing: border-box; margin-bottom: 10px; }
  button.run { background: #0284c7; border-color: #0284c7; font-weight: 700; cursor: pointer; font-family: system-ui, sans-serif; padding: 8px 16px; }
  button.run:hover { background: #0369a1; }
  pre.out { background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; overflow: auto; max-height: 260px; font-size: 12px; color: #34d399; margin: 8px 0 0; white-space: pre-wrap; }
  .pill { display: inline-block; padding: 3px 9px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; margin-right: 8px; }
  .get { background: #0f3d2e; color: #34d399; }
  .post { background: #1e293b; color: #60a5fa; }
  .patch { background: #3b2a14; color: #fbbf24; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 12px 16px; margin-bottom: 9px; display: flex; justify-content: space-between; align-items: center; gap: 16px; cursor: pointer; }
  .card:hover { border-color: #38bdf8; }
  .path { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 13px; color: #f1f5f9; font-weight: 600; }
  .desc { font-size: 13px; color: #94a3b8; margin-top: 3px; }
  .tag { font-size: 11px; color: #38bdf8; background: #0c2536; padding: 3px 8px; border-radius: 6px; white-space: nowrap; }
  a.btn { color: #38bdf8; text-decoration: none; font-size: 13px; margin-right: 16px; }
  a.btn:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="wrap">
  <h1>GARUDA v10 Zenith — OpenAPI 3.1 Interactive Console</h1>
  <p class="sub">Standalone Production Node.js 22 / TypeScript SOC Backend · <a class="btn" href="/openapi.json">Raw OpenAPI 3.1 JSON</a> <a class="btn" href="/api/health">Health</a> <a class="btn" href="/api/database/status">SQLite WAL</a> <a class="btn" href="/api/ml/metrics">ML Metrics</a> <a class="btn" href="/api/siem/cef">SIEM CEF</a></p>
  <div class="tester">
    <h2>Interactive Try-It-Out Request Builder</h2>
    <div class="row">
      <select id="reqMethod"><option>GET</option><option>POST</option><option>PATCH</option></select>
      <input id="reqPath" class="url" value="/api/health" placeholder="/api/..." />
      <input id="reqToken" class="token" placeholder="Optional Bearer JWT (for Admin/Analyst routes)" />
      <button id="runBtn" class="run" type="button">Send Request</button>
    </div>
    <textarea id="reqBody" placeholder="Optional JSON body for POST/PATCH requests"></textarea>
    <div id="reqStatus" class="desc">Click any endpoint below to populate, then click Send Request.</div>
    <pre id="reqOut" class="out">Ready.</pre>
  </div>
  <div id="routes">Loading OpenAPI 3.1 schema...</div>
</div>
<script>
const methodEl = document.getElementById('reqMethod');
const pathEl = document.getElementById('reqPath');
const tokenEl = document.getElementById('reqToken');
const bodyEl = document.getElementById('reqBody');
const statusEl = document.getElementById('reqStatus');
const outEl = document.getElementById('reqOut');

document.getElementById('runBtn').addEventListener('click', async () => {
  const method = methodEl.value;
  const target = pathEl.value.trim();
  const headers = {};
  const tok = tokenEl.value.trim();
  if (tok) headers['Authorization'] = tok.startsWith('Bearer ') ? tok : 'Bearer ' + tok;
  const opts = { method, headers };
  if (method !== 'GET' && bodyEl.value.trim()) {
    headers['Content-Type'] = 'application/json';
    opts.body = bodyEl.value;
  }
  statusEl.textContent = 'Sending ' + method + ' ' + target + '...';
  try {
    const t0 = performance.now();
    const res = await fetch(target, opts);
    const ms = Math.round(performance.now() - t0);
    const ct = res.headers.get('content-type') || '';
    const text = await res.text();
    statusEl.textContent = 'HTTP ' + res.status + ' (' + ms + ' ms)';
    if (ct.includes('application/json')) {
      outEl.textContent = JSON.stringify(JSON.parse(text), null, 2);
    } else {
      outEl.textContent = text;
    }
  } catch (err) {
    statusEl.textContent = 'Request failed';
    outEl.textContent = String(err);
  }
});

fetch('/openapi.json').then(r => r.json()).then(spec => {
  const el = document.getElementById('routes');
  el.textContent = '';
  for (const [routePath, methods] of Object.entries(spec.paths)) {
    for (const [method, info] of Object.entries(methods)) {
      const card = document.createElement('div');
      card.className = 'card';
      card.addEventListener('click', () => {
        methodEl.value = method.toUpperCase();
        pathEl.value = routePath;
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
      const left = document.createElement('div');
      const badge = document.createElement('span');
      badge.className = 'pill ' + method;
      badge.textContent = method;
      const pSpan = document.createElement('span');
      pSpan.className = 'path';
      pSpan.textContent = routePath;
      const desc = document.createElement('div');
      desc.className = 'desc';
      desc.textContent = info.summary || '';
      left.appendChild(badge);
      left.appendChild(pSpan);
      left.appendChild(desc);
      const tag = document.createElement('span');
      tag.className = 'tag';
      tag.textContent = (info.tags && info.tags[0]) || 'API';
      card.appendChild(left);
      card.appendChild(tag);
      el.appendChild(card);
    }
  }
});
</script>
</body>
</html>`;
}

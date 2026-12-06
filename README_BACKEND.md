# GARUDA v10 Zenith — Standalone Production Backend

Production-grade Node.js 22 + TypeScript Express & WebSocket SOC backend engineered for universal 7-layer device visibility, in-process binary L2–L7 packet decoding with zero-dependency OS socket/DNS fallback and 60-second forensic PCAP ring buffer, ACID SQLite WAL with versioned migrations & 30-day retention pruning + PostgreSQL `DATABASE_URL` support, persisted 3-model ML ensemble with ADWIN/Page-Hinkley concept-drift recalibration, active CIDR/TTL OS firewall containment with background reaper & 1-click pre-lockdown rollback, 15-rule YARA + SHA-256 process binary reputation + ETag/TTL `abuse.ch` threat-intel cache, RFC 6962 inclusion/consistency Merkle ledger with durable SQL Web3 EVM retry queue, RFC 6238 TOTP MFA, and SIEM CEF export.

## Quick Start (Windows / macOS / Linux · Node.js 22+)

```bash
npm install
npm run dev
```

- Server listens on `http://localhost:3000` (WebSocket stream at `ws://localhost:3000/ws/live`).
- Interactive OpenAPI 3.1 Try-It-Out Console: `http://localhost:3000/docs` (raw spec: `/openapi.json`).

## Complete Architecture & Capabilities

1. **ACID SQLite 3 WAL + Versioned Migrations + 30-Day Retention + PostgreSQL (`server/sqlDatabase.ts`, `server/persistence.ts`)**
   - Native Node.js 22 `node:sqlite` (`DatabaseSync`) in ACID WAL mode with versioned `schema_migrations` (`v1..v4`), normalized indexed tables (`devices`, `alerts`, `firewall_logs`, `firewall_snapshots`, `ml_model_state`, `users`, `audit_logs`, `ledger_blocks`, `web3_anchor_queue`, `kv_state`), automatic 30-day resolved telemetry retention pruning (`POST /api/database/prune`), and optional PostgreSQL `DATABASE_URL` parsing & TCP reachability probe (`GET /api/database/postgres-probe`).
2. **7-Layer Universal Device Fingerprinting (`server/deviceFingerprint.ts`)**
   - 40,554 IEEE OUI entries + active RFC1918 SSDP/UPnP XML, mDNS/Bonjour multicast (`224.0.0.251:5353`), NetBIOS Node Status (`UDP 137`), reverse DNS PTR, DHCP Option 60, open-port heuristics, AND passive Layer-7 HTTP User-Agent / IP TTL / TLS SNI fingerprinting that defeats randomized MACs (LAA).
3. **Live Packet IDS, Zero-Dependency Fallback & 60s Rolling PCAP Ring Buffer (`server/pcapParser.ts`, `server/packetIds.ts`)**
   - Zero-dependency binary `.pcap` decoder (`POST /api/ids/ingest-pcap`) + live `tcpdump`/`tshark` capture.
   - Automatic zero-dependency fallback when `tshark`/`tcpdump` is unavailable using OS socket/connection-table polling (`/proc/net/tcp`, `/proc/net/udp`, `ss`, `netstat`) + DNS cache inspection (`ipconfig /displaydns`, `resolvectl`, `/etc/hosts`).
   - In-memory 60-second rolling PCAP ring buffer that automatically flushes Wireshark-valid `.pcap` evidence captures to `data/evidence/` whenever a CRITICAL alert triggers (`GET /api/ids/evidence`, `POST /api/ids/evidence/flush`).
4. **26-Vector MITRE ATT&CK 2026 Threat Engine (`server/threatEngine.ts`)**
   - Deep payload & telemetry coverage across Layer-2/Wi-Fi, Network/DoS, BGP/RPKI, DNS/C2, TLS downgrade, Web/Cloud (SQLi/XSS/CMDi/Log4Shell/SSTI/IMDS SSRF/JWT `alg:none`), Endpoint (Ransomware/LOLBins/Cryptojacking/InfoStealers), IoT (Mirai/ADB), and AI Prompt Injection.
5. **Persisted 3-Model Behavioral ML Ensemble + Concept-Drift Recalibration (`server/mlEngine.ts`)**
   - IsolationForest + Local Outlier Factor (k-NN LOF) + Welford/MAD/EWMA/CUSUM fusion with trained trees and Welford running mean/variance vectors persisted to SQLite (`ml_model_state`) so baselines survive restarts.
   - Integrated ADWIN + Page-Hinkley concept-drift detector automatically recalibrates baselines when network topology shifts (`GET /api/ml/metrics`).
6. **Active Cross-Platform CIDR Firewall, TTL Reaper & Pre-Lockdown Rollback (`server/firewallManager.ts`)**
   - IPv4 & CIDR subnet blocking with TTL presets (`15m`, `1h`, `24h`) or custom `ttl_minutes` enforced by a deterministic background reaper, automatic pre-lockdown rule snapshots in SQLite, 1-click safe rollback (`POST /api/firewall/rollback`), live OS rule listing (`GET /api/firewall/rules`), and static Gateway ARP pinning via `netsh advfirewall` (Windows), `iptables` (Linux), and `pfctl` (macOS) using strict regex validation and `execFileSync`.
7. **RFC 6962 Ledger + Persistent SQL Web3 EVM Retry Queue (`server/ledger.ts`, `contracts/GarudaAttestation.sol`)**
   - Domain-separated RFC 6962 Merkle proofs (`0x00`/`0x01`), §2.1.2 append-only consistency proofs (`GET /api/ledger/consistency`), Ed25519 signatures, Keccak-256 EVM ABI calldata encoder for `GarudaAttestation.sol`, and a SQL-persisted exponential-backoff `Web3AnchorRetryQueue` with background worker so RPC outages never drop proofs.
8. **15-Rule YARA + SHA-256 Process Binary Reputation + ETag/TTL Threat-Intel Cache (`rules/garuda_yara.yar`, `server/osProbes.ts`)**
   - 15 YARA signatures + Shannon-entropy packed-binary heuristics + bounded SHA-256 process binary hashing & signature/reputation verification (detecting malicious IOC hashes, deleted in-memory binaries, and untrusted temp-dir executions).
   - Async `abuse.ch` Feodo Tracker, URLhaus, and ThreatFox IOC syncer cached locally in `data/threat_intel_cache.json` with HTTP `If-None-Match` (`304 Not Modified`) ETag revalidation and TTL (`GET /api/threat-intel/status`, `POST /api/threat-intel/sync`).
9. **Auth, RFC 6238 TOTP MFA, SIEM CEF & AWS SigV4 (`server/totp.ts`, `server/awsDispatcher.ts`, `server/openApiSpec.ts`)**
   - Firebase Auth RS256 + Local HS256 JWT RBAC, real RFC 6238 HMAC-SHA1 TOTP MFA, ArcSight/Splunk/QRadar SIEM CEF export (`GET /api/siem/cef`), interactive OpenAPI 3.1 `/docs` console, and zero-SDK AWS Security Hub SigV4 HTTPS dispatcher.

## Verification

```bash
npm test
npm run build
```

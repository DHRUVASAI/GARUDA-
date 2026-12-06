import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { GarudaSqlDatabase } from './sqlDatabase';
import { GarudaStore } from './store';
import { decodeEthernetFrame, parsePcapBuffer } from './pcapParser';
import { LivePacketIDS } from './packetIds';
import { BehavioralMLEngine } from './mlEngine';
import { fingerprintDevice } from './deviceFingerprint';
import {
  computeRfc6962Mth,
  encodeAnchorRootCalldata,
  ForensicLedger,
  generateRfc6962ConsistencyProof,
  keccak256Hex,
  verifyRfc6962ConsistencyProof,
} from './ledger';
import { buildOtpAuthUri, generateBase32Secret, generateTotpCode, verifyTotpCode } from './totp';
import { computeBufferEntropy, parseYaraRulesFile, scanDirectoryWithYara } from './osProbes';
import {
  cancelScheduledUnblock,
  enforceFirewallBlockIp,
  getActiveTimedQuarantines,
  isValidStrictIpv4OrCidr,
  scheduleAutoUnblock,
} from './firewallManager';

function buildEthFrame(dstMac: number[], srcMac: number[], etherType: number, payload: Buffer): Buffer {
  const hdr = Buffer.alloc(14);
  Buffer.from(dstMac).copy(hdr, 0);
  Buffer.from(srcMac).copy(hdr, 6);
  hdr.writeUInt16BE(etherType, 12);
  return Buffer.concat([hdr, payload]);
}

function buildIpv4Packet(proto: number, srcIp: number[], dstIp: number[], ttl: number, l4: Buffer): Buffer {
  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip.writeUInt16BE(20 + l4.length, 2);
  ip[8] = ttl;
  ip[9] = proto;
  Buffer.from(srcIp).copy(ip, 12);
  Buffer.from(dstIp).copy(ip, 16);
  return Buffer.concat([ip, l4]);
}

function buildPcapFile(frames: Buffer[]): Buffer {
  const globalHdr = Buffer.alloc(24);
  globalHdr.writeUInt32LE(0xa1b2c3d4, 0); // Little-endian standard PCAP magic
  globalHdr.writeUInt16LE(2, 4);
  globalHdr.writeUInt16LE(4, 6);
  globalHdr.writeUInt32LE(65535, 16);
  globalHdr.writeUInt32LE(1, 20); // LINKTYPE_ETHERNET

  const chunks: Buffer[] = [globalHdr];
  let sec = 1710000000;
  for (const frame of frames) {
    const pktHdr = Buffer.alloc(16);
    pktHdr.writeUInt32LE(sec++, 0);
    pktHdr.writeUInt32LE(0, 4);
    pktHdr.writeUInt32LE(frame.length, 8);
    pktHdr.writeUInt32LE(frame.length, 12);
    chunks.push(pktHdr, frame);
  }
  return Buffer.concat(chunks);
}

test('1. ACID SQLite 3 WAL persistence, parameterized queries, and store round-trip', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'garuda-sql-'));
  const statePath = path.join(tmpDir, 'state.json');
  const store1 = new GarudaStore(statePath);

  store1.addAlert({
    severity: 'critical',
    category: 'active_attack',
    attack_type: 'arp_spoof',
    title: 'SQLite WAL Persistence Test Alert',
    plain_explanation: 'Verifying ACID persistence across restarts.',
    what_to_do: 'Pin gateway MAC.',
    technical_evidence: null,
    related_ip: '192.168.1.1',
    related_mac: 'DE:AD:BE:EF:00:01',
  });
  store1.ledger.anchorMerkleRootEvm('TEST-LAN');
  store1.flushPersistence();

  const status = store1.sqlDb.getStatus();
  assert.equal(status.wal_mode, true);
  assert.equal(status.integrity_ok, true);
  assert.ok(status.tables.alerts >= 1);
  assert.ok(status.tables.ledger_blocks >= 2);
  assert.ok(status.tables.web3_anchor_queue >= 1);

  const critAlerts = store1.sqlDb.queryAlertsBySeverity('critical', 10);
  assert.ok(critAlerts.length >= 1);
  store1.sqlDb.close();

  // Re-open fresh store and verify full SQLite WAL hydration + Web3 queue recovery
  const store2 = new GarudaStore(statePath);
  assert.ok(store2.alerts.some((a) => a.title === 'SQLite WAL Persistence Test Alert'));
  assert.ok(store2.ledger.verifyIntegrity().valid);
  assert.ok(store2.ledger.anchorQueue.getAll().length >= 1);
  store2.sqlDb.close();

  // Verify standalone GarudaSqlDatabase cleanup
  const directDb = new GarudaSqlDatabase(path.join(tmpDir, 'direct.sqlite'));
  assert.equal(directDb.getStatus().integrity_ok, true);
  directDb.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('2. Binary L2-L7 PCAP decoder parses ARP, TCP XMAS, DNS DGA, and TLS 1.0 SNI/JA3', () => {
  // Frame 1: Spoofed ARP reply claiming gateway 192.168.1.1 with rogue MAC
  const arpPayload = Buffer.alloc(28);
  arpPayload.writeUInt16BE(1, 0); // Ethernet
  arpPayload.writeUInt16BE(0x0800, 2); // IPv4
  arpPayload[4] = 6;
  arpPayload[5] = 4;
  arpPayload.writeUInt16BE(2, 6); // ARP reply
  Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x99]).copy(arpPayload, 8);
  Buffer.from([192, 168, 1, 1]).copy(arpPayload, 14);
  Buffer.from([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).copy(arpPayload, 18);
  Buffer.from([192, 168, 1, 50]).copy(arpPayload, 24);
  const f1 = buildEthFrame([0xff, 0xff, 0xff, 0xff, 0xff, 0xff], [0xde, 0xad, 0xbe, 0xef, 0x00, 0x99], 0x0806, arpPayload);

  // Frame 2: TCP XMAS stealth scan (FIN+PSH+URG = 0x29)
  const tcpXmas = Buffer.alloc(20);
  tcpXmas.writeUInt16BE(54321, 0);
  tcpXmas.writeUInt16BE(445, 2);
  tcpXmas[12] = 0x50; // data offset 5 (20 bytes)
  tcpXmas[13] = 0x29; // FIN + PSH + URG
  const f2 = buildEthFrame(
    [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    0x0800,
    buildIpv4Packet(6, [192, 168, 1, 77], [192, 168, 1, 14], 64, tcpXmas),
  );

  // Frame 3: UDP DNS query for high-entropy DGA domain
  const dgaLabel = Buffer.from('xq9z7m4k2p8w1v6b3n5c');
  const tldLabel = Buffer.from('xyz');
  const dnsQuery = Buffer.concat([
    Buffer.from([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([dgaLabel.length]),
    dgaLabel,
    Buffer.from([tldLabel.length]),
    tldLabel,
    Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01]),
  ]);
  const udpHdr = Buffer.alloc(8);
  udpHdr.writeUInt16BE(51000, 0);
  udpHdr.writeUInt16BE(53, 2);
  udpHdr.writeUInt16BE(8 + dnsQuery.length, 4);
  const f3 = buildEthFrame(
    [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    0x0800,
    buildIpv4Packet(17, [192, 168, 1, 77], [1, 1, 1, 1], 128, Buffer.concat([udpHdr, dnsQuery])),
  );

  // Frame 4: TLS 1.0 ClientHello with SNI "legacy-bank.example.com"
  const sniHost = Buffer.from('legacy-bank.example.com', 'ascii');
  const sniExt = Buffer.alloc(9 + sniHost.length);
  sniExt.writeUInt16BE(0x0000, 0); // server_name ext
  sniExt.writeUInt16BE(5 + sniHost.length, 2);
  sniExt.writeUInt16BE(3 + sniHost.length, 4);
  sniExt[6] = 0; // host_name
  sniExt.writeUInt16BE(sniHost.length, 7);
  sniHost.copy(sniExt, 9);

  const clientHelloBody = Buffer.concat([
    Buffer.from([0x03, 0x01]), // TLS 1.0
    Buffer.alloc(32, 0xaa), // random
    Buffer.from([0x00]), // session id len
    Buffer.from([0x00, 0x02, 0x00, 0x2f]), // 1 cipher suite
    Buffer.from([0x01, 0x00]), // compression
    Buffer.from([(sniExt.length >> 8) & 0xff, sniExt.length & 0xff]),
    sniExt,
  ]);
  const hsHdr = Buffer.alloc(4);
  hsHdr[0] = 0x01; // ClientHello
  hsHdr[1] = 0;
  hsHdr.writeUInt16BE(clientHelloBody.length, 2);
  const tlsRec = Buffer.alloc(5);
  tlsRec[0] = 0x16; // Handshake
  tlsRec[1] = 0x03;
  tlsRec[2] = 0x01; // TLS 1.0
  tlsRec.writeUInt16BE(4 + clientHelloBody.length, 3);
  const tcpTls = Buffer.alloc(20);
  tcpTls.writeUInt16BE(55500, 0);
  tcpTls.writeUInt16BE(443, 2);
  tcpTls[12] = 0x50;
  tcpTls[13] = 0x18; // PSH+ACK
  const f4 = buildEthFrame(
    [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    0x0800,
    buildIpv4Packet(6, [192, 168, 1, 77], [93, 184, 216, 34], 64, Buffer.concat([tcpTls, tlsRec, hsHdr, clientHelloBody])),
  );

  // Verify single-frame parser fields
  const parsedTls = decodeEthernetFrame(f4);
  assert.ok(parsedTls);
  assert.equal(parsedTls.protocol, 'TLS');
  assert.equal(parsedTls.tls_version, 'TLS 1.0');
  assert.equal(parsedTls.tls_sni, 'legacy-bank.example.com');
  assert.ok(parsedTls.ja3_hash && parsedTls.ja3_hash.length === 32);

  // Verify full PCAP file ingestion into LivePacketIDS
  const pcap = buildPcapFile([f1, f2, f3, f4]);
  assert.equal(parsePcapBuffer(pcap).length, 4);

  const ids = new LivePacketIDS();
  const res = ids.ingestPcapBuffer(pcap, '192.168.1.1', '70:85:C2:44:10:01');
  assert.equal(res.packets_decoded, 4);
  const idsHit = new Set(res.detections.map((d) => d.vector_id));
  assert.ok(idsHit.has('arp_spoofing'), 'Expected ARP spoofing detection from binary PCAP');
  assert.ok(idsHit.has('stealth_port_scan'), 'Expected TCP XMAS scan detection from binary PCAP');
  assert.ok(idsHit.has('tls_downgrade_mitm_cert'), 'Expected TLS 1.0 downgrade detection from binary PCAP');
});

test('3. 3-model ML ensemble (IsolationForest + LOF + Welford/EWMA) achieves >= 0.90 holdout F1', () => {
  const ml = new BehavioralMLEngine();
  const quality = ml.evaluateModelQuality();
  assert.ok(quality.holdout_f1 >= 0.9, `Expected F1 >= 0.90, got ${quality.holdout_f1}`);
  assert.ok(quality.holdout_precision >= 0.9);
  assert.ok(quality.holdout_recall >= 0.85);
  assert.ok(quality.ensemble_models.some((m) => m.includes('LocalOutlierFactor')));
  assert.ok(quality.ensemble_models.some((m) => m.includes('EWMA')));
});

test('4. 7-layer fingerprinting defeats randomized MACs using passive HTTP User-Agent and IP TTL', () => {
  const iphone = fingerprintDevice({
    ip: '192.168.1.44',
    mac: 'DA:11:22:33:44:55', // LAA randomized MAC
    ttl: 64,
    http_user_agent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15',
  });
  assert.equal(iphone.is_randomized_mac, true);
  assert.equal(iphone.company, 'Apple');
  assert.match(iphone.device_name, /iPhone/i);
  assert.ok(iphone.evidence_layers.some((e) => e.includes('HTTP User-Agent')));

  const moto = fingerprintDevice({
    ip: '192.168.1.45',
    mac: 'DE:22:33:44:55:66',
    ttl: 64,
    http_user_agent: 'Mozilla/5.0 (Linux; Android 14; motorola edge 50 pro) AppleWebKit/537.36',
  });
  assert.equal(moto.company, 'Motorola');
  assert.match(moto.device_name, /Motorola/i);

  const hpOmen = fingerprintDevice({
    ip: '192.168.1.46',
    mac: 'E2:33:44:55:66:77',
    ttl: 128,
    http_user_agent: 'HP-OMEN-Gaming-Hub/11.0 (Windows NT 10.0; Win64; x64)',
  });
  assert.equal(hpOmen.company, 'HP');
  assert.match(hpOmen.device_name, /OMEN/i);
});

test('5. RFC 6962 consistency proof, Keccak-256 EVM ABI calldata, and Solidity contract exist', () => {
  const ledger = new ForensicLedger();
  ledger.ensureGenesis('UNIT-TEST');
  for (let i = 1; i <= 6; i++) {
    ledger.appendBlock('incident', `Test incident #${i}`, { seq: i });
  }
  const leaves = ledger.blocks.map((b) => b.payload_sha256);

  // Check multiple (oldSize, newSize) pairs including power-of-2 and non-power-of-2 sizes
  for (const [m, n] of [
    [1, 7],
    [2, 7],
    [3, 7],
    [4, 7],
    [5, 7],
  ]) {
    const oldRoot = computeRfc6962Mth(leaves.slice(0, m));
    const newRoot = computeRfc6962Mth(leaves.slice(0, n));
    const proof = generateRfc6962ConsistencyProof(leaves, m, n);
    assert.equal(verifyRfc6962ConsistencyProof(m, n, oldRoot, newRoot, proof), true);
    // Tampered root must fail verification
    assert.equal(verifyRfc6962ConsistencyProof(m, n, oldRoot, '0'.repeat(64), proof), false);
  }

  const cp = ledger.getConsistencyProof(3, 7);
  assert.ok(cp && cp.verified_locally === true);

  // Known Keccak-256 vector: keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
  assert.equal(keccak256Hex(''), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');

  const abi = encodeAnchorRootCalldata('0x' + 'ab'.repeat(32), 7, 'GARUDA-SOC');
  assert.match(abi.selector, /^0x[0-9a-f]{8}$/);
  assert.ok(abi.calldata.startsWith(abi.selector));
  assert.ok(abi.byte_length >= 164);

  const solPath = path.resolve(process.cwd(), 'contracts/GarudaAttestation.sol');
  assert.equal(fs.existsSync(solPath), true);
  assert.match(fs.readFileSync(solPath, 'utf-8'), /function anchorRoot\(/);
});

test('6. Real RFC 6238 TOTP MFA generation and constant-time verification', () => {
  const secret = generateBase32Secret(20);
  assert.match(secret, /^[A-Z2-7]{32}$/);
  const now = 1710000000000;
  const code = generateTotpCode(secret, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(secret, code, { timestampMs: now, window: 1 }), true);
  assert.equal(verifyTotpCode(secret, code, { timestampMs: now + 30_000, window: 1 }), true);
  assert.equal(verifyTotpCode(secret, '000000' === code ? '111111' : '000000', { timestampMs: now, window: 0 }), false);
  assert.ok(buildOtpAuthUri('admin@garuda.local', secret).startsWith('otpauth://totp/'));
});

test('7. 14-rule YARA engine, Shannon entropy packed-binary detection, CIDR/timed firewall, and SIEM CEF', () => {
  const rules = parseYaraRulesFile();
  assert.ok(rules.length >= 14, `Expected >= 14 YARA rules, found ${rules.length}`);

  // High-entropy packed script detection
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'garuda-yara-'));
  const packedPath = path.join(tmpDir, 'dropper.sh');
  fs.writeFileSync(packedPath, crypto.randomBytes(6144));
  assert.ok(computeBufferEntropy(fs.readFileSync(packedPath)) > 7.5);
  const entropyScan = scanDirectoryWithYara(packedPath, rules);
  assert.ok(entropyScan.findings.some((f) => f.engine === 'shannon_entropy_heuristics'));

  // New YARA rule match (container escape)
  const escapePath = path.join(tmpDir, 'breakout.sh');
  fs.writeFileSync(escapePath, '#!/bin/sh\nnsenter --target 1 --mount --uts --ipc --net --pid /bin/sh\n');
  const yaraScan = scanDirectoryWithYara(escapePath, rules);
  assert.ok(yaraScan.findings.some((f) => f.name === 'GARUDA_Container_Escape'));
  fs.rmSync(tmpDir, { recursive: true, force: true });

  // CIDR + timed firewall quarantine
  assert.equal(isValidStrictIpv4OrCidr('192.168.55.0/24'), true);
  assert.equal(isValidStrictIpv4OrCidr('192.168.55.1; rm -rf /'), false);
  process.env.GARUDA_FIREWALL_DRY_RUN = 'true';
  const cidrRes = enforceFirewallBlockIp('203.0.113.0/24', 'C2 subnet');
  assert.equal(cidrRes.target, '203.0.113.0/24');
  const q = scheduleAutoUnblock('203.0.113.99', 15, 'Timed test', () => {});
  assert.equal(q.ttl_minutes, 15);
  assert.ok(getActiveTimedQuarantines().some((e) => e.target === '203.0.113.99'));
  cancelScheduledUnblock('203.0.113.99');

  // SIEM CEF formatting
  const tmpStoreDir = fs.mkdtempSync(path.join(os.tmpdir(), 'garuda-cef-'));
  const st = new GarudaStore(path.join(tmpStoreDir, 'state.json'));
  st.addAlert({
    severity: 'critical',
    category: 'active_attack',
    attack_type: 'dns_hijack',
    title: 'DNS Hijacking | Rogue Resolver',
    plain_explanation: 'Resolver mismatch detected',
    what_to_do: 'Use DoH',
    technical_evidence: null,
    related_ip: '192.168.1.99',
    related_mac: 'DE:AD:BE:EF:12:34',
  });
  const cef = st.toSiemCefLogs(10);
  assert.ok(cef.length >= 1);
  assert.ok(cef[0].startsWith('CEF:0|GARUDA|ZenithSOC|10.0|dns_hijack|'));
  st.sqlDb.close();
  fs.rmSync(tmpStoreDir, { recursive: true, force: true });
});

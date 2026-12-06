import test from 'node:test';
import assert from 'node:assert/strict';
import {
  enforceEmergencyLockdown,
  enforceFirewallBlockIp,
  enforceFirewallUnblockIp,
  enforceStaticGatewayArpPin,
} from './firewallManager';
import { LivePacketIDS, parseTcpdumpLine } from './packetIds';
import { ForensicLedger, rfc6962LeafHash, rfc6962NodeHash, verifyMerkleProof } from './ledger';
import { buildAwsSigV4Headers } from './awsDispatcher';
import { computeRobustMadZScore, BehavioralMLEngine } from './mlEngine';
import { buildOpenApiSpec } from './openApiSpec';
import { inspectRunningProcesses } from './osProbes';

test('Active OS Firewall Manager validates strict IPv4/MAC and rejects injection/loopback inputs', () => {
  process.env.GARUDA_FIREWALL_DRY_RUN = 'true';
  try {
    const blockRes = enforceFirewallBlockIp('192.168.1.109', 'ARP spoof attacker');
    assert.equal(blockRes.action, 'block');
    assert.equal(blockRes.target, '192.168.1.109');
    assert.match(blockRes.command_used, /(iptables|netsh|pfctl)/);

    const unblockRes = enforceFirewallUnblockIp('192.168.1.109');
    assert.equal(unblockRes.action, 'unblock');

    const lockOn = enforceEmergencyLockdown(true);
    assert.equal(lockOn.action, 'lockdown_on');

    const arpPin = enforceStaticGatewayArpPin('192.168.1.1', '70:85:C2:44:10:01');
    assert.equal(arpPin.action, 'arp_pin');
    assert.match(arpPin.command_used, /arp -s 192\.168\.1\.1/);

    assert.throws(() => enforceFirewallBlockIp('192.168.1.1; rm -rf /'), /Invalid IPv4/);
    assert.throws(() => enforceFirewallBlockIp('127.0.0.1'), /Refusing to block loopback/);
    assert.throws(() => enforceStaticGatewayArpPin('192.168.1.1', 'BAD-MAC'), /Invalid gateway/);
  } finally {
    delete process.env.GARUDA_FIREWALL_DRY_RUN;
  }
});

test('LivePacketIDS parses tcpdump frames and detects live ARP spoofing, stealth XMAS scans, and DGA DNS', () => {
  const parsedArp = parseTcpdumpLine('12:00:01.123 ARP, Reply 192.168.1.1 is-at de:ad:be:ef:00:01, length 46');
  assert.equal(parsedArp?.protocol, 'ARP');
  assert.equal(parsedArp?.src_ip, '192.168.1.1');
  assert.equal(parsedArp?.src_mac, 'DE:AD:BE:EF:00:01');

  const parsedSyn = parseTcpdumpLine('12:00:02.456 IP 192.168.1.88.54321 > 192.168.1.14.445: Flags [S], seq 123');
  assert.equal(parsedSyn?.protocol, 'TCP');
  assert.equal(parsedSyn?.dst_port, 445);
  assert.equal(parsedSyn?.tcp_flags, 'S');

  const ids = new LivePacketIDS();
  const received: string[] = [];
  ids.onDetection((d) => received.push(d.vector_id));

  // Establish baseline gateway MAC then spoof it
  ids.ingestPacket({ timestamp_ms: Date.now(), protocol: 'ARP', src_ip: '192.168.1.1', src_mac: '70:85:C2:44:10:01' });
  const arpHits = ids.ingestPacket(
    { timestamp_ms: Date.now(), protocol: 'ARP', src_ip: '192.168.1.1', src_mac: 'DE:AD:BE:EF:00:01' },
    '192.168.1.1',
    '70:85:C2:44:10:01',
  );
  assert.ok(arpHits.some((h) => h.vector_id === 'arp_spoofing'));

  // Stealth XMAS TCP scan frame
  const scanHits = ids.ingestPacket({
    timestamp_ms: Date.now(),
    protocol: 'TCP',
    src_ip: '192.168.1.88',
    dst_ip: '192.168.1.14',
    dst_port: 445,
    tcp_flags: 'FPU',
  });
  assert.ok(scanHits.some((h) => h.vector_id === 'stealth_port_scan'));

  // DGA DNS query frame
  const dnsHits = ids.ingestPacket({
    timestamp_ms: Date.now(),
    protocol: 'DNS',
    src_ip: '192.168.1.94',
    domain: 'xk9q2z7m4p1w8v3b6n5c0r4t.badc2.xyz',
  });
  assert.ok(dnsHits.some((h) => h.vector_id === 'dga_botnet_domain'));
  assert.ok(received.includes('arp_spoofing'));
});

test('ForensicLedger enforces RFC 6962 domain separation and Web3AnchorRetryQueue exponential backoff', async () => {
  const leafA = 'a'.repeat(64);
  const leafB = 'b'.repeat(64);
  assert.notEqual(rfc6962LeafHash(leafA), leafA);
  assert.notEqual(rfc6962NodeHash(leafA, leafB), rfc6962LeafHash(leafA));

  const ledger = new ForensicLedger();
  ledger.ensureGenesis('Test-LAN');
  ledger.appendBlock('alert_arp_spoofing', 'ARP spoof detected', { ip: '192.168.1.1' });
  ledger.appendBlock('alert_ssrf', 'SSRF IMDS blocked', { ip: '10.0.0.5' });

  const proof = ledger.getBlockMerkleProof(1);
  assert.ok(proof);
  assert.equal(proof.verified_locally, true);
  assert.equal(verifyMerkleProof(proof.leaf_hash, proof.proof, proof.merkle_root), true);

  const anchor = ledger.anchorMerkleRootEvm('Test-LAN');
  assert.equal(anchor.queue_item.status, 'queued');
  const retryResult = await ledger.anchorQueue.processPending('');
  assert.equal(retryResult.processed, 1);
  assert.equal(retryResult.retrying, 1);
  assert.equal(retryResult.queue[0].status, 'retry_backoff');
  assert.equal(retryResult.queue[0].attempts, 1);
});

test('AWS SigV4 Header Signer, Robust MAD ML, Live Process HIDS, and OpenAPI 3.1 Spec work cleanly', () => {
  const headers = buildAwsSigV4Headers({
    method: 'POST',
    host: 'securityhub.ap-south-1.amazonaws.com',
    path: '/findings/import',
    region: 'ap-south-1',
    service: 'securityhub',
    payload: '{"Findings":[]}',
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    now: new Date('2026-12-05T12:00:00Z'),
  });
  assert.match(headers.Authorization, /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261205\/ap-south-1\/securityhub\/aws4_request/);
  assert.ok(headers['X-Amz-Date'] === '20261205T120000Z');

  const madZ = computeRobustMadZScore([5, 6, 5, 7, 6, 5, 6], 95);
  assert.ok(madZ > 10, `Expected high robust MAD Z-score, got ${madZ}`);

  const ml = new BehavioralMLEngine();
  const cal = ml.applyFalsePositiveCalibration('AA:BB:CC:DD:EE:FF');
  assert.equal(cal.dampened_count, 1);

  const procScan = inspectRunningProcesses();
  assert.ok(procScan.processes_inspected >= 1);

  const spec = buildOpenApiSpec();
  assert.equal(spec.openapi, '3.1.0');
  assert.ok(Object.keys(spec.paths).length >= 25);
});

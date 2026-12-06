import test from 'node:test';
import assert from 'node:assert/strict';
import { ForensicLedger, verifyMerkleProof } from './ledger';
import { analyzeDomainDga, BehavioralMLEngine } from './mlEngine';
import {
  buildSecurityAdvice,
  clampSubnetToSafe24,
  correlateAttackCampaigns,
  detectProxyArp,
  parseVpcFlowLogs,
  SAMPLE_VPC_FLOW_LOGS,
  toAwsSecurityHubAsff,
} from './securityLogic';

test('ForensicLedger creates valid Ed25519 hash-chain and verifies Merkle inclusion proofs', () => {
  const ledger = new ForensicLedger();
  ledger.ensureGenesis('Test_WiFi_5G');
  ledger.appendBlock('arp_spoof', 'Gateway ARP anomaly', { ip: '192.168.1.109' });
  ledger.appendBlock('posture_seal', 'Manual posture seal', { score: 94 });

  const integrity = ledger.verifyIntegrity();
  assert.equal(integrity.valid, true);
  assert.equal(integrity.blocks_checked, 3);
  assert.equal(integrity.signature_alg, 'Ed25519');

  const proof = ledger.getBlockMerkleProof(1);
  assert.ok(proof);
  assert.equal(proof.verified_locally, true);
  assert.equal(verifyMerkleProof(proof.leaf_hash, proof.proof, proof.merkle_root), true);

  // Tampering a payload must break verification
  ledger.blocks[1].payload_json = '{"ip":"tampered"}';
  const tampered = ledger.verifyIntegrity();
  assert.equal(tampered.valid, false);
  assert.equal(tampered.tampered_blocks.length, 1);
  assert.ok(tampered.tampered_blocks[0].issues.includes('payload_modified'));
});

test('DGA classifier distinguishes benign human domains from high-entropy botnet domains', () => {
  const benign = analyzeDomainDga('google.com');
  assert.equal(benign.verdict, 'benign');
  assert.ok(benign.dga_probability < 0.42);

  const dga = analyzeDomainDga('xk9q2z7m4p1w8v3nb6df.ru');
  assert.equal(dga.verdict, 'malicious_dga');
  assert.ok(dga.dga_probability >= 0.72);
});

test('BehavioralMLEngine flags injected C2 beacon anomaly as critical', () => {
  const ml = new BehavioralMLEngine();
  const devices = [
    {
      mac: 'AA:BB:CC:DD:EE:01',
      ip: '192.168.1.14',
      display_name: 'Workstation',
      real_name: 'Workstation',
      is_safe: true,
      is_online: true,
      is_randomized_mac: false,
      latency_ms: 4,
      vendor: 'Apple',
    },
    {
      mac: 'B8:27:EB:88:11:09',
      ip: '192.168.1.94',
      display_name: 'xk9q2z7m4p1w-iot',
      real_name: 'xk9q2z7m4p1w-iot',
      is_safe: false,
      is_online: true,
      is_randomized_mac: false,
      latency_ms: 148,
      vendor: 'Raspberry Pi',
    },
  ];
  ml.injectSimulatedAnomaly('B8:27:EB:88:11:09', {
    latency_zscore: 0.88,
    dns_entropy_norm: 0.91,
    beacon_regularity: 0.96,
  });

  const summary = ml.evaluateSnapshot(devices, [
    { related_mac: 'B8:27:EB:88:11:09', resolved: false, severity: 'critical' },
  ]);
  assert.equal(summary.status_label, 'Critical Anomaly');
  assert.ok(summary.network_anomaly_score >= 70);
  assert.equal(summary.device_scores[0].risk_level, 'critical');
});

test('Capability probe clamps large /16 subnets and detects Proxy-ARP', () => {
  const clamped = clampSubnetToSafe24('10.20.0.0/16', '10.20.4.55');
  assert.equal(clamped.clamped, true);
  assert.equal(clamped.safeCidr, '10.20.4.0/24');

  const proxy = detectProxyArp(
    [
      ['10.20.4.1', 'AA:BB:CC:00:00:01'],
      ['10.20.4.2', 'AA:BB:CC:00:00:01'],
      ['10.20.4.3', 'AA:BB:CC:00:00:01'],
    ],
    'AA:BB:CC:00:00:01',
  );
  assert.equal(proxy.proxy_arp_detected, true);
  assert.equal(proxy.shared_ip_count, 3);
});

test('AWS VPC flow log parser and Purple-Team campaign correlator detect multi-stage threats', () => {
  const vpc = parseVpcFlowLogs(SAMPLE_VPC_FLOW_LOGS);
  assert.equal(vpc.records_parsed, 7);
  assert.equal(vpc.findings_count, 2);

  const asff = toAwsSecurityHubAsff({
    id: 7,
    severity: 'critical',
    attack_type: 'arp_spoof',
    title: 'ARP Spoof',
  });
  assert.equal(asff.SchemaVersion, '2018-10-08');
  assert.equal(asff.Severity.Label, 'CRITICAL');

  const correlated = correlateAttackCampaigns([
    { severity: 'critical', category: 'active_attack', attack_type: 'arp_spoof', title: 'ARP Spoof', related_ip: '192.168.1.109', created_at: '2026-12-04T10:00:00Z' },
    { severity: 'critical', category: 'active_attack', attack_type: 'dns_hijack', title: 'DNS Hijack', related_ip: '185.220.101.45', created_at: '2026-12-04T10:00:05Z' },
  ]);
  assert.ok(correlated.campaigns_detected >= 2);
  assert.equal(correlated.timeline_events, 2);
});

test('Security advisor lowers safety score on open Wi-Fi without VPN', () => {
  const advice = buildSecurityAdvice(
    { encryption_grade: 'None', is_public_or_untrusted: true, vpn_active: false },
    [{ is_safe: true, is_online: true }],
    [],
    { threats_found: 0 },
    { enabled: true },
    { network_anomaly_score: 12 },
  );
  assert.ok(advice.safety_score < 50);
  assert.equal(advice.safety_label, 'At Risk');
  assert.ok(advice.recommendations.some((r) => r.id === 'enable-vpn'));
});

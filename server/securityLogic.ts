import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export interface GarudaRules {
  schema_version: string;
  updated_at: string;
  dga_entropy_threshold: number;
  beacon_cv_threshold: number;
  max_active_sweep_prefix: number;
  max_active_sweep_hosts: number;
  proxy_arp_min_shared_ips: number;
  campus_ssid_hints: string[];
  port_os_signatures: Record<string, { os: string; device_type: string }>;
  ttl_os_profiles: Record<string, string>;
  vpc_suspicious_ports: number[];
}

export const SAMPLE_VPC_FLOW_LOGS = `2 123456789012 eni-0a1b2c3d4e5f60001 198.51.100.42 10.0.1.25 51234 22 6 4 240 1763710001 1763710010 REJECT OK
2 123456789012 eni-0a1b2c3d4e5f60001 198.51.100.42 10.0.1.25 51235 23 6 4 240 1763710002 1763710011 REJECT OK
2 123456789012 eni-0a1b2c3d4e5f60001 198.51.100.42 10.0.1.25 51236 3389 6 4 240 1763710003 1763710012 REJECT OK
2 123456789012 eni-0a1b2c3d4e5f60001 198.51.100.42 10.0.1.25 51237 4444 6 4 240 1763710004 1763710013 REJECT OK
2 123456789012 eni-0a1b2c3d4e5f60001 198.51.100.42 10.0.1.25 51238 5555 6 4 240 1763710005 1763710014 REJECT OK
2 123456789012 eni-0a1b2c3d4e5f60001 10.0.1.25 203.0.113.99 49152 4444 6 1250 18500000 1763710015 1763710045 ACCEPT OK
2 123456789012 eni-0a1b2c3d4e5f60001 10.0.1.25 52.94.236.248 49200 443 6 18 14200 1763710020 1763710028 ACCEPT OK`;

export function loadRulesManifest(): GarudaRules {
  const rulesPath = path.resolve(process.cwd(), 'rules/garuda_rules_v5.json');
  try {
    return JSON.parse(fs.readFileSync(rulesPath, 'utf-8')) as GarudaRules;
  } catch {
    return {
      schema_version: '5.0.0',
      updated_at: new Date().toISOString(),
      dga_entropy_threshold: 3.5,
      beacon_cv_threshold: 0.15,
      max_active_sweep_prefix: 24,
      max_active_sweep_hosts: 254,
      proxy_arp_min_shared_ips: 3,
      campus_ssid_hints: ['campus', 'university', 'eduroam', 'guest', 'corp', 'enterprise'],
      port_os_signatures: {},
      ttl_os_profiles: { '64': 'Linux / Android / iOS / macOS', '128': 'Windows', '255': 'Network Router' },
      vpc_suspicious_ports: [22, 23, 3389, 4444, 5555, 6667, 1337, 31337],
    };
  }
}

export function clampSubnetToSafe24(
  subnetCidr: string,
  localIp?: string,
  minPrefix = 24,
): { safeCidr: string; clamped: boolean } {
  const match = /^(\d+\.\d+\.\d+)\.\d+\/(\d+)$/.exec((subnetCidr || '').trim());
  if (!match) {
    if (localIp && localIp.includes('.')) {
      const oct = localIp.split('.');
      return { safeCidr: `${oct[0]}.${oct[1]}.${oct[2]}.0/24`, clamped: true };
    }
    return { safeCidr: '192.168.1.0/24', clamped: false };
  }
  const prefix = parseInt(match[2], 10);
  if (prefix < minPrefix) {
    const anchor = localIp && localIp !== '127.0.0.1' ? localIp : `${match[1]}.0`;
    const oct = anchor.split('.');
    return { safeCidr: `${oct[0]}.${oct[1]}.${oct[2]}.0/${minPrefix}`, clamped: true };
  }
  return { safeCidr: subnetCidr, clamped: false };
}

export function detectProxyArp(
  arpEntries: Array<[string, string]>,
  gatewayMac?: string,
  minShared = 3,
) {
  const macToIps = new Map<string, Set<string>>();
  for (const [ip, rawMac] of arpEntries) {
    const m = (rawMac || '').toUpperCase().trim();
    if (!m || m === '00:00:00:00:00:00' || m === 'FF:FF:FF:FF:FF:FF') continue;
    if (!macToIps.has(m)) macToIps.set(m, new Set());
    macToIps.get(m)!.add(ip);
  }
  if (macToIps.size === 0) {
    return { proxy_arp_detected: false, proxy_mac: null as string | null, shared_ip_count: 0 };
  }
  let topMac = '';
  let topCount = 0;
  for (const [m, ips] of macToIps.entries()) {
    if (ips.size > topCount) {
      topMac = m;
      topCount = ips.size;
    }
  }
  const isGwMatch = Boolean(gatewayMac && topMac === gatewayMac.toUpperCase());
  const detected = topCount >= minShared && (isGwMatch || topCount >= minShared + 2);
  return {
    proxy_arp_detected: detected,
    proxy_mac: detected ? topMac : null,
    shared_ip_count: detected ? topCount : 0,
  };
}

export function probeNetworkEnvironment(
  netInfo: {
    ssid: string;
    subnet_cidr: string;
    local_ip: string;
    gateway_mac: string;
    vpn_active: boolean;
    vpn_interface: string | null;
  },
  arpEntries: Array<[string, string]>,
  rules: GarudaRules,
) {
  const ssid = (netInfo.ssid || '').toLowerCase();
  const { safeCidr, clamped } = clampSubnetToSafe24(
    netInfo.subnet_cidr,
    netInfo.local_ip,
    rules.max_active_sweep_prefix,
  );
  const proxy = detectProxyArp(arpEntries, netInfo.gateway_mac, rules.proxy_arp_min_shared_ips);
  const isCampus = rules.campus_ssid_hints.some((h) => ssid.includes(h));
  const isEnterprise = isCampus || clamped || proxy.proxy_arp_detected;

  let mode: string;
  let label: string;
  let plain_summary: string;
  let active_plugins: string[];
  let skipped_plugins: string[];

  if (netInfo.vpn_active) {
    mode = 'vpn_protected';
    label = `VPN Protected (${netInfo.vpn_interface || 'Encrypted Tunnel'})`;
    plain_summary =
      'An active VPN tunnel is encrypting your traffic. GARUDA automatically skips noisy LAN ARP sweeps and focuses on host firewall, DNS leak, and behavioral ML checks.';
    active_plugins = ['os_arp_cache', 'oui_randomized_mac', 'ttl_os_fusion', 'ml_behavioral', 'host_malware'];
    skipped_plugins = ['active_arp_sweep', 'mdns_multicast', 'ssdp_multicast'];
  } else if (isEnterprise) {
    mode = 'campus_safe';
    label = 'Campus / Enterprise Safe Mode';
    plain_summary = `Large or managed Wi-Fi detected. GARUDA capped scanning to ${safeCidr}, enabled the Proxy-ARP false-positive shield, and activated Randomized-MAC + TTL OS fusion.`;
    active_plugins = ['os_arp_cache', 'safe_24_sweep', 'oui_randomized_mac', 'ttl_os_fusion', 'proxy_arp_shield', 'ml_behavioral'];
    skipped_plugins = ['full_cidr_sweep'];
  } else {
    mode = 'home_lan';
    label = 'Home / Private LAN Mode';
    plain_summary =
      'Private local network detected. All 5 discovery layers (mDNS, SSDP, DHCP, NetBIOS/rDNS, OUI+TTL) and live ARP/IDS sensors are running at full precision.';
    active_plugins = ['mdns_multicast', 'ssdp_multicast', 'dhcp_passive', 'netbios_rdns', 'oui_randomized_mac', 'ttl_os_fusion', 'ml_behavioral'];
    skipped_plugins = [];
  }

  return {
    mode,
    label,
    plain_summary,
    original_cidr: netInfo.subnet_cidr,
    effective_cidr: safeCidr,
    cidr_clamped: clamped,
    vpn_active: netInfo.vpn_active,
    vpn_interface: netInfo.vpn_interface,
    proxy_arp_detected: proxy.proxy_arp_detected,
    proxy_arp_shared_ips: proxy.shared_ip_count,
    allow_active_sweep: !netInfo.vpn_active,
    active_plugins,
    skipped_plugins,
    rules_version: rules.schema_version,
    ssid: netInfo.ssid,
    proxy_arp_suppressed_events: 0,
    plugin_health: { status: 'healthy', active: active_plugins.length },
  };
}

export function buildSecurityAdvice(
  netInfo: {
    encryption_grade: string;
    is_public_or_untrusted: boolean;
    vpn_active: boolean;
  },
  devices: Array<{ is_safe: boolean; is_online: boolean }>,
  activeAlerts: Array<{ resolved: boolean; severity: string; category: string }>,
  malwareSummary: { threats_found: number },
  firewallStatus: { enabled: boolean },
  mlSummary?: { network_anomaly_score: number },
) {
  let score = 100;
  const recommendations: Array<{
    id: string;
    priority: string;
    title: string;
    why_it_matters: string;
    simple_step: string;
    safe_for: string;
  }> = [];

  const encGrade = netInfo.encryption_grade || 'Good';
  const isPublic = Boolean(netInfo.is_public_or_untrusted);
  const vpnOn = Boolean(netInfo.vpn_active);
  const unverifiedCount = devices.filter((d) => !d.is_safe && d.is_online).length;
  const unresolved = activeAlerts.filter((a) => !a.resolved);
  const criticalAlerts = unresolved.filter((a) => a.severity === 'critical');
  const activeAttacks = unresolved.filter((a) => a.category === 'active_attack');
  const passiveRisks = unresolved.filter((a) => a.category === 'passive_risk');
  const malwareThreats = Number(malwareSummary.threats_found || 0);
  const fwOn = Boolean(firewallStatus.enabled);
  const mlPeak = Number(mlSummary?.network_anomaly_score || 0);

  if (encGrade === 'None') score -= vpnOn ? 22 : 45;
  else if (encGrade === 'Weak') score -= vpnOn ? 14 : 28;
  else if (encGrade === 'Good') score -= 4;

  if (isPublic && !vpnOn) score -= 14;
  if (!fwOn) score -= 12;
  score -= Math.min(18, unverifiedCount * 4);
  score -= Math.min(35, criticalAlerts.length * 22);
  score -= Math.min(12, passiveRisks.length * 5);
  score -= Math.min(30, malwareThreats * 18);
  if (mlPeak >= 70) score -= 18;
  else if (mlPeak >= 45) score -= 8;
  score = Math.max(5, Math.min(100, Math.round(score)));

  let label: string;
  let headline: string;
  if (score >= 82 && criticalAlerts.length === 0 && malwareThreats === 0 && mlPeak < 70) {
    label = 'Protected';
    headline = 'Your network, AI behavioral baseline, and device shield look healthy. Safe for everyday banking and logins.';
  } else if (score >= 55 && activeAttacks.length === 0 && malwareThreats === 0) {
    label = 'Caution Needed';
    headline = 'A few quick steps below will close passive eavesdropping gaps and verify unknown devices.';
  } else {
    label = 'At Risk';
    headline = 'Pause sensitive banking or passwords until you resolve the urgent security alerts below.';
  }

  if (activeAttacks.length > 0) {
    recommendations.push({
      id: 'stop-active-attack',
      priority: 'urgent',
      title: 'Active Network Attack Detected — Isolate or Pin Router Now',
      why_it_matters: 'Someone on this network is actively trying to impersonate your router, hijack DNS, or probe your ports.',
      simple_step: "Turn off Wi-Fi (switch to 4G/5G), or use GARUDA's 'Pin Router Against MITM' & Firewall IP Block immediately.",
      safe_for: 'Banking, OTPs & Account Passwords',
    });
  }

  if (mlPeak >= 65) {
    recommendations.push({
      id: 'inspect-ml-anomaly',
      priority: 'urgent',
      title: `AI Detected High Behavioral Anomaly (${Math.round(mlPeak)}/100)`,
      why_it_matters: "GARUDA's IsolationForest ensemble spotted robotic beaconing, latency relay spikes, or randomized DGA traffic.",
      simple_step: 'Open the AI & Ledger tab to inspect the top contributing factors and block the flagged device if unrecognized.',
      safe_for: 'Early Zero-Day & C2 Defense',
    });
  }

  if (malwareThreats > 0) {
    recommendations.push({
      id: 'clean-malware',
      priority: 'urgent',
      title: `Remove ${malwareThreats} Detected Malware / Suspicious Process Finding(s)`,
      why_it_matters: 'Even a secure Wi-Fi cannot protect you if malicious software is already running on your computer.',
      simple_step: "Open GARUDA's Virus & Firewall Shield, delete/quarantine flagged files, and stop suspicious processes.",
      safe_for: 'Device Integrity & Stored Passwords',
    });
  }

  if ((encGrade === 'None' || encGrade === 'Weak' || isPublic) && !vpnOn) {
    recommendations.push({
      id: 'enable-vpn',
      priority: 'urgent',
      title: 'Turn On a Trusted VPN to Stop Passive Eavesdropping',
      why_it_matters: 'On open or shared Wi-Fi, silent listeners can observe unencrypted browsing without sending a single packet.',
      simple_step: 'Connect to Proton VPN, Mullvad, or Cloudflare WARP before signing into any accounts.',
      safe_for: 'Public Wi-Fi Privacy',
    });
  }

  if (!fwOn) {
    recommendations.push({
      id: 'enable-firewall',
      priority: 'recommended',
      title: 'Turn On Your System Firewall',
      why_it_matters: 'Without a firewall, other devices on the same Wi-Fi can reach open ports and file shares on your computer.',
      simple_step: "Open GARUDA's Virus & Firewall tab and activate 1-Click Public Wi-Fi Lockdown.",
      safe_for: 'Blocking Local Intruders',
    });
  }

  if (unverifiedCount > 0) {
    recommendations.push({
      id: 'verify-devices',
      priority: 'recommended',
      title: `Verify ${unverifiedCount} Unmarked Device${unverifiedCount === 1 ? '' : 's'}`,
      why_it_matters: "Marking your own devices as Safe calibrates GARUDA's ML baseline and catches intruders the moment they join.",
      simple_step: "Open Devices, verify each real name, and click 'Mark Safe' on the ones you own.",
      safe_for: 'Home & Office Access Control',
    });
  }

  recommendations.push({
    id: 'encrypted-dns',
    priority: 'good_habit',
    title: 'Keep Encrypted DNS (1.1.1.1 / 9.9.9.9) & HTTPS-Only Enabled',
    why_it_matters: 'Encrypted DNS stops passive snoops and rogue routers from seeing or tampering with website lookups.',
    simple_step: "Enable 'Secure DNS (DNS-over-HTTPS)' in your browser and OS settings, and use Signal/WhatsApp for sensitive chats.",
    safe_for: 'Private Browsing & Messaging',
  });

  let activity_guide;
  if (activeAttacks.length > 0 || malwareThreats > 0 || mlPeak >= 70 || (encGrade === 'None' && !vpnOn)) {
    activity_guide = [
      { activity: 'Online Banking, UPI & Payments', status: 'avoid', note: 'Switch to mobile 4G/5G data or resolve urgent alerts first.' },
      { activity: 'Work & Email Passwords', status: 'avoid', note: 'Do not enter credentials until threats are cleared and VPN is active.' },
      { activity: 'WhatsApp / Signal Encrypted Calls', status: 'caution', note: 'Contents stay end-to-end encrypted, though network metadata is exposed.' },
      { activity: 'News & Video Streaming', status: 'caution', note: 'Stick strictly to HTTPS websites; avoid downloading executables.' },
    ];
  } else if (isPublic || encGrade === 'Weak' || !fwOn) {
    activity_guide = [
      { activity: 'Online Banking, UPI & Payments', status: 'caution', note: "Use a trusted VPN or your phone's mobile data." },
      { activity: 'Work & Email Passwords', status: 'caution', note: 'Enable VPN + verify the browser HTTPS padlock.' },
      { activity: 'WhatsApp / Signal Encrypted Calls', status: 'safe', note: 'Protected by end-to-end encryption.' },
      { activity: 'Local Printer & File Sharing', status: 'avoid', note: 'Keep file sharing off on shared Wi-Fi or while Firewall is off.' },
    ];
  } else {
    activity_guide = [
      { activity: 'Online Banking, UPI & Payments', status: 'safe', note: 'Encrypted private network with active firewall & clean ML baseline.' },
      { activity: 'Work & Email Passwords', status: 'safe', note: 'Protected by Wi-Fi encryption and HTTPS.' },
      { activity: 'WhatsApp / Signal Encrypted Calls', status: 'safe', note: 'Double-protected by Wi-Fi encryption and end-to-end encryption.' },
      {
        activity: 'Local Printer & Smart TV Sharing',
        status: unverifiedCount === 0 ? 'safe' : 'caution',
        note: 'Safe once all connected devices are marked Safe.',
      },
    ];
  }

  return {
    safety_score: score,
    safety_label: label,
    headline,
    recommendations,
    activity_guide,
    passive_honesty_note:
      "How GARUDA handles Passive Attacks honestly: Active attacks (ARP spoofing, Rogue DHCP, DNS hijacking, port scans, C2 beaconing) emit packets or timing anomalies that GARUDA's live IDS + IsolationForest ML engine catch in real time. A 100% silent RF sniffer transmits zero packets and cannot be seen by any single laptop — so GARUDA defends against passive sniffing by detecting open/weak Wi-Fi, flagging cleartext traffic, verifying VPN & DoH DNS, and sealing critical forensic evidence into an Ed25519 Merkle ledger.",
  };
}

export function toAwsSecurityHubAsff(alert: {
  id?: number | string;
  severity?: string;
  category?: string;
  attack_type?: string;
  title?: string;
  plain_explanation?: string;
  what_to_do?: string;
  related_ip?: string | null;
  related_mac?: string | null;
}) {
  const accountId = process.env.AWS_ACCOUNT_ID || '123456789012';
  const region = process.env.AWS_REGION || 'ap-south-1';
  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const sev = (alert.severity || 'warning').toLowerCase();
  const severityObj =
    sev === 'critical'
      ? { Label: 'CRITICAL', Normalized: 90 }
      : sev === 'high' || sev === 'warning'
        ? { Label: 'HIGH', Normalized: 70 }
        : sev === 'medium'
          ? { Label: 'MEDIUM', Normalized: 45 }
          : { Label: 'INFORMATIONAL', Normalized: 10 };

  return {
    SchemaVersion: '2018-10-08',
    Id: `garuda-${alert.id ?? crypto.randomBytes(6).toString('hex')}`,
    ProductArn: `arn:aws:securityhub:${region}:${accountId}:product/${accountId}/default`,
    GeneratorId: 'garuda-v5-edge-sensor',
    AwsAccountId: accountId,
    Types: [`TTPs/Network/${alert.attack_type || 'anomaly'}`],
    CreatedAt: nowIso,
    UpdatedAt: nowIso,
    Severity: severityObj,
    Title: alert.title || 'GARUDA Network Security Finding',
    Description: alert.plain_explanation || 'Suspicious network activity detected by GARUDA edge sensor.',
    Remediation: {
      Recommendation: {
        Text: alert.what_to_do || 'Inspect the flagged host and isolate if unauthorized.',
      },
    },
    Resources: [
      {
        Type: 'Other',
        Id: `lan-host:${alert.related_ip || '127.0.0.1'}`,
        Details: {
          Other: {
            IpAddress: String(alert.related_ip || '127.0.0.1'),
            MacAddress: String(alert.related_mac || '00:00:00:00:00:00'),
            Category: String(alert.category || 'active_attack'),
          },
        },
      },
    ],
    RecordState: 'ACTIVE',
    Workflow: { Status: 'NEW' },
  };
}

export function parseVpcFlowLogs(rawLogs: string, suspiciousPortsList = [22, 23, 3389, 4444, 5555]) {
  const suspiciousPorts = new Set(suspiciousPortsList);
  let parsedCount = 0;
  let totalPackets = 0;
  let totalBytes = 0;
  const rejectedPortsBySrc = new Map<string, Set<number>>();
  const findings: Array<Record<string, unknown>> = [];

  for (const line of (rawLogs || '').split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 14 || parts[0] === 'version') continue;
    const srcIp = parts[3];
    const dstIp = parts[4];
    const dstPort = Number.parseInt(parts[6], 10);
    const packets = Number.parseInt(parts[8], 10);
    const byteCount = Number.parseInt(parts[9], 10);
    const action = parts[12].toUpperCase();
    if (Number.isNaN(dstPort) || Number.isNaN(packets) || Number.isNaN(byteCount)) continue;

    parsedCount += 1;
    totalPackets += packets;
    totalBytes += byteCount;

    if (action === 'REJECT') {
      if (!rejectedPortsBySrc.has(srcIp)) rejectedPortsBySrc.set(srcIp, new Set());
      rejectedPortsBySrc.get(srcIp)!.add(dstPort);
    } else if (action === 'ACCEPT' && (suspiciousPorts.has(dstPort) || byteCount >= 10_000_000)) {
      findings.push({
        severity: byteCount >= 10_000_000 ? 'critical' : 'warning',
        attack_type: 'vpc_suspicious_egress',
        title: `Suspicious AWS VPC Traffic to Port ${dstPort} (${(byteCount / 1_000_000).toFixed(2)} MB)`,
        src_ip: srcIp,
        dst_ip: dstIp,
        dst_port: dstPort,
        bytes: byteCount,
        plain_explanation: `Host ${srcIp} transferred ${byteCount.toLocaleString()} bytes to ${dstIp}:${dstPort} (ACCEPT). High-volume transfers or C2-associated ports in VPC Flow Logs indicate potential exfiltration.`,
      });
    }
  }

  for (const [srcIp, ports] of rejectedPortsBySrc.entries()) {
    if (ports.size >= 4) {
      const sortedPorts = [...ports].sort((a, b) => a - b);
      findings.push({
        severity: 'high',
        attack_type: 'vpc_rejected_port_sweep',
        title: `External Port Sweep Blocked by VPC Security Group (${srcIp})`,
        src_ip: srcIp,
        dst_ip: 'VPC ENI',
        dst_port: sortedPorts[0],
        ports_probed: sortedPorts,
        plain_explanation: `Source ${srcIp} probed ${sortedPorts.length} distinct ports (${sortedPorts.join(', ')}) and was REJECTED by AWS Security Groups / NACLs.`,
      });
    }
  }

  return {
    records_parsed: parsedCount,
    total_packets: totalPackets,
    total_bytes: totalBytes,
    findings_count: findings.length,
    findings,
  };
}

export function correlateAttackCampaigns(
  alerts: Array<{
    id?: number;
    severity: string;
    category: string;
    attack_type: string;
    title: string;
    related_ip?: string | null;
    related_mac?: string | null;
    created_at?: string;
  }>,
  devices: Array<{ mac: string; ip: string; is_safe: boolean }> = [],
  firewallLogs: Array<{ target_ip: string; action: string; enforced: boolean }> = [],
  ledgerBlocks: Array<{ block_index: number; block_hash: string }> = [],
) {
  const campaigns: Array<Record<string, unknown>> = [];
  const byType = new Map<string, typeof alerts>();
  const safeMacs = new Set(devices.filter((d) => d.is_safe).map((d) => d.mac.toUpperCase()));

  for (const a of alerts) {
    const key = a.attack_type || '';
    if (!byType.has(key)) byType.set(key, []);
    byType.get(key)!.push(a);
  }

  const getType = (k: string) => byType.get(k) || [];

  if (getType('arp_spoof').length && getType('dns_hijack').length) {
    campaigns.push({
      campaign_id: 'PT-01',
      campaign_type: 'coordinated_mitm_campaign',
      severity: 'critical',
      title: 'Coordinated Man-in-the-Middle Campaign (ARP Spoofing + DNS Hijacking)',
      indicators: ['arp_spoof', 'dns_hijack'],
      event_count: getType('arp_spoof').length + getType('dns_hijack').length,
      plain_summary: 'Multiple MITM layers detected simultaneously: router ARP impersonation combined with DNS redirection.',
    });
  }

  const recon = [...getType('port_sweep'), ...getType('slow_port_scan'), ...getType('distributed_port_scan')];
  const c2 = [...getType('c2_beacon'), ...getType('ml_c2_beacon'), ...getType('dns_tunneling')];
  if (recon.length && c2.length) {
    campaigns.push({
      campaign_id: 'PT-02',
      campaign_type: 'recon_to_c2_campaign',
      severity: 'critical',
      title: 'Multi-Stage Kill Chain (Reconnaissance Scan -> C2 Beaconing)',
      indicators: [...new Set([...recon, ...c2].map((e) => e.attack_type))].sort(),
      event_count: recon.length + c2.length,
      plain_summary: 'Port reconnaissance was followed by periodic C2 callbacks or covert tunneling.',
    });
  }

  const dnsManip = [...getType('dns_hijack'), ...getType('dns_tunneling'), ...getType('dga_domain')];
  if (getType('rogue_dhcp').length && dnsManip.length) {
    campaigns.push({
      campaign_id: 'PT-03',
      campaign_type: 'network_redirection_campaign',
      severity: 'critical',
      title: 'Combined Network Redirection Campaign (Rogue DHCP + DNS Manipulation)',
      indicators: ['rogue_dhcp', ...new Set(dnsManip.map((e) => e.attack_type))].sort(),
      event_count: getType('rogue_dhcp').length + dnsManip.length,
      plain_summary: 'Unauthorized DHCP offers paired with DNS manipulation indicate an active traffic-hijacking trap.',
    });
  }

  const compromisedTrusted = alerts.filter(
    (a) => a.related_mac && safeMacs.has(a.related_mac.toUpperCase()) && (a.severity === 'critical' || a.severity === 'high'),
  );
  if (compromisedTrusted.length) {
    campaigns.push({
      campaign_id: 'PT-04',
      campaign_type: 'trusted_device_compromise',
      severity: 'critical',
      title: 'Previously Trusted Device Exhibiting Malicious Behavior',
      indicators: [...new Set(compromisedTrusted.map((a) => a.attack_type))].sort(),
      affected_macs: [...new Set(compromisedTrusted.map((a) => (a.related_mac || '').toUpperCase()))].sort(),
      event_count: compromisedTrusted.length,
      plain_summary: 'A device marked Safe on your baseline triggered high-severity attack indicators and must be re-audited.',
    });
  }

  const distinctAttackers = new Set(
    alerts
      .filter((a) => a.category === 'active_attack' && (a.related_ip || a.related_mac))
      .map((a) => a.related_ip || a.related_mac || ''),
  );
  if (distinctAttackers.size >= 2 || getType('distributed_port_scan').length) {
    campaigns.push({
      campaign_id: 'PT-05',
      campaign_type: 'multi_device_coordinated_attack',
      severity: 'critical',
      title: `Multi-Device Coordinated Attack (${Math.max(distinctAttackers.size, 2)} Hosts Involved)`,
      indicators: [...new Set(alerts.filter((a) => a.category === 'active_attack').map((a) => a.attack_type))].sort(),
      actors: [...distinctAttackers].sort(),
      event_count: alerts.length,
      plain_summary: 'Suspicious activity was correlated across multiple distinct LAN hosts.',
    });
  }

  const contained = firewallLogs.some((f) => f.action === 'block' || f.action === 'lockdown_on');
  if (alerts.length && contained && ledgerBlocks.length > 0) {
    campaigns.push({
      campaign_id: 'PT-07',
      campaign_type: 'contained_and_preserved_campaign',
      severity: 'info',
      title: 'Full Purple-Team Loop Verified: Detected, Contained & Cryptographically Sealed',
      indicators: ['detected', 'contained', 'forensically_sealed'],
      event_count: alerts.length,
      plain_summary: 'Attack was detected, contained via OS firewall/lockdown, and preserved in the Ed25519 Merkle ledger.',
    });
  }

  const timeline = [...alerts]
    .sort((a, b) => Date.parse(a.created_at || '') - Date.parse(b.created_at || ''))
    .map((a, idx) => ({
      step: idx + 1,
      timestamp: a.created_at || '',
      attack_type: a.attack_type,
      severity: a.severity,
      title: a.title,
      related_ip: a.related_ip ?? null,
      related_mac: a.related_mac ?? null,
    }));

  return {
    campaigns_detected: campaigns.length,
    campaigns,
    timeline_events: timeline.length,
    timeline,
    generated_at: new Date().toISOString(),
  };
}

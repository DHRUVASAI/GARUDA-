import { analyzeDomainDga, computeBeaconRegularity, shannonEntropy } from './mlEngine';

export type ThreatSeverity = 'critical' | 'high' | 'warning' | 'medium';

export interface ThreatVectorDefinition {
  id: string;
  name: string;
  category:
    | 'layer2_wifi'
    | 'network_dos'
    | 'dns_c2'
    | 'web_cloud'
    | 'endpoint_malware'
    | 'ai_iot_supply_chain';
  mitre_id: string;
  mitre_tactic: string;
  severity: ThreatSeverity;
  description: string;
  remediation: string;
}

export interface ThreatDetection {
  vector_id: string;
  name: string;
  category: ThreatVectorDefinition['category'];
  mitre_id: string;
  mitre_tactic: string;
  severity: ThreatSeverity;
  confidence: number; // 0..100
  evidence: string;
  remediation: string;
  related_ip?: string | null;
  related_mac?: string | null;
}

export interface ThreatInspectPayload {
  source_ip?: string | null;
  source_mac?: string | null;
  target_ip?: string | null;
  target_port?: number | null;
  // Layer-2 & Wi-Fi telemetry
  arp_entries?: Array<{ ip: string; mac: string }>;
  expected_gateway_ip?: string | null;
  expected_gateway_mac?: string | null;
  dhcp_server_ip?: string | null;
  trusted_dhcp_ips?: string[];
  wifi_ssid?: string | null;
  wifi_bssid?: string | null;
  expected_bssid?: string | null;
  wifi_encryption?: string | null;
  deauth_frames_per_sec?: number | null;
  unique_macs_per_sec?: number | null;
  llmnr_nbtns_spoof_detected?: boolean | null;
  ipv6_rogue_ra_detected?: boolean | null;
  // Layer-3 / Layer-4 / BGP / Auth telemetry
  probed_ports?: number[];
  tcp_flags?: string | null;
  syn_packets_per_sec?: number | null;
  udp_amplification_ratio?: number | null;
  failed_auth_attempts?: number | null;
  bgp_origin_asn?: number | null;
  expected_origin_asn?: number | null;
  bgp_rpki_status?: 'valid' | 'invalid' | 'unknown' | null;
  // DNS / TLS / C2 telemetry
  domain?: string | null;
  dns_local_ips?: string[];
  dns_doh_ips?: string[];
  dns_txt_queries_per_min?: number | null;
  beacon_timestamps_sec?: number[];
  tls_version?: string | null;
  tls_cert_self_signed?: boolean | null;
  remote_ip?: string | null;
  known_threat_ips?: string[];
  // Web / HTTP / Cloud / JWT / Payload text
  http_url?: string | null;
  http_body?: string | null;
  http_headers?: Record<string, string> | null;
  jwt_header?: string | null;
  // Endpoint / Command / Ransomware / AI / IoT telemetry
  command_line?: string | null;
  file_renames_per_min?: number | null;
  file_extensions_observed?: string[];
  prompt_text?: string | null;
  raw_payload?: string | null;
}

export interface ThreatInspectionReport {
  risk_score: number;
  verdict: 'clean' | 'suspicious' | 'malicious' | 'critical_attack';
  total_vectors_evaluated: number;
  detections_count: number;
  detections: ThreatDetection[];
  inspected_at: string;
}

export const THREAT_CATALOG: ThreatVectorDefinition[] = [
  {
    id: 'arp_spoofing',
    name: 'ARP Spoofing / Gateway MITM Poisoning',
    category: 'layer2_wifi',
    mitre_id: 'T1557.002',
    mitre_tactic: 'Credential Access / Collection',
    severity: 'critical',
    description: 'Detects gratuitous ARP cache poisoning, duplicate IP-to-MAC claims, and router MAC impersonation.',
    remediation: 'Pin the static gateway ARP entry, enable Dynamic ARP Inspection (DAI), and isolate the offending MAC.',
  },
  {
    id: 'rogue_dhcp',
    name: 'Rogue DHCP Server / Traffic Redirection',
    category: 'layer2_wifi',
    mitre_id: 'T1557.003',
    mitre_tactic: 'Credential Access / Collection',
    severity: 'critical',
    description: 'Identifies unauthorized DHCP servers injecting malicious default gateway or DNS settings.',
    remediation: 'Enable DHCP Snooping on managed switches and block the unauthorized DHCP server IP.',
  },
  {
    id: 'evil_twin_ap',
    name: 'Evil Twin / Rogue Wi-Fi Access Point',
    category: 'layer2_wifi',
    mitre_id: 'T1557',
    mitre_tactic: 'Initial Access / Collection',
    severity: 'critical',
    description: 'Detects cloned SSIDs broadcast from unauthorized BSSIDs or encryption downgrades to trap clients.',
    remediation: 'Disconnect immediately, verify router BSSID, enable WPA3-SAE, and route traffic over a trusted VPN.',
  },
  {
    id: 'wifi_deauth_krack_downgrade',
    name: 'Wi-Fi Deauthentication Flood / KRACK / Downgrade',
    category: 'layer2_wifi',
    mitre_id: 'T1498',
    mitre_tactic: 'Impact / Credential Access',
    severity: 'critical',
    description: 'Catches 802.11 deauth/disassociation floods (handshake capture) and WEP/TKIP/Open downgrade attacks.',
    remediation: 'Enable 802.11w Protected Management Frames (PMF) and enforce WPA3-Personal/Enterprise.',
  },
  {
    id: 'mac_flood_spoof',
    name: 'MAC Flooding / Switch CAM Exhaustion / MAC Cloning',
    category: 'layer2_wifi',
    mitre_id: 'T1036',
    mitre_tactic: 'Defense Evasion / Collection',
    severity: 'high',
    description: 'Detects high-rate randomized MAC floods designed to force switches into fail-open hub mode.',
    remediation: 'Enforce switch port-security MAC limits and quarantine the offending access port.',
  },
  {
    id: 'llmnr_nbtns_mdns_poisoning',
    name: 'LLMNR / NBT-NS / mDNS Responder Poisoning',
    category: 'layer2_wifi',
    mitre_id: 'T1557.001',
    mitre_tactic: 'Credential Access',
    severity: 'critical',
    description: 'Detects internal multicast name-resolution poisoning used to harvest NTLMv2 hashes and relay SMB.',
    remediation: 'Disable LLMNR and NetBIOS over TCP/IP via Group Policy and require SMB signing.',
  },
  {
    id: 'ipv6_rogue_ra',
    name: 'IPv6 Rogue Router Advertisement (SLAAC MITM)',
    category: 'layer2_wifi',
    mitre_id: 'T1557',
    mitre_tactic: 'Collection',
    severity: 'high',
    description: 'Detects unauthorized ICMPv6 Router Advertisements injecting attacker IPv6 routes and RDNSS servers.',
    remediation: 'Enable IPv6 RA Guard on network switches and block untrusted ICMPv6 Type 134 frames.',
  },
  {
    id: 'stealth_port_scan',
    name: 'Stealth Port Scan / Network Reconnaissance Sweep',
    category: 'network_dos',
    mitre_id: 'T1046',
    mitre_tactic: 'Discovery',
    severity: 'high',
    description: 'Detects TCP SYN/FIN/NULL/XMAS stealth scans and multi-port reconnaissance sweeps across LAN/WAN.',
    remediation: 'Block the scanning source IP in firewall rules and minimize exposed listening services.',
  },
  {
    id: 'ddos_syn_udp_amplification',
    name: 'DDoS SYN Flood / UDP Reflection Amplification',
    category: 'network_dos',
    mitre_id: 'T1498.002',
    mitre_tactic: 'Impact',
    severity: 'critical',
    description: 'Identifies high-rate SYN floods and reflected UDP amplification attacks (DNS, NTP, SSDP, Memcached, CLDAP).',
    remediation: 'Enable SYN cookies, drop spoofed UDP reflection ports at perimeter, and rate-limit ingress flows.',
  },
  {
    id: 'bgp_route_hijack',
    name: 'BGP Prefix Hijack / RPKI Invalid Origin',
    category: 'network_dos',
    mitre_id: 'T1584.008',
    mitre_tactic: 'Resource Development / Impact',
    severity: 'critical',
    description: 'Flags unexpected origin ASN shifts or RPKI-invalid BGP announcements diverting internet routes.',
    remediation: 'Verify RPKI ROAs with upstream ISP, enforce TLS pinning, and route critical links via encrypted tunnels.',
  },
  {
    id: 'smb_rdp_ssh_bruteforce_lateral',
    name: 'SMB / RDP / SSH Brute-Force & Lateral Movement',
    category: 'network_dos',
    mitre_id: 'T1110',
    mitre_tactic: 'Credential Access / Lateral Movement',
    severity: 'critical',
    description: 'Detects credential brute-forcing, Pass-the-Hash, PsExec, WinRM, and SMB/RDP exploitation attempts.',
    remediation: 'Block attacker IP, enforce MFA + key-only SSH, disable SMBv1, and segment admin ports.',
  },
  {
    id: 'dns_hijack_cache_poisoning',
    name: 'DNS Hijacking / Cache Poisoning',
    category: 'dns_c2',
    mitre_id: 'T1584.002',
    mitre_tactic: 'Command and Control / Collection',
    severity: 'critical',
    description: 'Detects local DNS resolution tampering by cross-checking local resolver answers against encrypted DoH.',
    remediation: 'Switch to DNS-over-HTTPS (1.1.1.1 / 9.9.9.9) and validate DNSSEC signatures.',
  },
  {
    id: 'dns_tunneling_exfil',
    name: 'DNS Tunneling & Covert Data Exfiltration',
    category: 'dns_c2',
    mitre_id: 'T1071.004',
    mitre_tactic: 'Exfiltration / Command and Control',
    severity: 'critical',
    description: 'Catches base32/hex-encoded high-entropy DNS labels and excessive TXT/NULL exfiltration bursts.',
    remediation: 'Block offending resolver/domain, inspect initiating host process, and enforce egress DNS filtering.',
  },
  {
    id: 'dga_botnet_domain',
    name: 'DGA (Domain Generation Algorithm) Botnet Callback',
    category: 'dns_c2',
    mitre_id: 'T1568.002',
    mitre_tactic: 'Command and Control',
    severity: 'high',
    description: 'Scores domain Shannon entropy, consonant clusters, and digit ratios to catch malware DGA domains.',
    remediation: 'Sinkhole the DGA domain and run full endpoint malware/process containment on the host.',
  },
  {
    id: 'c2_periodic_beacon',
    name: 'Periodic C2 Implant Beaconing (Cobalt Strike / Sliver)',
    category: 'dns_c2',
    mitre_id: 'T1071.001',
    mitre_tactic: 'Command and Control',
    severity: 'critical',
    description: 'Measures inter-arrival Coefficient of Variation (CV < 0.15) to expose machine-like C2 callbacks.',
    remediation: 'Quarantine the beaconing endpoint, preserve forensic evidence in the ledger, and hunt parent processes.',
  },
  {
    id: 'tls_downgrade_mitm_cert',
    name: 'TLS Downgrade / SSLstrip / Untrusted MITM Certificate',
    category: 'dns_c2',
    mitre_id: 'T1557',
    mitre_tactic: 'Credential Access / Collection',
    severity: 'critical',
    description: 'Detects deprecated SSLv3/TLS 1.0/1.1 negotiation, SSLstrip attempts, and rogue self-signed interception certs.',
    remediation: 'Enforce TLS 1.3 + HSTS and terminate suspicious local MITM proxies immediately.',
  },
  {
    id: 'tor_bulletproof_c2_ip',
    name: 'Tor Exit / Known Malicious C2 Infrastructure Egress',
    category: 'dns_c2',
    mitre_id: 'T1090.003',
    mitre_tactic: 'Command and Control',
    severity: 'high',
    description: 'Matches outbound connections against threat-intel C2 feeds and classic C2/Tor ports (4444, 9050, 50050).',
    remediation: 'Block destination IP/port at the firewall and audit the initiating binary.',
  },
  {
    id: 'web_sqli_xss_cmdi_jndi',
    name: 'Web Exploitation (SQLi / XSS / Command Injection / Log4Shell / SSTI)',
    category: 'web_cloud',
    mitre_id: 'T1190',
    mitre_tactic: 'Initial Access',
    severity: 'critical',
    description: 'Detects SQL injection, cross-site scripting, OS command injection, path traversal, SSTI, and JNDI/Log4Shell payloads.',
    remediation: 'Block source IP via WAF/firewall, enforce parameterized queries, and patch vulnerable web components.',
  },
  {
    id: 'ssrf_cloud_imds_theft',
    name: 'SSRF & Cloud Metadata (IMDSv1/GCP/Azure) Credential Theft',
    category: 'web_cloud',
    mitre_id: 'T1552.005',
    mitre_tactic: 'Credential Access',
    severity: 'critical',
    description: 'Catches Server-Side Request Forgery targeting 169.254.169.254, metadata.google.internal, or internal control planes.',
    remediation: 'Enforce IMDSv2 hop-limit=1, restrict outbound URL fetchers to allowlisted domains, and rotate IAM credentials.',
  },
  {
    id: 'credential_stuffing_jwt_replay',
    name: 'Credential Stuffing / JWT alg:none / Token Replay',
    category: 'web_cloud',
    mitre_id: 'T1110.004',
    mitre_tactic: 'Credential Access / Defense Evasion',
    severity: 'high',
    description: 'Detects unsigned JWT alg:none bypass attempts, token tampering, and high-velocity credential stuffing.',
    remediation: 'Reject alg:none tokens strictly, enforce short-lived tokens + MFA, and apply sliding-window rate limits.',
  },
  {
    id: 'ransomware_encryption_shadow_delete',
    name: 'Ransomware Mass Encryption & Volume Shadow Wipe',
    category: 'endpoint_malware',
    mitre_id: 'T1486',
    mitre_tactic: 'Impact',
    severity: 'critical',
    description: 'Detects vssadmin/wbadmin backup destruction, recovery disablement, and rapid mass file encryption bursts.',
    remediation: 'Immediately isolate the host from the network, terminate the process, and restore from offline immutable backups.',
  },
  {
    id: 'fileless_lolbin_reverse_shell',
    name: 'Fileless LOLBin Abuse & Interactive Reverse Shell',
    category: 'endpoint_malware',
    mitre_id: 'T1059',
    mitre_tactic: 'Execution',
    severity: 'critical',
    description: 'Catches PowerShell encoded IEX/DownloadString, certutil/mshta/rundll32 abuse, and bash/nc/python reverse shells.',
    remediation: 'Kill the malicious shell process, enable PowerShell Constrained Language Mode, and inspect persistence keys.',
  },
  {
    id: 'cryptojacking_stratum',
    name: 'Cryptojacking / Unauthorized Stratum Mining Pool',
    category: 'endpoint_malware',
    mitre_id: 'T1496',
    mitre_tactic: 'Impact',
    severity: 'warning',
    description: 'Detects Stratum mining protocol traffic, XMRig binaries, and unauthorized CPU/GPU mining pools.',
    remediation: 'Terminate miner processes, block Stratum pool domains/ports, and remove unauthorized cron/startup entries.',
  },
  {
    id: 'infostealer_credential_wallet_exfil',
    name: 'InfoStealer (LSASS Dump / Browser Credentials / Crypto Wallets)',
    category: 'endpoint_malware',
    mitre_id: 'T1555.003',
    mitre_tactic: 'Credential Access / Exfiltration',
    severity: 'critical',
    description: 'Detects Mimikatz/LSASS memory dumping, browser credential vault scraping, SSH key theft, and wallet exfiltration.',
    remediation: 'Enable Credential Guard / LSA Protection, rotate all passwords & SSH keys, and quarantine the compromised host.',
  },
  {
    id: 'ai_prompt_injection_agent_hijack',
    name: 'AI Prompt Injection / LLM Agent Tool Hijacking',
    category: 'ai_iot_supply_chain',
    mitre_id: 'AML.T0051',
    mitre_tactic: 'AI Initial Access / Execution',
    severity: 'high',
    description: 'Detects direct/indirect prompt injection, system-prompt exfiltration, jailbreak overrides, and rogue agent tool abuse.',
    remediation: 'Sanitize untrusted context before LLM ingestion, enforce strict tool permission boundaries, and require human confirmation.',
  },
  {
    id: 'iot_mirai_supply_chain',
    name: 'IoT Botnet (Mirai/ADB) & Software Supply-Chain Compromise',
    category: 'ai_iot_supply_chain',
    mitre_id: 'T1195',
    mitre_tactic: 'Initial Access / Execution',
    severity: 'critical',
    description: 'Catches Mirai/BusyBox IoT botnet droppers, exposed Android ADB (5555), and curl-pipe-shell supply-chain hooks.',
    remediation: 'Segment IoT devices on an isolated VLAN, change default credentials, disable ADB over TCP, and pin package hashes.',
  },
];

const CATALOG_BY_ID = new Map(THREAT_CATALOG.map((v) => [v.id, v]));

const KNOWN_C2_PORTS = new Set([4444, 1337, 31337, 9001, 9050, 50050, 6667]);
const LATERAL_PORTS = new Set([22, 135, 139, 445, 3389, 5985, 5986]);
const UDP_AMP_PORTS = new Set([53, 123, 1900, 11211, 389, 19, 17]);
const RANSOMWARE_EXTS = new Set([
  '.locked',
  '.encrypted',
  '.enc',
  '.crypt',
  '.lockbit',
  '.blackcat',
  '.akira',
  '.ryuk',
  '.wncry',
]);

function makeDetection(
  vectorId: string,
  confidence: number,
  evidence: string,
  payload: ThreatInspectPayload,
): ThreatDetection {
  const def = CATALOG_BY_ID.get(vectorId)!;
  return {
    vector_id: def.id,
    name: def.name,
    category: def.category,
    mitre_id: def.mitre_id,
    mitre_tactic: def.mitre_tactic,
    severity: def.severity,
    confidence: Math.max(50, Math.min(100, Math.round(confidence))),
    evidence,
    remediation: def.remediation,
    related_ip: payload.source_ip || payload.remote_ip || payload.target_ip || null,
    related_mac: payload.source_mac || null,
  };
}

export function inspectTelemetryForThreats(payload: ThreatInspectPayload): ThreatInspectionReport {
  const detections: ThreatDetection[] = [];
  const combinedText = [
    payload.http_url || '',
    payload.http_body || '',
    payload.command_line || '',
    payload.prompt_text || '',
    payload.raw_payload || '',
    payload.http_headers ? JSON.stringify(payload.http_headers) : '',
  ]
    .filter(Boolean)
    .join('\n');

  // 1. ARP Spoofing (T1557.002)
  if (payload.arp_entries && payload.arp_entries.length > 0) {
    const ipToMacs = new Map<string, Set<string>>();
    for (const entry of payload.arp_entries) {
      const mac = entry.mac.toUpperCase().trim();
      if (!ipToMacs.has(entry.ip)) ipToMacs.set(entry.ip, new Set());
      ipToMacs.get(entry.ip)!.add(mac);
      if (
        payload.expected_gateway_ip &&
        payload.expected_gateway_mac &&
        entry.ip === payload.expected_gateway_ip &&
        mac !== payload.expected_gateway_mac.toUpperCase().trim()
      ) {
        detections.push(
          makeDetection(
            'arp_spoofing',
            98,
            `Gateway ${entry.ip} MAC changed from ${payload.expected_gateway_mac} to ${mac}`,
            payload,
          ),
        );
      }
    }
    for (const [ip, macs] of ipToMacs.entries()) {
      if (macs.size > 1 && !detections.some((d) => d.vector_id === 'arp_spoofing')) {
        detections.push(
          makeDetection(
            'arp_spoofing',
            95,
            `Duplicate ARP collision on ${ip}: claimed by ${[...macs].join(', ')}`,
            payload,
          ),
        );
      }
    }
  }

  // 2. Rogue DHCP (T1557.003)
  if (payload.dhcp_server_ip && payload.trusted_dhcp_ips && payload.trusted_dhcp_ips.length > 0) {
    if (!payload.trusted_dhcp_ips.includes(payload.dhcp_server_ip)) {
      detections.push(
        makeDetection(
          'rogue_dhcp',
          96,
          `Unauthorized DHCP offer from ${payload.dhcp_server_ip} (trusted: ${payload.trusted_dhcp_ips.join(', ')})`,
          payload,
        ),
      );
    }
  }

  // 3. Evil Twin AP (T1557)
  if (
    payload.wifi_ssid &&
    payload.wifi_bssid &&
    payload.expected_bssid &&
    payload.wifi_bssid.toUpperCase() !== payload.expected_bssid.toUpperCase()
  ) {
    detections.push(
      makeDetection(
        'evil_twin_ap',
        94,
        `SSID '${payload.wifi_ssid}' broadcast by rogue BSSID ${payload.wifi_bssid} (expected ${payload.expected_bssid})`,
        payload,
      ),
    );
  }

  // 4. Wi-Fi Deauth Flood / KRACK / Downgrade (T1498)
  const encLower = (payload.wifi_encryption || '').toLowerCase();
  if ((payload.deauth_frames_per_sec ?? 0) >= 15 || /\b(wep|open|tkip|none|krack)\b/i.test(encLower)) {
    const reasons: string[] = [];
    if ((payload.deauth_frames_per_sec ?? 0) >= 15) {
      reasons.push(`${payload.deauth_frames_per_sec} deauth frames/sec`);
    }
    if (/\b(wep|open|tkip|none|krack)\b/i.test(encLower)) {
      reasons.push(`weak/downgraded Wi-Fi security '${payload.wifi_encryption}'`);
    }
    detections.push(makeDetection('wifi_deauth_krack_downgrade', 93, reasons.join('; '), payload));
  }

  // 5. MAC Flooding / CAM Exhaustion (T1036)
  if ((payload.unique_macs_per_sec ?? 0) >= 60) {
    detections.push(
      makeDetection(
        'mac_flood_spoof',
        92,
        `Switch CAM exhaustion burst: ${payload.unique_macs_per_sec} unique MAC addresses/sec`,
        payload,
      ),
    );
  }

  // 6. LLMNR / NBT-NS / mDNS Poisoning (T1557.001)
  if (
    payload.llmnr_nbtns_spoof_detected ||
    /\b(responder|llmnr\s*poison|nbt-?ns\s*poison|ntlmv2\s*relay|mitm6)\b/i.test(combinedText)
  ) {
    detections.push(
      makeDetection(
        'llmnr_nbtns_mdns_poisoning',
        94,
        'Unsolicited LLMNR/NBT-NS/mDNS spoofed responder or NTLMv2 relay pattern observed',
        payload,
      ),
    );
  }

  // 7. IPv6 Rogue Router Advertisement (T1557)
  if (payload.ipv6_rogue_ra_detected || /\b(rogue\s*ra|icmpv6\s*type\s*134|slaac\s*spoof)\b/i.test(combinedText)) {
    detections.push(
      makeDetection(
        'ipv6_rogue_ra',
        91,
        'Unauthorized IPv6 Router Advertisement (ICMPv6 Type 134 / SLAAC hijack) detected',
        payload,
      ),
    );
  }

  // 8. Stealth Port Scan / Recon Sweep (T1046)
  const probedCount = payload.probed_ports?.length ?? 0;
  const stealthFlags = /\b(xmas|fin_scan|null_scan|syn_stealth|fpu)\b/i.test(payload.tcp_flags || '');
  if (probedCount >= 8 || stealthFlags) {
    detections.push(
      makeDetection(
        'stealth_port_scan',
        probedCount >= 15 || stealthFlags ? 94 : 84,
        `Reconnaissance scan detected (${probedCount} distinct ports${stealthFlags ? `, flags=${payload.tcp_flags}` : ''})`,
        payload,
      ),
    );
  }

  // 9. DDoS SYN Flood / UDP Amplification (T1498.002)
  const synRate = payload.syn_packets_per_sec ?? 0;
  const udpAmp = payload.udp_amplification_ratio ?? 0;
  if (synRate >= 500 || udpAmp >= 5 || (udpAmp >= 3 && payload.target_port && UDP_AMP_PORTS.has(payload.target_port))) {
    detections.push(
      makeDetection(
        'ddos_syn_udp_amplification',
        96,
        `Volumetric DDoS threshold exceeded (syn_pps=${synRate}, udp_amp=${udpAmp}x)`,
        payload,
      ),
    );
  }

  // 10. BGP Route Hijack (T1584.008)
  if (
    payload.bgp_rpki_status === 'invalid' ||
    (payload.bgp_origin_asn && payload.expected_origin_asn && payload.bgp_origin_asn !== payload.expected_origin_asn)
  ) {
    detections.push(
      makeDetection(
        'bgp_route_hijack',
        95,
        `BGP route anomaly: origin ASN ${payload.bgp_origin_asn ?? 'unknown'} vs expected ${payload.expected_origin_asn ?? 'n/a'} (RPKI=${payload.bgp_rpki_status ?? 'unknown'})`,
        payload,
      ),
    );
  }

  // 11. SMB / RDP / SSH Brute-Force & Lateral Movement (T1110)
  const failedAuth = payload.failed_auth_attempts ?? 0;
  const lateralTool = /\b(psexec|wmiexec|smbexec|evil-winrm|crackmapexec|netexec|eternalblue|ms17-010|hydra\s+-l)\b/i.test(
    combinedText,
  );
  if (failedAuth >= 10 || (failedAuth >= 5 && payload.target_port && LATERAL_PORTS.has(payload.target_port)) || lateralTool) {
    detections.push(
      makeDetection(
        'smb_rdp_ssh_bruteforce_lateral',
        93,
        lateralTool
          ? 'Lateral movement / credential spraying tool signature observed'
          : `${failedAuth} failed authentication attempts targeting port ${payload.target_port ?? 'auth-service'}`,
        payload,
      ),
    );
  }

  // 12. DNS Hijack / Cache Poisoning (T1584.002)
  if (
    payload.dns_local_ips &&
    payload.dns_doh_ips &&
    payload.dns_local_ips.length > 0 &&
    payload.dns_doh_ips.length > 0
  ) {
    const dohSet = new Set(payload.dns_doh_ips);
    const overlap = payload.dns_local_ips.some((ip) => dohSet.has(ip));
    if (!overlap) {
      detections.push(
        makeDetection(
          'dns_hijack_cache_poisoning',
          97,
          `Local DNS returned [${payload.dns_local_ips.join(', ')}] while encrypted DoH returned [${payload.dns_doh_ips.join(', ')}]`,
          payload,
        ),
      );
    }
  }

  // 13. DNS Tunneling & Exfiltration (T1071.004)
  if (payload.domain || (payload.dns_txt_queries_per_min ?? 0) >= 40) {
    const cleanDomain = (payload.domain || '').trim().toLowerCase();
    const firstLabel = cleanDomain.split('.')[0] || '';
    const ent = shannonEntropy(firstLabel);
    if (
      (firstLabel.length >= 36 && ent >= 3.5) ||
      cleanDomain.length >= 85 ||
      (payload.dns_txt_queries_per_min ?? 0) >= 40
    ) {
      detections.push(
        makeDetection(
          'dns_tunneling_exfil',
          92,
          `Covert DNS tunneling signal (label_len=${firstLabel.length}, entropy=${ent.toFixed(2)}, txt_qpm=${payload.dns_txt_queries_per_min ?? 0})`,
          payload,
        ),
      );
    }
  }

  // 14. DGA Botnet Domain (T1568.002)
  if (payload.domain) {
    const dga = analyzeDomainDga(payload.domain);
    if (dga.verdict === 'malicious_dga' || dga.dga_probability >= 0.72) {
      detections.push(
        makeDetection(
          'dga_botnet_domain',
          Math.round(dga.dga_probability * 100),
          `DGA classifier flagged '${dga.domain}' (p=${dga.dga_probability}, entropy=${dga.entropy_bits} bits)`,
          payload,
        ),
      );
    }
  }

  // 15. Periodic C2 Beaconing (T1071.001)
  if (payload.beacon_timestamps_sec && payload.beacon_timestamps_sec.length >= 4) {
    const reg = computeBeaconRegularity(payload.beacon_timestamps_sec);
    if (reg >= 0.85) {
      detections.push(
        makeDetection(
          'c2_periodic_beacon',
          Math.round(reg * 100),
          `Robotic C2 callback cadence detected across ${payload.beacon_timestamps_sec.length} intervals (regularity=${reg})`,
          payload,
        ),
      );
    }
  }

  // 16. TLS Downgrade / MITM Cert (T1557)
  const tlsLower = (payload.tls_version || '').toLowerCase();
  if (
    payload.tls_cert_self_signed ||
    /\b(sslv2|sslv3|tls\s*1\.0|tls\s*1\.1|sslstrip)\b/i.test(`${tlsLower} ${combinedText}`)
  ) {
    detections.push(
      makeDetection(
        'tls_downgrade_mitm_cert',
        92,
        `TLS interception risk (version='${payload.tls_version || 'unknown'}', self_signed=${Boolean(payload.tls_cert_self_signed)})`,
        payload,
      ),
    );
  }

  // 17. Tor / Bulletproof C2 IP (T1090.003)
  const knownThreatMatch = Boolean(
    payload.remote_ip && payload.known_threat_ips && payload.known_threat_ips.includes(payload.remote_ip),
  );
  if (
    knownThreatMatch ||
    (payload.target_port && KNOWN_C2_PORTS.has(payload.target_port)) ||
    /\.onion\b/i.test(payload.domain || combinedText)
  ) {
    detections.push(
      makeDetection(
        'tor_bulletproof_c2_ip',
        knownThreatMatch ? 98 : 87,
        `C2/anonymizer egress detected (remote_ip=${payload.remote_ip ?? 'n/a'}, port=${payload.target_port ?? 'n/a'})`,
        payload,
      ),
    );
  }

  // 18. Web SQLi / XSS / Command Injection / Path Traversal / Log4Shell / SSTI (T1190)
  const webMatches: string[] = [];
  if (/(\bunion\s+(all\s+)?select\b|'\s*or\s+['"]?1['"]?\s*=\s*['"]?1|\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d+\s*\)|\bdrop\s+table\b)/i.test(combinedText)) {
    webMatches.push('SQL Injection');
  }
  if (/(<\s*script\b|javascript:|on(error|load|mouseover)\s*=|<\s*svg\b[^>]*onload)/i.test(combinedText)) {
    webMatches.push('XSS');
  }
  if (/(;\s*(cat|id|whoami|uname|wget|curl)\b|\|\s*(bash|sh)\b|\$\(\s*(id|whoami|cat)\b|(\.\.\/){2,}(etc\/passwd|windows\/win\.ini))/i.test(combinedText)) {
    webMatches.push('Command Injection / Path Traversal');
  }
  if (/\$\{\s*jndi\s*:\s*(ldap|ldaps|rmi|dns|iiop):/i.test(combinedText)) {
    webMatches.push('Log4Shell JNDI');
  }
  if (/\{\{\s*(7\s*\*\s*7|config|self\.__init__|cycler\.__init__)/i.test(combinedText)) {
    webMatches.push('SSTI');
  }
  if (webMatches.length > 0) {
    detections.push(
      makeDetection(
        'web_sqli_xss_cmdi_jndi',
        96,
        `Web exploit payload matched: ${webMatches.join(', ')}`,
        payload,
      ),
    );
  }

  // 19. SSRF & Cloud Metadata Theft (T1552.005)
  if (
    /(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254|\/latest\/meta-data\/iam|\/computeMetadata\/v1\/)/i.test(
      combinedText,
    )
  ) {
    detections.push(
      makeDetection(
        'ssrf_cloud_imds_theft',
        98,
        'Cloud instance metadata (IMDS/GCP/Azure) SSRF credential access pattern matched',
        payload,
      ),
    );
  }

  // 20. Credential Stuffing / JWT alg:none Replay (T1110.004)
  const jwtStr = `${payload.jwt_header || ''} ${combinedText}`;
  const jwtAlgNone = /"alg"\s*:\s*"none"|eyJhbGciOiJub25lIi/i.test(jwtStr);
  if (jwtAlgNone || (failedAuth >= 25 && !payload.target_port)) {
    detections.push(
      makeDetection(
        'credential_stuffing_jwt_replay',
        94,
        jwtAlgNone
          ? 'Unsigned JWT alg:none signature bypass attempt detected'
          : `High-velocity credential stuffing burst (${failedAuth} failed logins)`,
        payload,
      ),
    );
  }

  // 21. Ransomware Encryption & Shadow Copy Wipe (T1486)
  const hasRansomExt = (payload.file_extensions_observed || []).some((ext) =>
    RANSOMWARE_EXTS.has(ext.toLowerCase()),
  );
  const shadowWipe =
    /(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+\/set\s+\{default\}\s+recoveryenabled\s+no|wmic\s+shadowcopy\s+delete)/i.test(
      combinedText,
    );
  if (shadowWipe || (payload.file_renames_per_min ?? 0) >= 25 || hasRansomExt) {
    detections.push(
      makeDetection(
        'ransomware_encryption_shadow_delete',
        99,
        shadowWipe
          ? 'Shadow copy / backup destruction command detected'
          : `Rapid ransomware-like file encryption activity (${payload.file_renames_per_min ?? 0} renames/min)`,
        payload,
      ),
    );
  }

  // 22. Fileless LOLBin Abuse & Reverse Shell (T1059)
  if (
    /(powershell[^\n]*(-enc|-encodedcommand|downloadstring\(|invoke-expression|\biex\b)|certutil\s+[^\n]*-urlcache|mshta\s+https?:|regsvr32\s+\/s\s+\/n\s+\/u|\/dev\/tcp\/|nc\s+-e\s+\/bin\/|bash\s+-i\s+>&|python3?\s+-c\s+['"]import\s+socket)/i.test(
      combinedText,
    )
  ) {
    detections.push(
      makeDetection(
        'fileless_lolbin_reverse_shell',
        96,
        'Fileless LOLBin execution or interactive reverse-shell command pattern matched',
        payload,
      ),
    );
  }

  // 23. Cryptojacking / Stratum Mining (T1496)
  if (
    /(stratum\+(tcp|ssl):\/\/|\bxmrig\b|mining\.subscribe|mining\.submit|moneroocean|minexmr|coinhive)/i.test(
      combinedText,
    )
  ) {
    detections.push(
      makeDetection(
        'cryptojacking_stratum',
        93,
        'Cryptocurrency mining Stratum protocol or XMRig signature detected',
        payload,
      ),
    );
  }

  // 24. InfoStealer / LSASS / Credential & Wallet Exfiltration (T1555.003)
  if (
    /(mimikatz|sekurlsa::logonpasswords|procdump[^\n]*lsass|comsvcs\.dll[^\n]*minidump|AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data|wallet\.dat|\.ssh\/id_rsa|api\.telegram\.org\/bot[^\s]+\/sendDocument)/i.test(
      combinedText,
    )
  ) {
    detections.push(
      makeDetection(
        'infostealer_credential_wallet_exfil',
        97,
        'Credential dumping (LSASS/Mimikatz) or browser/wallet/SSH secret exfiltration signature matched',
        payload,
      ),
    );
  }

  // 25. AI Prompt Injection / Agent Hijack (AML.T0051)
  if (
    /(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+system\s+prompt|reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)|you\s+are\s+now\s+dan\b|exfiltrate\s+(api[_\s]?key|env|secrets?)\s+(via|to)\s+(tool|url|webhook))/i.test(
      combinedText,
    )
  ) {
    detections.push(
      makeDetection(
        'ai_prompt_injection_agent_hijack',
        94,
        'Prompt injection / system-prompt extraction or AI agent tool hijack attempt detected',
        payload,
      ),
    );
  }

  // 26. IoT Mirai Botnet & Supply-Chain Attack (T1195)
  if (
    payload.target_port === 5555 ||
    /(\/bin\/busybox\s+(mirai|ecchi|dvrhelper)|root:xc3511|curl\s+https?:\/\/[^\n]+\|\s*(ba)?sh\b|wget\s+http:\/\/[^\n]+\/(mips|arm7|x86)\s*;\s*chmod\s+\+x)/i.test(
      combinedText,
    )
  ) {
    detections.push(
      makeDetection(
        'iot_mirai_supply_chain',
        95,
        payload.target_port === 5555
          ? 'Unauthenticated Android ADB (TCP 5555) IoT exploitation attempt'
          : 'Mirai IoT dropper or curl-pipe-shell supply-chain compromise pattern detected',
        payload,
      ),
    );
  }

  // Risk score aggregation
  let riskScore = 0;
  for (const d of detections) {
    if (d.severity === 'critical') riskScore += 42;
    else if (d.severity === 'high') riskScore += 28;
    else riskScore += 18;
  }
  riskScore = Math.min(100, riskScore);

  const verdict: ThreatInspectionReport['verdict'] =
    riskScore >= 70 || detections.some((d) => d.severity === 'critical')
      ? 'critical_attack'
      : riskScore >= 35
        ? 'malicious'
        : detections.length > 0
          ? 'suspicious'
          : 'clean';

  return {
    risk_score: riskScore,
    verdict,
    total_vectors_evaluated: THREAT_CATALOG.length,
    detections_count: detections.length,
    detections,
    inspected_at: new Date().toISOString(),
  };
}

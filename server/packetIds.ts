import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { decodeLinuxHexIpv4, readCrossPlatformArpTable } from './osProbes';
import { inspectTelemetryForThreats, type ThreatDetection } from './threatEngine';
import {
  buildSyntheticEthernetFrame,
  decodeEthernetFrame,
  parsePcapBuffer,
  serializePcapBuffer,
  type DecodedFrameMeta,
} from './pcapParser';

export interface LivePacketEvent {
  timestamp_ms: number;
  protocol: 'ARP' | 'DHCP' | 'DNS' | 'TCP' | 'UDP' | 'ICMP' | 'TLS' | 'HTTP' | 'WIFI' | 'OTHER';
  src_ip?: string;
  dst_ip?: string;
  src_mac?: string;
  dst_port?: number;
  tcp_flags?: string;
  domain?: string;
  tls_version?: string;
  payload_snippet?: string;
  length_bytes?: number;
}

export interface EvidencePcapRecord {
  filename: string;
  path: string;
  reason: string;
  frames_written: number;
  bytes: number;
  created_at: string;
}

export interface LiveIdsStatus {
  running: boolean;
  capture_backend: 'tshark_live' | 'tcpdump_live' | 'kernel_arp_socket_poller';
  interface_name: string;
  packets_captured: number;
  packets_per_sec: number;
  arp_frames: number;
  dns_queries: number;
  syn_packets: number;
  cleartext_http_frames: number;
  socket_connections_observed: number;
  dns_cache_entries_observed: number;
  ring_buffer_frames: number;
  ring_buffer_window_sec: number;
  evidence_pcaps_written: number;
  last_evidence_file: string | null;
  detections_triggered: number;
  last_packet_at: string | null;
  last_error: string | null;
  available_backends: {
    tshark: boolean;
    tcpdump: boolean;
    binary_pcap_decoder: boolean;
    os_socket_dns_fallback: boolean;
    kernel_poller: boolean;
  };
}

type DetectionHandler = (detection: ThreatDetection) => void;

const SAFE_IFACE_RE = /^[a-zA-Z0-9._:-]{1,32}$/;

function isBinaryInstalled(bin: string): boolean {
  try {
    const res = spawnSync(bin, ['--version'], { stdio: 'ignore', timeout: 800 });
    return res.status === 0;
  } catch {
    return false;
  }
}

function safeExec(cmd: string, args: string[], timeout = 1200): string | null {
  try {
    return execFileSync(cmd, args, {
      encoding: 'utf-8',
      timeout,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

/**
 * In-memory 60-second rolling PCAP ring buffer storing raw/synthesized Ethernet II frames.
 * Automatically flushes Wireshark-compatible .pcap evidence files to disk when CRITICAL alerts fire.
 */
export class RollingPcapRingBuffer {
  private readonly entries: Array<{ timestampMs: number; frame: Buffer }> = [];
  private totalBytes = 0;

  constructor(
    public readonly windowMs = 60_000,
    private readonly maxFrames = 4096,
    private readonly maxBytes = 8 * 1024 * 1024,
  ) {}

  public push(frame: Buffer, timestampMs = Date.now()): void {
    if (!frame || frame.length === 0 || frame.length > 65535) return;
    this.entries.push({ timestampMs, frame });
    this.totalBytes += frame.length;
    this.evict(timestampMs);
  }

  public evict(nowMs = Date.now()): void {
    const cutoff = nowMs - this.windowMs;
    while (
      this.entries.length > 0 &&
      (this.entries[0].timestampMs < cutoff ||
        this.entries.length > this.maxFrames ||
        this.totalBytes > this.maxBytes)
    ) {
      const removed = this.entries.shift()!;
      this.totalBytes -= removed.frame.length;
    }
  }

  public snapshot(nowMs = Date.now()): Array<{ timestampMs: number; frame: Buffer }> {
    this.evict(nowMs);
    return [...this.entries];
  }

  public size(nowMs = Date.now()): number {
    this.evict(nowMs);
    return this.entries.length;
  }

  public flushToPcapFile(
    evidenceDir: string,
    reason = 'critical_alert',
    nowMs = Date.now(),
  ): EvidencePcapRecord | null {
    const frames = this.snapshot(nowMs);
    if (frames.length === 0) return null;

    const safeDir = path.resolve(evidenceDir);
    fs.mkdirSync(safeDir, { recursive: true });
    const safeReason = (reason || 'alert').replace(/[^a-zA-Z0-9_-]+/g, '_').slice(0, 40) || 'alert';
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = `evidence_${stamp}_${safeReason}.pcap`;
    const targetPath = path.resolve(safeDir, filename);
    if (!targetPath.startsWith(safeDir + path.sep)) {
      throw new Error('Confined evidence path check failed');
    }

    const pcapBuf = serializePcapBuffer(frames);
    fs.writeFileSync(targetPath, pcapBuf);
    return {
      filename,
      path: targetPath,
      reason: safeReason,
      frames_written: frames.length,
      bytes: pcapBuf.length,
      created_at: new Date().toISOString(),
    };
  }
}

/**
 * Zero-dependency OS socket/connection-table fallback reader (procfs / ss / netstat).
 * Guarantees L3/L4 TCP/UDP connection visibility even when tshark/tcpdump are missing or unprivileged.
 */
export function pollOsSocketConnections(now = Date.now()): LivePacketEvent[] {
  const events: LivePacketEvent[] = [];
  const seen = new Set<string>();

  const parseProcFile = (filePath: string, proto: 'TCP' | 'UDP') => {
    try {
      if (!fs.existsSync(filePath)) return;
      const lines = fs.readFileSync(filePath, 'utf-8').split(/\r?\n/).slice(1);
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 4) continue;
        const [localHex, localPortHex] = parts[1].split(':');
        const [remHex, remPortHex] = parts[2].split(':');
        const state = parts[3];
        if (proto === 'TCP' && state !== '01' && state !== '02' && state !== '03') continue; // ESTABLISHED / SYN_SENT / SYN_RECV
        const srcIp = localHex.length === 8 ? decodeLinuxHexIpv4(localHex) : null;
        const dstIp = remHex.length === 8 ? decodeLinuxHexIpv4(remHex) : null;
        const dstPort = Number.parseInt(remPortHex, 16);
        if (!srcIp || !dstIp || dstIp === '0.0.0.0' || dstIp === '127.0.0.1' || Number.isNaN(dstPort) || dstPort <= 0) {
          continue;
        }
        const key = `${proto}:${srcIp}:${dstIp}:${dstPort}`;
        if (seen.has(key)) continue;
        seen.add(key);
        events.push({
          timestamp_ms: now,
          protocol: dstPort === 53 ? 'DNS' : dstPort === 80 ? 'HTTP' : dstPort === 443 ? 'TLS' : proto,
          src_ip: srcIp,
          dst_ip: dstIp,
          dst_port: dstPort,
          tcp_flags: proto === 'TCP' ? (state === '02' || state === '03' ? 'S' : 'PA') : undefined,
          payload_snippet: `os_socket_table ${proto} ${srcIp}:${Number.parseInt(localPortHex, 16)} -> ${dstIp}:${dstPort}`,
        });
      }
    } catch {
      // ignore unreadable procfs
    }
  };

  if (os.platform() === 'linux' && fs.existsSync('/proc/net/tcp')) {
    parseProcFile('/proc/net/tcp', 'TCP');
    parseProcFile('/proc/net/udp', 'UDP');
  }

  if (events.length === 0) {
    // Cross-platform fallback via ss or netstat
    const out =
      (os.platform() === 'linux' ? safeExec('ss', ['-tun']) : null) ||
      safeExec('netstat', os.platform() === 'win32' ? ['-ano'] : ['-an']);
    if (out) {
      const connRe = /(tcp|udp)\S*\s+\S+\s+\S*\s*(\d+\.\d+\.\d+\.\d+)[:.](\d+)\s+(\d+\.\d+\.\d+\.\d+)[:.](\d+)/gi;
      let m: RegExpExecArray | null;
      while ((m = connRe.exec(out)) !== null && events.length < 100) {
        const proto = m[1].toUpperCase().startsWith('UDP') ? 'UDP' : 'TCP';
        const srcIp = m[2];
        const dstIp = m[4];
        const dstPort = Number.parseInt(m[5], 10);
        if (dstIp === '0.0.0.0' || dstIp === '127.0.0.1' || Number.isNaN(dstPort) || dstPort <= 0) continue;
        const key = `${proto}:${srcIp}:${dstIp}:${dstPort}`;
        if (seen.has(key)) continue;
        seen.add(key);
        events.push({
          timestamp_ms: now,
          protocol: dstPort === 53 ? 'DNS' : dstPort === 80 ? 'HTTP' : dstPort === 443 ? 'TLS' : proto,
          src_ip: srcIp,
          dst_ip: dstIp,
          dst_port: dstPort,
          tcp_flags: proto === 'TCP' ? 'PA' : undefined,
          payload_snippet: `netstat_fallback ${proto} ${srcIp} -> ${dstIp}:${dstPort}`,
        });
      }
    }
  }

  return events;
}

/**
 * Zero-dependency OS DNS cache & resolver host inspection fallback.
 */
export function pollOsDnsCache(now = Date.now()): LivePacketEvent[] {
  const domains = new Set<string>();
  const plat = os.platform();

  if (plat === 'win32') {
    const out = safeExec('ipconfig', ['/displaydns'], 1500);
    if (out) {
      const re = /Record Name\s*[.\s]*:\s*([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/gi;
      let m: RegExpExecArray | null;
      while ((m = re.exec(out)) !== null && domains.size < 64) {
        domains.add(m[1].toLowerCase());
      }
    }
  } else if (plat === 'linux') {
    const out = safeExec('resolvectl', ['show-cache'], 1000);
    if (out) {
      const re = /\b([a-zA-Z0-9][a-zA-Z0-9-]{1,62}(?:\.[a-zA-Z0-9-]{1,63})+)\b/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(out)) !== null && domains.size < 64) {
        const d = m[1].toLowerCase();
        if (!d.endsWith('.local') && !d.endsWith('.arpa') && /[a-z]/.test(d)) domains.add(d);
      }
    }
  }

  // Always include non-loopback custom host overrides from /etc/hosts (detects hosts-file hijacking)
  const hostsPath = plat === 'win32' ? 'C:\\Windows\\System32\\drivers\\etc\\hosts' : '/etc/hosts';
  try {
    if (fs.existsSync(hostsPath)) {
      const text = fs.readFileSync(hostsPath, 'utf-8');
      for (const line of text.split(/\r?\n/)) {
        const clean = line.replace(/#.*$/, '').trim();
        if (!clean) continue;
        const parts = clean.split(/\s+/);
        if (parts.length < 2) continue;
        const ip = parts[0];
        if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('fe00') || ip.startsWith('ff0')) continue;
        for (const host of parts.slice(1)) {
          if (host.includes('.') && !host.endsWith('.localdomain')) {
            domains.add(host.toLowerCase());
          }
        }
      }
    }
  } catch {
    // ignore unreadable hosts file
  }

  return [...domains].slice(0, 64).map((domain) => ({
    timestamp_ms: now,
    protocol: 'DNS' as const,
    src_ip: '127.0.0.1',
    dst_ip: '1.1.1.1',
    dst_port: 53,
    domain,
    payload_snippet: `os_dns_cache A? ${domain}`,
  }));
}

/**
 * Parses a single tcpdump text line into a normalized L2-L7 LivePacketEvent.
 */
export function parseTcpdumpLine(line: string, now = Date.now()): LivePacketEvent | null {
  const trimmed = (line || '').trim();
  if (!trimmed) return null;

  const arpMatch = /ARP,\s+(?:Reply|Request)\s+(\d+\.\d+\.\d+\.\d+)\s+is-at\s+([0-9a-f:]{17})/i.exec(trimmed);
  if (arpMatch) {
    return {
      timestamp_ms: now,
      protocol: 'ARP',
      src_ip: arpMatch[1],
      src_mac: arpMatch[2].toUpperCase(),
      payload_snippet: trimmed.slice(0, 180),
    };
  }

  const ipMatch =
    /IP\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?\s+>\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?:\s*(.*)/i.exec(trimmed);
  if (ipMatch) {
    const srcIp = ipMatch[1];
    const dstIp = ipMatch[3];
    const dstPort = ipMatch[4] ? Number.parseInt(ipMatch[4], 10) : undefined;
    const rest = ipMatch[5] || '';
    const flagsMatch = /Flags\s+\[([^\]]+)\]/i.exec(rest);

    if (dstPort === 53 || /\b(A\?|AAAA\?|TXT\?)\s+([a-zA-Z0-9.-]+)/i.test(rest)) {
      const dnsDom = /\b(?:A\?|AAAA\?|TXT\?|CNAME\?)\s+([a-zA-Z0-9._-]+)/i.exec(rest)?.[1]?.replace(/\.$/, '');
      return {
        timestamp_ms: now,
        protocol: 'DNS',
        src_ip: srcIp,
        dst_ip: dstIp,
        dst_port: dstPort ?? 53,
        domain: dnsDom,
        payload_snippet: rest.slice(0, 180),
      };
    }

    if (dstPort === 67 || dstPort === 68 || /\bBOOTP\/DHCP\b/i.test(rest)) {
      return {
        timestamp_ms: now,
        protocol: 'DHCP',
        src_ip: srcIp,
        dst_ip: dstIp,
        dst_port: dstPort,
        payload_snippet: rest.slice(0, 180),
      };
    }

    return {
      timestamp_ms: now,
      protocol: flagsMatch ? 'TCP' : dstPort === 80 ? 'HTTP' : 'UDP',
      src_ip: srcIp,
      dst_ip: dstIp,
      dst_port: dstPort,
      tcp_flags: flagsMatch?.[1],
      payload_snippet: rest.slice(0, 180),
    };
  }

  return null;
}

/**
 * Real-time L2-L7 Packet IDS supporting live tshark/tcpdump capture, zero-dependency
 * OS socket/connection-table + DNS cache fallback polling, 60-second rolling PCAP ring buffer
 * with automatic CRITICAL evidence flush, and in-process binary PCAP decoding.
 */
export class LivePacketIDS {
  private child: ChildProcess | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private running = false;
  private captureBackend: LiveIdsStatus['capture_backend'] = 'kernel_arp_socket_poller';
  private interfaceName = 'any';
  private lastError: string | null = null;
  private lastPacketAt: string | null = null;

  public packetsCaptured = 0;
  public arpFrames = 0;
  public dnsQueries = 0;
  public synPackets = 0;
  public cleartextHttpFrames = 0;
  public socketConnectionsObserved = 0;
  public dnsCacheEntriesObserved = 0;
  public detectionsTriggered = 0;

  public readonly ringBuffer: RollingPcapRingBuffer;
  public readonly evidenceDir: string;
  private readonly evidenceHistory: EvidencePcapRecord[] = [];
  private lastEvidenceFlushMs = 0;

  // Sliding-window trackers for L2-L7 anomaly correlation
  private readonly recentPacketTimestamps: number[] = [];
  private readonly arpTableBaseline = new Map<string, string>();
  private readonly synPortsBySource = new Map<string, { ports: Set<number>; count: number; windowStart: number }>();
  private readonly dnsTxtBySource = new Map<string, { count: number; windowStart: number }>();
  private readonly seenSocketKeys = new Set<string>();
  private readonly seenDnsCacheDomains = new Set<string>();
  private readonly onDetectionCallbacks: DetectionHandler[] = [];

  private readonly hasTshark = isBinaryInstalled('tshark');
  private readonly hasTcpdump = isBinaryInstalled('tcpdump');

  constructor(options?: { evidenceDir?: string; ringBufferWindowMs?: number }) {
    this.evidenceDir = options?.evidenceDir || path.resolve(process.cwd(), 'data/evidence');
    this.ringBuffer = new RollingPcapRingBuffer(options?.ringBufferWindowMs ?? 60_000);
  }

  public onDetection(cb: DetectionHandler): void {
    this.onDetectionCallbacks.push(cb);
  }

  public getStatus(): LiveIdsStatus {
    const cutoff = Date.now() - 5000;
    while (this.recentPacketTimestamps.length && this.recentPacketTimestamps[0] < cutoff) {
      this.recentPacketTimestamps.shift();
    }
    return {
      running: this.running,
      capture_backend: this.captureBackend,
      interface_name: this.interfaceName,
      packets_captured: this.packetsCaptured,
      packets_per_sec: Math.round((this.recentPacketTimestamps.length / 5) * 10) / 10,
      arp_frames: this.arpFrames,
      dns_queries: this.dnsQueries,
      syn_packets: this.synPackets,
      cleartext_http_frames: this.cleartextHttpFrames,
      socket_connections_observed: this.socketConnectionsObserved,
      dns_cache_entries_observed: this.dnsCacheEntriesObserved,
      ring_buffer_frames: this.ringBuffer.size(),
      ring_buffer_window_sec: Math.round(this.ringBuffer.windowMs / 1000),
      evidence_pcaps_written: this.evidenceHistory.length,
      last_evidence_file: this.evidenceHistory[0]?.filename ?? null,
      detections_triggered: this.detectionsTriggered,
      last_packet_at: this.lastPacketAt,
      last_error: this.lastError,
      available_backends: {
        tshark: this.hasTshark,
        tcpdump: this.hasTcpdump,
        binary_pcap_decoder: true,
        os_socket_dns_fallback: true,
        kernel_poller: true,
      },
    };
  }

  public listEvidenceFiles(): EvidencePcapRecord[] {
    return [...this.evidenceHistory];
  }

  public flushEvidencePcap(reason = 'manual_flush'): EvidencePcapRecord | null {
    const rec = this.ringBuffer.flushToPcapFile(this.evidenceDir, reason);
    if (rec) {
      this.evidenceHistory.unshift(rec);
      if (this.evidenceHistory.length > 50) this.evidenceHistory.pop();
      this.lastEvidenceFlushMs = Date.now();
    }
    return rec;
  }

  /**
   * Executes one full pass of the zero-dependency OS fallback poller:
   * Kernel ARP table + OS Socket/Connection table (/proc/net/tcp|udp, ss, netstat) + OS DNS cache.
   */
  public runZeroDepFallbackPoll(
    expectedGatewayIp?: string,
    expectedGatewayMac?: string,
    customProviders?: {
      arp?: () => Array<{ ip: string; mac: string }>;
      sockets?: () => LivePacketEvent[];
      dnsCache?: () => LivePacketEvent[];
    },
  ): {
    arp_polled: number;
    sockets_polled: number;
    dns_cache_polled: number;
    detections: ThreatDetection[];
  } {
    const allDetections: ThreatDetection[] = [];

    // 1. ARP table poll
    const arpEntries = customProviders?.arp ? customProviders.arp() : readCrossPlatformArpTable();
    for (const e of arpEntries) {
      allDetections.push(
        ...this.ingestPacket(
          {
            timestamp_ms: Date.now(),
            protocol: 'ARP',
            src_ip: e.ip,
            src_mac: e.mac,
          },
          expectedGatewayIp,
          expectedGatewayMac,
        ),
      );
    }

    // 2. OS socket/connection table poll (L3/L4 visibility without tshark/tcpdump)
    const socketEvents = customProviders?.sockets ? customProviders.sockets() : pollOsSocketConnections();
    let newSockets = 0;
    for (const evt of socketEvents) {
      const key = `${evt.protocol}|${evt.src_ip}|${evt.dst_ip}|${evt.dst_port}`;
      if (!this.seenSocketKeys.has(key)) {
        this.seenSocketKeys.add(key);
        if (this.seenSocketKeys.size > 1000) this.seenSocketKeys.clear();
        this.socketConnectionsObserved += 1;
        newSockets += 1;
        allDetections.push(...this.ingestPacket(evt, expectedGatewayIp, expectedGatewayMac));
      }
    }

    // 3. OS DNS cache inspection fallback
    const dnsEvents = customProviders?.dnsCache ? customProviders.dnsCache() : pollOsDnsCache();
    let newDns = 0;
    for (const evt of dnsEvents) {
      const dom = (evt.domain || '').toLowerCase();
      if (dom && !this.seenDnsCacheDomains.has(dom)) {
        this.seenDnsCacheDomains.add(dom);
        if (this.seenDnsCacheDomains.size > 500) this.seenDnsCacheDomains.clear();
        this.dnsCacheEntriesObserved += 1;
        newDns += 1;
        allDetections.push(...this.ingestPacket(evt, expectedGatewayIp, expectedGatewayMac));
      }
    }

    return {
      arp_polled: arpEntries.length,
      sockets_polled: newSockets,
      dns_cache_polled: newDns,
      detections: allDetections,
    };
  }

  public start(iface = 'any', expectedGatewayIp?: string, expectedGatewayMac?: string): LiveIdsStatus {
    if (this.running) return this.getStatus();
    const safeIface = SAFE_IFACE_RE.test(iface) ? iface : 'any';
    this.interfaceName = safeIface;
    this.lastError = null;
    this.running = true;

    if (expectedGatewayIp && expectedGatewayMac) {
      this.arpTableBaseline.set(expectedGatewayIp, expectedGatewayMac.toUpperCase());
    }

    if (this.hasTcpdump && process.env.GARUDA_DISABLE_RAW_CAPTURE !== 'true') {
      try {
        const proc = spawn('tcpdump', ['-l', '-n', '-e', '-i', safeIface, 'arp or port 53 or port 67 or port 68 or tcp'], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        this.child = proc;
        this.captureBackend = 'tcpdump_live';
        let buf = '';
        proc.stdout.on('data', (chunk: Buffer) => {
          buf += chunk.toString('utf-8');
          const lines = buf.split('\n');
          buf = lines.pop() || '';
          for (const line of lines) {
            const evt = parseTcpdumpLine(line);
            if (evt) this.ingestPacket(evt, expectedGatewayIp, expectedGatewayMac);
          }
        });
        proc.stderr.on('data', (chunk: Buffer) => {
          const msg = chunk.toString('utf-8').trim();
          if (/permission denied|operation not permitted|no suitable device/i.test(msg)) {
            this.lastError = 'Raw capture requires CAP_NET_RAW / Administrator privileges; zero-dep OS socket + DNS cache fallback active.';
            this.captureBackend = 'kernel_arp_socket_poller';
          }
        });
        proc.on('exit', () => {
          this.child = null;
          if (this.running) {
            this.captureBackend = 'kernel_arp_socket_poller';
          }
        });
      } catch {
        this.captureBackend = 'kernel_arp_socket_poller';
      }
    } else {
      this.captureBackend = 'kernel_arp_socket_poller';
    }

    // Immediate zero-dep fallback pass + 5s periodic sweep
    this.runZeroDepFallbackPoll(expectedGatewayIp, expectedGatewayMac);
    this.pollTimer = setInterval(() => {
      this.runZeroDepFallbackPoll(expectedGatewayIp, expectedGatewayMac);
    }, 5000);
    this.pollTimer.unref();

    return this.getStatus();
  }

  public stop(): LiveIdsStatus {
    this.running = false;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.child) {
      try {
        this.child.kill('SIGTERM');
      } catch {
        // ignore
      }
      this.child = null;
    }
    return this.getStatus();
  }

  /**
   * Processes a live L2-L7 packet frame through stateful sliding-window IDS + 26-vector MITRE engine.
   * Archives every frame into the 60-second rolling PCAP ring buffer and automatically flushes
   * a forensic .pcap evidence file to data/evidence/ whenever a CRITICAL threat triggers.
   */
  public ingestPacket(
    pkt: LivePacketEvent,
    expectedGatewayIp?: string,
    expectedGatewayMac?: string,
    rawEthernetFrame?: Buffer,
  ): ThreatDetection[] {
    const now = pkt.timestamp_ms || Date.now();
    this.packetsCaptured += 1;
    this.lastPacketAt = new Date(now).toISOString();
    this.recentPacketTimestamps.push(now);
    if (this.recentPacketTimestamps.length > 2000) this.recentPacketTimestamps.shift();

    // Archive frame into 60-second rolling forensic PCAP ring buffer
    const frameBytes = rawEthernetFrame && rawEthernetFrame.length >= 14 ? rawEthernetFrame : buildSyntheticEthernetFrame(pkt);
    this.ringBuffer.push(frameBytes, now);

    const detections: ThreatDetection[] = [];

    if (pkt.protocol === 'ARP' && pkt.src_ip && pkt.src_mac) {
      this.arpFrames += 1;
      const mac = pkt.src_mac.toUpperCase();
      const prevMac =
        this.arpTableBaseline.get(pkt.src_ip) ||
        (expectedGatewayIp && expectedGatewayMac && pkt.src_ip === expectedGatewayIp
          ? expectedGatewayMac.toUpperCase()
          : undefined);
      if (prevMac && prevMac !== mac) {
        const rep = inspectTelemetryForThreats({
          source_ip: pkt.src_ip,
          source_mac: mac,
          expected_gateway_ip: expectedGatewayIp || pkt.src_ip,
          expected_gateway_mac: expectedGatewayMac || prevMac,
          arp_entries: [
            { ip: pkt.src_ip, mac: prevMac },
            { ip: pkt.src_ip, mac },
          ],
        });
        detections.push(...rep.detections);
      } else {
        this.arpTableBaseline.set(pkt.src_ip, mac);
      }
    }

    if (pkt.protocol === 'TCP' && pkt.src_ip) {
      const flags = (pkt.tcp_flags || '').toUpperCase();
      const isSyn = flags === 'S' || flags === 'SYN';
      const isStealth = flags === 'FPU' || flags === 'XMAS' || flags === 'NULL' || flags === 'F';
      if (isSyn || isStealth) {
        this.synPackets += 1;
        const win = this.synPortsBySource.get(pkt.src_ip) || {
          ports: new Set<number>(),
          count: 0,
          windowStart: now,
        };
        if (now - win.windowStart > 10_000) {
          win.ports.clear();
          win.count = 0;
          win.windowStart = now;
        }
        if (pkt.dst_port) win.ports.add(pkt.dst_port);
        win.count += 1;
        this.synPortsBySource.set(pkt.src_ip, win);

        if (isStealth || win.ports.size >= 8 || win.count >= 500) {
          const rep = inspectTelemetryForThreats({
            source_ip: pkt.src_ip,
            target_ip: pkt.dst_ip,
            target_port: pkt.dst_port,
            probed_ports: [...win.ports],
            tcp_flags: isStealth ? 'XMAS' : flags,
            syn_packets_per_sec: win.count >= 500 ? win.count : 0,
          });
          detections.push(...rep.detections);
          win.ports.clear();
          win.count = 0;
          win.windowStart = now;
        }
      }
    }

    if (pkt.protocol === 'DNS' && pkt.domain) {
      this.dnsQueries += 1;
      const srcKey = pkt.src_ip || 'local';
      const win = this.dnsTxtBySource.get(srcKey) || { count: 0, windowStart: now };
      if (now - win.windowStart > 60_000) {
        win.count = 0;
        win.windowStart = now;
      }
      if (/TXT\?/i.test(pkt.payload_snippet || '')) win.count += 1;
      this.dnsTxtBySource.set(srcKey, win);

      const rep = inspectTelemetryForThreats({
        source_ip: pkt.src_ip,
        domain: pkt.domain,
        dns_txt_queries_per_min: win.count,
      });
      detections.push(...rep.detections);
    }

    if (pkt.protocol === 'HTTP' || pkt.payload_snippet || pkt.tls_version) {
      if (pkt.protocol === 'HTTP') this.cleartextHttpFrames += 1;
      const rep = inspectTelemetryForThreats({
        source_ip: pkt.src_ip,
        target_ip: pkt.dst_ip,
        target_port: pkt.dst_port,
        tls_version: pkt.tls_version,
        raw_payload: pkt.payload_snippet,
      });
      detections.push(...rep.detections);
    }

    if (detections.length > 0) {
      this.detectionsTriggered += detections.length;
      const crit = detections.find((d) => d.severity === 'critical');
      // Auto-flush 60-second rolling PCAP evidence to data/evidence/ on CRITICAL alert (rate-limited to 1 flush per 2s)
      if (crit && Date.now() - this.lastEvidenceFlushMs >= 2000) {
        try {
          this.flushEvidencePcap(crit.vector_id);
        } catch {
          // non-fatal if filesystem is read-only
        }
      }
      for (const det of detections) {
        for (const cb of this.onDetectionCallbacks) {
          try {
            cb(det);
          } catch {
            // isolate callback errors
          }
        }
      }
    }

    return detections;
  }

  /**
   * Decodes a raw binary Ethernet II frame in-process and runs stateful L2-L7 IDS correlation.
   */
  public ingestRawEthernetFrame(
    frame: Buffer,
    expectedGatewayIp?: string,
    expectedGatewayMac?: string,
  ): { frame: DecodedFrameMeta | null; detections: ThreatDetection[] } {
    const decoded = decodeEthernetFrame(frame);
    if (!decoded) return { frame: null, detections: [] };
    const detections = this.ingestPacket(decoded, expectedGatewayIp, expectedGatewayMac, frame);
    return { frame: decoded, detections };
  }

  /**
   * Decodes a standard libpcap (.pcap) binary capture buffer in-process and evaluates every L2-L7 frame.
   */
  public ingestPcapBuffer(
    pcapBuf: Buffer,
    expectedGatewayIp?: string,
    expectedGatewayMac?: string,
  ): {
    packets_decoded: number;
    detections_count: number;
    detections: ThreatDetection[];
    sample_frames: DecodedFrameMeta[];
  } {
    const frames = parsePcapBuffer(pcapBuf);
    const detections: ThreatDetection[] = [];
    for (const f of frames) {
      const hits = this.ingestPacket(f, expectedGatewayIp, expectedGatewayMac);
      detections.push(...hits);
    }
    return {
      packets_decoded: frames.length,
      detections_count: detections.length,
      detections,
      sample_frames: frames.slice(0, 25),
    };
  }
}

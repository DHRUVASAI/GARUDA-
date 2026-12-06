import crypto from 'node:crypto';
import type { LivePacketEvent } from './packetIds';

export interface DecodedFrameMeta extends LivePacketEvent {
  ttl?: number;
  os_ttl_guess?: string;
  tls_sni?: string;
  ja3_hash?: string;
  http_user_agent?: string;
  arp_opcode?: 'request' | 'reply';
  dns_qtype?: number;
}

function formatMac(buf: Buffer, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 6; i++) {
    parts.push(buf[offset + i].toString(16).padStart(2, '0').toUpperCase());
  }
  return parts.join(':');
}

function formatIpv4(buf: Buffer, offset: number): string {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

export function guessOsFromTtl(ttl: number): string {
  if (ttl <= 0) return 'Unknown';
  if (ttl <= 64) return 'Linux / macOS / iOS / Android';
  if (ttl <= 128) return 'Windows';
  return 'Cisco / Network Router / Appliance';
}

/**
 * Parses DNS wire-format QNAME with compression pointer loop protection.
 */
function parseDnsQname(dnsBuf: Buffer, startOffset: number): { name: string; nextOffset: number } | null {
  const labels: string[] = [];
  let offset = startOffset;
  let jumped = false;
  let nextOffset = startOffset;
  let guard = 0;

  while (offset < dnsBuf.length && guard++ < 64) {
    const len = dnsBuf[offset];
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= dnsBuf.length) return null;
      const ptr = ((len & 0x3f) << 8) | dnsBuf[offset + 1];
      if (!jumped) nextOffset = offset + 2;
      offset = ptr;
      jumped = true;
      continue;
    }
    if (offset + 1 + len > dnsBuf.length) return null;
    labels.push(dnsBuf.subarray(offset + 1, offset + 1 + len).toString('ascii'));
    offset += 1 + len;
    if (!jumped) nextOffset = offset;
  }

  return labels.length ? { name: labels.join('.'), nextOffset } : null;
}

/**
 * Extracts TLS version, SNI hostname, and JA3-style cipher-suite hash from a raw TLS ClientHello record.
 */
function parseTlsClientHello(payload: Buffer): { version: string; sni?: string; ja3Hash?: string } | null {
  if (payload.length < 44) return null;
  // Record type 0x16 (Handshake), Handshake type 0x01 (ClientHello)
  if (payload[0] !== 0x16 || payload[5] !== 0x01) return null;
  const verMajor = payload[9];
  const verMinor = payload[10];
  const verMap: Record<string, string> = {
    '3.0': 'SSLv3',
    '3.1': 'TLS 1.0',
    '3.2': 'TLS 1.1',
    '3.3': 'TLS 1.2',
    '3.4': 'TLS 1.3',
  };
  const version = verMap[`${verMajor}.${verMinor}`] || `TLS ${verMajor}.${verMinor}`;

  let offset = 43; // skip record header(5) + handshake(4) + version(2) + random(32)
  if (offset >= payload.length) return { version };
  const sessionIdLen = payload[offset];
  offset += 1 + sessionIdLen;
  if (offset + 2 > payload.length) return { version };

  const cipherLen = payload.readUInt16BE(offset);
  offset += 2;
  const ciphers: number[] = [];
  for (let i = 0; i + 1 < cipherLen && offset + i + 1 < payload.length; i += 2) {
    ciphers.push(payload.readUInt16BE(offset + i));
  }
  offset += cipherLen;
  if (offset >= payload.length) return { version };

  const compLen = payload[offset];
  offset += 1 + compLen;

  let sni: string | undefined;
  const extIds: number[] = [];
  if (offset + 2 <= payload.length) {
    const extTotalLen = payload.readUInt16BE(offset);
    offset += 2;
    const extEnd = Math.min(payload.length, offset + extTotalLen);
    while (offset + 4 <= extEnd) {
      const extType = payload.readUInt16BE(offset);
      const extLen = payload.readUInt16BE(offset + 2);
      offset += 4;
      extIds.push(extType);
      if (extType === 0x0000 && offset + 5 <= extEnd) {
        const nameLen = payload.readUInt16BE(offset + 3);
        if (offset + 5 + nameLen <= extEnd) {
          sni = payload.subarray(offset + 5, offset + 5 + nameLen).toString('ascii');
        }
      }
      offset += extLen;
    }
  }

  const ja3Input = `${verMajor * 256 + verMinor},${ciphers.join('-')},${extIds.join('-')}`;
  const ja3Hash = crypto.createHash('md5').update(ja3Input).digest('hex');
  return { version, sni, ja3Hash };
}

/**
 * Pure TypeScript in-process L2-L7 Ethernet II binary frame decoder
 * (ARP, IPv4, TTL OS guess, TCP flags, UDP, DNS wire QNAME, HTTP, and TLS ClientHello SNI/JA3).
 */
export function decodeEthernetFrame(frame: Buffer, timestampMs = Date.now()): DecodedFrameMeta | null {
  if (!frame || frame.length < 14) return null;

  const srcMac = formatMac(frame, 6);
  let etherType = frame.readUInt16BE(12);
  let l3Offset = 14;

  // Handle 802.1Q VLAN tag
  if (etherType === 0x8100 && frame.length >= 18) {
    etherType = frame.readUInt16BE(16);
    l3Offset = 18;
  }

  // ARP (0x0806)
  if (etherType === 0x0806 && frame.length >= l3Offset + 28) {
    const opcode = frame.readUInt16BE(l3Offset + 6);
    const senderMac = formatMac(frame, l3Offset + 8);
    const senderIp = formatIpv4(frame, l3Offset + 14);
    const targetIp = formatIpv4(frame, l3Offset + 24);
    return {
      timestamp_ms: timestampMs,
      protocol: 'ARP',
      src_mac: senderMac,
      src_ip: senderIp,
      dst_ip: targetIp,
      arp_opcode: opcode === 1 ? 'request' : 'reply',
      length_bytes: frame.length,
    };
  }

  // IPv4 (0x0800)
  if (etherType !== 0x0800 || frame.length < l3Offset + 20) return null;
  const ihl = (frame[l3Offset] & 0x0f) * 4;
  if (ihl < 20 || frame.length < l3Offset + ihl) return null;

  const ttl = frame[l3Offset + 8];
  const proto = frame[l3Offset + 9];
  const srcIp = formatIpv4(frame, l3Offset + 12);
  const dstIp = formatIpv4(frame, l3Offset + 16);
  const l4Offset = l3Offset + ihl;

  // TCP (6)
  if (proto === 6 && frame.length >= l4Offset + 20) {
    const dstPort = frame.readUInt16BE(l4Offset + 2);
    const dataOffset = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
    const flagByte = frame[l4Offset + 13];

    const flagLetters: string[] = [];
    if (flagByte & 0x01) flagLetters.push('F');
    if (flagByte & 0x02) flagLetters.push('S');
    if (flagByte & 0x04) flagLetters.push('R');
    if (flagByte & 0x08) flagLetters.push('P');
    if (flagByte & 0x10) flagLetters.push('A');
    if (flagByte & 0x20) flagLetters.push('U');
    const tcpFlags =
      flagByte === 0
        ? 'NULL'
        : (flagByte & 0x29) === 0x29
          ? 'FPU'
          : flagLetters.join('') || 'NONE';

    const payload = frame.subarray(l4Offset + Math.max(20, dataOffset));
    const tls = parseTlsClientHello(payload);
    if (tls) {
      return {
        timestamp_ms: timestampMs,
        protocol: 'TLS',
        src_mac: srcMac,
        src_ip: srcIp,
        dst_ip: dstIp,
        dst_port: dstPort,
        tcp_flags: tcpFlags,
        ttl,
        os_ttl_guess: guessOsFromTtl(ttl),
        tls_version: tls.version,
        tls_sni: tls.sni,
        ja3_hash: tls.ja3Hash,
        domain: tls.sni,
        length_bytes: frame.length,
      };
    }

    const ascii = payload.length ? payload.subarray(0, 512).toString('latin1') : '';
    const isHttp = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP\/1\.)/i.test(ascii);
    const uaMatch = isHttp ? /^User-Agent:\s*([^\r\n]{1,180})/im.exec(ascii) : null;

    return {
      timestamp_ms: timestampMs,
      protocol: isHttp ? 'HTTP' : 'TCP',
      src_mac: srcMac,
      src_ip: srcIp,
      dst_ip: dstIp,
      dst_port: dstPort,
      tcp_flags: tcpFlags,
      ttl,
      os_ttl_guess: guessOsFromTtl(ttl),
      http_user_agent: uaMatch?.[1]?.trim(),
      payload_snippet: ascii ? ascii.slice(0, 320) : undefined,
      length_bytes: frame.length,
    };
  }

  // UDP (17)
  if (proto === 17 && frame.length >= l4Offset + 8) {
    const srcPort = frame.readUInt16BE(l4Offset);
    const dstPort = frame.readUInt16BE(l4Offset + 2);
    const payload = frame.subarray(l4Offset + 8);

    // DNS wire packet (port 53 or 5353)
    if ((dstPort === 53 || srcPort === 53) && payload.length >= 16) {
      const qnameRes = parseDnsQname(payload, 12);
      const qtype =
        qnameRes && qnameRes.nextOffset + 2 <= payload.length
          ? payload.readUInt16BE(qnameRes.nextOffset)
          : undefined;
      return {
        timestamp_ms: timestampMs,
        protocol: 'DNS',
        src_mac: srcMac,
        src_ip: srcIp,
        dst_ip: dstIp,
        dst_port: dstPort,
        ttl,
        os_ttl_guess: guessOsFromTtl(ttl),
        domain: qnameRes?.name,
        dns_qtype: qtype,
        payload_snippet: qtype === 16 ? `TXT? ${qnameRes?.name || ''}` : `DNS? ${qnameRes?.name || ''}`,
        length_bytes: frame.length,
      };
    }

    if (dstPort === 67 || dstPort === 68 || srcPort === 67 || srcPort === 68) {
      return {
        timestamp_ms: timestampMs,
        protocol: 'DHCP',
        src_mac: srcMac,
        src_ip: srcIp,
        dst_ip: dstIp,
        dst_port: dstPort,
        ttl,
        os_ttl_guess: guessOsFromTtl(ttl),
        length_bytes: frame.length,
      };
    }

    return {
      timestamp_ms: timestampMs,
      protocol: 'UDP',
      src_mac: srcMac,
      src_ip: srcIp,
      dst_ip: dstIp,
      dst_port: dstPort,
      ttl,
      os_ttl_guess: guessOsFromTtl(ttl),
      length_bytes: frame.length,
    };
  }

  return {
    timestamp_ms: timestampMs,
    protocol: proto === 1 ? 'ICMP' : 'OTHER',
    src_mac: srcMac,
    src_ip: srcIp,
    dst_ip: dstIp,
    ttl,
    os_ttl_guess: guessOsFromTtl(ttl),
    length_bytes: frame.length,
  };
}

/**
 * Parses a standard libpcap (.pcap) binary capture buffer into decoded L2-L7 packet frames.
 */
export function parsePcapBuffer(pcapBuf: Buffer, maxPackets = 2000): DecodedFrameMeta[] {
  if (!pcapBuf || pcapBuf.length < 24) return [];
  const magicLE = pcapBuf.readUInt32LE(0);
  const magicBE = pcapBuf.readUInt32BE(0);
  let littleEndian = true;
  let isNano = false;

  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
  } else if (magicBE === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    isNano = true;
  } else if (magicBE === 0xa1b23c4d) {
    littleEndian = false;
    isNano = true;
  } else {
    throw new Error('Unsupported PCAP magic header (expected standard libpcap format)');
  }

  const read32 = (off: number) => (littleEndian ? pcapBuf.readUInt32LE(off) : pcapBuf.readUInt32BE(off));
  const results: DecodedFrameMeta[] = [];
  let offset = 24;

  while (offset + 16 <= pcapBuf.length && results.length < maxPackets) {
    const tsSec = read32(offset);
    const tsSub = read32(offset + 4);
    const inclLen = read32(offset + 8);
    offset += 16;
    if (inclLen === 0 || inclLen > 65535 || offset + inclLen > pcapBuf.length) break;

    const tsMs = tsSec * 1000 + Math.floor(tsSub / (isNano ? 1_000_000 : 1000));
    const frame = pcapBuf.subarray(offset, offset + inclLen);
    offset += inclLen;

    const decoded = decodeEthernetFrame(frame, tsMs);
    if (decoded) results.push(decoded);
  }

  return results;
}

function parseMacBytes(mac?: string, fallback: number[] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]): Buffer {
  if (!mac) return Buffer.from(fallback);
  const parts = mac.trim().replace(/-/g, ':').split(':');
  if (parts.length !== 6) return Buffer.from(fallback);
  const bytes = parts.map((p) => Number.parseInt(p, 16));
  if (bytes.some((b) => Number.isNaN(b) || b < 0 || b > 255)) return Buffer.from(fallback);
  return Buffer.from(bytes);
}

function parseIpv4Bytes(ip?: string, fallback: number[] = [127, 0, 0, 1]): Buffer {
  if (!ip) return Buffer.from(fallback);
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return Buffer.from(fallback);
  const bytes = parts.map((p) => Number.parseInt(p, 10));
  if (bytes.some((b) => Number.isNaN(b) || b < 0 || b > 255)) return Buffer.from(fallback);
  return Buffer.from(bytes);
}

function encodeDnsName(domain: string): Buffer {
  const labels = domain.trim().replace(/^\.+|\.+$/g, '').split('.').filter(Boolean);
  const parts: Buffer[] = [];
  for (const lbl of labels) {
    const b = Buffer.from(lbl.slice(0, 63), 'ascii');
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

/**
 * Synthesizes a valid Ethernet II binary frame from a structured LivePacketEvent so
 * socket/procfs/JSON telemetry can be archived into standard Wireshark-compatible .pcap evidence files.
 */
export function buildSyntheticEthernetFrame(pkt: LivePacketEvent): Buffer {
  const srcMac = parseMacBytes(pkt.src_mac, [0x02, 0x47, 0x41, 0x52, 0x55, 0x01]);
  const dstMac = Buffer.from([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
  const eth = Buffer.alloc(14);
  dstMac.copy(eth, 0);
  srcMac.copy(eth, 6);

  if (pkt.protocol === 'ARP') {
    eth.writeUInt16BE(0x0806, 12);
    const arp = Buffer.alloc(28);
    arp.writeUInt16BE(1, 0);
    arp.writeUInt16BE(0x0800, 2);
    arp[4] = 6;
    arp[5] = 4;
    arp.writeUInt16BE(2, 6);
    srcMac.copy(arp, 8);
    parseIpv4Bytes(pkt.src_ip, [192, 168, 1, 1]).copy(arp, 14);
    dstMac.copy(arp, 18);
    parseIpv4Bytes(pkt.dst_ip, [192, 168, 1, 255]).copy(arp, 24);
    return Buffer.concat([eth, arp]);
  }

  eth.writeUInt16BE(0x0800, 12);
  const srcIp = parseIpv4Bytes(pkt.src_ip, [192, 168, 1, 10]);
  const dstIp = parseIpv4Bytes(pkt.dst_ip, [192, 168, 1, 1]);
  const payloadBytes = pkt.payload_snippet ? Buffer.from(pkt.payload_snippet.slice(0, 512), 'utf8') : Buffer.alloc(0);

  let ipProto = 6; // TCP default
  let l4: Buffer;

  if (pkt.protocol === 'DNS' || pkt.protocol === 'UDP' || pkt.protocol === 'DHCP') {
    ipProto = 17;
    const dstPort = pkt.dst_port || (pkt.protocol === 'DNS' ? 53 : pkt.protocol === 'DHCP' ? 67 : 5353);
    const body =
      pkt.protocol === 'DNS' && pkt.domain
        ? Buffer.concat([
            Buffer.from([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            encodeDnsName(pkt.domain),
            Buffer.from([0x00, 0x01, 0x00, 0x01]),
          ])
        : payloadBytes;
    const udp = Buffer.alloc(8);
    udp.writeUInt16BE(52000, 0);
    udp.writeUInt16BE(dstPort & 0xffff, 2);
    udp.writeUInt16BE((8 + body.length) & 0xffff, 4);
    l4 = Buffer.concat([udp, body]);
  } else {
    const tcp = Buffer.alloc(20);
    tcp.writeUInt16BE(52001, 0);
    tcp.writeUInt16BE((pkt.dst_port || (pkt.protocol === 'HTTP' ? 80 : pkt.protocol === 'TLS' ? 443 : 443)) & 0xffff, 2);
    tcp[12] = 0x50;
    const flagsStr = (pkt.tcp_flags || 'S').toUpperCase();
    let flagBits = 0x02;
    if (flagsStr === 'FPU' || flagsStr === 'XMAS') flagBits = 0x29;
    else if (flagsStr === 'NULL') flagBits = 0x00;
    else if (flagsStr === 'F') flagBits = 0x01;
    else if (flagsStr.includes('A') && flagsStr.includes('P')) flagBits = 0x18;
    else if (flagsStr.includes('A')) flagBits = 0x10;
    tcp[13] = flagBits;
    l4 = Buffer.concat([tcp, payloadBytes]);
  }

  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip.writeUInt16BE(Math.min(65535, 20 + l4.length), 2);
  ip[8] = 64;
  ip[9] = ipProto;
  srcIp.copy(ip, 12);
  dstIp.copy(ip, 16);
  return Buffer.concat([eth, ip, l4]);
}

/**
 * Serializes raw Ethernet II frames into a standard little-endian libpcap (.pcap) binary file.
 */
export function serializePcapBuffer(frames: Array<{ timestampMs: number; frame: Buffer }>): Buffer {
  const globalHdr = Buffer.alloc(24);
  globalHdr.writeUInt32LE(0xa1b2c3d4, 0); // Standard libpcap magic (microsecond precision)
  globalHdr.writeUInt16LE(2, 4); // major
  globalHdr.writeUInt16LE(4, 6); // minor
  globalHdr.writeUInt32LE(65535, 16); // snaplen
  globalHdr.writeUInt32LE(1, 20); // LINKTYPE_ETHERNET

  const parts: Buffer[] = [globalHdr];
  for (const item of frames) {
    const buf = item.frame;
    const sec = Math.floor(item.timestampMs / 1000);
    const usec = Math.max(0, Math.floor((item.timestampMs % 1000) * 1000));
    const pktHdr = Buffer.alloc(16);
    pktHdr.writeUInt32LE(sec >>> 0, 0);
    pktHdr.writeUInt32LE(usec >>> 0, 4);
    pktHdr.writeUInt32LE(buf.length >>> 0, 8);
    pktHdr.writeUInt32LE(buf.length >>> 0, 12);
    parts.push(pktHdr, buf);
  }
  return Buffer.concat(parts);
}


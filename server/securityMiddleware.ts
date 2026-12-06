import crypto from 'node:crypto';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import { z, type ZodSchema } from 'zod';

// ==================== STRUCTURED JSON LOGGER ====================
export interface StructuredLogEntry {
  ts: string;
  level: 'info' | 'warn' | 'error';
  event: string;
  request_id?: string;
  [key: string]: unknown;
}

export function logStructured(
  level: 'info' | 'warn' | 'error',
  event: string,
  meta: Record<string, unknown> = {},
): void {
  const entry: StructuredLogEntry = {
    ts: new Date().toISOString(),
    level,
    event,
    ...meta,
  };
  const line = JSON.stringify(entry);
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
}

// ==================== REQUEST CORRELATION ID ====================
export function requestIdMiddleware(req: Request, res: Response, next: NextFunction): void {
  const incoming = req.headers['x-request-id'];
  const id =
    typeof incoming === 'string' && /^[a-zA-Z0-9._-]{4,64}$/.test(incoming)
      ? incoming
      : crypto.randomUUID();
  (req as Request & { requestId?: string }).requestId = id;
  res.setHeader('X-Request-Id', id);
  const start = performance.now();
  res.on('finish', () => {
    if (req.path.startsWith('/api/')) {
      logStructured(res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info', 'http_request', {
        request_id: id,
        method: req.method,
        path: req.path,
        status: res.statusCode,
        duration_ms: Math.round((performance.now() - start) * 10) / 10,
      });
    }
  });
  next();
}

// ==================== STRICT CORS ALLOWLIST ====================
export function buildCorsMiddleware(allowedOriginsEnv = process.env.ALLOWED_ORIGINS || '') {
  const configured = new Set(
    allowedOriginsEnv
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && s !== '*'),
  );

  return (req: Request, res: Response, next: NextFunction): void => {
    const origin = req.headers.origin;
    if (origin) {
      const host = req.headers['x-forwarded-host'] || req.headers.host || '';
      const hostStr = Array.isArray(host) ? host[0] : host;
      let isSameOrigin = false;
      try {
        const parsed = new URL(origin);
        isSameOrigin =
          parsed.host === hostStr ||
          parsed.hostname === 'localhost' ||
          parsed.hostname === '127.0.0.1';
      } catch {
        isSameOrigin = false;
      }

      if (isSameOrigin || configured.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-Request-Id');
      } else if (req.method === 'OPTIONS') {
        res.status(403).json({ detail: 'Origin not allowed by CORS policy' });
        return;
      }
    }

    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  };
}

// ==================== SLIDING-WINDOW RATE LIMITER ====================
export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    public readonly windowMs: number,
    public readonly maxRequests: number,
  ) {}

  public check(key: string, now = Date.now()): {
    allowed: boolean;
    remaining: number;
    retryAfterSec: number;
  } {
    const cutoff = now - this.windowMs;
    const existing = this.buckets.get(key) || [];
    const active = existing.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      this.buckets.set(key, active);
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    active.push(now);
    this.buckets.set(key, active);
    if (this.buckets.size > 5000) {
      // Prune stale keys to bound memory
      for (const [k, list] of this.buckets.entries()) {
        if (!list.length || list[list.length - 1] <= cutoff) {
          this.buckets.delete(k);
        }
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - active.length),
      retryAfterSec: 0,
    };
  }

  public middleware(scope: string) {
    return (req: Request, res: Response, next: NextFunction): void => {
      const ip =
        (typeof req.headers['x-forwarded-for'] === 'string'
          ? req.headers['x-forwarded-for'].split(',')[0].trim()
          : req.socket.remoteAddress) || 'unknown';
      const result = this.check(`${scope}:${ip}`);
      res.setHeader('X-RateLimit-Limit', String(this.maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(result.remaining));
      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSec));
        res.status(429).json({
          detail: 'Rate limit exceeded. Please retry later.',
          retry_after_sec: result.retryAfterSec,
          request_id: (req as Request & { requestId?: string }).requestId,
        });
        return;
      }
      next();
    };
  }
}

// ==================== SSRF WEBHOOK VALIDATOR ====================
function isPrivateIpv4(host: string): boolean {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
  if (!m) return false;
  const [a, b, c, d] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if ([a, b, c, d].some((n) => n < 0 || n > 255)) return true;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function validateWebhookUrl(rawUrl: string): { valid: boolean; reason?: string; normalized?: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) return { valid: true, normalized: '' };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: 'Invalid webhook URL syntax.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: 'Webhook URL must use https:// or http://.' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '::1' ||
    host === '::' ||
    host.startsWith('fe80:') ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host === 'metadata.google.internal' ||
    isPrivateIpv4(host)
  ) {
    return { valid: false, reason: 'Webhook URL cannot target loopback, private LAN, or cloud metadata hosts.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Webhook URL must not embed credentials.' };
  }
  return { valid: true, normalized: parsed.toString() };
}

// ==================== PATH TRAVERSAL CONFINEMENT ====================
export function resolveConfinedPath(
  userInputPath: string | null | undefined,
  baseDir: string,
): { ok: boolean; resolved: string; displayPath: string; reason?: string } {
  const normalizedBase = path.resolve(baseDir);
  const raw = (userInputPath || '').trim();
  if (!raw || raw === '~/Downloads' || raw === 'default') {
    return { ok: true, resolved: normalizedBase, displayPath: normalizedBase };
  }
  if (raw.includes('\0')) {
    return { ok: false, resolved: normalizedBase, displayPath: raw, reason: 'Null byte not allowed in path.' };
  }
  const cleaned = raw.replace(/^~[/\\]?/, '');
  const candidate = path.isAbsolute(cleaned) ? path.resolve(cleaned) : path.resolve(normalizedBase, cleaned);
  const inside =
    candidate === normalizedBase || candidate.startsWith(normalizedBase + path.sep);
  if (!inside) {
    return {
      ok: false,
      resolved: candidate,
      displayPath: raw,
      reason: 'Target scan path must remain strictly inside the permitted workspace directory.',
    };
  }
  return { ok: true, resolved: candidate, displayPath: candidate };
}

// ==================== ZOD VALIDATION MIDDLEWARE & SCHEMAS ====================
export function validateBody<T>(schema: ZodSchema<T>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const parsed = schema.safeParse(req.body ?? {});
    if (!parsed.success) {
      const issues = parsed.error.issues.map((i) => ({
        path: i.path.join('.') || 'body',
        message: i.message,
      }));
      res.status(400).json({
        detail: issues[0]?.message || 'Request validation failed',
        validation_errors: issues,
        request_id: (req as Request & { requestId?: string }).requestId,
      });
      return;
    }
    req.body = parsed.data;
    next();
  };
}

export const schemas = {
  trustDevice: z.object({
    is_safe: z.boolean(),
    custom_name: z.string().trim().max(120).optional().nullable(),
  }),
  renameDevice: z.object({
    custom_name: z.string().trim().min(1, 'custom_name is required').max(120),
  }),
  analyzeDomain: z.object({
    domain: z.string().trim().min(2, 'Please provide a domain name (min 2 characters).').max(255),
  }),
  sealLedger: z.object({
    note: z.string().trim().max(180).nullish(),
  }),
  malwareScan: z.object({
    target_path: z.string().trim().max(260).nullish(),
    scan_processes: z.boolean().optional(),
  }),
  firewallIp: z.object({
    ip: z
      .string()
      .trim()
      .regex(
        /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/(3[0-2]|[12]\d|[89]))?$/,
        'Invalid IPv4 or CIDR address (prefix /8 to /32)',
      ),
    reason: z.string().trim().max(200).nullish(),
    ttl_minutes: z.number().int().min(1).max(1440).optional(),
    ttl_preset: z.enum(['15m', '1h', '24h']).optional(),
  }),
  firewallLockdown: z.object({
    enable: z.boolean(),
  }),
  updateSettings: z.object({
    sound_enabled: z.boolean().optional(),
    desktop_notifications: z.boolean().optional(),
    alert_on_new_device: z.boolean().optional(),
    alert_on_passive_risk: z.boolean().optional(),
    auto_block_active_attackers: z.boolean().optional(),
    webhook_url: z.string().trim().max(500).nullable().optional(),
    telegram_bot_token: z.string().trim().max(200).nullable().optional(),
    telegram_chat_id: z.string().trim().max(100).nullable().optional(),
    simulation_mode: z.boolean().optional(),
    scan_interval_sec: z.number().int().min(5).max(120).optional(),
  }),
  simulate: z.object({
    scenario: z.enum([
      'reset',
      'ml_beacon',
      'new_unknown_device',
      'arp_spoof',
      'open_wifi',
      'dns_hijack',
      'rogue_dhcp',
      'port_sweep',
      'malware_eicar',
    ]),
  }),
  vpcFlowAnalyze: z.object({
    raw_logs: z.string().max(100_000).nullish(),
  }),
  register: z.object({
    username: z
      .string()
      .trim()
      .min(3, 'Username must be at least 3 characters')
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/, 'Username may only contain letters, numbers, dots, underscores, and hyphens'),
    email: z.string().trim().email('Valid email address required').max(254),
    password: z.string().min(8, 'Password must be at least 8 characters').max(128),
  }),
  bootstrapAdmin: z.object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/)
      .optional(),
    email: z.string().trim().email().max(254).optional(),
    password: z.string().min(8, 'Admin password must be at least 8 characters').max(128),
  }),
  login: z.object({
    username: z.string().trim().min(1, 'Username is required').max(128),
    password: z.string().min(1, 'Password is required').max(128),
  }),
  refresh: z.object({
    refresh_token: z.string().min(10, 'Invalid refresh token').max(2048),
  }),
  mfaVerify: z.object({
    code: z.string().trim().regex(/^\d{6}$/, 'Invalid 6-digit TOTP code'),
  }),
  updateUserRole: z.object({
    role: z.enum(['admin', 'analyst', 'viewer']),
  }),
  updateUserStatus: z.object({
    is_active: z.boolean(),
  }),
  fleetReport: z.object({
    agent_id: z.string().trim().min(1).max(128).optional(),
    agent_name: z.string().trim().max(128).optional(),
    agent_os: z.string().trim().max(128).optional(),
    ssid: z.string().trim().max(128).optional(),
    gateway_ip: z.string().trim().max(45).nullable().optional(),
    gateway_mac: z.string().trim().max(32).nullable().optional(),
    subnet_cidr: z.string().trim().max(45).nullable().optional(),
    device_count: z.number().int().min(0).max(10000).optional(),
    devices: z.array(z.unknown()).max(500).optional(),
    alerts_count: z.number().int().min(0).max(10000).optional(),
    alerts: z.array(z.unknown()).max(200).optional(),
    security_score: z.number().min(0).max(100).optional(),
  }),
  falsePositive: z.object({
    alert_id: z.number().int().min(0),
    indicator: z.string().trim().min(1).max(200),
  }),
  safeMode: z.object({
    enabled: z.boolean(),
    reason: z.string().trim().max(200).nullish(),
  }),
  fingerprintDevice: z.object({
    ip: z.string().trim().max(45).nullish(),
    mac: z.string().trim().max(32).nullish(),
    hostname: z.string().trim().max(180).nullish(),
    mdns_name: z.string().trim().max(180).nullish(),
    mdns_services: z.array(z.string().trim().max(120)).max(32).optional(),
    mdns_txt: z.record(z.string(), z.string().max(256)).optional(),
    ssdp_server: z.string().trim().max(256).nullish(),
    ssdp_friendly_name: z.string().trim().max(180).nullish(),
    ssdp_manufacturer: z.string().trim().max(180).nullish(),
    ssdp_model: z.string().trim().max(180).nullish(),
    dhcp_vendor_class: z.string().trim().max(180).nullish(),
    open_ports: z.array(z.number().int().min(1).max(65535)).max(128).optional(),
    ttl: z.number().int().min(1).max(255).nullish(),
    http_user_agent: z.string().trim().max(512).nullish(),
    tls_sni: z.string().trim().max(255).nullish(),
    is_gateway: z.boolean().optional(),
    is_self: z.boolean().optional(),
    os_hint: z.string().trim().max(160).nullish(),
  }),
  threatInspect: z.object({
    source_ip: z.string().trim().max(45).nullish(),
    source_mac: z.string().trim().max(32).nullish(),
    target_ip: z.string().trim().max(45).nullish(),
    target_port: z.number().int().min(1).max(65535).nullish(),
    arp_entries: z
      .array(
        z.object({
          ip: z.string().trim().max(45),
          mac: z.string().trim().max(32),
        }),
      )
      .max(512)
      .optional(),
    expected_gateway_ip: z.string().trim().max(45).nullish(),
    expected_gateway_mac: z.string().trim().max(32).nullish(),
    dhcp_server_ip: z.string().trim().max(45).nullish(),
    trusted_dhcp_ips: z.array(z.string().trim().max(45)).max(16).optional(),
    wifi_ssid: z.string().trim().max(128).nullish(),
    wifi_bssid: z.string().trim().max(32).nullish(),
    expected_bssid: z.string().trim().max(32).nullish(),
    wifi_encryption: z.string().trim().max(64).nullish(),
    deauth_frames_per_sec: z.number().min(0).max(1_000_000).nullish(),
    unique_macs_per_sec: z.number().min(0).max(1_000_000).nullish(),
    llmnr_nbtns_spoof_detected: z.boolean().nullish(),
    ipv6_rogue_ra_detected: z.boolean().nullish(),
    probed_ports: z.array(z.number().int().min(1).max(65535)).max(2048).optional(),
    tcp_flags: z.string().trim().max(64).nullish(),
    syn_packets_per_sec: z.number().min(0).max(10_000_000).nullish(),
    udp_amplification_ratio: z.number().min(0).max(100_000).nullish(),
    failed_auth_attempts: z.number().int().min(0).max(1_000_000).nullish(),
    bgp_origin_asn: z.number().int().min(0).max(4_294_967_295).nullish(),
    expected_origin_asn: z.number().int().min(0).max(4_294_967_295).nullish(),
    bgp_rpki_status: z.enum(['valid', 'invalid', 'unknown']).nullish(),
    domain: z.string().trim().max(255).nullish(),
    dns_local_ips: z.array(z.string().trim().max(45)).max(32).optional(),
    dns_doh_ips: z.array(z.string().trim().max(45)).max(32).optional(),
    dns_txt_queries_per_min: z.number().min(0).max(100_000).nullish(),
    beacon_timestamps_sec: z.array(z.number()).max(512).optional(),
    tls_version: z.string().trim().max(32).nullish(),
    tls_cert_self_signed: z.boolean().nullish(),
    remote_ip: z.string().trim().max(45).nullish(),
    known_threat_ips: z.array(z.string().trim().max(45)).max(256).optional(),
    http_url: z.string().trim().max(2048).nullish(),
    http_body: z.string().max(16_384).nullish(),
    http_headers: z.record(z.string(), z.string().max(512)).optional(),
    jwt_header: z.string().max(1024).nullish(),
    command_line: z.string().max(4096).nullish(),
    file_renames_per_min: z.number().min(0).max(1_000_000).nullish(),
    file_extensions_observed: z.array(z.string().trim().max(32)).max(64).optional(),
    prompt_text: z.string().max(8192).nullish(),
    raw_payload: z.string().max(16_384).nullish(),
  }),
  idsStart: z.object({
    interface_name: z
      .string()
      .trim()
      .regex(/^[a-zA-Z0-9._:-]{1,32}$/, 'Invalid network interface name')
      .optional(),
  }),
  idsIngestPackets: z.object({
    packets: z
      .array(
        z.object({
          timestamp_ms: z.number().optional(),
          protocol: z.enum(['ARP', 'DHCP', 'DNS', 'TCP', 'UDP', 'ICMP', 'TLS', 'HTTP', 'WIFI', 'OTHER']),
          src_ip: z.string().trim().max(45).optional(),
          dst_ip: z.string().trim().max(45).optional(),
          src_mac: z.string().trim().max(32).optional(),
          dst_port: z.number().int().min(1).max(65535).optional(),
          tcp_flags: z.string().trim().max(32).optional(),
          domain: z.string().trim().max(255).optional(),
          tls_version: z.string().trim().max(32).optional(),
          payload_snippet: z.string().max(4096).optional(),
          length_bytes: z.number().int().min(0).max(65535).optional(),
        }),
      )
      .min(1)
      .max(250),
  }),
  idsIngestPcap: z.object({
    pcap_base64: z.string().trim().min(32, 'Valid base64-encoded .pcap payload required').max(2_000_000),
  }),
  idsFlushEvidence: z.object({
    reason: z.string().trim().max(120).optional(),
  }),
  databasePrune: z.object({
    retention_days: z.number().int().min(1).max(365).optional(),
  }),
};

// ==================== GLOBAL ERROR HANDLER ====================
export function globalErrorHandler(
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction,
): void {
  const requestId = (req as Request & { requestId?: string }).requestId;
  const isSyntax = err instanceof SyntaxError && 'body' in err;
  logStructured(isSyntax ? 'warn' : 'error', 'unhandled_api_error', {
    request_id: requestId,
    method: req.method,
    path: req.path,
    message: err instanceof Error ? err.message : String(err),
  });
  if (res.headersSent) return;
  if (isSyntax) {
    res.status(400).json({ detail: 'Malformed JSON request body', request_id: requestId });
    return;
  }
  res.status(500).json({
    detail: 'Internal server error',
    request_id: requestId,
  });
}

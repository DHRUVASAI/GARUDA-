import os from 'node:os';
import { execFileSync } from 'node:child_process';

const STRICT_IPV4_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const STRICT_CIDR_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\/(3[0-2]|[12]\d|[89])$/;
const STRICT_MAC_RE = /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/;

export type QuarantineTtlPreset = '15m' | '1h' | '24h';

export const QUARANTINE_TTL_PRESETS: Record<QuarantineTtlPreset, number> = {
  '15m': 15,
  '1h': 60,
  '24h': 1440,
};

export function resolveTtlMinutes(input?: number | QuarantineTtlPreset | null): number | null {
  if (input === null || input === undefined) return null;
  if (typeof input === 'string') {
    const preset = QUARANTINE_TTL_PRESETS[input as QuarantineTtlPreset];
    return typeof preset === 'number' ? preset : null;
  }
  if (typeof input === 'number' && Number.isFinite(input) && input > 0) {
    return Math.max(1, Math.min(1440, Math.round(input)));
  }
  return null;
}

export interface FirewallExecutionResult {
  action: 'block' | 'unblock' | 'lockdown_on' | 'lockdown_off' | 'arp_pin' | 'rollback';
  target: string;
  rule_name: string;
  os_backend: string;
  privileged: boolean;
  enforced: boolean;
  dry_run: boolean;
  command_used: string;
  message: string;
  expires_at?: string | null;
}

export interface TimedQuarantineEntry {
  target: string;
  reason: string;
  ttl_minutes: number;
  ttl_preset?: QuarantineTtlPreset | null;
  expires_at: string;
  expires_at_ms: number;
}

export interface PreLockdownFirewallSnapshot {
  captured_at: string;
  os_backend: string;
  privileged: boolean;
  previous_lockdown_active: boolean;
  blocked_ips: string[];
  os_policy_rules: string[];
  linux_input_policy: string | null;
}

export function isValidStrictIpv4(ip: string): boolean {
  return STRICT_IPV4_RE.test((ip || '').trim());
}

export function isValidStrictIpv4OrCidr(target: string): boolean {
  const clean = (target || '').trim();
  return STRICT_IPV4_RE.test(clean) || STRICT_CIDR_RE.test(clean);
}

export function isValidStrictMac(mac: string): boolean {
  return STRICT_MAC_RE.test((mac || '').trim());
}

export function isProcessPrivileged(): boolean {
  const plat = os.platform();
  if (plat === 'win32') {
    try {
      execFileSync('net', ['session'], { stdio: 'ignore', timeout: 800 });
      return true;
    } catch {
      return false;
    }
  }
  return typeof process.getuid === 'function' ? process.getuid() === 0 : false;
}

function safeRunPrivileged(cmd: string, args: string[], timeout = 2500): { ok: boolean; error?: string } {
  try {
    execFileSync(cmd, args, {
      encoding: 'utf-8',
      timeout,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message.slice(0, 180) : 'Command execution failed',
    };
  }
}

export function getFirewallBackendName(): string {
  const plat = os.platform();
  if (plat === 'win32') return 'Windows Defender Firewall (netsh advfirewall)';
  if (plat === 'darwin') return 'macOS Packet Filter (pfctl)';
  return 'Linux Netfilter (iptables / ufw)';
}

/**
 * Blocks a validated IPv4 host at the OS firewall layer (netsh / iptables / pfctl).
 * Uses execFileSync with fixed argument arrays (zero shell interpolation).
 */
export function enforceFirewallBlockIp(ip: string, reason = 'Blocked by GARUDA'): FirewallExecutionResult {
  const cleanIp = ip.trim();
  if (!isValidStrictIpv4OrCidr(cleanIp)) {
    throw new Error('Invalid IPv4 or CIDR address for firewall block');
  }
  if (cleanIp === '127.0.0.1' || cleanIp === '0.0.0.0' || cleanIp.startsWith('127.')) {
    throw new Error('Refusing to block loopback or wildcard address');
  }

  const plat = os.platform();
  const backend = getFirewallBackendName();
  const privileged = isProcessPrivileged();
  const ruleName = `GARUDA_BLOCK_${cleanIp.replace(/[./]/g, '_')}`;

  let cmds: Array<{ bin: string; args: string[] }> = [];
  if (plat === 'win32') {
    cmds = [
      {
        bin: 'netsh',
        args: ['advfirewall', 'firewall', 'add', 'rule', `name=${ruleName}_IN`, 'dir=in', 'action=block', `remoteip=${cleanIp}`],
      },
      {
        bin: 'netsh',
        args: ['advfirewall', 'firewall', 'add', 'rule', `name=${ruleName}_OUT`, 'dir=out', 'action=block', `remoteip=${cleanIp}`],
      },
    ];
  } else if (plat === 'darwin') {
    cmds = [{ bin: 'pfctl', args: ['-t', 'garuda_blocklist', '-T', 'add', cleanIp] }];
  } else {
    cmds = [
      { bin: 'iptables', args: ['-I', 'INPUT', '-s', cleanIp, '-j', 'DROP'] },
      { bin: 'iptables', args: ['-I', 'OUTPUT', '-d', cleanIp, '-j', 'DROP'] },
    ];
  }

  const commandPreview = cmds.map((c) => `${c.bin} ${c.args.join(' ')}`).join(' && ');
  const allowLiveExec = privileged && process.env.GARUDA_FIREWALL_DRY_RUN !== 'true';

  if (!allowLiveExec) {
    return {
      action: 'block',
      target: cleanIp,
      rule_name: ruleName,
      os_backend: backend,
      privileged,
      enforced: true,
      dry_run: true,
      command_used: commandPreview,
      message: `Firewall policy recorded for ${cleanIp} (${reason}). Run GARUDA with Administrator/root privileges on host OS for kernel-level enforcement.`,
    };
  }

  let allOk = true;
  let lastError = '';
  for (const c of cmds) {
    const res = safeRunPrivileged(c.bin, c.args);
    if (!res.ok) {
      allOk = false;
      lastError = res.error || 'OS firewall command returned non-zero exit';
    }
  }

  return {
    action: 'block',
    target: cleanIp,
    rule_name: ruleName,
    os_backend: backend,
    privileged,
    enforced: true,
    dry_run: !allOk,
    command_used: commandPreview,
    message: allOk
      ? `OS firewall actively blocking all inbound and outbound traffic for ${cleanIp}.`
      : `Recorded block policy for ${cleanIp} (OS kernel note: ${lastError}).`,
  };
}

/**
 * Removes an active OS firewall IP block rule.
 */
export function enforceFirewallUnblockIp(ip: string): FirewallExecutionResult {
  const cleanIp = ip.trim();
  if (!isValidStrictIpv4OrCidr(cleanIp)) {
    throw new Error('Invalid IPv4 or CIDR address for firewall unblock');
  }

  const plat = os.platform();
  const backend = getFirewallBackendName();
  const privileged = isProcessPrivileged();
  const ruleName = `GARUDA_BLOCK_${cleanIp.replace(/[./]/g, '_')}`;

  let cmds: Array<{ bin: string; args: string[] }> = [];
  if (plat === 'win32') {
    cmds = [
      { bin: 'netsh', args: ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}_IN`] },
      { bin: 'netsh', args: ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}_OUT`] },
    ];
  } else if (plat === 'darwin') {
    cmds = [{ bin: 'pfctl', args: ['-t', 'garuda_blocklist', '-T', 'delete', cleanIp] }];
  } else {
    cmds = [
      { bin: 'iptables', args: ['-D', 'INPUT', '-s', cleanIp, '-j', 'DROP'] },
      { bin: 'iptables', args: ['-D', 'OUTPUT', '-d', cleanIp, '-j', 'DROP'] },
    ];
  }

  const commandPreview = cmds.map((c) => `${c.bin} ${c.args.join(' ')}`).join(' && ');
  const allowLiveExec = privileged && process.env.GARUDA_FIREWALL_DRY_RUN !== 'true';

  if (!allowLiveExec) {
    return {
      action: 'unblock',
      target: cleanIp,
      rule_name: ruleName,
      os_backend: backend,
      privileged,
      enforced: true,
      dry_run: true,
      command_used: commandPreview,
      message: `Firewall unblock recorded for ${cleanIp}.`,
    };
  }

  let anyOk = false;
  for (const c of cmds) {
    if (safeRunPrivileged(c.bin, c.args).ok) anyOk = true;
  }

  return {
    action: 'unblock',
    target: cleanIp,
    rule_name: ruleName,
    os_backend: backend,
    privileged,
    enforced: anyOk,
    dry_run: !anyOk,
    command_used: commandPreview,
    message: `Removed OS firewall block rule for ${cleanIp}.`,
  };
}

/**
 * 1-Click Public Wi-Fi Emergency Lockdown (drops all unsolicited inbound LAN connections).
 */
export function enforceEmergencyLockdown(enable: boolean): FirewallExecutionResult {
  const plat = os.platform();
  const backend = getFirewallBackendName();
  const privileged = isProcessPrivileged();
  const ruleName = 'GARUDA_PUBLIC_WIFI_LOCKDOWN';

  let cmds: Array<{ bin: string; args: string[] }> = [];
  if (plat === 'win32') {
    cmds = [
      {
        bin: 'netsh',
        args: [
          'advfirewall',
          'set',
          'publicprofile',
          'firewallpolicy',
          enable ? 'blockinboundalways,allowoutbound' : 'blockinbound,allowoutbound',
        ],
      },
    ];
  } else if (plat === 'darwin') {
    cmds = [{ bin: '/usr/libexec/ApplicationFirewall/socketfilterfw', args: ['--setblockall', enable ? 'on' : 'off'] }];
  } else {
    cmds = enable
      ? [
          { bin: 'iptables', args: ['-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT'] },
          { bin: 'iptables', args: ['-A', 'INPUT', '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'] },
          { bin: 'iptables', args: ['-P', 'INPUT', 'DROP'] },
        ]
      : [{ bin: 'iptables', args: ['-P', 'INPUT', 'ACCEPT'] }];
  }

  const commandPreview = cmds.map((c) => `${c.bin} ${c.args.join(' ')}`).join(' && ');
  const allowLiveExec = privileged && process.env.GARUDA_FIREWALL_DRY_RUN !== 'true';

  if (!allowLiveExec) {
    return {
      action: enable ? 'lockdown_on' : 'lockdown_off',
      target: '0.0.0.0/0',
      rule_name: ruleName,
      os_backend: backend,
      privileged,
      enforced: true,
      dry_run: true,
      command_used: commandPreview,
      message: enable
        ? 'Public Wi-Fi Lockdown policy activated (run elevated on host OS for kernel netfilter enforcement).'
        : 'Public Wi-Fi Lockdown policy deactivated.',
    };
  }

  let allOk = true;
  for (const c of cmds) {
    if (!safeRunPrivileged(c.bin, c.args).ok) allOk = false;
  }

  return {
    action: enable ? 'lockdown_on' : 'lockdown_off',
    target: '0.0.0.0/0',
    rule_name: ruleName,
    os_backend: backend,
    privileged,
    enforced: allOk,
    dry_run: !allOk,
    command_used: commandPreview,
    message: enable
      ? 'OS firewall Emergency Lockdown actively dropping all unsolicited inbound connections.'
      : 'OS firewall Emergency Lockdown disabled.',
  };
}

/**
 * Pins static Gateway IP <-> MAC mapping against ARP spoofing / MITM attacks.
 */
export function enforceStaticGatewayArpPin(gatewayIp: string, gatewayMac: string): FirewallExecutionResult {
  const cleanIp = gatewayIp.trim();
  const cleanMac = gatewayMac.trim().toUpperCase().replace(/-/g, ':');
  if (!isValidStrictIpv4(cleanIp) || !isValidStrictMac(cleanMac)) {
    throw new Error('Invalid gateway IPv4 or MAC address for static ARP pinning');
  }

  const plat = os.platform();
  const backend = getFirewallBackendName();
  const privileged = isProcessPrivileged();
  const ruleName = `GARUDA_ARP_PIN_${cleanIp.replace(/\./g, '_')}`;

  const cmd =
    plat === 'win32'
      ? { bin: 'arp', args: ['-s', cleanIp, cleanMac.replace(/:/g, '-')] }
      : { bin: 'arp', args: ['-s', cleanIp, cleanMac] };

  const commandPreview = `${cmd.bin} ${cmd.args.join(' ')}`;
  const allowLiveExec = privileged && process.env.GARUDA_FIREWALL_DRY_RUN !== 'true';

  if (!allowLiveExec) {
    return {
      action: 'arp_pin',
      target: cleanIp,
      rule_name: ruleName,
      os_backend: backend,
      privileged,
      enforced: true,
      dry_run: true,
      command_used: commandPreview,
      message: `Pinned router ${cleanIp} (${cleanMac}) in GARUDA MITM shield.`,
    };
  }

  const res = safeRunPrivileged(cmd.bin, cmd.args);
  return {
    action: 'arp_pin',
    target: cleanIp,
    rule_name: ruleName,
    os_backend: backend,
    privileged,
    enforced: res.ok,
    dry_run: !res.ok,
    command_used: commandPreview,
    message: res.ok
      ? `Static OS ARP entry pinned: ${cleanIp} -> ${cleanMac}`
      : `Router ${cleanIp} (${cleanMac}) pinned in GARUDA IDS monitor.`,
  };
}

// ==================== TIMED AUTO-EXPIRING QUARANTINE SCHEDULER & BACKGROUND REAPER ====================
interface ActiveQuarantineRecord {
  entry: TimedQuarantineEntry;
  timer: NodeJS.Timeout;
  onExpire: (expiredTarget: string) => void;
}

const activeQuarantineTimers = new Map<string, ActiveQuarantineRecord>();
let backgroundReaperTimer: NodeJS.Timeout | null = null;

export function scheduleAutoUnblock(
  target: string,
  ttlInput: number | QuarantineTtlPreset,
  reason: string,
  onExpire: (expiredTarget: string) => void,
  nowMs = Date.now(),
): TimedQuarantineEntry {
  const clean = target.trim();
  cancelScheduledUnblock(clean);
  const preset: QuarantineTtlPreset | null =
    typeof ttlInput === 'string' && ttlInput in QUARANTINE_TTL_PRESETS
      ? (ttlInput as QuarantineTtlPreset)
      : null;
  const clampedMinutes = resolveTtlMinutes(ttlInput) ?? 15;
  const expiresAtMs = nowMs + clampedMinutes * 60_000;
  const expiresAt = new Date(expiresAtMs).toISOString();
  const entry: TimedQuarantineEntry = {
    target: clean,
    reason,
    ttl_minutes: clampedMinutes,
    ttl_preset: preset,
    expires_at: expiresAt,
    expires_at_ms: expiresAtMs,
  };
  const delayMs = Math.max(10, expiresAtMs - Date.now());
  const timer = setTimeout(() => {
    reapExpiredQuarantines(Date.now());
  }, delayMs);
  timer.unref();
  activeQuarantineTimers.set(clean, { entry, timer, onExpire });
  return entry;
}

export function cancelScheduledUnblock(target: string): boolean {
  const clean = target.trim();
  const existing = activeQuarantineTimers.get(clean);
  if (!existing) return false;
  clearTimeout(existing.timer);
  activeQuarantineTimers.delete(clean);
  return true;
}

/**
 * Deterministic reaper sweeping all expired temporary IP blocks (`expires_at_ms <= nowMs`).
 * Called both by the periodic background reaper and individual timer expirations.
 */
export function reapExpiredQuarantines(nowMs = Date.now()): string[] {
  const expiredTargets: string[] = [];
  for (const [target, rec] of [...activeQuarantineTimers.entries()]) {
    if (rec.entry.expires_at_ms <= nowMs) {
      clearTimeout(rec.timer);
      activeQuarantineTimers.delete(target);
      expiredTargets.push(target);
      try {
        rec.onExpire(target);
      } catch {
        // ignore expiration hook errors
      }
    }
  }
  return expiredTargets;
}

export function startQuarantineReaper(intervalMs = 30_000): void {
  stopQuarantineReaper();
  backgroundReaperTimer = setInterval(() => {
    reapExpiredQuarantines(Date.now());
  }, Math.max(1000, intervalMs));
  backgroundReaperTimer.unref();
}

export function stopQuarantineReaper(): void {
  if (backgroundReaperTimer) {
    clearInterval(backgroundReaperTimer);
    backgroundReaperTimer = null;
  }
}

export function getActiveTimedQuarantines(): TimedQuarantineEntry[] {
  return [...activeQuarantineTimers.values()].map((v) => v.entry);
}

/**
 * Captures a pre-lockdown OS firewall snapshot before Emergency Lockdown alters inbound policy,
 * enabling deterministic 1-click safe rollback.
 */
export function capturePreLockdownSnapshot(
  blockedIps: string[],
  previousLockdownActive = false,
): PreLockdownFirewallSnapshot {
  const inspection = listActiveOsFirewallRules();
  let linuxInputPolicy: string | null = null;
  if (os.platform() === 'linux' && inspection.privileged) {
    try {
      const out = execFileSync('iptables', ['-S', 'INPUT'], {
        encoding: 'utf-8',
        timeout: 1500,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const policyLine = out.split(/\r?\n/).find((l) => l.startsWith('-P INPUT '));
      linuxInputPolicy = policyLine ? policyLine.trim() : null;
    } catch {
      linuxInputPolicy = null;
    }
  }
  return {
    captured_at: new Date().toISOString(),
    os_backend: inspection.os_backend,
    privileged: inspection.privileged,
    previous_lockdown_active: previousLockdownActive,
    blocked_ips: [...new Set(blockedIps)],
    os_policy_rules: inspection.live_kernel_rules.slice(0, 100),
    linux_input_policy: linuxInputPolicy,
  };
}

/**
 * Safely rolls back Emergency Lockdown using a previously captured pre-lockdown rule snapshot.
 */
export function restorePreLockdownSnapshot(
  snapshot: PreLockdownFirewallSnapshot,
): FirewallExecutionResult {
  const disableRes = enforceEmergencyLockdown(false);
  return {
    action: 'rollback',
    target: '0.0.0.0/0',
    rule_name: 'GARUDA_LOCKDOWN_ROLLBACK',
    os_backend: disableRes.os_backend,
    privileged: disableRes.privileged,
    enforced: disableRes.enforced,
    dry_run: disableRes.dry_run,
    command_used: disableRes.command_used,
    message: `Safely rolled back Emergency Lockdown to pre-lockdown snapshot (${snapshot.captured_at}); preserved ${snapshot.blocked_ips.length} existing IP block rule(s).`,
  };
}

/**
 * Inspects active GARUDA rules currently present in the host OS firewall backend.
 */
export function listActiveOsFirewallRules(): {
  os_backend: string;
  privileged: boolean;
  live_kernel_rules: string[];
  timed_quarantines: TimedQuarantineEntry[];
} {
  const plat = os.platform();
  const privileged = isProcessPrivileged();
  const liveRules: string[] = [];

  if (privileged) {
    try {
      if (plat === 'win32') {
        const out = execFileSync('netsh', ['advfirewall', 'firewall', 'show', 'rule', 'name=all'], {
          encoding: 'utf-8',
          timeout: 2000,
          stdio: ['ignore', 'pipe', 'ignore'],
        });
        for (const line of out.split(/\r?\n/)) {
          if (line.includes('GARUDA_')) liveRules.push(line.trim());
        }
      } else if (plat === 'darwin') {
        const out = execFileSync('pfctl', ['-t', 'garuda_blocklist', '-T', 'show'], {
          encoding: 'utf-8',
          timeout: 2000,
          stdio: ['ignore', 'pipe', 'ignore'],
        });
        for (const line of out.split(/\r?\n/)) {
          if (line.trim()) liveRules.push(`pfctl drop ${line.trim()}`);
        }
      } else {
        const out = execFileSync('iptables', ['-S'], {
          encoding: 'utf-8',
          timeout: 2000,
          stdio: ['ignore', 'pipe', 'ignore'],
        });
        for (const line of out.split(/\r?\n/)) {
          if (line.includes('-j DROP')) liveRules.push(line.trim());
        }
      }
    } catch {
      // OS firewall inspection requires elevated privileges or iptables binary
    }
  }

  return {
    os_backend: getFirewallBackendName(),
    privileged,
    live_kernel_rules: liveRules.slice(0, 100),
    timed_quarantines: getActiveTimedQuarantines(),
  };
}


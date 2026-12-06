import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface PersistedGarudaState {
  schema_version: number;
  saved_at: string;
  encrypted_ed25519_key?: {
    iv_hex: string;
    tag_hex: string;
    ciphertext_hex: string;
  };
  ledger_blocks: unknown[];
  devices: unknown[];
  alerts: unknown[];
  firewall_logs: unknown[];
  users: unknown[];
  audit_logs: unknown[];
  doctor_history: unknown[];
  fleet_reports: unknown[];
  settings: Record<string, unknown>;
  malware_summary: Record<string, unknown>;
  lockdown_active: boolean;
  arp_pinned_ssids: string[];
  ml_baseline_samples: number[][];
  welford_stats: Record<string, { count: number; mean: number; m2: number; cusumPos: number; cusumNeg: number }>;
  counters: {
    device: number;
    alert: number;
    fw: number;
    user: number;
    audit: number;
    doctor: number;
    fleet: number;
  };
  admin_claimed: boolean;
}

const DEFAULT_STATE_PATH = path.resolve(process.cwd(), 'data/garuda_state.json');
const DEFAULT_KEY_PATH = path.resolve(process.cwd(), 'data/.garuda_key');

let cachedAutoSeed: string | null = null;

function getOrCreateLocalKeySeed(): string {
  if (cachedAutoSeed) return cachedAutoSeed;
  try {
    const dir = path.dirname(DEFAULT_KEY_PATH);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    if (fs.existsSync(DEFAULT_KEY_PATH)) {
      const existing = fs.readFileSync(DEFAULT_KEY_PATH, 'utf-8').trim();
      if (existing.length >= 32) {
        cachedAutoSeed = existing;
        return cachedAutoSeed;
      }
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(DEFAULT_KEY_PATH, generated, { encoding: 'utf-8', mode: 0o600 });
    cachedAutoSeed = generated;
    return cachedAutoSeed;
  } catch {
    cachedAutoSeed = crypto.randomBytes(32).toString('hex');
    return cachedAutoSeed;
  }
}

function deriveStateEncryptionKey(): Buffer {
  const seed =
    (process.env.GARUDA_STATE_KEY || '').trim() ||
    (process.env.GARUDA_JWT_SECRET || '').trim() ||
    getOrCreateLocalKeySeed();
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(seed, 'utf-8'),
      Buffer.from('garuda-ed25519-salt'),
      Buffer.from('garuda-node-signing-key'),
      32,
    ),
  );
}

export function encryptSecretPem(pem: string): { iv_hex: string; tag_hex: string; ciphertext_hex: string } {
  const key = deriveStateEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(pem, 'utf-8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv_hex: iv.toString('hex'),
    tag_hex: tag.toString('hex'),
    ciphertext_hex: enc.toString('hex'),
  };
}

export function decryptSecretPem(bundle: { iv_hex: string; tag_hex: string; ciphertext_hex: string }): string | null {
  try {
    const key = deriveStateEncryptionKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(bundle.iv_hex, 'hex'));
    decipher.setAuthTag(Buffer.from(bundle.tag_hex, 'hex'));
    const dec = Buffer.concat([
      decipher.update(Buffer.from(bundle.ciphertext_hex, 'hex')),
      decipher.final(),
    ]);
    return dec.toString('utf-8');
  } catch {
    return null;
  }
}

export class AtomicStatePersistence {
  private readonly filePath: string;
  private pendingTimer: NodeJS.Timeout | null = null;
  private writeInFlight = false;
  private dirty = false;

  constructor(filePath = DEFAULT_STATE_PATH) {
    this.filePath = filePath;
  }

  public load(): PersistedGarudaState | null {
    try {
      if (!fs.existsSync(this.filePath)) return null;
      const raw = fs.readFileSync(this.filePath, 'utf-8');
      const parsed = JSON.parse(raw) as PersistedGarudaState;
      if (!parsed || typeof parsed !== 'object' || parsed.schema_version !== 11) {
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  public saveSync(state: PersistedGarudaState): void {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(state, null, 2);
    fs.writeFileSync(tmpPath, serialized, { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
  }

  public scheduleSave(getState: () => PersistedGarudaState, delayMs = 250): void {
    this.dirty = true;
    if (this.pendingTimer) return;
    this.pendingTimer = setTimeout(() => {
      this.pendingTimer = null;
      this.flushNow(getState);
    }, delayMs);
    this.pendingTimer.unref();
  }

  public flushNow(getState: () => PersistedGarudaState): void {
    if (this.pendingTimer) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
    }
    if (!this.dirty || this.writeInFlight) return;
    this.writeInFlight = true;
    this.dirty = false;
    try {
      this.saveSync(getState());
    } catch (err) {
      console.error('Failed to persist GARUDA state atomically:', err instanceof Error ? err.message : String(err));
    } finally {
      this.writeInFlight = false;
    }
  }
}

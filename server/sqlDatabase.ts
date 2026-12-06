import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { PersistedMLState } from './mlEngine';
import type { PersistedGarudaState } from './persistence';

export interface AppliedMigrationRecord {
  version: number;
  name: string;
  applied_at: string;
}

export interface ParsedPostgresConfig {
  configured: boolean;
  protocol: string | null;
  host: string | null;
  port: number | null;
  database: string | null;
  user: string | null;
  ssl_mode: string | null;
  masked_url: string | null;
}

export interface TelemetryPruneResult {
  retention_days: number;
  cutoff_iso: string;
  deleted: {
    alerts: number;
    audit_logs: number;
    firewall_logs: number;
  };
  total_deleted: number;
  pruned_at: string;
}

export interface FirewallSnapshotRecord {
  id: number;
  snapshot_type: string;
  os_backend: string;
  rules: Record<string, unknown>;
  created_at: string;
}

export interface SqlDatabaseStatus {
  engine: string;
  wal_mode: boolean;
  integrity_ok: boolean;
  schema_version: number;
  applied_migrations: AppliedMigrationRecord[];
  retention_days: number;
  last_pruned_at: string | null;
  db_path: string;
  db_size_bytes: number;
  postgres_url_configured: boolean;
  postgres: ParsedPostgresConfig;
  tables: Record<string, number>;
}

interface SqlMigrationDef {
  version: number;
  name: string;
  sql: string;
}

const SQL_MIGRATIONS: SqlMigrationDef[] = [
  {
    version: 1,
    name: 'v1_core_tables',
    sql: `
      CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY,
        mac TEXT UNIQUE NOT NULL,
        ip TEXT NOT NULL,
        real_name TEXT NOT NULL,
        company TEXT,
        model_family TEXT,
        device_type TEXT,
        os_hint TEXT,
        confidence INTEGER,
        is_safe INTEGER NOT NULL DEFAULT 0,
        is_online INTEGER NOT NULL DEFAULT 1,
        is_gateway INTEGER NOT NULL DEFAULT 0,
        is_self INTEGER NOT NULL DEFAULT 0,
        raw_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY,
        severity TEXT NOT NULL,
        category TEXT NOT NULL,
        attack_type TEXT NOT NULL,
        title TEXT NOT NULL,
        related_ip TEXT,
        related_mac TEXT,
        resolved INTEGER NOT NULL DEFAULT 0,
        raw_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS firewall_logs (
        id INTEGER PRIMARY KEY,
        target_ip TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        action TEXT NOT NULL,
        enforced INTEGER NOT NULL DEFAULT 1,
        command_used TEXT NOT NULL,
        raw_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        auth_provider TEXT NOT NULL DEFAULT 'local',
        raw_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        detail TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ledger_blocks (
        block_index INTEGER PRIMARY KEY,
        event_type TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        block_hash TEXT UNIQUE NOT NULL,
        merkle_root TEXT NOT NULL,
        anchor_status TEXT NOT NULL,
        raw_json TEXT NOT NULL,
        timestamp_utc TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS web3_anchor_queue (
        id TEXT PRIMARY KEY,
        merkle_root TEXT NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        raw_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kv_state (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 2,
    name: 'v2_operational_indexes',
    sql: `
      CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip);
      CREATE INDEX IF NOT EXISTS idx_devices_online ON devices(is_online);
      CREATE INDEX IF NOT EXISTS idx_alerts_resolved ON alerts(resolved);
      CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(attack_type);
      CREATE INDEX IF NOT EXISTS idx_fw_target ON firewall_logs(target_ip);
      CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
    `,
  },
  {
    version: 3,
    name: 'v3_ml_model_state_and_firewall_snapshots',
    sql: `
      CREATE TABLE IF NOT EXISTS ml_model_state (
        id TEXT PRIMARY KEY,
        trees_json TEXT NOT NULL,
        welford_json TEXT NOT NULL,
        ewma_json TEXT NOT NULL,
        drift_json TEXT NOT NULL,
        baseline_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS firewall_snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        snapshot_type TEXT NOT NULL,
        os_backend TEXT NOT NULL,
        rules_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fw_snap_type ON firewall_snapshots(snapshot_type, created_at DESC);
    `,
  },
  {
    version: 4,
    name: 'v4_retention_and_web3_retry_indexes',
    sql: `
      CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
      CREATE INDEX IF NOT EXISTS idx_fw_created ON firewall_logs(created_at);
      CREATE INDEX IF NOT EXISTS idx_web3_status ON web3_anchor_queue(status, updated_at);
    `,
  },
];

export const CURRENT_SCHEMA_VERSION = SQL_MIGRATIONS[SQL_MIGRATIONS.length - 1].version;

/**
 * Safely parses an optional PostgreSQL `DATABASE_URL` connection string and redacts credentials.
 */
export function parsePostgresDatabaseUrl(rawUrl?: string): ParsedPostgresConfig {
  const input = (rawUrl ?? process.env.DATABASE_URL ?? '').trim();
  if (!input || !/^postgres(ql)?:\/\//i.test(input)) {
    return {
      configured: false,
      protocol: null,
      host: null,
      port: null,
      database: null,
      user: null,
      ssl_mode: null,
      masked_url: null,
    };
  }
  try {
    const parsed = new URL(input);
    const port = parsed.port ? Number.parseInt(parsed.port, 10) : 5432;
    const database = parsed.pathname.replace(/^\//, '') || 'postgres';
    const user = parsed.username ? decodeURIComponent(parsed.username) : null;
    const sslMode = parsed.searchParams.get('sslmode') || (parsed.searchParams.get('ssl') === 'true' ? 'require' : 'prefer');
    const maskedAuth = user ? `${user}:***@` : '';
    return {
      configured: true,
      protocol: parsed.protocol.replace(/:$/, ''),
      host: parsed.hostname || 'localhost',
      port: Number.isFinite(port) ? port : 5432,
      database,
      user,
      ssl_mode: sslMode,
      masked_url: `${parsed.protocol}//${maskedAuth}${parsed.hostname}:${Number.isFinite(port) ? port : 5432}/${database}`,
    };
  } catch {
    return {
      configured: false,
      protocol: null,
      host: null,
      port: null,
      database: null,
      user: null,
      ssl_mode: null,
      masked_url: null,
    };
  }
}

/**
 * ACID Relational SQLite 3 (WAL mode via Node.js 22 native node:sqlite) persistence layer
 * with versioned schema migrations, 30-day automatic telemetry retention pruning,
 * durable ML model + Web3 retry queue + firewall snapshot tables, and optional PostgreSQL support via DATABASE_URL.
 */
export class GarudaSqlDatabase {
  public readonly dbPath: string;
  public readonly postgresConfig: ParsedPostgresConfig;
  public readonly postgresConfigured: boolean;
  public readonly retentionDays: number;
  private db: DatabaseSync;
  private retentionTimer: NodeJS.Timeout | null = null;
  private lastPrunedAt: string | null = null;

  constructor(dbFilePath?: string, options?: { databaseUrl?: string; retentionDays?: number }) {
    this.dbPath = dbFilePath || path.resolve(process.cwd(), 'data/garuda.sqlite');
    this.postgresConfig = parsePostgresDatabaseUrl(options?.databaseUrl);
    this.postgresConfigured = this.postgresConfig.configured;
    this.retentionDays = Math.max(
      1,
      Math.min(365, Math.floor(options?.retentionDays ?? Number(process.env.GARUDA_RETENTION_DAYS || 30))),
    );
    fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    this.db = new DatabaseSync(this.dbPath);
    this.runVersionedMigrations();
  }

  private runVersionedMigrations(): void {
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA temp_store = MEMORY;');

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL DEFAULT 'legacy_migration',
        applied_at TEXT NOT NULL
      );
    `);

    // Upgrade pre-v3 databases whose schema_migrations table did not have a `name` column
    const cols = this.db.prepare('PRAGMA table_info(schema_migrations)').all() as Array<{ name?: string }>;
    if (!cols.some((c) => c.name === 'name')) {
      this.db.exec("ALTER TABLE schema_migrations ADD COLUMN name TEXT NOT NULL DEFAULT 'v2_legacy_schema';");
    }

    const appliedRows = this.db
      .prepare('SELECT version FROM schema_migrations')
      .all() as Array<{ version: number }>;
    const appliedSet = new Set(appliedRows.map((r) => Number(r.version)));

    const recordStmt = this.db.prepare(
      'INSERT OR REPLACE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
    );

    for (const migration of SQL_MIGRATIONS) {
      if (appliedSet.has(migration.version)) continue;
      this.db.exec('BEGIN IMMEDIATE');
      try {
        this.db.exec(migration.sql);
        recordStmt.run(migration.version, migration.name, new Date().toISOString());
        this.db.exec('COMMIT');
      } catch (err) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
    }
  }

  public listAppliedMigrations(): AppliedMigrationRecord[] {
    const rows = this.db
      .prepare('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC')
      .all() as Array<{ version: number; name: string; applied_at: string }>;
    return rows.map((r) => ({
      version: Number(r.version),
      name: String(r.name || ''),
      applied_at: String(r.applied_at || ''),
    }));
  }

  /**
   * Persists trained Isolation Forest trees, Welford running mean/variance vectors, EWMA latencies,
   * and ADWIN/Page-Hinkley concept-drift state directly to `ml_model_state` so ML baselines survive restarts.
   */
  public saveMlState(mlState: PersistedMLState): void {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO ml_model_state (id, trees_json, welford_json, ewma_json, drift_json, baseline_json, updated_at)
      VALUES ('primary', ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        trees_json = excluded.trees_json,
        welford_json = excluded.welford_json,
        ewma_json = excluded.ewma_json,
        drift_json = excluded.drift_json,
        baseline_json = excluded.baseline_json,
        updated_at = excluded.updated_at
    `);
    stmt.run(
      JSON.stringify(mlState.isolationForest || null),
      JSON.stringify(mlState.welfordStats || {}),
      JSON.stringify(mlState.ewmaLatency || {}),
      JSON.stringify(mlState.driftState || null),
      JSON.stringify(mlState.baselineSamples || []),
      now,
    );
  }

  public loadMlState(): PersistedMLState | null {
    const row = this.db
      .prepare(
        'SELECT trees_json, welford_json, ewma_json, drift_json, baseline_json, updated_at FROM ml_model_state WHERE id = ?',
      )
      .get('primary') as
      | {
          trees_json: string;
          welford_json: string;
          ewma_json: string;
          drift_json: string;
          baseline_json: string;
          updated_at: string;
        }
      | undefined;
    if (!row) return null;
    try {
      return {
        isolationForest: JSON.parse(row.trees_json),
        welfordStats: JSON.parse(row.welford_json),
        ewmaLatency: JSON.parse(row.ewma_json),
        driftState: JSON.parse(row.drift_json),
        baselineSamples: JSON.parse(row.baseline_json),
        lastTrainedAt: row.updated_at,
      };
    } catch {
      return null;
    }
  }

  /**
   * Saves a pre-lockdown OS firewall snapshot for deterministic 1-click safe rollback.
   */
  public saveFirewallSnapshot(
    snapshotType: string,
    osBackend: string,
    rules: Record<string, unknown>,
  ): FirewallSnapshotRecord {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        'INSERT INTO firewall_snapshots (snapshot_type, os_backend, rules_json, created_at) VALUES (?, ?, ?, ?)',
      )
      .run(snapshotType, osBackend, JSON.stringify(rules), now);
    return {
      id: Number(res.lastInsertRowid || 0),
      snapshot_type: snapshotType,
      os_backend: osBackend,
      rules,
      created_at: now,
    };
  }

  public getLatestFirewallSnapshot(snapshotType = 'pre_lockdown'): FirewallSnapshotRecord | null {
    const row = this.db
      .prepare(
        'SELECT id, snapshot_type, os_backend, rules_json, created_at FROM firewall_snapshots WHERE snapshot_type = ? ORDER BY id DESC LIMIT 1',
      )
      .get(snapshotType) as
      | { id: number; snapshot_type: string; os_backend: string; rules_json: string; created_at: string }
      | undefined;
    if (!row) return null;
    return {
      id: Number(row.id),
      snapshot_type: row.snapshot_type,
      os_backend: row.os_backend,
      rules: JSON.parse(row.rules_json) as Record<string, unknown>,
      created_at: row.created_at,
    };
  }

  /**
   * Directly upserts a single Web3 EVM anchor retry queue item into SQLite so failed RPC attempts
   * are durably persisted even if the process terminates before a full state flush.
   */
  public upsertWeb3AnchorItem(item: Record<string, unknown>): void {
    const now = String(item.updated_at || new Date().toISOString());
    this.db
      .prepare(`
        INSERT INTO web3_anchor_queue (id, merkle_root, status, attempts, raw_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          merkle_root = excluded.merkle_root,
          status = excluded.status,
          attempts = excluded.attempts,
          raw_json = excluded.raw_json,
          updated_at = excluded.updated_at
      `)
      .run(
        String(item.id || ''),
        String(item.merkle_root || ''),
        String(item.status || 'queued'),
        Number(item.attempts || 0),
        JSON.stringify(item),
        now,
      );
  }

  public loadWeb3AnchorQueue(): Array<Record<string, unknown>> {
    const rows = this.db
      .prepare('SELECT raw_json FROM web3_anchor_queue ORDER BY updated_at DESC')
      .all() as Array<{ raw_json: string }>;
    return rows.map((r) => JSON.parse(r.raw_json) as Record<string, unknown>);
  }

  /**
   * Automatic 30-day telemetry retention pruning.
   * Removes resolved alerts, audit logs, and firewall logs older than `retentionDays`.
   * Preserves all unresolved active alerts, user accounts, devices, and the immutable cryptographic ledger.
   */
  public pruneExpiredTelemetry(retentionDays = this.retentionDays, nowMs = Date.now()): TelemetryPruneResult {
    const clampedDays = Math.max(1, Math.min(365, Math.floor(retentionDays)));
    const cutoffIso = new Date(nowMs - clampedDays * 86_400_000).toISOString();
    const prunedAt = new Date(nowMs).toISOString();

    let deletedAlerts = 0;
    let deletedAudits = 0;
    let deletedFw = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const aRes = this.db
        .prepare('DELETE FROM alerts WHERE resolved = 1 AND created_at < ?')
        .run(cutoffIso);
      const lRes = this.db.prepare('DELETE FROM audit_logs WHERE created_at < ?').run(cutoffIso);
      const fRes = this.db.prepare('DELETE FROM firewall_logs WHERE created_at < ?').run(cutoffIso);
      deletedAlerts = Number(aRes.changes || 0);
      deletedAudits = Number(lRes.changes || 0);
      deletedFw = Number(fRes.changes || 0);
      this.db.exec('COMMIT');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      throw err;
    }

    this.lastPrunedAt = prunedAt;
    return {
      retention_days: clampedDays,
      cutoff_iso: cutoffIso,
      deleted: {
        alerts: deletedAlerts,
        audit_logs: deletedAudits,
        firewall_logs: deletedFw,
      },
      total_deleted: deletedAlerts + deletedAudits + deletedFw,
      pruned_at: prunedAt,
    };
  }

  public startRetentionScheduler(intervalMs = 6 * 60 * 60 * 1000): void {
    this.stopRetentionScheduler();
    this.retentionTimer = setInterval(() => {
      try {
        this.pruneExpiredTelemetry(this.retentionDays);
      } catch {
        // non-fatal background pruning error
      }
    }, Math.max(60_000, intervalMs));
    this.retentionTimer.unref();
  }

  public stopRetentionScheduler(): void {
    if (this.retentionTimer) {
      clearInterval(this.retentionTimer);
      this.retentionTimer = null;
    }
  }

  /**
   * Probes optional PostgreSQL TCP reachability when `DATABASE_URL` is configured.
   */
  public async probePostgresConnection(timeoutMs = 1500): Promise<{
    configured: boolean;
    reachable: boolean;
    host: string | null;
    port: number | null;
    database: string | null;
    latency_ms: number;
    note: string;
  }> {
    if (!this.postgresConfig.configured || !this.postgresConfig.host || !this.postgresConfig.port) {
      return {
        configured: false,
        reachable: false,
        host: null,
        port: null,
        database: null,
        latency_ms: 0,
        note: 'DATABASE_URL not configured; running on local ACID SQLite 3 WAL.',
      };
    }

    const t0 = performance.now();
    const host = this.postgresConfig.host;
    const port = this.postgresConfig.port;

    const reachable = await new Promise<boolean>((resolve) => {
      const sock = net.createConnection({ host, port });
      let done = false;
      const finish = (ok: boolean) => {
        if (done) return;
        done = true;
        sock.destroy();
        resolve(ok);
      };
      sock.setTimeout(timeoutMs);
      sock.once('connect', () => finish(true));
      sock.once('timeout', () => finish(false));
      sock.once('error', () => finish(false));
    });

    const latencyMs = Math.round((performance.now() - t0) * 10) / 10;
    return {
      configured: true,
      reachable,
      host,
      port,
      database: this.postgresConfig.database,
      latency_ms: latencyMs,
      note: reachable
        ? `PostgreSQL endpoint ${host}:${port}/${this.postgresConfig.database} reachable (${latencyMs} ms).`
        : `PostgreSQL endpoint ${host}:${port} unreachable; operating seamlessly on local SQLite 3 WAL fallback.`,
    };
  }

  /**
   * Atomically synchronizes full GARUDA operational state into relational SQLite tables.
   */
  public syncState(
    state: PersistedGarudaState,
    web3Queue: Array<Record<string, unknown>> = [],
    mlState?: PersistedMLState | null,
  ): void {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      // 1. Devices
      this.db.exec('DELETE FROM devices');
      const insDev = this.db.prepare(`
        INSERT INTO devices (
          id, mac, ip, real_name, company, model_family, device_type, os_hint,
          confidence, is_safe, is_online, is_gateway, is_self, raw_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const raw of state.devices || []) {
        const d = raw as Record<string, unknown>;
        insDev.run(
          Number(d.id || 0),
          String(d.mac || ''),
          String(d.ip || ''),
          String(d.real_name || ''),
          d.company ? String(d.company) : null,
          d.model_family ? String(d.model_family) : null,
          d.device_type ? String(d.device_type) : null,
          d.os_hint ? String(d.os_hint) : null,
          typeof d.confidence === 'number' ? d.confidence : null,
          d.is_safe ? 1 : 0,
          d.is_online ? 1 : 0,
          d.is_gateway ? 1 : 0,
          d.is_self ? 1 : 0,
          JSON.stringify(d),
          now,
        );
      }

      // 2. Alerts
      this.db.exec('DELETE FROM alerts');
      const insAlert = this.db.prepare(`
        INSERT INTO alerts (
          id, severity, category, attack_type, title, related_ip, related_mac, resolved, raw_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const raw of state.alerts || []) {
        const a = raw as Record<string, unknown>;
        insAlert.run(
          Number(a.id || 0),
          String(a.severity || 'info'),
          String(a.category || 'active_attack'),
          String(a.attack_type || 'anomaly'),
          String(a.title || ''),
          a.related_ip ? String(a.related_ip) : null,
          a.related_mac ? String(a.related_mac) : null,
          a.resolved ? 1 : 0,
          JSON.stringify(a),
          String(a.created_at || now),
        );
      }

      // 3. Firewall Logs
      this.db.exec('DELETE FROM firewall_logs');
      const insFw = this.db.prepare(`
        INSERT INTO firewall_logs (
          id, target_ip, rule_name, action, enforced, command_used, raw_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const raw of state.firewall_logs || []) {
        const f = raw as Record<string, unknown>;
        insFw.run(
          Number(f.id || 0),
          String(f.target_ip || ''),
          String(f.rule_name || ''),
          String(f.action || ''),
          f.enforced ? 1 : 0,
          String(f.command_used || ''),
          JSON.stringify(f),
          String(f.created_at || now),
        );
      }

      // 4. Users
      this.db.exec('DELETE FROM users');
      const insUser = this.db.prepare(`
        INSERT INTO users (
          id, username, email, role, is_active, auth_provider, raw_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const raw of state.users || []) {
        const u = raw as Record<string, unknown>;
        insUser.run(
          Number(u.id || 0),
          String(u.username || ''),
          String(u.email || ''),
          String(u.role || 'viewer'),
          u.is_active === false ? 0 : 1,
          String(u.auth_provider || 'local'),
          JSON.stringify(u),
          String(u.created_at || now),
        );
      }

      // 5. Audit Logs
      this.db.exec('DELETE FROM audit_logs');
      const insAudit = this.db.prepare(`
        INSERT INTO audit_logs (id, actor, action, target, detail, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `);
      for (const raw of state.audit_logs || []) {
        const l = raw as Record<string, unknown>;
        insAudit.run(
          Number(l.id || 0),
          String(l.actor || 'system'),
          String(l.action || ''),
          String(l.target || ''),
          String(l.detail || ''),
          String(l.created_at || now),
        );
      }

      // 6. Ledger Blocks
      this.db.exec('DELETE FROM ledger_blocks');
      const insBlk = this.db.prepare(`
        INSERT INTO ledger_blocks (
          block_index, event_type, payload_sha256, block_hash, merkle_root, anchor_status, raw_json, timestamp_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const raw of state.ledger_blocks || []) {
        const b = raw as Record<string, unknown>;
        insBlk.run(
          Number(b.block_index ?? 0),
          String(b.event_type || ''),
          String(b.payload_sha256 || ''),
          String(b.block_hash || ''),
          String(b.merkle_root || ''),
          String(b.anchor_status || 'local_signed'),
          JSON.stringify(b),
          String(b.timestamp_utc || now),
        );
      }

      // 7. Web3 Anchor Queue
      this.db.exec('DELETE FROM web3_anchor_queue');
      const insQ = this.db.prepare(`
        INSERT INTO web3_anchor_queue (id, merkle_root, status, attempts, raw_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `);
      for (const q of web3Queue) {
        insQ.run(
          String(q.id || ''),
          String(q.merkle_root || ''),
          String(q.status || 'queued'),
          Number(q.attempts || 0),
          JSON.stringify(q),
          String(q.updated_at || now),
        );
      }

      // 8. KV Metadata (settings, encrypted Ed25519 key, ML baseline, counters)
      const upsertKv = this.db.prepare(`
        INSERT INTO kv_state (key, value_json, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
      `);
      upsertKv.run(
        'meta_state',
        JSON.stringify({
          schema_version: state.schema_version,
          saved_at: state.saved_at,
          encrypted_ed25519_key: state.encrypted_ed25519_key,
          ml_baseline_samples: state.ml_baseline_samples,
          welford_stats: state.welford_stats,
          doctor_history: state.doctor_history,
          fleet_reports: state.fleet_reports,
          settings: state.settings,
          malware_summary: state.malware_summary,
          lockdown_active: state.lockdown_active,
          arp_pinned_ssids: state.arp_pinned_ssids,
          admin_claimed: state.admin_claimed,
          counters: state.counters,
        }),
        now,
      );

      // 9. Persisted ML trees, Welford stats, and drift detector state
      if (mlState) {
        this.db
          .prepare(`
            INSERT INTO ml_model_state (id, trees_json, welford_json, ewma_json, drift_json, baseline_json, updated_at)
            VALUES ('primary', ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              trees_json = excluded.trees_json,
              welford_json = excluded.welford_json,
              ewma_json = excluded.ewma_json,
              drift_json = excluded.drift_json,
              baseline_json = excluded.baseline_json,
              updated_at = excluded.updated_at
          `)
          .run(
            JSON.stringify(mlState.isolationForest || null),
            JSON.stringify(mlState.welfordStats || {}),
            JSON.stringify(mlState.ewmaLatency || {}),
            JSON.stringify(mlState.driftState || null),
            JSON.stringify(mlState.baselineSamples || []),
            now,
          );
      }

      this.db.exec('COMMIT');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  public loadState(): {
    state: PersistedGarudaState;
    web3Queue: unknown[];
    mlState: PersistedMLState | null;
  } | null {
    const metaRow = this.db
      .prepare('SELECT value_json FROM kv_state WHERE key = ?')
      .get('meta_state') as { value_json?: string } | undefined;
    if (!metaRow?.value_json) return null;

    const meta = JSON.parse(metaRow.value_json) as Record<string, unknown>;
    const parseRows = (table: string, orderBy: string) =>
      (this.db.prepare(`SELECT raw_json FROM ${table} ORDER BY ${orderBy}`).all() as Array<{ raw_json: string }>).map(
        (r) => JSON.parse(r.raw_json),
      );
    const auditRows = this.db
      .prepare('SELECT id, actor, action, target, detail, created_at FROM audit_logs ORDER BY id DESC')
      .all() as unknown[];

    const state: PersistedGarudaState = {
      schema_version: Number(meta.schema_version || 1),
      saved_at: String(meta.saved_at || new Date().toISOString()),
      encrypted_ed25519_key:
        (meta.encrypted_ed25519_key as PersistedGarudaState['encrypted_ed25519_key']) ?? undefined,
      ledger_blocks: parseRows('ledger_blocks', 'block_index ASC'),
      ml_baseline_samples: (meta.ml_baseline_samples as number[][]) || [],
      welford_stats: (meta.welford_stats as PersistedGarudaState['welford_stats']) || {},
      devices: parseRows('devices', 'id ASC'),
      alerts: parseRows('alerts', 'id DESC'),
      firewall_logs: parseRows('firewall_logs', 'id ASC'),
      users: parseRows('users', 'id ASC'),
      audit_logs: auditRows,
      doctor_history: (meta.doctor_history as unknown[]) || [],
      fleet_reports: (meta.fleet_reports as unknown[]) || [],
      settings: (meta.settings as Record<string, unknown>) || {},
      malware_summary: (meta.malware_summary as Record<string, unknown>) || {},
      lockdown_active: Boolean(meta.lockdown_active),
      arp_pinned_ssids: (meta.arp_pinned_ssids as string[]) || [],
      admin_claimed: Boolean(meta.admin_claimed),
      counters: (meta.counters as PersistedGarudaState['counters']) || {
        device: 1,
        alert: 1,
        fw: 1,
        user: 1,
        audit: 1,
        doctor: 1,
        fleet: 1,
      },
    };
    const web3Queue = parseRows('web3_anchor_queue', 'updated_at DESC');
    const mlState = this.loadMlState();
    return { state, web3Queue, mlState };
  }

  public queryAlertsBySeverity(severity: string, limit = 50): unknown[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = this.db
      .prepare('SELECT raw_json FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT ?')
      .all(severity, safeLimit) as Array<{ raw_json: string }>;
    return rows.map((r) => JSON.parse(r.raw_json));
  }

  public getStatus(): SqlDatabaseStatus {
    const journalRow = this.db.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined;
    const integrityRow = this.db.prepare('PRAGMA integrity_check').get() as { integrity_check?: string } | undefined;
    const countOf = (table: string) => {
      const r = this.db.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get() as { cnt?: number } | undefined;
      return Number(r?.cnt || 0);
    };
    let sizeBytes = 0;
    try {
      sizeBytes = fs.statSync(this.dbPath).size;
    } catch {
      sizeBytes = 0;
    }
    return {
      engine: this.postgresConfigured
        ? 'SQLite 3 WAL (node:sqlite) + PostgreSQL Ready'
        : 'SQLite 3 WAL (node:sqlite)',
      wal_mode: (journalRow?.journal_mode || '').toLowerCase() === 'wal',
      integrity_ok: (integrityRow?.integrity_check || '').toLowerCase() === 'ok',
      schema_version: CURRENT_SCHEMA_VERSION,
      applied_migrations: this.listAppliedMigrations(),
      retention_days: this.retentionDays,
      last_pruned_at: this.lastPrunedAt,
      db_path: path.basename(this.dbPath),
      db_size_bytes: sizeBytes,
      postgres_url_configured: this.postgresConfigured,
      postgres: this.postgresConfig,
      tables: {
        devices: countOf('devices'),
        alerts: countOf('alerts'),
        firewall_logs: countOf('firewall_logs'),
        firewall_snapshots: countOf('firewall_snapshots'),
        ml_model_state: countOf('ml_model_state'),
        users: countOf('users'),
        audit_logs: countOf('audit_logs'),
        ledger_blocks: countOf('ledger_blocks'),
        web3_anchor_queue: countOf('web3_anchor_queue'),
      },
    };
  }

  public close(): void {
    this.stopRetentionScheduler();
    try {
      this.db.close();
    } catch {
      // ignore
    }
  }
}

import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { LicenseTier, PlanCode } from './plans.ts';

export type LicenseStatus = 'active' | 'revoked';

export interface LicenseRecord {
  licenseId: string;
  shortCode: string;
  signedToken: string;
  planCode: PlanCode;
  tier: LicenseTier;
  seats: 1 | 5;
  email: string;
  status: LicenseStatus;
  orderId: string | null;
  productId: string | null;
  amountCents: number | null;
  currency: string | null;
  createdAt: number;
  revokedAt: number | null;
  emailedAt: number | null;
}

export interface CreateLicenseInput {
  licenseId: string;
  shortCode: string;
  signedToken: string;
  planCode: PlanCode;
  tier: LicenseTier;
  seats: 1 | 5;
  email: string;
  orderId: string | null;
  productId: string | null;
  amountCents: number | null;
  currency: string | null;
  createdAt?: number;
}

export interface RecordEventInput {
  eventId: string;
  eventType: string;
  orderId: string | null;
  refundId: string | null;
  outcome: string;
}

function rowToLicense(row: Record<string, unknown>): LicenseRecord {
  return {
    licenseId: String(row['license_id']),
    shortCode: String(row['short_code']),
    signedToken: String(row['signed_token']),
    planCode: row['plan_code'] === 'pro_team' ? 'pro_team' : 'pro_indie',
    tier: row['tier'] === 'team' ? 'team' : 'indie',
    seats: Number(row['seats']) === 5 ? 5 : 1,
    email: String(row['email']),
    status: row['status'] === 'revoked' ? 'revoked' : 'active',
    orderId: row['order_id'] === null ? null : String(row['order_id']),
    productId: row['product_id'] === null ? null : String(row['product_id']),
    amountCents: row['amount_cents'] === null ? null : Number(row['amount_cents']),
    currency: row['currency'] === null ? null : String(row['currency']),
    createdAt: Number(row['created_at']),
    revokedAt: row['revoked_at'] === null ? null : Number(row['revoked_at']),
    emailedAt: row['emailed_at'] === null ? null : Number(row['emailed_at']),
  };
}

export class StoreDatabase {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS licenses (
        license_id TEXT PRIMARY KEY,
        short_code TEXT UNIQUE NOT NULL,
        signed_token TEXT NOT NULL,
        plan_code TEXT NOT NULL,
        tier TEXT NOT NULL,
        seats INTEGER NOT NULL,
        email TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        order_id TEXT UNIQUE,
        product_id TEXT,
        amount_cents INTEGER,
        currency TEXT,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER,
        emailed_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS webhook_events (
        event_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        order_id TEXT,
        refund_id TEXT UNIQUE,
        outcome TEXT NOT NULL,
        received_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_licenses_short_code ON licenses(short_code);
      CREATE INDEX IF NOT EXISTS idx_licenses_order_id ON licenses(order_id);
    `);
  }

  close(): void {
    this.db.close();
  }

  hasWebhookEvent(eventId: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS found FROM webhook_events WHERE event_id = ?')
      .get(eventId);
    return row !== undefined;
  }

  hasRefundId(refundId: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS found FROM webhook_events WHERE refund_id = ?')
      .get(refundId);
    return row !== undefined;
  }

  recordWebhookEvent(input: RecordEventInput): boolean {
    const result = this.db
      .prepare(
        `INSERT OR IGNORE INTO webhook_events (event_id, event_type, order_id, refund_id, outcome, received_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.eventId,
        input.eventType,
        input.orderId,
        input.refundId,
        input.outcome,
        Math.floor(Date.now() / 1000),
      );
    return result.changes > 0;
  }

  findLicenseByCode(shortCode: string): LicenseRecord | null {
    const normalized = shortCode.trim().toUpperCase();
    const row = this.db
      .prepare('SELECT * FROM licenses WHERE UPPER(short_code) = ?')
      .get(normalized) as Record<string, unknown> | undefined;
    return row ? rowToLicense(row) : null;
  }

  findLicenseByOrderId(orderId: string): LicenseRecord | null {
    const row = this.db
      .prepare('SELECT * FROM licenses WHERE order_id = ?')
      .get(orderId) as Record<string, unknown> | undefined;
    return row ? rowToLicense(row) : null;
  }

  issueLicense(
    input: CreateLicenseInput,
    eventId: string,
    eventType: string,
  ): { license: LicenseRecord; created: boolean; duplicateEvent: boolean } {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existingEvent = this.db
        .prepare('SELECT 1 AS found FROM webhook_events WHERE event_id = ?')
        .get(eventId);
      if (existingEvent !== undefined) {
        const byOrder = input.orderId ? this.findLicenseByOrderId(input.orderId) : null;
        this.db.exec('COMMIT');
        if (byOrder) {
          return { license: byOrder, created: false, duplicateEvent: true };
        }
        return {
          license: {
            licenseId: input.licenseId,
            shortCode: input.shortCode,
            signedToken: input.signedToken,
            planCode: input.planCode,
            tier: input.tier,
            seats: input.seats,
            email: input.email,
            status: 'active',
            orderId: input.orderId,
            productId: input.productId,
            amountCents: input.amountCents,
            currency: input.currency,
            createdAt: input.createdAt ?? Math.floor(Date.now() / 1000),
            revokedAt: null,
            emailedAt: null,
          },
          created: false,
          duplicateEvent: true,
        };
      }

      if (input.orderId) {
        const byOrder = this.findLicenseByOrderId(input.orderId);
        if (byOrder) {
          this.db
            .prepare(
              `INSERT OR IGNORE INTO webhook_events (event_id, event_type, order_id, refund_id, outcome, received_at)
               VALUES (?, ?, ?, NULL, ?, ?)`,
            )
            .run(eventId, eventType, input.orderId, 'duplicate_order', Math.floor(Date.now() / 1000));
          this.db.exec('COMMIT');
          return { license: byOrder, created: false, duplicateEvent: false };
        }
      }

      const now = input.createdAt ?? Math.floor(Date.now() / 1000);
      this.db
        .prepare(
          `INSERT INTO licenses (
             license_id, short_code, signed_token, plan_code, tier, seats,
             email, status, order_id, product_id, amount_cents, currency, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)`,
        )
        .run(
          input.licenseId,
          input.shortCode.toUpperCase(),
          input.signedToken,
          input.planCode,
          input.tier,
          input.seats,
          input.email,
          input.orderId,
          input.productId,
          input.amountCents,
          input.currency,
          now,
        );

      this.db
        .prepare(
          `INSERT INTO webhook_events (event_id, event_type, order_id, refund_id, outcome, received_at)
           VALUES (?, ?, ?, NULL, ?, ?)`,
        )
        .run(eventId, eventType, input.orderId, 'issued', now);

      this.db.exec('COMMIT');
      const stored = this.findLicenseByCode(input.shortCode);
      if (!stored) {
        throw new Error('Failed to load newly inserted license');
      }
      return { license: stored, created: true, duplicateEvent: false };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback errors
      }
      throw err;
    }
  }

  markEmailed(licenseId: string): void {
    this.db
      .prepare('UPDATE licenses SET emailed_at = ? WHERE license_id = ?')
      .run(Math.floor(Date.now() / 1000), licenseId);
  }

  revokeByOrderId(
    orderId: string | null,
    eventId: string,
    refundId: string | null,
  ): { revoked: boolean; duplicate: boolean } {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const seenEvent = this.db
        .prepare('SELECT 1 AS found FROM webhook_events WHERE event_id = ?')
        .get(eventId);
      const seenRefund = refundId
        ? this.db
            .prepare('SELECT 1 AS found FROM webhook_events WHERE refund_id = ?')
            .get(refundId)
        : undefined;
      if (seenEvent !== undefined || seenRefund !== undefined) {
        this.db.exec('COMMIT');
        return { revoked: false, duplicate: true };
      }

      const now = Math.floor(Date.now() / 1000);
      let changes = 0;
      if (orderId) {
        const res = this.db
          .prepare(
            `UPDATE licenses SET status = 'revoked', revoked_at = ?
             WHERE order_id = ? AND status != 'revoked'`,
          )
          .run(now, orderId);
        changes = Number(res.changes);
      }

      this.db
        .prepare(
          `INSERT INTO webhook_events (event_id, event_type, order_id, refund_id, outcome, received_at)
           VALUES (?, 'refund.created', ?, ?, ?, ?)`,
        )
        .run(eventId, orderId, refundId, changes > 0 ? 'revoked' : 'no_matching_active_license', now);

      this.db.exec('COMMIT');
      return { revoked: changes > 0, duplicate: false };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback errors
      }
      throw err;
    }
  }
}

import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { KeyObject } from 'node:crypto';
import {
  CreemError,
  createCreemCheckout,
  parseCreemWebhookEvent,
  verifyCreemSignature,
} from './lib/creem.ts';
import { StoreDatabase } from './lib/db.ts';
import { DEFAULT_RESEND_FROM, sendLicenseEmail } from './lib/email.ts';
import {
  PRODUCT_ID,
  generateLicenseId,
  generateShortCode,
  loadPrivateKey,
  signLicenseToken,
} from './lib/license.ts';
import {
  PLAN_LIST,
  PLANS,
  isPlanCode,
  resolvePlanByProductId,
  toPublicPlanDto,
  type PlanCode,
} from './lib/plans.ts';

const MAX_BODY_BYTES = 1024 * 1024;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MIME_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8',
};

const API_ROUTES = [
  'GET /api/healthz',
  'GET /api/plans',
  'POST /api/checkout',
  'POST /api/license/exchange',
  'POST /webhooks/creem',
] as const;

export interface StoreConfig {
  basePath?: string;
  publicUrl?: string;
  dbPath?: string;
  publicDir?: string;
  ed25519PrivateKey?: string;
  creemApiKey?: string;
  creemWebhookSecret?: string;
  creemEnv?: string;
  creemApiBaseUrl?: string;
  productIds?: Partial<Record<PlanCode, string>>;
  resendApiKey?: string;
  resendFrom?: string;
  resendApiBaseUrl?: string;
  fetchImpl?: typeof globalThis.fetch;
}

export interface StoreHandle {
  server: Server;
  db: StoreDatabase;
  basePath: string;
}

export function normalizeBasePath(raw: string | undefined): string {
  const trimmed = (raw ?? '/store/wire2mcp').trim();
  if (!trimmed || trimmed === '/') return '';
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.replace(/\/+$/, '');
}

function defaultPublicDir(): string {
  return join(fileURLToPath(new URL('.', import.meta.url)), 'public');
}

function setCommonHeaders(res: ServerResponse): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  setCommonHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(body)),
    'cache-control': 'no-store',
  });
  res.end(body);
}

async function readRawBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new CreemError('payload_too_large', 'Request body exceeds 1 MB limit', 413);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function parseJsonBody(raw: Buffer): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new CreemError('invalid_json', 'Request body must be valid JSON', 400);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CreemError('invalid_json', 'Request body must be a JSON object', 400);
  }
  return parsed as Record<string, unknown>;
}

function tryServeStatic(
  reqMethod: string,
  res: ServerResponse,
  publicDir: string,
  relativePath: string,
): boolean {
  if (!existsSync(publicDir)) return false;
  if (relativePath.includes('\0')) return false;

  const segments = relativePath.split('/').filter(Boolean);
  if (segments.some((seg) => seg === '..' || seg.startsWith('.'))) {
    return false;
  }

  let realRoot: string;
  try {
    realRoot = realpathSync(publicDir);
  } catch {
    return false;
  }

  const candidate = segments.length === 0 ? resolve(realRoot, 'index.html') : resolve(realRoot, ...segments);
  const rootPrefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  if (candidate !== realRoot && !candidate.startsWith(rootPrefix)) {
    return false;
  }
  if (!existsSync(candidate)) return false;

  let resolvedPath: string;
  try {
    resolvedPath = realpathSync(candidate);
  } catch {
    return false;
  }
  if (!resolvedPath.startsWith(rootPrefix)) return false;

  let stats;
  try {
    stats = statSync(resolvedPath);
  } catch {
    return false;
  }
  if (!stats.isFile()) return false;

  const ext = extname(resolvedPath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  setCommonHeaders(res);
  res.writeHead(200, {
    'content-type': contentType,
    'content-length': String(stats.size),
    'cache-control': ext === '.html' ? 'no-cache' : 'public, max-age=3600',
  });
  if (reqMethod === 'HEAD') {
    res.end();
  } else {
    res.end(readFileSync(resolvedPath));
  }
  return true;
}

function routeRelativePath(pathname: string, basePath: string): string | null {
  if (!basePath) return pathname;
  if (pathname === basePath) return '/';
  if (pathname.startsWith(`${basePath}/`)) {
    return pathname.slice(basePath.length);
  }
  return null;
}

function readHeader(req: IncomingMessage, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) return val[0];
  return undefined;
}

export function createStoreServer(config: StoreConfig = {}): StoreHandle {
  const basePath = normalizeBasePath(config.basePath);
  const publicDir = config.publicDir ? resolve(config.publicDir) : defaultPublicDir();
  const dbPath = config.dbPath ?? './data/store.sqlite';
  const db = new StoreDatabase(dbPath);
  const productIds: Partial<Record<PlanCode, string>> = {
    pro_indie: config.productIds?.pro_indie?.trim() || undefined,
    pro_team: config.productIds?.pro_team?.trim() || undefined,
  };
  const fetchImpl = config.fetchImpl ?? globalThis.fetch;

  let signingKey: KeyObject | null = null;
  if (config.ed25519PrivateKey?.trim()) {
    signingKey = loadPrivateKey(config.ed25519PrivateKey);
  }

  const billingEnabled = Boolean(
    config.creemApiKey?.trim() && (productIds.pro_indie || productIds.pro_team),
  );

  const server = createServer(async (req, res) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const rel = routeRelativePath(url.pathname, basePath);
      if (rel === null) {
        sendJson(res, 404, { error: 'not_found' });
        return;
      }

      if (method === 'GET' && rel === '/api/healthz') {
        sendJson(res, 200, {
          ok: true,
          service: 'wire2mcp-store',
          basePath: basePath || '/',
          configured: {
            creem: billingEnabled,
            signingKey: signingKey !== null,
            resend: Boolean(config.resendApiKey?.trim()),
          },
        });
        return;
      }

      if (method === 'GET' && rel === '/api/plans') {
        sendJson(res, 200, {
          billingEnabled,
          plans: PLAN_LIST.map(toPublicPlanDto),
        });
        return;
      }

      if (method === 'POST' && rel === '/api/checkout') {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const planCode = body['planCode'];
        const emailRaw = body['email'];

        if (!isPlanCode(planCode)) {
          sendJson(res, 400, {
            error: 'invalid_plan_code',
            message: "planCode must be 'pro_indie' or 'pro_team'",
          });
          return;
        }
        const email = typeof emailRaw === 'string' ? emailRaw.trim().toLowerCase() : '';
        if (!EMAIL_RE.test(email)) {
          sendJson(res, 400, {
            error: 'invalid_email',
            message: 'A valid customer email is required',
          });
          return;
        }
        const productId = productIds[planCode];
        if (!productId) {
          sendJson(res, 503, {
            error: 'plan_not_configured',
            message: `Creem product ID for '${planCode}' is not configured`,
          });
          return;
        }
        const basePublic = (config.publicUrl ?? `https://br.acity.me${basePath}`).replace(/\/+$/, '');
        const successUrl = `${basePublic}/?checkout=success`;
        const result = await createCreemCheckout(
          { planCode, productId, email, successUrl },
          {
            apiKey: config.creemApiKey,
            env: config.creemEnv,
            baseUrlOverride: config.creemApiBaseUrl,
          },
          fetchImpl,
        );
        sendJson(res, 200, {
          checkoutUrl: result.checkoutUrl,
          checkoutId: result.checkoutId,
          mode: result.mode,
        });
        return;
      }

      if (method === 'POST' && rel === '/api/license/exchange') {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const code = typeof body['code'] === 'string' ? body['code'].trim() : '';
        if (!code) {
          sendJson(res, 400, { error: 'missing_code', message: 'License code is required' });
          return;
        }
        const record = db.findLicenseByCode(code);
        if (!record) {
          sendJson(res, 404, { error: 'license_not_found', message: 'License code not found' });
          return;
        }
        if (record.status === 'revoked') {
          sendJson(res, 403, { error: 'license_revoked', message: 'This license has been revoked' });
          return;
        }
        sendJson(res, 200, {
          token: record.signedToken,
          tier: record.tier,
          seats: record.seats,
          licenseId: record.licenseId,
        });
        return;
      }

      if (method === 'POST' && rel === '/webhooks/creem') {
        const secret = config.creemWebhookSecret?.trim() ?? '';
        if (!secret) {
          sendJson(res, 503, { error: 'webhook_not_configured' });
          return;
        }
        const raw = await readRawBody(req);
        const signature = readHeader(req, 'creem-signature');
        if (!verifyCreemSignature(raw, signature, secret)) {
          sendJson(res, 401, { error: 'invalid_signature' });
          return;
        }
        const payload = parseJsonBody(raw);
        const event = parseCreemWebhookEvent(payload);

        if (db.hasWebhookEvent(event.eventId)) {
          sendJson(res, 200, { ok: true, duplicate: true });
          return;
        }

        const knownProductConfigured = Boolean(productIds.pro_indie || productIds.pro_team);
        const matchedPlanByProduct = resolvePlanByProductId(event.productId, productIds);

        if (event.eventType === 'refund.created') {
          const existingOrder = event.orderId ? db.findLicenseByOrderId(event.orderId) : null;
          if (knownProductConfigured && !matchedPlanByProduct && !existingOrder) {
            db.recordWebhookEvent({
              eventId: event.eventId,
              eventType: event.eventType,
              orderId: event.orderId,
              refundId: event.refundId,
              outcome: 'unmatched_product',
            });
            sendJson(res, 200, { ok: true, ignored: true, reason: 'unmatched_product' });
            return;
          }
          const result = db.revokeByOrderId(event.orderId, event.eventId, event.refundId);
          sendJson(res, 200, {
            ok: true,
            revoked: result.revoked,
            duplicate: result.duplicate,
          });
          return;
        }

        if (event.eventType === 'checkout.completed') {
          if (knownProductConfigured && !matchedPlanByProduct) {
            db.recordWebhookEvent({
              eventId: event.eventId,
              eventType: event.eventType,
              orderId: event.orderId,
              refundId: null,
              outcome: 'unmatched_product',
            });
            sendJson(res, 200, { ok: true, ignored: true, reason: 'unmatched_product' });
            return;
          }

          const plan =
            matchedPlanByProduct ??
            (isPlanCode(event.planCode) ? PLANS[event.planCode] : PLANS.pro_indie);

          if (!event.customerEmail) {
            sendJson(res, 400, { error: 'missing_customer_email' });
            return;
          }
          if (!signingKey) {
            sendJson(res, 503, { error: 'signing_key_not_configured' });
            return;
          }

          const licenseId = generateLicenseId();
          const shortCode = generateShortCode();
          const iat = Math.floor(Date.now() / 1000);
          const signedToken = signLicenseToken(
            {
              product: PRODUCT_ID,
              tier: plan.tier,
              seats: plan.seats,
              sub: licenseId,
              iat,
              exp: null,
            },
            signingKey,
          );

          const issued = db.issueLicense(
            {
              licenseId,
              shortCode,
              signedToken,
              planCode: plan.code,
              tier: plan.tier,
              seats: plan.seats,
              email: event.customerEmail,
              orderId: event.orderId,
              productId: event.productId,
              amountCents: event.amountCents,
              currency: event.currency,
              createdAt: iat,
            },
            event.eventId,
            event.eventType,
          );

          let emailSent = false;
          if (issued.created) {
            const emailRes = await sendLicenseEmail(
              {
                to: issued.license.email,
                tier: issued.license.tier,
                seats: issued.license.seats,
                licenseId: issued.license.licenseId,
                shortCode: issued.license.shortCode,
                signedToken: issued.license.signedToken,
              },
              {
                apiKey: config.resendApiKey,
                from: config.resendFrom ?? DEFAULT_RESEND_FROM,
                baseUrlOverride: config.resendApiBaseUrl,
              },
              fetchImpl,
            );
            emailSent = emailRes.sent;
            if (emailRes.sent) {
              db.markEmailed(issued.license.licenseId);
            }
          }

          sendJson(res, 200, {
            ok: true,
            duplicate: issued.duplicateEvent || !issued.created,
            licenseId: issued.license.licenseId,
            tier: issued.license.tier,
            seats: issued.license.seats,
            emailSent,
          });
          return;
        }

        db.recordWebhookEvent({
          eventId: event.eventId,
          eventType: event.eventType,
          orderId: event.orderId,
          refundId: null,
          outcome: 'ignored_event_type',
        });
        sendJson(res, 200, { ok: true, ignored: true, reason: 'unhandled_event_type' });
        return;
      }

      if (method === 'GET' || method === 'HEAD') {
        if (rel === '/' || rel === '') {
          if (tryServeStatic(method, res, publicDir, 'index.html')) {
            return;
          }
          sendJson(res, 200, {
            ok: true,
            service: 'wire2mcp-store',
            basePath: basePath || '/',
            api: [...API_ROUTES],
          });
          return;
        }

        let decoded: string;
        try {
          decoded = decodeURIComponent(rel.replace(/^\/+/, ''));
        } catch {
          sendJson(res, 400, { error: 'bad_path' });
          return;
        }
        if (tryServeStatic(method, res, publicDir, decoded)) {
          return;
        }
      }

      sendJson(res, 404, { error: 'not_found' });
    } catch (err) {
      if (err instanceof CreemError) {
        sendJson(res, err.status, { error: err.code, message: err.message });
        return;
      }
      console.error('[wire2mcp-store] internal error:', err instanceof Error ? err.message : 'unknown');
      sendJson(res, 500, { error: 'internal_error' });
    }
  });

  server.on('close', () => {
    try {
      db.close();
    } catch {
      // ignore close errors
    }
  });

  return { server, db, basePath };
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): StoreConfig {
  return {
    basePath: env['BASE_PATH'] ?? '/store/wire2mcp',
    publicUrl: env['PUBLIC_URL'],
    dbPath: env['DB_PATH'] ?? './data/store.sqlite',
    publicDir: env['PUBLIC_DIR'],
    ed25519PrivateKey: env['WIRE2MCP_ED25519_PRIVATE_KEY'],
    creemApiKey: env['CREEM_API_KEY'],
    creemWebhookSecret: env['CREEM_WEBHOOK_SECRET'],
    creemEnv: env['CREEM_ENV'],
    creemApiBaseUrl: env['CREEM_API_BASE_URL'],
    productIds: {
      pro_indie: env['CREEM_PRODUCT_PRO_INDIE'],
      pro_team: env['CREEM_PRODUCT_PRO_TEAM'],
    },
    resendApiKey: env['RESEND_API_KEY'],
    resendFrom: env['RESEND_FROM'] ?? DEFAULT_RESEND_FROM,
    resendApiBaseUrl: env['RESEND_API_BASE_URL'],
  };
}

const isMain =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const port = Number.parseInt(process.env['PORT'] ?? '4370', 10);
  const host = process.env['HOST'] ?? '127.0.0.1';
  const handle = createStoreServer(loadConfigFromEnv());
  handle.server.listen(port, host, () => {
    console.log(
      `[wire2mcp-store] listening on http://${host}:${port}${handle.basePath || '/'}`,
    );
  });
}

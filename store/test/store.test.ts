import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { exportRawPublicKeyB64url, signLicenseToken, verifyLicenseToken } from '../lib/license.ts';
import { createStoreServer } from '../server.ts';

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const PYTHON_BIN = join(REPO_ROOT, '.venv', 'bin', 'python');

function signHmac(body: string, secret: string): string {
  return createHmac('sha256', secret).update(Buffer.from(body, 'utf8')).digest('hex');
}

async function listen(server: ReturnType<typeof createServer>): Promise<string> {
  await new Promise<void>((resolveListen) => {
    server.listen(0, '127.0.0.1', () => resolveListen());
  });
  const addr = server.address() as AddressInfo;
  return `http://127.0.0.1:${addr.port}`;
}

describe('wire2mcp-store API, webhooks, static server, and cross-language Ed25519', () => {
  it('cross-language: Node signs Ed25519 license tokens and Python verifies them', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const rawPubB64 = exportRawPublicKeyB64url(publicKey);
    const now = Math.floor(Date.now() / 1000);

    assert.ok(privPem.includes('BEGIN PRIVATE KEY'));

    const indieToken = signLicenseToken(
      {
        product: 'wire2mcp-pro',
        tier: 'indie',
        seats: 1,
        sub: 'lic_xlang_indie',
        iat: now,
        exp: null,
      },
      privateKey,
    );
    const teamToken = signLicenseToken(
      {
        product: 'wire2mcp-pro',
        tier: 'team',
        seats: 5,
        sub: 'lic_xlang_team',
        iat: now,
        exp: null,
      },
      privateKey,
    );

    // Verify locally in Node too.
    assert.equal(verifyLicenseToken(indieToken, publicKey).seats, 1);
    assert.equal(verifyLicenseToken(teamToken, publicKey).tier, 'team');

    // Verify both tokens inside Python wire2mcp.license and assert tamper rejection.
    const pyScript = `
import json, sys
from wire2mcp.license import LicenseError, verify_license_token

pub, indie_tok, team_tok = sys.argv[1], sys.argv[2], sys.argv[3]
indie = verify_license_token(indie_tok, pub)
team = verify_license_token(team_tok, pub)

prefix, rest = indie_tok.split("w2m_pro_", 1)
p_b64, s_b64 = rest.split(".")
bad_sig = ("A" if s_b64[0] != "A" else "B") + s_b64[1:]
rejected = False
try:
    verify_license_token(f"w2m_pro_{p_b64}.{bad_sig}", pub)
except LicenseError:
    rejected = True

print(json.dumps({
    "indie": {"tier": indie.tier, "seats": indie.seats, "sub": indie.license_id},
    "team": {"tier": team.tier, "seats": team.seats, "sub": team.license_id},
    "tamper_rejected": rejected,
}))
`;
    const stdout = execFileSync(
      PYTHON_BIN,
      ['-c', pyScript, rawPubB64, indieToken, teamToken],
      { cwd: REPO_ROOT, encoding: 'utf8' },
    );
    const parsed = JSON.parse(stdout) as {
      indie: { tier: string; seats: number; sub: string };
      team: { tier: string; seats: number; sub: string };
      tamper_rejected: boolean;
    };
    assert.deepEqual(parsed.indie, { tier: 'indie', seats: 1, sub: 'lic_xlang_indie' });
    assert.deepEqual(parsed.team, { tier: 'team', seats: 5, sub: 'lic_xlang_team' });
    assert.equal(parsed.tamper_rejected, true);
  });

  it('serves API endpoints, handles Creem checkout/webhooks/idempotency/refunds, and static files safely', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'wire2mcp-store-test-'));
    const publicDir = join(tempDir, 'public');
    mkdirSync(join(publicDir, 'assets'), { recursive: true });
    writeFileSync(join(publicDir, 'assets', 'app.txt'), 'hello-static', 'utf8');
    writeFileSync(join(tempDir, 'secret.txt'), 'MUST_NOT_SERVE', 'utf8');

    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const webhookSecret = 'whsec_test_secret_123';
    const creemApiKey = 'creem_test_api_key';
    const resendApiKey = 're_test_api_key';

    const creemRequests: Array<{ headers: Record<string, string | string[] | undefined>; body: Record<string, unknown> }> = [];
    const resendRequests: Array<Record<string, unknown>> = [];

    const mockCreem = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      creemRequests.push({
        headers: req.headers,
        body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          id: 'chk_mock_001',
          checkout_url: 'https://checkout.creem.io/chk_mock_001',
        }),
      );
    });

    const mockResend = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      resendRequests.push(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: 'email_mock_001' }));
    });

    const creemUrl = await listen(mockCreem);
    const resendUrl = await listen(mockResend);

    const store = createStoreServer({
      basePath: '/store/wire2mcp',
      publicUrl: 'https://br.acity.me/store/wire2mcp',
      dbPath: join(tempDir, 'store.sqlite'),
      publicDir,
      ed25519PrivateKey: privPem,
      creemApiKey,
      creemWebhookSecret: webhookSecret,
      creemEnv: 'test',
      creemApiBaseUrl: creemUrl,
      productIds: {
        pro_indie: 'prod_indie_01',
        pro_team: 'prod_team_01',
      },
      resendApiKey,
      resendApiBaseUrl: resendUrl,
    });

    const base = await listen(store.server);
    const root = `${base}/store/wire2mcp`;

    try {
      // Root without index.html returns API discovery JSON (no built-in HTML/CSS).
      const rootRes = await fetch(root);
      assert.equal(rootRes.status, 200);
      const rootJson = (await rootRes.json()) as { ok: boolean; service: string; api: string[] };
      assert.equal(rootJson.ok, true);
      assert.equal(rootJson.service, 'wire2mcp-store');
      assert.ok(rootJson.api.includes('GET /api/plans'));

      // Static asset served safely; traversal blocked.
      const assetRes = await fetch(`${root}/assets/app.txt`);
      assert.equal(assetRes.status, 200);
      assert.equal(await assetRes.text(), 'hello-static');

      const traversalRes = await fetch(`${root}/%2e%2e/secret.txt`);
      assert.equal(traversalRes.status, 404);

      // Healthz & plans
      const healthRes = await fetch(`${root}/api/healthz`);
      assert.equal(healthRes.status, 200);
      const health = (await healthRes.json()) as { ok: boolean; configured: { creem: boolean; signingKey: boolean; resend: boolean } };
      assert.equal(health.ok, true);
      assert.deepEqual(health.configured, { creem: true, signingKey: true, resend: true });

      const plansRes = await fetch(`${root}/api/plans`);
      assert.equal(plansRes.status, 200);
      const plansData = (await plansRes.json()) as {
        billingEnabled: boolean;
        plans: Array<{ code: string; priceUsd: number; seats: number; interval: string }>;
      };
      assert.equal(plansData.billingEnabled, true);
      assert.equal(plansData.plans.length, 2);
      assert.equal(plansData.plans[0]?.code, 'pro_indie');
      assert.equal(plansData.plans[0]?.priceUsd, 39);
      assert.equal(plansData.plans[0]?.seats, 1);
      assert.equal(plansData.plans[0]?.interval, 'one_time');
      assert.equal(plansData.plans[1]?.code, 'pro_team');
      assert.equal(plansData.plans[1]?.priceUsd, 99);
      assert.equal(plansData.plans[1]?.seats, 5);

      // Checkout validation + Creem v1 request
      const badCheckout = await fetch(`${root}/api/checkout`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ planCode: 'invalid', email: 'buyer@example.com' }),
      });
      assert.equal(badCheckout.status, 400);

      const okCheckout = await fetch(`${root}/api/checkout`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ planCode: 'pro_team', email: 'Buyer@Example.com' }),
      });
      assert.equal(okCheckout.status, 200);
      const checkoutData = (await okCheckout.json()) as { checkoutUrl: string; checkoutId: string; mode: string };
      assert.equal(checkoutData.checkoutId, 'chk_mock_001');
      assert.equal(checkoutData.mode, 'test');
      assert.equal(creemRequests.length, 1);
      assert.equal(creemRequests[0]?.headers['x-api-key'], creemApiKey);
      assert.equal(creemRequests[0]?.body['product_id'], 'prod_team_01');
      assert.deepEqual(creemRequests[0]?.body['metadata'], { plan_code: 'pro_team' });

      // Webhook rejects invalid/missing signature
      const badSigRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'creem-signature': '0'.repeat(64) },
        body: JSON.stringify({ id: 'evt_bad', eventType: 'checkout.completed' }),
      });
      assert.equal(badSigRes.status, 401);

      // Webhook ignores unmatched product_id with 200
      const unmatchedBody = JSON.stringify({
        id: 'evt_other_app',
        eventType: 'checkout.completed',
        object: {
          product: { id: 'prod_some_other_app' },
          order: { id: 'ord_other_1' },
          customer: { email: 'other@example.com' },
        },
      });
      const unmatchedRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'creem-signature': signHmac(unmatchedBody, webhookSecret),
        },
        body: unmatchedBody,
      });
      assert.equal(unmatchedRes.status, 200);
      const unmatchedJson = (await unmatchedRes.json()) as { ignored: boolean; reason: string };
      assert.equal(unmatchedJson.ignored, true);
      assert.equal(unmatchedJson.reason, 'unmatched_product');
      assert.equal(resendRequests.length, 0);

      // Valid checkout.completed mints short code + signed Ed25519 token + sends Resend email
      const paidBody = JSON.stringify({
        id: 'evt_paid_001',
        eventType: 'checkout.completed',
        object: {
          product: { id: 'prod_team_01' },
          order: { id: 'ord_team_001', amount_paid: 9900, currency: 'usd' },
          customer: { email: 'team@example.com' },
          metadata: { plan_code: 'pro_team' },
        },
      });
      const paidSig = signHmac(paidBody, webhookSecret);
      const paidRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'creem-signature': paidSig },
        body: paidBody,
      });
      assert.equal(paidRes.status, 200);
      const paidJson = (await paidRes.json()) as {
        ok: boolean;
        duplicate: boolean;
        licenseId: string;
        tier: string;
        seats: number;
        emailSent: boolean;
      };
      assert.equal(paidJson.ok, true);
      assert.equal(paidJson.duplicate, false);
      assert.equal(paidJson.tier, 'team');
      assert.equal(paidJson.seats, 5);
      assert.equal(paidJson.emailSent, true);
      assert.equal(resendRequests.length, 1);

      const emailText = String(resendRequests[0]?.['text'] ?? '');
      const codeMatch = emailText.match(/W2M-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}/);
      assert.ok(codeMatch, 'email must include short W2M code');
      const shortCode = codeMatch[0];
      assert.ok(emailText.includes('w2m_pro_'), 'email must include signed offline token');

      // Duplicate event_id is idempotent
      const dupEventRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'creem-signature': paidSig },
        body: paidBody,
      });
      assert.equal(dupEventRes.status, 200);
      assert.equal(((await dupEventRes.json()) as { duplicate: boolean }).duplicate, true);
      assert.equal(resendRequests.length, 1);

      // Duplicate order_id with new event_id is idempotent
      const dupOrderBody = JSON.stringify({
        id: 'evt_paid_001_retry',
        eventType: 'checkout.completed',
        object: {
          product: { id: 'prod_team_01' },
          order: { id: 'ord_team_001', amount_paid: 9900, currency: 'usd' },
          customer: { email: 'team@example.com' },
        },
      });
      const dupOrderRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'creem-signature': signHmac(dupOrderBody, webhookSecret),
        },
        body: dupOrderBody,
      });
      assert.equal(dupOrderRes.status, 200);
      const dupOrderJson = (await dupOrderRes.json()) as { duplicate: boolean; licenseId: string };
      assert.equal(dupOrderJson.duplicate, true);
      assert.equal(dupOrderJson.licenseId, paidJson.licenseId);
      assert.equal(resendRequests.length, 1);

      // Exchange short code returns verified offline token
      const exchangeRes = await fetch(`${root}/api/license/exchange`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: shortCode.toLowerCase() }),
      });
      assert.equal(exchangeRes.status, 200);
      const exchangeData = (await exchangeRes.json()) as {
        token: string;
        tier: string;
        seats: number;
        licenseId: string;
      };
      assert.equal(exchangeData.licenseId, paidJson.licenseId);
      assert.equal(exchangeData.tier, 'team');
      assert.equal(exchangeData.seats, 5);
      assert.equal(verifyLicenseToken(exchangeData.token, publicKey).sub, paidJson.licenseId);

      // Unknown code -> 404
      const unknownRes = await fetch(`${root}/api/license/exchange`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'W2M-NOPE-NOPE-NOPE' }),
      });
      assert.equal(unknownRes.status, 404);

      // Refund revokes license (and is idempotent by refund_id)
      const refundBody = JSON.stringify({
        id: 'evt_ref_001',
        eventType: 'refund.created',
        object: {
          id: 'ref_001',
          order: { id: 'ord_team_001' },
          amount: 9900,
        },
      });
      const refundSig = signHmac(refundBody, webhookSecret);
      const refundRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'creem-signature': refundSig },
        body: refundBody,
      });
      assert.equal(refundRes.status, 200);
      assert.equal(((await refundRes.json()) as { revoked: boolean }).revoked, true);

      const refundDupBody = JSON.stringify({
        id: 'evt_ref_002',
        eventType: 'refund.created',
        object: {
          refund_id: 'ref_001',
          order: { id: 'ord_team_001' },
          amount: 9900,
        },
      });
      const refundDupRes = await fetch(`${root}/webhooks/creem`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'creem-signature': signHmac(refundDupBody, webhookSecret),
        },
        body: refundDupBody,
      });
      assert.equal(refundDupRes.status, 200);
      assert.equal(((await refundDupRes.json()) as { duplicate: boolean }).duplicate, true);

      // Revoked code cannot be exchanged anymore
      const revokedExchange = await fetch(`${root}/api/license/exchange`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: shortCode }),
      });
      assert.equal(revokedExchange.status, 403);
    } finally {
      store.server.close();
      mockCreem.close();
      mockResend.close();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('works cleanly mounted at BASE_PATH=/ and serves index.html when present', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'wire2mcp-store-root-'));
    const publicDir = join(tempDir, 'public');
    mkdirSync(publicDir, { recursive: true });
    writeFileSync(join(publicDir, 'index.html'), '<!doctype html><title>stub</title>', 'utf8');

    const store = createStoreServer({
      basePath: '/',
      dbPath: ':memory:',
      publicDir,
    });
    const base = await listen(store.server);
    try {
      const indexRes = await fetch(`${base}/`);
      assert.equal(indexRes.status, 200);
      assert.match(indexRes.headers.get('content-type') ?? '', /text\/html/);
      assert.equal(await indexRes.text(), '<!doctype html><title>stub</title>');

      const plansRes = await fetch(`${base}/api/plans`);
      assert.equal(plansRes.status, 200);
      const data = (await plansRes.json()) as { billingEnabled: boolean; plans: unknown[] };
      assert.equal(data.billingEnabled, false);
      assert.equal(data.plans.length, 2);
    } finally {
      store.server.close();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

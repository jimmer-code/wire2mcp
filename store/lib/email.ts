import type { LicenseTier } from './plans.ts';

export const DEFAULT_RESEND_BASE_URL = 'https://api.resend.com';
export const DEFAULT_RESEND_FROM = 'wire2mcp Pro <keys@br.acity.me>';

export interface ResendConfig {
  apiKey?: string;
  from?: string;
  baseUrlOverride?: string;
}

export interface SendLicenseEmailInput {
  to: string;
  tier: LicenseTier;
  seats: 1 | 5;
  licenseId: string;
  shortCode: string;
  signedToken: string;
}

export interface SendEmailResult {
  sent: boolean;
  reason?: string;
  emailId?: string;
}

export async function sendLicenseEmail(
  input: SendLicenseEmailInput,
  config: ResendConfig,
  fetchImpl: typeof globalThis.fetch = globalThis.fetch,
): Promise<SendEmailResult> {
  const apiKey = config.apiKey?.trim();
  if (!apiKey) {
    return { sent: false, reason: 'resend_not_configured' };
  }
  const baseUrl = (config.baseUrlOverride || DEFAULT_RESEND_BASE_URL).replace(/\/+$/, '');
  const from = (config.from || DEFAULT_RESEND_FROM).trim();
  const edition = input.tier === 'team' ? 'Pro Team (5 seats)' : 'Pro Indie (1 seat)';

  const text = [
    `Thank you for purchasing wire2mcp ${edition}!`,
    '',
    `License ID: ${input.licenseId}`,
    `Short activation code: ${input.shortCode}`,
    '',
    'Option 1 — Activate offline with your signed Ed25519 token (zero network required):',
    `  wire2mcp auth activate ${input.signedToken}`,
    '',
    'Option 2 — Exchange your short activation code:',
    `  wire2mcp auth activate ${input.shortCode}`,
    '',
    'Verify your license anytime:',
    '  wire2mcp auth status',
    '',
    'For CI / headless usage, set WIRE2MCP_LICENSE to the w2m_pro_... token above.',
    '',
    'Signed offline token:',
    input.signedToken,
    '',
    'Keep this email private. Questions? Reply to this email.',
  ].join('\n');

  const response = await fetchImpl(`${baseUrl}/emails`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${apiKey}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [input.to],
      subject: `Your wire2mcp ${edition} license key`,
      text,
    }),
  });

  if (!response.ok) {
    return { sent: false, reason: `resend_http_${response.status}` };
  }

  let emailId: string | undefined;
  try {
    const body = (await response.json()) as Record<string, unknown>;
    if (typeof body['id'] === 'string') {
      emailId = body['id'];
    }
  } catch {
    emailId = undefined;
  }
  return { sent: true, emailId };
}

import {
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import type { LicenseTier } from './plans.ts';

export const PRODUCT_ID = 'wire2mcp-pro';
export const TOKEN_PREFIX = 'w2m_pro_';

// RFC 8410 ASN.1 prefixes for wrapping raw 32-byte Ed25519 keys.
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const SHORT_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

export interface LicensePayload {
  product: typeof PRODUCT_ID;
  tier: LicenseTier;
  seats: 1 | 5;
  sub: string;
  iat: number;
  exp: number | null;
}

function decodeBase64Flexible(input: string): Buffer {
  const cleaned = input.trim();
  const normalized = cleaned.replace(/-/g, '+').replace(/_/g, '/');
  const padding = '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(normalized + padding, 'base64');
}

export function loadPrivateKey(raw: string): KeyObject {
  const text = raw.trim().replace(/\\n/g, '\n');
  if (!text) {
    throw new Error('WIRE2MCP_ED25519_PRIVATE_KEY is empty');
  }
  if (text.startsWith('-----BEGIN')) {
    const key = createPrivateKey({ key: text, format: 'pem' });
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error('Configured private key is not Ed25519');
    }
    return key;
  }
  const bytes = decodeBase64Flexible(text);
  const der = bytes.length === 32 ? Buffer.concat([ED25519_PKCS8_PREFIX, bytes]) : bytes;
  const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('Configured private key is not Ed25519');
  }
  return key;
}

export function loadPublicKey(raw: string): KeyObject {
  const text = raw.trim().replace(/\\n/g, '\n');
  if (!text) {
    throw new Error('WIRE2MCP_ED25519_PUBLIC_KEY is empty');
  }
  if (text.startsWith('-----BEGIN')) {
    const key = createPublicKey({ key: text, format: 'pem' });
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error('Configured public key is not Ed25519');
    }
    return key;
  }
  const bytes = decodeBase64Flexible(text);
  const der = bytes.length === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, bytes]) : bytes;
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('Configured public key is not Ed25519');
  }
  return key;
}

export function exportRawPublicKeyB64url(publicKey: KeyObject): string {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return spki.subarray(spki.length - 32).toString('base64url');
}

export function signingMessage(payloadB64: string): Buffer {
  return Buffer.from(`${TOKEN_PREFIX}${payloadB64}`, 'ascii');
}

export function signLicenseToken(payload: LicensePayload, privateKey: KeyObject): string {
  const canonicalJson = JSON.stringify({
    exp: payload.exp,
    iat: payload.iat,
    product: payload.product,
    seats: payload.seats,
    sub: payload.sub,
    tier: payload.tier,
  });
  const payloadB64 = Buffer.from(canonicalJson, 'utf8').toString('base64url');
  const signature = sign(null, signingMessage(payloadB64), privateKey);
  return `${TOKEN_PREFIX}${payloadB64}.${signature.toString('base64url')}`;
}

export function verifyLicenseToken(token: string, publicKey: KeyObject): LicensePayload {
  const cleaned = token.trim();
  if (!cleaned.startsWith(TOKEN_PREFIX)) {
    throw new Error('License token missing w2m_pro_ prefix');
  }
  const parts = cleaned.slice(TOKEN_PREFIX.length).split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('Malformed license token');
  }
  const [payloadB64, sigB64] = parts;
  const sigBytes = Buffer.from(sigB64, 'base64url');
  if (sigBytes.length !== 64) {
    throw new Error('Invalid Ed25519 signature length');
  }
  const ok = verify(null, signingMessage(payloadB64), publicKey, sigBytes);
  if (!ok) {
    throw new Error('Ed25519 signature verification failed');
  }
  const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid license payload');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj['product'] !== PRODUCT_ID) {
    throw new Error('Invalid product in license payload');
  }
  if (obj['tier'] !== 'indie' && obj['tier'] !== 'team') {
    throw new Error('Invalid tier in license payload');
  }
  if (obj['seats'] !== 1 && obj['seats'] !== 5) {
    throw new Error('Invalid seats in license payload');
  }
  if (typeof obj['sub'] !== 'string' || !obj['sub'].trim()) {
    throw new Error('Missing sub in license payload');
  }
  if (typeof obj['iat'] !== 'number' || !Number.isInteger(obj['iat']) || obj['iat'] < 0) {
    throw new Error('Invalid iat in license payload');
  }
  const exp = obj['exp'];
  if (exp !== null && (typeof exp !== 'number' || !Number.isFinite(exp))) {
    throw new Error('Invalid exp in license payload');
  }
  return {
    product: PRODUCT_ID,
    tier: obj['tier'],
    seats: obj['seats'],
    sub: obj['sub'].trim(),
    iat: obj['iat'],
    exp,
  };
}

export function generateShortCode(): string {
  const bytes = randomBytes(12);
  let chars = '';
  for (let i = 0; i < 12; i += 1) {
    chars += SHORT_CODE_ALPHABET[bytes[i]! % SHORT_CODE_ALPHABET.length];
  }
  return `W2M-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
}

export function generateLicenseId(): string {
  return `lic_${randomBytes(9).toString('hex')}`;
}

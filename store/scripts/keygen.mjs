#!/usr/bin/env node
/**
 * Generate a fresh Ed25519 signing keypair for wire2mcp Pro licenses.
 * Prints environment variable lines to stdout; writes NOTHING to disk.
 * Never commit WIRE2MCP_ED25519_PRIVATE_KEY to git.
 */
import { generateKeyPairSync } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString().trim();
const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
const rawPublicB64url = spkiDer.subarray(spkiDer.length - 32).toString('base64url');
const pkcs8OneLine = pkcs8Pem.replace(/\n/g, '\\n');

console.log('# Generated Ed25519 keypair for wire2mcp Pro');
console.log('# Store WIRE2MCP_ED25519_PRIVATE_KEY ONLY in server secrets (never commit).');
console.log('# Set DEFAULT_PUBLIC_KEY_B64 in src/wire2mcp/license.py to WIRE2MCP_ED25519_PUBLIC_KEY.');
console.log('');
console.log(`WIRE2MCP_ED25519_PRIVATE_KEY="${pkcs8OneLine}"`);
console.log(`WIRE2MCP_ED25519_PUBLIC_KEY="${rawPublicB64url}"`);

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';

const ITERATIONS = 100_000;
const MIN_LENGTH = 16;

function toBase64Url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function deriveHash(passphrase) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.pbkdf2Sync(passphrase, salt, ITERATIONS, 32, 'sha256');
  return `pbkdf2_sha256$${ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(derived)}`;
}

async function main() {
  const writeLocal = process.argv.includes('--local');
  const rl = readline.createInterface({ input, output });
  try {
    const passphrase = await rl.question(
      `Enter shared passphrase (minimum ${MIN_LENGTH} characters): `,
    );
    if (!passphrase || passphrase.length < MIN_LENGTH) {
      console.error(`Error: Passphrase must be at least ${MIN_LENGTH} characters.`);
      process.exitCode = 1;
      return;
    }

    const hash = deriveHash(passphrase);
    const signingKey = toBase64Url(crypto.randomBytes(32));

    if (writeLocal) {
      const devVarsPath = path.resolve(process.cwd(), '.dev.vars');
      const content = [
        `AUTH_PASSWORD_HASH=${hash}`,
        `SESSION_SIGNING_KEY=${signingKey}`,
        'TURNSTILE_SECRET=1x0000000000000000000000000000000AA',
        '',
      ].join('\n');
      fs.writeFileSync(devVarsPath, content, { mode: 0o600 });
      console.log('Wrote local development secrets to .dev.vars (gitignored).');
    } else {
      console.log('\nGenerated PBKDF2-SHA256 hash and session signing key.');
      console.log('Set these as Worker secrets (never commit them):');
      console.log(`  wrangler secret put AUTH_PASSWORD_HASH`);
      console.log(`  wrangler secret put SESSION_SIGNING_KEY`);
      console.log(`  wrangler secret put TURNSTILE_SECRET`);
      console.log('\nAUTH_PASSWORD_HASH=' + hash);
      console.log('SESSION_SIGNING_KEY=' + signingKey);
    }
  } finally {
    rl.close();
  }
}

main();

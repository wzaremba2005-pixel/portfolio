import { webcrypto as crypto } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';

const [, , file, password] = process.argv;
if (!file || !password) { console.error('użycie: node tools/encrypt.mjs <plik.pdf> <hasło>'); process.exit(1); }

const ITER = 600000;
const plain = await readFile(file);
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv   = crypto.getRandomValues(new Uint8Array(12));

const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
  km, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));

const out = new Uint8Array(salt.length + iv.length + ct.length);
out.set(salt, 0); out.set(iv, 16); out.set(ct, 28);
const outFile = `assets/reports/${basename(file)}.enc`;
await writeFile(outFile, out);
console.log(`✓ ${outFile} — przekaż hasło osobno (mail/PGP)`);

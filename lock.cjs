// Encrypts secret.json (never committed) into the LOCK line of index.html.
// Change the code or the letter in secret.json, then run: node lock.cjs
const fs = require('fs');
const { webcrypto: { subtle }, randomBytes } = require('crypto');

const ITER = 600000;
const norm = c => c.toLowerCase().replace(/[^a-z0-9]/g, '');

(async () => {
  const s = JSON.parse(fs.readFileSync('secret.json', 'utf8'));
  const payload = { room: s.room, him: s.him, her: s.her, story: s.story, ideas: s.ideas };
  const salt = randomBytes(16), iv = randomBytes(12);
  const base = await subtle.importKey('raw', new TextEncoder().encode(norm(s.code)), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(payload))));
  const lock = { n: ITER, s: salt.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64') };
  const html = fs.readFileSync('index.html', 'utf8');
  const next = html.replace(/var LOCK = .*;/, 'var LOCK = ' + JSON.stringify(lock) + ';');
  if (next === html) throw new Error('LOCK line not found');
  fs.writeFileSync('index.html', next);
  console.log('locked', ct.length, 'bytes');
})();

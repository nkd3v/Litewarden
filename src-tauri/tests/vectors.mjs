// Generates reference vectors for src/crypto.rs using only Node.js built-in crypto,
// as an independent implementation of the Bitwarden key schedule.
// Run: node src-tauri/tests/vectors.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const dir = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const email = 'User@Example.com '.trim().toLowerCase();
const password = 'correct horse battery staple';
const b64 = (b) => Buffer.from(b).toString('base64');

const mk = crypto.pbkdf2Sync(password, email, 600000, 32, 'sha256');
const hash = crypto.pbkdf2Sync(mk, password, 1, 32, 'sha256');
// HKDF-Expand only (the master key is used directly as the PRK): T(1) = HMAC(PRK, info || 0x01)
const expand = (prk, info) => crypto.createHmac('sha256', prk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest();
const encKey = expand(mk, 'enc');
const macKey = expand(mk, 'mac');

function encString(data, enc, mac, iv) {
  const c = crypto.createCipheriv('aes-256-cbc', enc, iv);
  const ct = Buffer.concat([c.update(data), c.final()]);
  const m = crypto.createHmac('sha256', mac).update(Buffer.concat([iv, ct])).digest();
  return `2.${b64(iv)}|${b64(ct)}|${b64(m)}`;
}

const userKey = Buffer.from([...Array(64).keys()]);
const encUserKey = encString(userKey, encKey, macKey, Buffer.alloc(16, 0));
const encHello = encString(Buffer.from('hello, vault'), userKey.subarray(0, 32), userKey.subarray(32), Buffer.from('ERERERERERERERERERERFQ==', 'base64'));

let argon = '(node lacks argon2)';
if (crypto.argon2Sync) {
  const salt = crypto.createHash('sha256').update(email).digest();
  argon = b64(crypto.argon2Sync('argon2id', { message: password, nonce: salt, parallelism: 4, tagLength: 32, memory: 64 * 1024, passes: 3 }));
}

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
fs.writeFileSync(path.join(dir, 'rsa_pkcs8.b64'), b64(privateKey.export({ type: 'pkcs8', format: 'der' })) + '\n');
for (const [name, hashAlg, t] of [['sha1', 'sha1', 4], ['sha256', 'sha256', 3]]) {
  const ct = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hashAlg }, userKey);
  fs.writeFileSync(path.join(dir, `rsa_enc_${name}.txt`), `${t}.${b64(ct)}\n`);
}

console.log(JSON.stringify({ PBKDF2_MK: b64(mk), PBKDF2_HASH: b64(hash), ARGON2_MK: argon, STRETCHED: b64(Buffer.concat([encKey, macKey])), USER_KEY: b64(userKey), ENC_USER_KEY: encUserKey, ENC_HELLO: encHello }, null, 1));

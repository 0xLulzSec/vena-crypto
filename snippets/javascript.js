// Node.js >= 18, zero dependencies. TypeScript: same code with types.
const crypto = require('crypto');
const AAD = Buffer.from('vena-tools-v1');
const key = (password, salt) => crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256');

function encrypt(password, plaintext) {
  const salt = crypto.randomBytes(16);
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key(password, salt), nonce);
  cipher.setAAD(AAD);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([salt, nonce, body, cipher.getAuthTag()]).toString('base64');
}

function decrypt(password, payloadB64) {
  const payload = Buffer.from(payloadB64, 'base64');
  if (payload.length < 16 + 12 + 16) throw new Error('payload too short');
  const salt = payload.subarray(0, 16), nonce = payload.subarray(16, 28);
  const sealed = payload.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(password, salt), nonce);
  decipher.setAAD(AAD);
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]).toString('utf8');
}

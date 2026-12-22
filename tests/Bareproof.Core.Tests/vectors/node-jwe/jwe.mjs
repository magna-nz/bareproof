// A second implementation of the encrypted answers in SPEC section 7, using only Node's built-in crypto and written from
// RFC 7516 and RFC 7518. It shares no code with ours. Regular tests only read the files it makes, so they need no Node.
//
//   node jwe.mjs make    writes node.json, for our code to decrypt. Keys are random, so this changes the file.
//   node jwe.mjs check   decrypts ours.json, which our code made.
//
// To make a new ours.json first, from the repo root:
//   BAREPROOF_JWE_OUT=<this folder> dotnet test --solution Bareproof.slnx
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const b64 = (data) => Buffer.from(data).toString('base64url');
const uint32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const field = (data) => Buffer.concat([uint32(data.length), data]);

function contentKey(privateKey, publicJwk, header) {
  const z = diffieHellman({ privateKey, publicKey: createPublicKey({ key: publicJwk, format: 'jwk' }) });
  const party = (name) => field(Buffer.from(header[name] ?? '', 'base64url'));
  return createHash('sha256').update(Buffer.concat([
    uint32(1), z, field(Buffer.from('A256GCM')), party('apu'), party('apv'), uint32(256)])).digest();
}

function encrypt(jwk, plaintext, extra) {
  const ephemeral = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { kty, crv, x, y } = ephemeral.publicKey.export({ format: 'jwk' });
  const header = { alg: 'ECDH-ES', enc: 'A256GCM', kid: jwk.kid, epk: { kty, crv, x, y }, ...extra };
  const protectedPart = b64(JSON.stringify(header));
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', contentKey(ephemeral.privateKey, jwk, header), iv);
  cipher.setAAD(Buffer.from(protectedPart, 'ascii'));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return [protectedPart, '', b64(iv), b64(ciphertext), b64(cipher.getAuthTag())].join('.');
}

function decrypt(privateKey, jwe) {
  const [protectedPart, encryptedKey, iv, ciphertext, tag] = jwe.split('.');
  if (encryptedKey !== '') throw new Error('encrypted key');
  const header = JSON.parse(Buffer.from(protectedPart, 'base64url'));
  if (header.alg !== 'ECDH-ES' || header.enc !== 'A256GCM') throw new Error('algorithm');
  const decipher = createDecipheriv('aes-256-gcm', contentKey(privateKey, header.epk, header), Buffer.from(iv, 'base64url'));
  decipher.setAAD(Buffer.from(protectedPart, 'ascii'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return { header, plaintext: Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64url')), decipher.final()]).toString() };
}

const thumbprint = ({ crv, kty, x, y }) => b64(createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest());

if (process.argv[2] === 'make') {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' });
  const jwk = { kty, crv, x, y, use: 'enc', alg: 'ECDH-ES', kid: 'made-by-node' };
  const plaintext = '{"vp_token":{"proof":["…"]},"state":"abc"}';
  writeFileSync('node.json', JSON.stringify({
    jwk, plaintext, thumbprint: thumbprint(jwk),
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'), // A test key. Never use it.
    plain: encrypt(jwk, plaintext, {}),
    withParties: encrypt(jwk, plaintext, { apu: b64('Alice'), apv: b64('Bob') }),
    empty: encrypt(jwk, '', {}),
  }, null, 2) + '\n');
} else {
  const ours = JSON.parse(readFileSync('ours.json'));
  const privateKey = createPrivateKey({ key: Buffer.from(ours.privateKey, 'base64'), format: 'der', type: 'pkcs8' });
  const { header, plaintext } = decrypt(privateKey, ours.jwe);
  if (plaintext !== ours.plaintext) throw new Error('plaintext differs');
  if (header.kid !== ours.jwk.kid) throw new Error('kid differs');
  if (thumbprint(ours.jwk) !== ours.thumbprint) throw new Error('thumbprint differs');
  console.log('Node decrypted our answer and agrees on the thumbprint.');
}

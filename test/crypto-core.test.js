import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  countDifferentBits, generateKeyPair, hexToBytes, parsePrivateKey, parsePublicKey,
  parseSignatureFile, sha256Hex, signDocument, verifyDocument,
} from '../public/js/crypto-core.js';
import { traceVerification } from '../public/js/p256-trace.js';

const encode = (text) => new TextEncoder().encode(text);
const original = encode('Alice membayar Bob Rp1.000.000');
const alice = await generateKeyPair();
const mallory = await generateKeyPair();

const sign = (bytes = original, keyPair = alice) =>
  signDocument({ bytes, fileName: 'perjanjian.txt', signerName: 'Alice', keyPair });
const roundTrip = (file) => parseSignatureFile(JSON.stringify(file));
const trace = (hash, file, key) => traceVerification({ hash, ...file.signature, x: key.x, y: key.y });

test('SHA-256 sesuai vektor uji NIST', async () => {
  assert.equal(await sha256Hex(encode('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('Skenario 1: dokumen asli dan kunci tepat -> VALID, v = r', async () => {
  const file = roundTrip(await sign());
  const result = await verifyDocument({ bytes: original, signatureFile: file, publicKey: alice.publicKey });
  assert.equal(result.valid, true);
  assert.equal(trace(result.hash, file, alice.publicKey).v, file.signature.r);
});

test('Skenario 2: satu spasi ditambahkan -> TIDAK VALID dan hash berubah drastis', async () => {
  const file = roundTrip(await sign());
  const result = await verifyDocument({
    bytes: encode('Alice membayar Bob  Rp1.000.000'), signatureFile: file, publicKey: alice.publicKey,
  });
  assert.equal(result.valid, false);
  assert.equal(result.hashMatches, false);
  assert.equal(result.metadataOk, true);
  assert.ok(result.differentBits > 80 && result.differentBits < 176, `${result.differentBits} bit`);
  assert.notEqual(trace(result.hash, file, alice.publicKey).v, file.signature.r);
});

test('Skenario 3a: kunci publik milik orang lain -> TIDAK VALID', async () => {
  const file = roundTrip(await sign());
  const result = await verifyDocument({ bytes: original, signatureFile: file, publicKey: mallory.publicKey });
  assert.equal(result.valid, false);
  assert.equal(result.hashMatches, true);
  assert.equal(result.keyMatches, false);
  assert.notEqual(trace(result.hash, file, mallory.publicKey).v, file.signature.r);
});

test('Skenario 3b: tanda tangan dari dokumen lain -> TIDAK VALID', async () => {
  const file = roundTrip(await sign(encode('dokumen lain')));
  const result = await verifyDocument({ bytes: original, signatureFile: file, publicKey: alice.publicKey });
  assert.equal(result.valid, false);
});

test('Skenario 3c: Mallory menandatangani sambil mengaku Alice -> TIDAK VALID', async () => {
  const file = await sign(original, mallory);
  file.signer.fingerprint = alice.publicKey.fingerprint;
  file.signer.publicKey = alice.publicKey.jwk;
  const result = await verifyDocument({ bytes: original, signatureFile: roundTrip(file), publicKey: alice.publicKey });
  assert.equal(result.valid, false);
  assert.equal(result.documentOk, false);
});

test('Mengganti waktu, nama, atau hash tercatat membuat berkas TIDAK VALID', async () => {
  const changes = [
    (f) => { f.signedAt = '2020-01-01T00:00:00.000Z'; },
    (f) => { f.signer.name = 'Bob'; },
    (f) => { f.document.name = 'lain.txt'; },
    (f) => { f.document.sha256 = '0'.repeat(64); },
  ];
  for (const change of changes) {
    const file = await sign();
    change(file);
    const result = await verifyDocument({ bytes: original, signatureFile: roundTrip(file), publicKey: alice.publicKey });
    assert.equal(result.valid, false);
    assert.equal(result.documentOk, true);
  }
});

test('Nonce k tidak berulang: dokumen sama menghasilkan r berbeda', async () => {
  const values = await Promise.all(Array.from({ length: 50 }, () => sign()));
  assert.equal(new Set(values.map((f) => f.signature.r)).size, 50);
});

test('Tanda tangan dan kunci dapat dipakai oleh pustaka lain (modul crypto Node.js/OpenSSL)', async () => {
  const { r, s } = (await sign()).signature;
  const options = { key: alice.publicKey.pem, dsaEncoding: 'ieee-p1363' };
  assert.equal(crypto.verify('sha256', original, options, hexToBytes(r + s)), true);

  const external = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const loaded = await parsePrivateKey(external.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const pub = await parsePublicKey(external.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.equal(loaded.publicKey.fingerprint, pub.fingerprint);
});

test('Perhitungan edukatif v = r selalu sejalan dengan Web Crypto', async () => {
  for (let i = 0; i < 25; i++) {
    const key = await generateKeyPair();
    const file = await sign(crypto.randomBytes(40), key);
    assert.equal(trace(file.document.sha256, file, key.publicKey).v, file.signature.r);
  }
  const { x, y } = alice.publicKey;
  assert.equal(traceVerification({ hash: '1'.repeat(64), r: '0'.repeat(64), s: '1'.repeat(64), x, y }), null);
});

test('Kunci PEM dan JWK dapat dimuat ulang', async () => {
  for (const text of [alice.privatePem, JSON.stringify(alice.privateJwk)]) {
    const loaded = await parsePrivateKey(text);
    assert.equal(loaded.publicKey.fingerprint, alice.publicKey.fingerprint);
    assert.equal(loaded.privateKey.extractable, false);
  }
  for (const text of [alice.publicKey.pem, JSON.stringify(alice.publicKey.jwk)]) {
    assert.equal((await parsePublicKey(text)).fingerprint, alice.publicKey.fingerprint);
  }
});

test('Kunci yang salah jenis, salah kurva, atau tidak berpasangan ditolak', async () => {
  await assert.rejects(parsePublicKey(alice.privatePem), /PRIVAT/);
  await assert.rejects(parsePublicKey(JSON.stringify(alice.privateJwk)), /PRIVAT/);
  await assert.rejects(parsePrivateKey(alice.publicKey.pem), /PUBLIK/);
  await assert.rejects(parsePrivateKey(JSON.stringify(alice.publicKey.jwk)), /PUBLIK/);
  await assert.rejects(parsePrivateKey(JSON.stringify({ ...alice.privateJwk, d: mallory.privateJwk.d })), /tidak sah/);
  await assert.rejects(parsePublicKey('bukan kunci'), /tidak dikenali/);
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  await assert.rejects(parsePublicKey(p384.publicKey.export({ type: 'spki', format: 'pem' })), /P-256/);
});

test('Berkas tanda tangan yang rusak atau beralgoritma lain ditolak', async () => {
  const file = await sign();
  assert.throws(() => parseSignatureFile('{'), /JSON/);
  assert.throws(() => parseSignatureFile('null'), /bukan berkas/);
  assert.throws(() => roundTrip({ ...file, algorithm: { ...file.algorithm, hash: 'MD5' } }), /Algoritma/);
  assert.throws(() => roundTrip({ ...file, metadataSignature: undefined }), /tidak lengkap/);
  assert.throws(() => roundTrip({ ...file, signature: { r: 'zz', s: file.signature.s } }), /tidak lengkap/);
});

test('Penghitungan bit yang berbeda', () => {
  assert.equal(countDifferentBits('ff00', '00ff'), 16);
  assert.equal(countDifferentBits('0f', '0e'), 1);
});

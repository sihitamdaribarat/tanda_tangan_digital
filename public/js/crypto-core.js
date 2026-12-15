// Inti kriptografi. Semua operasi rahasia (pembangkitan kunci, nonce k, signing)
// dikerjakan Web Crypto API. Modul ini dipakai di browser, di server (memeriksa
// bukti kepemilikan kunci), dan di pengujian otomatis.

// Web Crypto hanya tersedia di HTTPS atau localhost; app.js menampilkan peringatan bila tidak ada.
const subtle = globalThis.crypto?.subtle;

const CURVE = { name: 'ECDSA', namedCurve: 'P-256' };
const ECDSA_SHA256 = { name: 'ECDSA', hash: 'SHA-256' };

export const SIGNATURE_FORMAT = 'ttd-digital/1';
export const ALGORITHM = { hash: 'SHA-256', signature: 'ECDSA', curve: 'P-256' };

/** Kesalahan yang pesannya aman dan berguna untuk ditampilkan ke pengguna. */
export class InputError extends Error {}

// ---------- Konversi ----------

export const bytesToHex = (bytes) =>
  Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');

export const hexToBytes = (hex) =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

export function bytesToBase64(bytes) {
  let binary = '';
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary);
}

const base64ToBytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

const base64UrlToHex = (text) =>
  bytesToHex(base64ToBytes(text.replaceAll('-', '+').replaceAll('_', '/')));

const utf8 = (text) => new TextEncoder().encode(text);

/** Jumlah bit yang berbeda antara dua nilai hex yang sama panjang. */
export function countDifferentBits(hexA, hexB) {
  const b = hexToBytes(hexB);
  return hexToBytes(hexA).reduce((total, byte, i) => {
    let x = byte ^ b[i];
    while (x) { total += x & 1; x >>= 1; }
    return total;
  }, 0);
}

// ---------- Hash ----------

export const sha256Hex = async (bytes) => bytesToHex(await subtle.digest('SHA-256', bytes));

// ---------- Kunci ----------

const toPem = (label, der) =>
  `-----BEGIN ${label}-----\n${bytesToBase64(der).match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

function fromPem(text, label) {
  const match = text.match(new RegExp(`-----BEGIN ${label}-----([\\s\\S]+?)-----END ${label}-----`));
  if (!match) return null;
  try {
    return base64ToBytes(match[1].replace(/\s+/g, ''));
  } catch {
    throw new InputError('Isi berkas PEM rusak: bukan Base64 yang sah.');
  }
}

function parseJwk(text) {
  let jwk;
  try { jwk = JSON.parse(text); } catch { return null; }
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new InputError('Berkas JSON ini bukan kunci JWK untuk kurva P-256.');
  }
  return jwk;
}

/**
 * Membungkus kunci publik beserta turunannya yang dipakai di seluruh aplikasi.
 * Sidik jari = SHA-256 dari kunci publik berformat SPKI DER.
 */
async function describePublicKey(key) {
  const [jwk, spki] = await Promise.all([subtle.exportKey('jwk', key), subtle.exportKey('spki', key)]);
  return {
    key,
    jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    x: base64UrlToHex(jwk.x),
    y: base64UrlToHex(jwk.y),
    pem: toPem('PUBLIC KEY', spki),
    fingerprint: await sha256Hex(spki),
  };
}

export async function publicKeyFromJwk(jwk) {
  if (jwk?.d !== undefined) {
    throw new InputError('Berkas ini berisi kunci PRIVAT. Gunakan berkas kunci publik.');
  }
  try {
    const { kty, crv, x, y } = jwk;
    return await describePublicKey(await subtle.importKey('jwk', { kty, crv, x, y }, CURVE, true, ['verify']));
  } catch {
    throw new InputError('Kunci publik tidak sah untuk kurva P-256.');
  }
}

/** Membaca kunci publik dari teks PEM (SPKI) atau JWK. */
export async function parsePublicKey(text) {
  if (/BEGIN (?:\w+ )?PRIVATE KEY/.test(text)) {
    throw new InputError('Berkas ini berisi kunci PRIVAT. Gunakan berkas kunci publik.');
  }
  const der = fromPem(text, 'PUBLIC KEY');
  if (der) {
    try {
      return await describePublicKey(await subtle.importKey('spki', der, CURVE, true, ['verify']));
    } catch {
      throw new InputError('Kunci publik tidak sah untuk kurva P-256.');
    }
  }
  const jwk = parseJwk(text);
  if (!jwk) throw new InputError('Format kunci publik tidak dikenali. Gunakan berkas PEM atau JWK.');
  return publicKeyFromJwk(jwk);
}

/** Membangkitkan pasangan kunci. Skalar d berasal dari CSPRNG milik Web Crypto. */
export async function generateKeyPair() {
  const pair = await subtle.generateKey(CURVE, true, ['sign', 'verify']);
  const [pkcs8, jwk, publicKey] = await Promise.all([
    subtle.exportKey('pkcs8', pair.privateKey),
    subtle.exportKey('jwk', pair.privateKey),
    describePublicKey(pair.publicKey),
  ]);
  return {
    privateKey: pair.privateKey,
    publicKey,
    privatePem: toPem('PRIVATE KEY', pkcs8),
    privateJwk: { ...publicKey.jwk, d: jwk.d },
  };
}

/** Membaca kunci privat dari PEM (PKCS#8) atau JWK, lalu menurunkan kunci publiknya. */
export async function parsePrivateKey(text) {
  if (text.includes('BEGIN EC PRIVATE KEY')) {
    throw new InputError('Format SEC1 ("EC PRIVATE KEY") belum didukung. Ubah ke PKCS#8 dengan: openssl pkcs8 -topk8 -nocrypt -in kunci.pem -out kunci-pkcs8.pem');
  }
  if (text.includes('BEGIN ENCRYPTED PRIVATE KEY')) {
    throw new InputError('Kunci privat ini terenkripsi. Buka dulu enkripsinya menjadi PKCS#8 biasa.');
  }
  if (text.includes('BEGIN PUBLIC KEY')) {
    throw new InputError('Berkas ini berisi kunci PUBLIK. Untuk menandatangani diperlukan kunci privat.');
  }
  const der = fromPem(text, 'PRIVATE KEY');
  const jwk = der ? null : parseJwk(text);
  if (!der && !jwk) throw new InputError('Format kunci privat tidak dikenali. Gunakan berkas PEM atau JWK.');
  if (jwk && !jwk.d) {
    throw new InputError('Berkas ini berisi kunci PUBLIK. Untuk menandatangani diperlukan kunci privat.');
  }

  try {
    const source = der
      ? ['pkcs8', der]
      : ['jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d }];
    const extractable = await subtle.importKey(...source, CURVE, true, ['sign']);
    const full = await subtle.exportKey('jwk', extractable);
    const publicKey = await publicKeyFromJwk({ kty: 'EC', crv: 'P-256', x: full.x, y: full.y });
    // Salinan yang disimpan di memori tidak dapat diekspor lagi.
    const privateKey = await subtle.importKey(...source, CURVE, false, ['sign']);

    // Pastikan Q benar-benar pasangan d, bukan dua bagian dari kunci berbeda.
    const probe = utf8('uji-pasangan-kunci');
    const signature = await subtle.sign(ECDSA_SHA256, privateKey, probe);
    if (!(await subtle.verify(ECDSA_SHA256, publicKey.key, signature, probe))) throw new Error('mismatch');
    return { privateKey, publicKey };
  } catch {
    throw new InputError('Kunci privat tidak sah untuk kurva P-256.');
  }
}

// ---------- ECDSA ----------

/** Menandatangani byte apa adanya; Web Crypto menghitung SHA-256 dan nonce k di dalamnya. */
async function signBytes(privateKey, bytes) {
  const raw = bytesToHex(await subtle.sign(ECDSA_SHA256, privateKey, bytes));
  return { r: raw.slice(0, 64), s: raw.slice(64) };
}

const verifyBytes = (publicKey, { r, s }, bytes) =>
  subtle.verify(ECDSA_SHA256, publicKey.key, hexToBytes(r + s), bytes);

const isHex256 = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isRs = (value) => isHex256(value?.r) && isHex256(value?.s);

// ---------- Berkas tanda tangan terpisah ----------

/**
 * Representasi metadata yang ditandatangani. Memakai larik JSON dengan urutan tetap
 * supaya hasilnya sama persis di sisi penandatangan dan pemeriksa.
 */
const metadataBytes = (file) =>
  utf8(JSON.stringify([
    'ttd-digital/metadata/1',
    file.document.name, file.document.size, file.document.sha256,
    file.signature.r, file.signature.s,
    file.signedAt, file.signer.name, file.signer.fingerprint,
  ]));

/**
 * Menghasilkan isi berkas .json/.sig. Ada dua tanda tangan:
 * - `signature` atas dokumen itu sendiri (dapat diperiksa dengan OpenSSL), dan
 * - `metadataSignature` atas waktu, nama, dan identitas, supaya keterangan itu
 *   tidak bisa diganti tanpa ketahuan.
 */
export async function signDocument({ bytes, fileName, signerName, keyPair, signedAt = new Date() }) {
  const file = {
    format: SIGNATURE_FORMAT,
    algorithm: { ...ALGORITHM },
    document: { name: fileName, size: bytes.byteLength, sha256: await sha256Hex(bytes) },
    signature: await signBytes(keyPair.privateKey, bytes),
    signedAt: signedAt.toISOString(),
    signer: {
      name: signerName,
      fingerprint: keyPair.publicKey.fingerprint,
      publicKey: keyPair.publicKey.jwk,
    },
  };
  file.metadataSignature = await signBytes(keyPair.privateKey, metadataBytes(file));
  return file;
}

/** Membaca berkas tanda tangan dan menolak bentuk atau algoritma yang tidak dikenal. */
export function parseSignatureFile(text) {
  let file;
  try { file = JSON.parse(text); } catch {
    throw new InputError('Berkas tanda tangan bukan JSON yang sah.');
  }
  if (file?.format !== SIGNATURE_FORMAT) {
    throw new InputError('Berkas ini bukan berkas tanda tangan dari aplikasi ini.');
  }
  for (const [field, expected] of Object.entries(ALGORITHM)) {
    if (file.algorithm?.[field] !== expected) {
      throw new InputError('Algoritma pada berkas tanda tangan tidak didukung. Yang diterima hanya SHA-256 + ECDSA P-256.');
    }
  }
  const complete =
    isRs(file.signature) && isRs(file.metadataSignature) &&
    typeof file.document?.name === 'string' && Number.isSafeInteger(file.document.size) &&
    isHex256(file.document.sha256) &&
    typeof file.signedAt === 'string' && !Number.isNaN(Date.parse(file.signedAt)) &&
    typeof file.signer?.name === 'string' && isHex256(file.signer.fingerprint);
  if (!complete) throw new InputError('Berkas tanda tangan tidak lengkap atau nilainya rusak.');
  return file;
}

/**
 * Memverifikasi dokumen. Keputusan berasal dari ECDSA Verification dengan kunci publik
 * pilihan pemeriksa; kunci yang tertulis di berkas tanda tangan tidak dipercaya.
 */
export async function verifyDocument({ bytes, signatureFile: file, publicKey }) {
  const [hash, documentOk, metadataOk] = await Promise.all([
    sha256Hex(bytes),
    verifyBytes(publicKey, file.signature, bytes),
    verifyBytes(publicKey, file.metadataSignature, metadataBytes(file)),
  ]);
  const hashMatches = hash === file.document.sha256;
  return {
    valid: documentOk && metadataOk && hashMatches,
    documentOk,
    metadataOk,
    hash,
    hashMatches,
    keyMatches: publicKey.fingerprint === file.signer.fingerprint,
    differentBits: countDifferentBits(hash, file.document.sha256),
  };
}

// ---------- Bukti kepemilikan untuk direktori kunci ----------

const proofBytes = (name, affiliation, fingerprint) =>
  utf8(JSON.stringify(['ttd-digital/direktori/1', name, affiliation, fingerprint]));

export const signDirectoryProof = (keyPair, name, affiliation) =>
  signBytes(keyPair.privateKey, proofBytes(name, affiliation, keyPair.publicKey.fingerprint));

export const verifyDirectoryProof = async (publicKey, name, affiliation, proof) =>
  isRs(proof) && verifyBytes(publicKey, proof, proofBytes(name, affiliation, publicKey.fingerprint));

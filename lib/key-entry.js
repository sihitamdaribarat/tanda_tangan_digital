// Aturan pendaftaran kunci publik ke direktori. Dipakai bersama oleh server.js
// (saat dijalankan lokal) dan oleh Netlify Function di netlify/functions/keys.mts,
// sehingga validasi dan bukti kepemilikan sama persis di kedua tempat.

import { publicKeyFromJwk, verifyDirectoryProof } from '../public/js/crypto-core.js';

export const MAX_BODY = 8 * 1024;
export const MAX_KEYS = 2000;

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** Kunci pembanding nama: "Alice" dan "ALICE" dianggap nama yang sama. */
export const nameKey = (name) => name.toLocaleLowerCase('id');

export const duplicateKeyError = () => new HttpError(409, 'Kunci publik ini sudah ada di direktori.');
export const duplicateNameError = (name) =>
  new HttpError(409, `Nama "${name}" sudah dipakai kunci lain di direktori. Gunakan nama yang berbeda.`);
export const directoryFullError = () => new HttpError(507, 'Direktori kunci sudah penuh.');

export function parseJsonBody(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, 'Isi permintaan bukan JSON yang sah.');
  }
}

function cleanText(value, label, { max, required }) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (required && !text) throw new HttpError(400, `${label} wajib diisi.`);
  if (text.length > max) throw new HttpError(400, `${label} maksimal ${max} karakter.`);
  if (/\p{C}/u.test(text)) throw new HttpError(400, `${label} mengandung karakter yang tidak diizinkan.`);
  return text;
}

/** Memeriksa permintaan pendaftaran lalu menghasilkan entri direktori. */
export async function buildEntry(body) {
  const name = cleanText(body?.name, 'Nama', { max: 80, required: true });
  const affiliation = cleanText(body?.affiliation, 'Keterangan', { max: 80, required: false });
  const publicKey = await publicKeyFromJwk(body?.publicKey);
  // Hanya pemegang kunci privat yang boleh mendaftarkan kunci publik pasangannya.
  if (!(await verifyDirectoryProof(publicKey, name, affiliation, body.proof))) {
    throw new HttpError(400, 'Bukti kepemilikan kunci tidak sah.');
  }
  return {
    name,
    affiliation,
    fingerprint: publicKey.fingerprint,
    publicKey: publicKey.jwk,
    publishedAt: new Date().toISOString(),
  };
}

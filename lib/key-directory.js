// Aturan direktori kunci publik, dipakai bersama oleh server.js (lokal / Node) dan
// Netlify Function. Penyimpanannya berbeda, aturannya sama.

import { InputError, publicKeyFromJwk, verifyDirectoryProof } from '../public/js/crypto-core.js';

export const MAX_BODY = 8 * 1024;
export const MAX_KEYS = 2000;

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export const statusOf = (error) => (error instanceof InputError ? 400 : error.status ?? 500);

export function parseJson(text) {
  if (text.length > MAX_BODY) throw new HttpError(413, 'Permintaan terlalu besar.');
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

/** Memeriksa permintaan pendaftaran dan mengembalikan entri direktori yang siap disimpan. */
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

/** Mengembalikan daftar baru dengan entri ditambahkan, atau melempar galat jika bentrok. */
export function appendEntry(keys, entry) {
  const sameName = (other) => other.name.toLocaleLowerCase('id') === entry.name.toLocaleLowerCase('id');
  if (keys.some((other) => other.fingerprint === entry.fingerprint)) {
    throw new HttpError(409, 'Kunci publik ini sudah ada di direktori.');
  }
  if (keys.some(sameName)) {
    throw new HttpError(409, `Nama "${entry.name}" sudah dipakai kunci lain di direktori. Gunakan nama yang berbeda.`);
  }
  if (keys.length >= MAX_KEYS) throw new HttpError(507, 'Direktori kunci sudah penuh.');
  return [...keys, entry];
}

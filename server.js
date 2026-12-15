// Server: menyajikan halaman statis dan direktori kunci publik. Dokumen dan kunci
// privat tidak pernah dikirim ke sini; tidak ada endpoint yang menerimanya.

import { createServer } from 'node:http';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { InputError, publicKeyFromJwk, verifyDirectoryProof } from './public/js/crypto-core.js';

const ROOT = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = join(ROOT, 'public');
const MAX_BODY = 8 * 1024;
const MAX_KEYS = 2000;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
};

// script-src 'self' dan connect-src 'self': skrip pihak ketiga tidak bisa berjalan,
// dan halaman tidak bisa mengirim kunci privat ke situs lain.
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** Direktori kunci publik yang disimpan sebagai satu berkas JSON. */
function openDirectory(dataDir) {
  const path = join(dataDir, 'public-keys.json');
  mkdirSync(dataDir, { recursive: true });
  let keys = [];
  try {
    keys = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return {
    list: () => keys,
    add(entry) {
      const sameName = (other) => other.name.toLocaleLowerCase('id') === entry.name.toLocaleLowerCase('id');
      if (keys.some((other) => other.fingerprint === entry.fingerprint)) {
        throw new HttpError(409, 'Kunci publik ini sudah ada di direktori.');
      }
      if (keys.some(sameName)) {
        throw new HttpError(409, `Nama "${entry.name}" sudah dipakai kunci lain di direktori. Gunakan nama yang berbeda.`);
      }
      if (keys.length >= MAX_KEYS) throw new HttpError(507, 'Direktori kunci sudah penuh.');
      const next = [...keys, entry];
      // Tulis ke berkas sementara lalu ganti nama, agar berkas utama tidak pernah setengah jadi.
      writeFileSync(`${path}.tmp`, JSON.stringify(next, null, 2));
      renameSync(`${path}.tmp`, path);
      keys = next;
    },
  };
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new HttpError(413, 'Permintaan terlalu besar.');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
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

async function publishKey(directory, body) {
  const name = cleanText(body?.name, 'Nama', { max: 80, required: true });
  const affiliation = cleanText(body?.affiliation, 'Keterangan', { max: 80, required: false });
  const publicKey = await publicKeyFromJwk(body?.publicKey);
  // Hanya pemegang kunci privat yang boleh mendaftarkan kunci publik pasangannya.
  if (!(await verifyDirectoryProof(publicKey, name, affiliation, body.proof))) {
    throw new HttpError(400, 'Bukti kepemilikan kunci tidak sah.');
  }
  const entry = {
    name,
    affiliation,
    fingerprint: publicKey.fingerprint,
    publicKey: publicKey.jwk,
    publishedAt: new Date().toISOString(),
  };
  directory.add(entry);
  return entry;
}

function send(res, status, type, body, headOnly = false) {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': type,
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-cache',
  });
  res.end(headOnly ? undefined : body);
}

const sendJson = (res, status, value) =>
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(value));

async function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Metode tidak didukung.');
  let relative;
  try { relative = decodeURIComponent(pathname); } catch { throw new HttpError(400, 'Alamat tidak sah.'); }
  const path = join(PUBLIC_DIR, relative === '/' ? 'index.html' : relative);
  const type = MIME[extname(path)];
  const notFound = new HttpError(404, 'Halaman tidak ditemukan.');
  if (!path.startsWith(PUBLIC_DIR + sep) || !type) throw notFound;
  let content;
  try { content = await readFile(path); } catch { throw notFound; }
  send(res, 200, type, content, req.method === 'HEAD');
}

export function createApp({ dataDir }) {
  const directory = openDirectory(dataDir);
  return createServer(async (req, res) => {
    try {
      const pathname = req.url.split('?')[0];
      if (pathname === '/api/keys') {
        if (req.method === 'GET') return sendJson(res, 200, directory.list());
        if (req.method === 'POST') return sendJson(res, 201, await publishKey(directory, await readJson(req)));
        throw new HttpError(405, 'Metode tidak didukung.');
      }
      await serveStatic(req, res, pathname);
    } catch (error) {
      const status = error instanceof InputError ? 400 : error.status ?? 500;
      if (status === 500) console.error(error);
      sendJson(res, status, { error: status === 500 ? 'Terjadi kesalahan di server.' : error.message });
    }
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const port = Number(process.env.PORT ?? 3000);
  // Layanan hosting selalu mengisi PORT. Saat dijalankan lokal, cukup dengarkan localhost.
  const host = process.env.HOST ?? (process.env.PORT ? '0.0.0.0' : 'localhost');
  createApp({ dataDir: process.env.DATA_DIR ?? join(ROOT, 'data') }).listen(port, host, () => {
    console.log(`Aplikasi berjalan di http://localhost:${port}`);
  });
}

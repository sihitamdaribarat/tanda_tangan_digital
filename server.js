// Server: menyajikan halaman statis dan direktori kunci publik. Dokumen dan kunci
// privat tidak pernah dikirim ke sini; tidak ada endpoint yang menerimanya.

import { createServer } from 'node:http';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { InputError } from './public/js/crypto-core.js';
import {
  HttpError, MAX_BODY, MAX_KEYS, buildEntry, directoryFullError, duplicateKeyError, duplicateNameError, nameKey, parseJsonBody,
} from './lib/key-entry.js';

const ROOT = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = join(ROOT, 'public');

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
      if (keys.some((other) => other.fingerprint === entry.fingerprint)) throw duplicateKeyError();
      if (keys.some((other) => nameKey(other.name) === nameKey(entry.name))) throw duplicateNameError(entry.name);
      if (keys.length >= MAX_KEYS) throw directoryFullError();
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
  return parseJsonBody(Buffer.concat(chunks).toString('utf8'));
}

async function publishKey(directory, body) {
  const entry = await buildEntry(body);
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

// Endpoint /api/keys untuk Netlify. Netlify tidak menjalankan server.js, jadi direktori
// kunci publik disajikan oleh fungsi ini dan disimpan permanen di Netlify Blobs.

import { getStore } from '@netlify/blobs';
import { appendEntry, buildEntry, HttpError, MAX_BODY, parseJson, statusOf } from '../../lib/key-directory.js';

const BLOB_KEY = 'public-keys';

const json = (status, value) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-cache' },
  });

async function readBody(request) {
  const declared = Number(request.headers.get('content-length') ?? 0);
  if (declared > MAX_BODY) throw new HttpError(413, 'Permintaan terlalu besar.');
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.length > MAX_BODY) throw new HttpError(413, 'Permintaan terlalu besar.');
  return parseJson(new TextDecoder().decode(bytes));
}

export default async (request) => {
  try {
    const store = getStore({ name: 'key-directory', consistency: 'strong' });
    const load = async () => (await store.get(BLOB_KEY, { type: 'json' })) ?? [];

    if (request.method === 'GET') return json(200, await load());
    if (request.method === 'POST') {
      const entry = await buildEntry(await readBody(request));
      await store.setJSON(BLOB_KEY, appendEntry(await load(), entry));
      return json(201, entry);
    }
    throw new HttpError(405, 'Metode tidak didukung.');
  } catch (error) {
    const status = statusOf(error);
    if (status === 500) console.error(error);
    return json(status, { error: status === 500 ? 'Terjadi kesalahan di server.' : error.message });
  }
};

export const config = { path: '/api/keys' };

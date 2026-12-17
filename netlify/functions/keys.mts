// Direktori kunci publik di Netlify: pengganti endpoint /api/keys milik server.js,
// dengan penyimpanan di Netlify Database alih-alih berkas JSON.

import type { Config } from '@netlify/functions';
import { asc, count, eq, or } from 'drizzle-orm';
import { db } from '../../db/index.js';
import { publicKeys } from '../../db/schema.js';
import { InputError } from '../../public/js/crypto-core.js';
import {
  HttpError, MAX_BODY, MAX_KEYS, buildEntry, directoryFullError, duplicateKeyError, duplicateNameError, nameKey, parseJsonBody,
} from '../../lib/key-entry.js';

const HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-cache',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

const json = (status: number, value: unknown) => new Response(JSON.stringify(value), { status, headers: HEADERS });

type Entry = Awaited<ReturnType<typeof buildEntry>>;

const toEntry = (row: typeof publicKeys.$inferSelect) => ({
  name: row.name,
  affiliation: row.affiliation,
  fingerprint: row.fingerprint,
  publicKey: row.publicKey,
  publishedAt: row.publishedAt.toISOString(),
});

async function readBody(req: Request) {
  const text = await req.text();
  if (Buffer.byteLength(text) > MAX_BODY) throw new HttpError(413, 'Permintaan terlalu besar.');
  return parseJsonBody(text);
}

/** Menjelaskan kenapa entri bentrok dengan isi direktori, atau null jika tidak bentrok. */
async function conflictFor(entry: Entry) {
  const clashes = await db
    .select({ fingerprint: publicKeys.fingerprint })
    .from(publicKeys)
    .where(or(eq(publicKeys.fingerprint, entry.fingerprint), eq(publicKeys.nameKey, nameKey(entry.name))));
  if (!clashes.length) return null;
  return clashes.some((row) => row.fingerprint === entry.fingerprint) ? duplicateKeyError() : duplicateNameError(entry.name);
}

async function publish(entry: Entry) {
  const conflict = await conflictFor(entry);
  if (conflict) throw conflict;
  const [{ total }] = await db.select({ total: count() }).from(publicKeys);
  if (total >= MAX_KEYS) throw directoryFullError();
  try {
    await db.insert(publicKeys).values({
      ...entry,
      nameKey: nameKey(entry.name),
      publishedAt: new Date(entry.publishedAt),
    });
  } catch (error) {
    // Dua pendaftaran bersamaan: batasan UNIQUE di database menolak yang kedua.
    const raced = await conflictFor(entry);
    throw raced ?? error;
  }
  return entry;
}

export default async (req: Request) => {
  try {
    if (req.method === 'GET') {
      const rows = await db.select().from(publicKeys).orderBy(asc(publicKeys.id));
      return json(200, rows.map(toEntry));
    }
    if (req.method === 'POST') return json(201, await publish(await buildEntry(await readBody(req))));
    throw new HttpError(405, 'Metode tidak didukung.');
  } catch (error) {
    const status = error instanceof InputError ? 400 : error instanceof HttpError ? error.status : 500;
    if (status === 500) console.error(error);
    return json(status, { error: status === 500 ? 'Terjadi kesalahan di server.' : (error as Error).message });
  }
};

export const config: Config = {
  path: '/api/keys',
};

import { jsonb, pgTable, serial, text, timestamp } from 'drizzle-orm/pg-core';

/** Direktori kunci publik. Kunci privat dan dokumen tidak pernah disimpan di sini. */
export const publicKeys = pgTable('public_keys', {
  id: serial().primaryKey(),
  name: text().notNull(),
  // Nama dalam huruf kecil, agar "Alice" dan "ALICE" tidak bisa didaftarkan dua kali.
  nameKey: text('name_key').notNull().unique(),
  affiliation: text().notNull().default(''),
  fingerprint: text().notNull().unique(),
  publicKey: jsonb('public_key').notNull(),
  publishedAt: timestamp('published_at', { withTimezone: true }).notNull(),
});

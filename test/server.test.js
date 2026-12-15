import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../server.js';
import { generateKeyPair, signDirectoryProof } from '../public/js/crypto-core.js';

const dataDir = mkdtempSync(join(tmpdir(), 'ttd-'));
const server = createApp({ dataDir });
let base;

before(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  server.close();
  rmSync(dataDir, { recursive: true });
});

const post = (body) => fetch(`${base}/api/keys`, { method: 'POST', body: JSON.stringify(body) });
const entryFor = async (keyPair, name, affiliation = '') => ({
  name, affiliation, publicKey: keyPair.publicKey.jwk, proof: await signDirectoryProof(keyPair, name, affiliation),
});

test('Kunci publik dapat dipublikasikan, dibaca, dan tersimpan', async () => {
  const alice = await generateKeyPair();
  assert.equal((await post(await entryFor(alice, 'Alice', 'Informatika'))).status, 201);
  const [entry] = await (await fetch(`${base}/api/keys`)).json();
  assert.equal(entry.name, 'Alice');
  assert.equal(entry.fingerprint, alice.publicKey.fingerprint);
  assert.equal(JSON.parse(readFileSync(join(dataDir, 'public-keys.json'), 'utf8')).length, 1);

  assert.equal((await post(await entryFor(alice, 'Alice 2'))).status, 409, 'kunci sama');
  assert.equal((await post(await entryFor(await generateKeyPair(), 'ALICE'))).status, 409, 'nama sama');
});

test('Pendaftaran tanpa bukti kepemilikan atau dengan kunci privat ditolak', async () => {
  const bob = await generateKeyPair();
  const mallory = await generateKeyPair();
  const entry = await entryFor(bob, 'Bob');
  assert.equal((await post({ ...(await entryFor(mallory, 'Mallory')), publicKey: bob.publicKey.jwk })).status, 400);
  assert.equal((await post({ ...entry, name: 'Bobby' })).status, 400);
  assert.equal((await post({ ...entry, publicKey: bob.privateJwk })).status, 400);
  assert.equal((await post(await entryFor(bob, ''))).status, 400);
  assert.equal((await post(null)).status, 400);
  assert.equal((await post({ name: 'x'.repeat(9000) })).status, 413);
});

test('Berkas di luar folder public tidak dapat diambil', async () => {
  // fetch() merapikan "..", jadi gunakan http.request agar alamat dikirim apa adanya.
  const status = (path) => new Promise((resolve, reject) => {
    const { port } = server.address();
    request({ host: '127.0.0.1', port, path }, (res) => {
      res.resume();
      resolve(res.statusCode);
    }).on('error', reject).end();
  });
  assert.equal(await status('/js/crypto-core.js'), 200);
  for (const path of ['/../server.js', '/%2e%2e/server.js', '/..%5cserver.js', '/js/../../server.js', '/%00.js']) {
    assert.equal(await status(path), 404, path);
  }
  assert.equal(await status('/%zz'), 400);
});

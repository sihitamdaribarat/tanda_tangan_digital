import {
  InputError, generateKeyPair, parsePrivateKey, parsePublicKey, parseSignatureFile,
  publicKeyFromJwk, signDirectoryProof, signDocument, verifyDocument,
} from './crypto-core.js';
import { $, download, errorText, fileField, h, onSubmit, setMessage } from './dom.js';
import { hexValue, keySteps, setInspector, showInspectorView, signSteps, verifySteps } from './inspector.js';

const MAX_DOCUMENT = 300 * 1024 * 1024;
const MAX_TEXT_FILE = 64 * 1024;

// Kunci yang sedang dipakai. Hanya ada di memori halaman, tidak disimpan di mana pun.
let activeKey = null;
let directory = [];

const shortFingerprint = (hex) => `${hex.slice(0, 8)} ${hex.slice(8, 16)} … ${hex.slice(-8)}`;
const formatTime = (iso) =>
  new Date(iso).toLocaleString('id-ID', { dateStyle: 'long', timeStyle: 'long' });
const slug = (name) =>
  name.normalize('NFKD').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'kunci';

// ---------- Membaca berkas ----------

async function readDocument(file) {
  if (!file) throw new InputError('Pilih dokumen terlebih dahulu.');
  if (file.size > MAX_DOCUMENT) throw new InputError('Dokumen terlalu besar. Batasnya 300 MB.');
  return new Uint8Array(await file.arrayBuffer());
}

async function readText(file, missing) {
  if (!file) throw new InputError(missing);
  if (file.size > MAX_TEXT_FILE) throw new InputError(`Berkas "${file.name}" terlalu besar untuk kunci atau tanda tangan.`);
  return file.text();
}

// ---------- Navigasi ----------

const VIEWS = ['kunci', 'tandatangani', 'verifikasi'];

function showView() {
  const requested = location.hash.slice(1);
  const view = VIEWS.includes(requested) ? requested : 'kunci';
  for (const name of VIEWS) $(`view-${name}`).hidden = name !== view;
  for (const link of document.querySelectorAll('nav a')) {
    if (link.hash === `#${view}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  showInspectorView(view);
  loadDirectory();
}

// ---------- Modul 1: kunci ----------

const confirmReplace = () =>
  !activeKey?.unsaved ||
  confirm('Kunci privat yang sekarang belum diunduh dan akan hilang. Lanjutkan?');

function setActiveKey(key) {
  const hadKey = activeKey !== null;
  activeKey = key;
  setMessage($('publish-error'), null);
  setMessage($('publish-success'), null);
  $('active-key').hidden = false;
  $('active-key-title').textContent = key.privatePem ? 'Pasangan kunci baru' : 'Kunci yang dibuka';
  $('active-key-fingerprint').textContent = key.publicKey.fingerprint.match(/.{8}/g).join(' ');
  // Kunci yang dibuka dari berkas tidak bisa diekspor lagi dan memang sudah dimiliki pengguna.
  $('private-downloads').hidden = !key.privatePem;

  // Nama harus mengikuti kuncinya. Nama milik kunci sebelumnya tidak boleh terbawa,
  // supaya kunci ini tidak dipublikasikan atau dipakai atas nama orang lain.
  const listed = directory.find((entry) => entry.fingerprint === key.publicKey.fingerprint);
  if (key.name) {
    $('signer-name').value = key.name;
  } else if (listed || hadKey) {
    $('owner-name').value = listed?.name ?? '';
    $('owner-affiliation').value = listed?.affiliation ?? '';
    $('signer-name').value = listed?.name ?? '';
  }
  signKey.show(`${key.source}, sidik jari ${shortFingerprint(key.publicKey.fingerprint)}`, true);
  clearSignResult();
  setInspector('kunci', keySteps(key.publicKey));
}

async function openPrivateKey(file) {
  const key = await parsePrivateKey(await readText(file, 'Pilih berkas kunci privat terlebih dahulu.'));
  if (confirmReplace()) setActiveKey({ ...key, source: file.name });
}

const generateForm = onSubmit($('form-generate'), async () => {
  const name = $('owner-name').value.trim();
  if (!name) {
    $('owner-name').focus();
    throw new InputError('Isi nama pemilik kunci terlebih dahulu.');
  }
  if (!confirmReplace()) return;
  setActiveKey({ ...(await generateKeyPair()), name, source: `Kunci baru milik ${name}`, unsaved: true });
});

$('open-key').addEventListener('change', async (event) => {
  const [file] = event.target.files;
  event.target.value = '';
  if (!file) return;
  generateForm.setError(null);
  try {
    await openPrivateKey(file);
  } catch (error) {
    generateForm.setError(errorText(error));
  }
});

for (const button of document.querySelectorAll('[data-download]')) {
  button.addEventListener('click', () => {
    const { publicKey, privatePem, privateJwk } = activeKey;
    const owner = slug(activeKey.name || $('owner-name').value);
    const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
    const [fileName, text] = {
      'private-pem': () => [`${owner}-kunci-privat.pem`, privatePem],
      'private-jwk': () => [`${owner}-kunci-privat.jwk.json`, json(privateJwk)],
      'public-pem': () => [`${owner}-kunci-publik.pem`, publicKey.pem],
      'public-jwk': () => [`${owner}-kunci-publik.jwk.json`, json(publicKey.jwk)],
    }[button.dataset.download]();
    download(fileName, text);
    if (button.dataset.download.startsWith('private')) activeKey.unsaved = false;
  });
}

$('publish').addEventListener('click', async ({ currentTarget: button }) => {
  const key = activeKey;
  const name = $('owner-name').value.trim();
  const affiliation = $('owner-affiliation').value.trim();
  setMessage($('publish-error'), null);
  setMessage($('publish-success'), null);
  if (!name) {
    $('owner-name').focus();
    setMessage($('publish-error'), 'Isi nama pemilik kunci terlebih dahulu.');
    return;
  }
  button.disabled = true;
  try {
    const response = await fetch('/api/keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name, affiliation, publicKey: key.publicKey.jwk, proof: await signDirectoryProof(key, name, affiliation),
      }),
    });
    if (!response.ok) throw new InputError((await response.json()).error);
    setMessage($('publish-success'), `Kunci publik ${name} sudah ada di direktori.`);
    await loadDirectory();
  } catch (error) {
    setMessage($('publish-error'), error instanceof TypeError
      ? 'Server tidak dapat dihubungi. Periksa koneksi lalu coba lagi.'
      : errorText(error));
  } finally {
    button.disabled = false;
  }
});

addEventListener('beforeunload', (event) => {
  if (activeKey?.unsaved) event.preventDefault();
});

// ---------- Direktori kunci publik ----------

async function loadDirectory() {
  try {
    const response = await fetch('/api/keys');
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    directory = await response.json();
    renderDirectory();
  } catch {
    $('directory').replaceChildren(
      h('p', { class: 'error' }, 'Direktori tidak dapat dimuat.'),
      h('button', { type: 'button', onclick: loadDirectory }, 'Coba lagi'));
  }
}

function renderDirectory() {
  $('directory').replaceChildren(directory.length
    ? h('div', { class: 'table-scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Pemilik', 'Sidik jari', 'Kunci publik'].map((title) => h('th', { scope: 'col' }, title)))),
        h('tbody', {}, directory.map((entry) => h('tr', {},
          h('td', {}, entry.name, entry.affiliation && h('small', {}, entry.affiliation)),
          h('td', {}, h('span', { class: 'mono', title: entry.fingerprint }, shortFingerprint(entry.fingerprint))),
          h('td', {}, h('button', {
            type: 'button',
            'aria-label': `Unduh kunci publik ${entry.name}`,
            onclick: async () => download(`${slug(entry.name)}-kunci-publik.pem`, (await publicKeyFromJwk(entry.publicKey)).pem),
          }, 'Unduh PEM')))))))
    : h('p', { class: 'lead' }, 'Direktori masih kosong. Buat kunci lalu pilih Publikasikan.'));

  const select = $('verify-key-select');
  const selected = select.value;
  select.replaceChildren(
    h('option', { value: '' }, directory.length ? 'Pilih pemilik kunci' : 'Direktori masih kosong'),
    ...directory.map((entry) => h('option', { value: entry.fingerprint },
      `${entry.name}${entry.affiliation ? `, ${entry.affiliation}` : ''} (${entry.fingerprint.slice(0, 8)})`)));
  select.value = directory.some((entry) => entry.fingerprint === selected) ? selected : '';
}

// ---------- Modul 2: tanda tangani ----------

function clearSignResult() {
  $('sign-result').replaceChildren();
  setInspector('tandatangani', null);
}

const signDocumentFile = fileField('sign-document', { onChange: clearSignResult });
const signKey = fileField('sign-key', {
  placeholder: 'berkas PEM atau JWK, atau buat di halaman Kunci',
  onChange: async (file) => {
    signForm.setError(null);
    const previous = activeKey;
    try {
      await openPrivateKey(file);
    } catch (error) {
      signForm.setError(errorText(error));
    }
    if (activeKey !== previous) return;
    // Berkas ditolak atau dibatalkan: tampilkan lagi kunci yang memang masih dipakai.
    signKey.show(previous && `${previous.source}, sidik jari ${shortFingerprint(previous.publicKey.fingerprint)}`, previous);
  },
});
$('signer-name').addEventListener('input', clearSignResult);

const signForm = onSubmit($('form-sign'), async () => {
  clearSignResult();
  const key = activeKey;
  const file = signDocumentFile.file;
  const signerName = $('signer-name').value.trim();
  const bytes = await readDocument(file);
  if (!key) throw new InputError('Pilih berkas kunci privat terlebih dahulu.');
  if (!signerName) {
    $('signer-name').focus();
    throw new InputError('Isi nama penandatangan terlebih dahulu.');
  }

  const signatureFile = await signDocument({ bytes, fileName: file.name, signerName, keyPair: key });
  // Masukan diganti selagi proses berjalan: jangan tampilkan hasil untuk masukan lama.
  if (key !== activeKey || file !== signDocumentFile.file) return;

  setInspector('tandatangani', signSteps(signatureFile, key.publicKey));
  $('sign-result').replaceChildren(h('div', { class: 'result ok' },
    h('div', { class: 'result-head' },
      h('h2', {}, 'Dokumen sudah ditandatangani'),
      h('p', {}, 'Kirim dokumen asli bersama berkas tanda tangan ini. Dokumennya sendiri tidak diubah.')),
    h('div', { class: 'result-body' },
      h('dl', {},
        h('dt', {}, 'Dokumen'), h('dd', {}, file.name),
        h('dt', {}, 'Penandatangan'), h('dd', {}, signerName),
        h('dt', {}, 'Waktu'), h('dd', {}, formatTime(signatureFile.signedAt))),
      h('div', { class: 'actions' }, h('button', {
        class: 'primary',
        type: 'button',
        onclick: () => download(`${file.name}${$('sign-format').value}`, `${JSON.stringify(signatureFile, null, 2)}\n`),
      }, 'Unduh berkas tanda tangan')))));
});

// ---------- Modul 3: verifikasi ----------

// Setiap perubahan masukan menaikkan nomor ini, supaya hasil lama tidak tertinggal di layar.
let verifyRevision = 0;

function clearVerifyResult() {
  verifyRevision += 1;
  $('verify-result').replaceChildren();
  setInspector('verifikasi', null);
}

const verifyDocumentFile = fileField('verify-document', { onChange: clearVerifyResult });
const verifySignatureFile = fileField('verify-signature', { placeholder: 'berkas .json atau .sig', onChange: clearVerifyResult });
const verifyKeyFile = fileField('verify-key', { placeholder: 'berkas PEM atau JWK', onChange: clearVerifyResult });
const keySource = () => document.querySelector('[name="key-source"]:checked').value;

$('verify-key-select').addEventListener('change', clearVerifyResult);

function syncKeySource() {
  $('source-directory').hidden = keySource() !== 'directory';
  $('source-file').hidden = keySource() !== 'file';
}
for (const radio of document.querySelectorAll('[name="key-source"]')) {
  radio.addEventListener('change', () => {
    syncKeySource();
    clearVerifyResult();
  });
}

async function chosenPublicKey() {
  if (keySource() === 'file') {
    const publicKey = await parsePublicKey(await readText(verifyKeyFile.file, 'Pilih berkas kunci publik pengirim terlebih dahulu.'));
    return { publicKey, owner: null };
  }
  const entry = directory.find((item) => item.fingerprint === $('verify-key-select').value);
  if (!entry) throw new InputError('Pilih kunci publik pengirim dari direktori terlebih dahulu.');
  // Sidik jari dihitung ulang dari kuncinya, bukan diambil dari jawaban server.
  return { publicKey: await publicKeyFromJwk(entry.publicKey), owner: entry.name };
}

onSubmit($('form-verify'), async () => {
  clearVerifyResult();
  const revision = verifyRevision;
  const bytes = await readDocument(verifyDocumentFile.file);
  const signatureFile = parseSignatureFile(await readText(verifySignatureFile.file, 'Pilih berkas tanda tangan terlebih dahulu.'));
  const { publicKey, owner } = await chosenPublicKey();
  const result = await verifyDocument({ bytes, signatureFile, publicKey });
  if (revision !== verifyRevision) return;

  setInspector('verifikasi', verifySteps({ result, signatureFile, publicKey }));
  $('verify-result').replaceChildren(renderVerdict({ result, signatureFile, publicKey, owner }));
  $('verify-result').scrollIntoView({ block: 'nearest' });
});

function explain({ valid, documentOk, hashMatches, keyMatches }) {
  if (valid) return 'Isi dokumen sama persis dengan saat ditandatangani, dan tanda tangannya dibuat oleh pemegang kunci privat pasangan kunci publik ini.';
  if (documentOk) return 'Isi dokumen cocok, tetapi keterangan di berkas tanda tangan (waktu, nama, atau hash) telah diubah.';
  const changed = 'Isi dokumen berbeda dari yang ditandatangani. Dokumen telah diubah, atau berkas tanda tangan ini milik dokumen lain.';
  const otherKey = 'Kunci publik yang dipilih bukan pasangan kunci yang dipakai untuk menandatangani.';
  if (!hashMatches && !keyMatches) return `${changed} ${otherKey}`;
  if (!hashMatches) return changed;
  if (!keyMatches) return otherKey;
  return 'Hash dokumen cocok, tetapi tanda tangannya tidak dibuat dengan kunci privat pasangan kunci publik ini. Tanda tangan palsu atau rusak.';
}

function renderVerdict({ result, signatureFile, publicKey, owner }) {
  const { valid } = result;
  const { signer, signedAt, document: recorded } = signatureFile;
  const check = (label, ok) => h('li', {}, h('span', {}, label), h('b', { class: ok ? 'yes' : 'no' }, ok ? 'Cocok' : 'Tidak cocok'));
  const percent = Math.round((result.differentBits / 256) * 100);

  return h('div', { class: `result ${valid ? 'ok' : 'bad'}` },
    h('div', { class: 'result-head' },
      h('h2', {}, valid ? 'VALID: Dokumen Asli & Utuh' : 'TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu'),
      h('p', {}, explain(result))),
    h('div', { class: 'result-body' },
      h('ul', { class: 'checks' },
        check('Tanda tangan ECDSA atas dokumen', result.documentOk),
        check('Tanda tangan ECDSA atas waktu dan nama', result.metadataOk),
        check('Hash dokumen', result.hashMatches),
        check('Sidik jari kunci publik', result.keyMatches)),
      h('div', { class: 'compare' },
        h('h3', {}, 'Perbandingan hash SHA-256'),
        h('div', {}, h('p', { class: 'compare-title' }, 'Tercatat di berkas tanda tangan'), hexValue(recorded.sha256)),
        h('div', {}, h('p', { class: 'compare-title' }, 'Dihitung ulang dari dokumen yang diterima'), hexValue(result.hash, recorded.sha256)),
        h('p', { class: 'compare-note' }, result.hashMatches
          ? 'Kedua hash sama persis.'
          : `${result.differentBits} dari 256 bit berbeda (${percent}%).`)),
      h('dl', {},
        h('dt', {}, 'Kunci yang dipakai'), h('dd', {}, `${owner ?? verifyKeyFile.file.name} (${shortFingerprint(publicKey.fingerprint)})`),
        h('dt', {}, valid ? 'Nama penandatangan' : 'Mengaku sebagai'), h('dd', {}, signer.name),
        h('dt', {}, valid ? 'Waktu tanda tangan' : 'Waktu yang tertulis'), h('dd', {}, formatTime(signedAt)),
        h('dt', {}, 'Nama berkas semula'), h('dd', {}, recorded.name)),
      h('p', { class: 'lead' }, valid
        ? 'Waktu berasal dari jam perangkat penandatangan, dan nama ditulis sendiri oleh penandatangan.'
        : 'Nama, waktu, dan nama berkas di atas hanya klaim dari berkas tanda tangan dan tidak terbukti.')));
}

// ---------- Mulai ----------

if (!globalThis.crypto?.subtle) {
  $('insecure').hidden = false;
  for (const control of document.querySelectorAll('main button, main input')) control.disabled = true;
}
// Berkas yang meleset dari bidangnya jangan sampai dibuka browser dan menutup halaman.
for (const type of ['dragover', 'drop']) addEventListener(type, (event) => event.preventDefault());
addEventListener('hashchange', showView);
syncKeySource();
showView();

// Panel inspeksi: menampilkan nilai setiap langkah kriptografi.

import { bytesToBase64, hexToBytes } from './crypto-core.js';
import { traceVerification } from './p256-trace.js';
import { h } from './dom.js';

const EMPTY = {
  kunci: 'Buat atau buka pasangan kunci. Koordinat kunci publik Q dan sidik jarinya akan tampil di sini.',
  tandatangani: 'Tanda tangani sebuah dokumen. Hash SHA-256, pasangan (r, s), dan kunci publik Q akan tampil di sini.',
  verifikasi: 'Verifikasi sebuah dokumen. Hash yang dihitung ulang dan setiap langkah sampai perbandingan v dengan r akan tampil di sini.',
};

const body = document.getElementById('inspector-body');
const steps = { kunci: null, tandatangani: null, verifikasi: null };
let view = 'kunci';
let encoding = 'hex';

/** Nilai hex per 4 byte. Byte yang berbeda dari `compareTo` diberi tanda. */
export function hexValue(hex, compareTo) {
  return h('div', { class: 'hex' }, hex.match(/.{1,8}/g).map((group, g) =>
    h('span', {}, compareTo
      ? group.match(/../g).map((byte, b) => {
          const at = g * 8 + b * 2;
          return h('span', { class: byte === compareTo.slice(at, at + 2) ? null : 'diff' }, byte);
        })
      : group)));
}

function renderValue({ name, hex, compareTo }) {
  const text = encoding === 'hex' ? hex : bytesToBase64(hexToBytes(hex));
  const copy = h('button', {
    type: 'button',
    'aria-label': `Salin ${name}`,
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = 'Tersalin';
      } catch {
        copy.textContent = 'Gagal menyalin';
      }
      setTimeout(() => { copy.textContent = 'Salin'; }, 1500);
    },
  }, 'Salin');
  return h('div', { class: 'value' },
    h('div', { class: 'value-head' }, h('span', {}, name), copy),
    encoding === 'hex' ? hexValue(hex, compareTo) : h('div', { class: 'b64' }, text));
}

const renderStep = ({ title, formula, values = [], note, outcome }) =>
  h('li', {},
    h('h3', {}, title),
    formula && h('p', { class: 'formula' }, formula),
    values.map(renderValue),
    outcome && h('p', { class: `outcome ${outcome.ok ? 'yes' : 'no'}` }, outcome.text),
    note && h('p', { class: 'step-note' }, note));

function render() {
  body.replaceChildren(steps[view]
    ? h('ol', { class: 'flow' }, steps[view].map(renderStep))
    : h('p', { class: 'inspector-empty' }, EMPTY[view]));
}

export function showInspectorView(name) {
  view = name;
  render();
}

export function setInspector(name, value) {
  steps[name] = value;
  if (name === view) render();
}

const publicKeyValues = (key) => [{ name: 'Q, koordinat x', hex: key.x }, { name: 'Q, koordinat y', hex: key.y }];

export const keySteps = (publicKey) => [
  {
    title: 'Kunci privat',
    formula: 'd acak, 1 ≤ d ≤ n − 1',
    note: 'Dibangkitkan generator acak kriptografis milik Web Crypto API. Nilainya sengaja tidak ditampilkan.',
  },
  { title: 'Kunci publik', formula: 'Q = d · G', values: publicKeyValues(publicKey) },
  { title: 'Sidik jari', formula: 'SHA-256(Q dalam format SPKI)', values: [{ name: 'Sidik jari', hex: publicKey.fingerprint }] },
];

export const signSteps = (file, publicKey) => [
  {
    title: 'Hash dokumen',
    formula: 'e = SHA-256(dokumen)',
    values: [{ name: 'Message digest e, 256 bit', hex: file.document.sha256 }],
  },
  {
    title: 'Nonce sekali pakai',
    formula: 'k acak, 1 ≤ k ≤ n − 1',
    note: 'Dibangkitkan di dalam Web Crypto API dan tidak pernah keluar dari sana. Siapa pun yang mengetahui k bisa menghitung kunci privat d.',
  },
  {
    title: 'ECDSA Signing',
    formula: 'r = x(k·G) mod n,  s = k⁻¹(e + r·d) mod n',
    values: [{ name: 'r', hex: file.signature.r }, { name: 's', hex: file.signature.s }],
  },
  {
    title: 'Kunci publik penandatangan',
    values: publicKeyValues(publicKey),
    note: 'Disertakan sebagai keterangan di berkas tanda tangan. Pemeriksa tetap harus memperoleh Q dari sumber yang dipercaya.',
  },
];

export function verifySteps({ result, signatureFile, publicKey }) {
  const { r, s } = signatureFile.signature;
  const trace = traceVerification({ hash: result.hash, r, s, x: publicKey.x, y: publicKey.y });
  const head = [
    {
      title: 'Hash dokumen yang diterima',
      formula: 'e′ = SHA-256(dokumen)',
      values: [{ name: 'Message digest e′, 256 bit', hex: result.hash, compareTo: signatureFile.document.sha256 }],
      note: result.hashMatches ? null : 'Byte yang ditandai berbeda dari hash saat dokumen ditandatangani.',
    },
    { title: 'Tanda tangan yang diterima', values: [{ name: 'r', hex: r }, { name: 's', hex: s }] },
    { title: 'Kunci publik yang dipilih', values: publicKeyValues(publicKey) },
  ];
  if (!trace) {
    return [...head, {
      title: 'ECDSA Verification',
      outcome: { ok: false, text: 'Ditolak' },
      note: 'Nilai r atau s di luar rentang 1 sampai n − 1, sehingga perhitungan tidak dilanjutkan.',
    }];
  }
  const same = trace.v === r;
  return [
    ...head,
    {
      title: 'Hitung u₁ dan u₂',
      formula: 'w = s⁻¹,  u₁ = e′·w,  u₂ = r·w  (mod n)',
      values: [{ name: 'w', hex: trace.w }, { name: 'u₁', hex: trace.u1 }, { name: 'u₂', hex: trace.u2 }],
    },
    {
      title: 'Bandingkan v dengan r',
      formula: 'R′ = u₁·G + u₂·Q,  v = x(R′) mod n',
      values: [{ name: 'v', hex: trace.v }, { name: 'r', hex: r }],
      outcome: { ok: same, text: same ? 'v = r, cocok' : 'v ≠ r, tidak cocok' },
      note: 'Keputusan diambil oleh Web Crypto API. Langkah 4 dan 5 dihitung ulang di halaman ini hanya untuk ditampilkan.',
    },
  ];
}

for (const button of document.querySelectorAll('[data-encoding]')) {
  button.addEventListener('click', () => {
    encoding = button.dataset.encoding;
    for (const other of document.querySelectorAll('[data-encoding]')) {
      other.setAttribute('aria-pressed', String(other === button));
    }
    render();
  });
}

// Perhitungan ulang langkah-langkah ECDSA Verification, KHUSUS untuk ditampilkan di
// panel inspeksi. Web Crypto hanya mengembalikan benar/salah, sehingga nilai antara
// (w, u1, u2, v) dihitung di sini. Keputusan VALID/TIDAK VALID tidak pernah diambil
// dari modul ini, dan modul ini hanya menyentuh data publik.

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const A = P - 3n;
const G = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];

const mod = (a, m) => ((a % m) + m) % m;

function inverse(a, m) {
  let [r0, r1, t0, t1] = [m, mod(a, m), 0n, 1n];
  while (r1) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  return mod(t0, m);
}

// Titik di tak hingga diwakili oleh null.
function add(p, q) {
  if (!p) return q;
  if (!q) return p;
  const [x1, y1] = p;
  const [x2, y2] = q;
  if (x1 === x2 && mod(y1 + y2, P) === 0n) return null;
  const slope = x1 === x2
    ? mod((3n * x1 * x1 + A) * inverse(2n * y1, P), P)
    : mod((y2 - y1) * inverse(x2 - x1, P), P);
  const x3 = mod(slope * slope - x1 - x2, P);
  return [x3, mod(slope * (x1 - x3) - y1, P)];
}

function multiply(k, point) {
  let result = null;
  for (let addend = point; k; k >>= 1n, addend = add(addend, addend)) {
    if (k & 1n) result = add(result, addend);
  }
  return result;
}

const hex = (n) => n.toString(16).padStart(64, '0');

/**
 * w = s⁻¹ mod n, u1 = e′·w, u2 = r·w, R′ = u1·G + u2·Q, v = x(R′) mod n.
 * Semua masukan dan keluaran berupa hex 64 digit. Mengembalikan null bila r atau s
 * di luar rentang [1, n−1] atau R′ adalah titik di tak hingga.
 */
export function traceVerification({ hash, r, s, x, y }) {
  const [e, rn, sn, qx, qy] = [hash, r, s, x, y].map((value) => BigInt(`0x${value}`));
  if (rn < 1n || rn >= N || sn < 1n || sn >= N) return null;
  const w = inverse(sn, N);
  const u1 = mod(e * w, N);
  const u2 = mod(rn * w, N);
  const point = add(multiply(u1, G), multiply(u2, [qx, qy]));
  if (!point) return null;
  return { w: hex(w), u1: hex(u1), u2: hex(u2), v: hex(mod(point[0], N)) };
}

# Tanda Tangan Digital Dokumen (SHA-256 + ECDSA)

Aplikasi web untuk menandatangani dokumen dan memverifikasinya dengan SHA-256 dan ECDSA pada kurva NIST P-256 (secp256r1). Semua operasi kriptografi memakai Web Crypto API di browser. Dokumen dan kunci privat tidak pernah dikirim ke server.

![Verifikasi dokumen yang valid](docs/skenario-1-valid.png)

## Menjalankan

Diperlukan [Node.js](https://nodejs.org) versi 20 atau lebih baru. Tidak ada dependensi yang perlu dipasang.

```
npm start
```

Buka http://localhost:3000. Untuk menjalankan pengujian otomatis:

```
npm test
```

Web Crypto API hanya aktif di HTTPS atau `localhost`. Jika aplikasi dibuka lewat alamat IP seperti `http://192.168.1.5:3000`, browser akan mematikannya.

## Modul

| Modul | Fungsi |
| --- | --- |
| Kunci | Membuat pasangan kunci, mengunduhnya sebagai PEM atau JWK, dan memublikasikan kunci publik ke direktori |
| Tanda tangani | Menghitung hash dokumen, menandatanganinya, dan menghasilkan berkas tanda tangan terpisah `.json` atau `.sig` |
| Verifikasi | Memeriksa dokumen, berkas tanda tangan, dan kunci publik pengirim, lalu membandingkan kedua hash |
| Panel inspeksi | Menampilkan hash, (r, s), Q, dan langkah verifikasi sampai perbandingan v = r, dalam Hex atau Base64 |

## Skenario pengujian

Persiapan:

1. Di halaman **Kunci**, buat kunci untuk Alice, unduh kunci privatnya, lalu publikasikan. Ulangi untuk Bob.
2. Di halaman **Tanda tangani**, pilih `contoh/perjanjian.txt` dan kunci privat Alice, lalu unduh berkas tanda tangannya.

| Skenario | Dokumen | Kunci publik | Hasil |
| --- | --- | --- | --- |
| 1. Normal | `contoh/perjanjian.txt` | Alice | VALID |
| 2. Dokumen diubah | `contoh/perjanjian-diubah.txt` (beda satu karakter) | Alice | TIDAK VALID, sekitar setengah bit hash berubah |
| 3. Identitas palsu | `contoh/perjanjian.txt` | Bob | TIDAK VALID |

Skenario 3 juga bisa dilakukan dengan berkas tanda tangan milik dokumen lain. Tangkapan layar hasilnya ada di folder `docs/`.

Jika dokumen disunting setelah dipilih di halaman, pilih ulang berkasnya sebelum memverifikasi.

## Cara kerja

**Penandatanganan (Alice)**

1. e = SHA-256(dokumen)
2. Web Crypto API membangkitkan nonce k dari generator acak kriptografis.
3. r = x(k·G) mod n dan s = k⁻¹(e + r·d) mod n

**Verifikasi (Bob)**

1. e′ = SHA-256(dokumen yang diterima)
2. w = s⁻¹ mod n, u₁ = e′·w mod n, u₂ = r·w mod n
3. R′ = u₁·G + u₂·Q dan v = x(R′) mod n
4. Tanda tangan dokumen sah jika v = r.

Tidak ada proses dekripsi. Verifikasi ECDSA tidak memunculkan kembali hash asli.

Web Crypto API hanya menjawab benar atau salah. Karena itu nilai w, u₁, u₂, dan v di panel inspeksi dihitung ulang oleh `public/js/p256-trace.js`, khusus untuk ditampilkan. Perhitungan ini hanya memakai data publik dan tidak ikut menentukan hasil verifikasi.

### Berkas tanda tangan

```json
{
  "format": "ttd-digital/1",
  "algorithm": { "hash": "SHA-256", "signature": "ECDSA", "curve": "P-256" },
  "document": { "name": "perjanjian.txt", "size": 176, "sha256": "…" },
  "signature": { "r": "…", "s": "…" },
  "signedAt": "2026-12-15T04:17:02.000Z",
  "signer": { "name": "Alice", "fingerprint": "…", "publicKey": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } },
  "metadataSignature": { "r": "…", "s": "…" }
}
```

`signature` adalah tanda tangan atas isi dokumen. `metadataSignature` adalah tanda tangan kedua atas nama, waktu, dan keterangan dokumen, sehingga mengganti salah satunya membuat hasil TIDAK VALID. Dokumen dinyatakan VALID hanya jika kedua tanda tangan sah dan hash yang tercatat cocok.

### Struktur kode

```
server.js                  Server halaman dan direktori kunci publik (lokal, Render, Railway)
lib/key-directory.js       Aturan direktori kunci publik
netlify/functions/keys.mjs Direktori kunci publik untuk Netlify
public/js/crypto-core.js   Kunci, hash, tanda tangan, verifikasi
public/js/p256-trace.js    Perhitungan langkah verifikasi untuk panel inspeksi
public/js/inspector.js     Panel inspeksi
public/js/app.js           Alur ketiga halaman
public/js/dom.js           Pembantu antarmuka
test/                      Pengujian otomatis
contoh/                    Dokumen untuk skenario pengujian
```

## Keamanan

**Yang dilindungi**

- Kunci privat hanya ada di memori halaman dan di berkas yang diunduh pengguna. Content Security Policy melarang halaman menjalankan skrip dari situs lain atau mengirim data ke situs lain.
- Kunci privat dan nonce k dibangkitkan Web Crypto API, bukan `Math.random()`.
- Kunci publik yang tertulis di berkas tanda tangan tidak dipakai untuk memutuskan hasil, karena pemalsu bisa menuliskan kuncinya sendiri di sana. Pemeriksa harus memilih kunci dari direktori atau mengunggahnya.
- Pendaftaran ke direktori memerlukan bukti kepemilikan: permintaan harus ditandatangani dengan kunci privat pasangannya.

**Batasannya**

- Direktori tidak memeriksa identitas asli. Siapa pun bisa mendaftar dengan nama "Alice" lebih dulu. Sidik jari kunci harus dicocokkan lewat jalur lain, atau diganti dengan sertifikat dari otoritas sertifikat (CA).
- Waktu tanda tangan berasal dari jam perangkat penandatangan. Bukti waktu yang kuat memerlukan otoritas stempel waktu (TSA).
- Berkas kunci privat tidak dilindungi kata sandi, dan belum ada cara mencabut kunci yang bocor.
- Pengguna tetap harus mempercayai server yang mengirimkan kode halaman ini.

## Deploy

Aplikasi berjalan di layanan apa pun yang mendukung Node.js dan HTTPS, misalnya Render atau Railway.

- Build command: kosongkan, atau `npm install`
- Start command: `npm start`

| Variabel | Kegunaan | Bawaan |
| --- | --- | --- |
| `PORT` | Port server, biasanya diisi otomatis oleh layanan hosting | `3000` |
| `HOST` | Alamat yang didengarkan | `0.0.0.0` jika `PORT` diisi, selain itu `localhost` |
| `DATA_DIR` | Folder penyimpanan direktori kunci publik | `data` |

Direktori kunci disimpan di `DATA_DIR/public-keys.json`. Jika layanan hosting tidak menyediakan penyimpanan permanen, direktori akan kosong lagi setiap kali server dimulai ulang. Arahkan `DATA_DIR` ke disk permanen, atau verifikasi dengan mengunggah berkas kunci publik.

### Netlify

Netlify tidak menjalankan `server.js`. Konfigurasinya ada di `netlify.toml`:

- Halaman disajikan dari folder `public/`.
- `/api/keys` ditangani oleh `netlify/functions/keys.mjs`, dan direktori kunci disimpan permanen di Netlify Blobs.
- Header keamanan (Content Security Policy dan lainnya) sama dengan yang dikirim `server.js`.

Hubungkan repositori ke Netlify dan kosongkan build command. Publish directory dan functions directory diambil dari `netlify.toml`, dan nilai di berkas ini menimpa pengaturan di dasbor Netlify. Aturan direktori kunci ada di `lib/key-directory.js` dan dipakai bersama oleh `server.js` serta fungsi Netlify.

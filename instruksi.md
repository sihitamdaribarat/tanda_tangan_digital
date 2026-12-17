# Tugas: Aplikasi Web Tanda Tangan Digital Dokumen (SHA-256 + ECDSA)

## 1. Tujuan Pembelajaran

Mahasiswa mampu merancang dan mengimplementasikan mekanisme autentikasi, integritas data, dan sifat nirsangkal (*non-repudiation*) pada dokumen digital menggunakan standar kriptografi industri **SHA-256** dan **ECDSA** (*Elliptic Curve Digital Signature Algorithm*) berbasis web.

## 2. Ketentuan Arsitektur & Kriptografi

1. **Algoritma Wajib:**
   - **Fungsi Hash:** SHA-256 untuk menghasilkan *message digest* berukuran 256-bit dari berkas dokumen.
   - **Tanda Tangan Digital:** ECDSA menggunakan kurva standar industri **NIST P-256 (secp256r1)** atau **secp256k1**.
2. **Alur Kerja Sistem (Mengacu pada Diagram Arsitektur):**
   - **Tidak Menggunakan Analogi Enkripsi/Dekripsi:** ECDSA tidak mendekripsi tanda tangan untuk memunculkan kembali *hash* asli. Sisi pengirim menjalankan proses **ECDSA Signing** untuk menghasilkan pasangan nilai tanda tangan (*r,s*), sedangkan sisi penerima menjalankan **ECDSA Verification** dengan memasukkan *hash* dokumen yang dihitung ulang (*e′*), pasangan tanda tangan (*r,s*), dan Kunci Publik pengirim (*Q*) untuk memvalidasi kesamaan koordinat (*v=r*).
   - **Keamanan Kunci Privat & Nonce:** Kunci privat (*d*) hanya disimpan di sisi pengguna (tidak dikirim ke server) dan pembangkitan bilangan acak sementara (*ephemeral key* / *nonce k*) wajib menggunakan pustaka kriptografi standar (bukan *random generator* biasa) guna mencegah kebocoran kunci privat.
   - **Pustaka yang Diizinkan:** Mahasiswa wajib menggunakan pustaka kriptografi teruji seperti **Web Crypto API** (JavaScript sisi klien), modul **crypto** (Node.js), atau pustaka **cryptography** (Python).

## 3. Fitur Wajib Aplikasi Web

Aplikasi web minimal memiliki **empat modul fungsional** berikut:

1. **Manajemen Pasangan Kunci (*Key Pair Generator*):**
   - Pengguna dapat membangkitkan pasangan kunci ECDSA (Kunci Privat & Kunci Publik) dalam format standar (**PEM** atau **JWK**).
   - Kunci Privat diunduh oleh pengguna sebagai berkas lokal, sedangkan Kunci Publik dapat dipublikasikan ke direktori kunci publik di aplikasi.
2. **Penandatanganan Dokumen (*Document Signing* — Sisi Alice):**
   - Pengguna mengunggah dokumen (PDF, DOCX, gambar, atau TXT) dan memuat Kunci Privat miliknya.
   - Sistem menghitung *hash* SHA-256 dokumen di *browser* (*client-side*), menandatanganinya dengan ECDSA, lalu menghasilkan berkas tanda tangan terpisah (*detached signature*) berformat `.json` atau `.sig` yang memuat nilai tanda tangan (*r,s*), algoritma yang digunakan, stempel waktu (*timestamp*), dan identitas/kunci publik penandatangan.
3. **Verifikasi Dokumen (*Document Verification* — Sisi Bob):**
   - Pengguna mengunggah **Dokumen yang Diterima**, **Berkas Tanda Tangan (.json/.sig)**, dan memilih/mengunggah **Kunci Publik Pengirim**.
   - Sistem menampilkan status validasi secara jelas (**VALID: Dokumen Asli & Utuh** atau **TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu**) beserta tampilan perbandingan nilai *hash* SHA-256 dokumen yang dihitung ulang.
4. **Panel Inspeksi Kriptografi (Edukatif):**
   - Antarmuka menampilkan nilai *hexadecimal*/Base64 dari *Message Digest* (SHA-256), komponen tanda tangan (*r,s*), dan Kunci Publik (*Q*) agar alur pemrosesan pada diagram terlihat transparan.

## 4. Skenario Pengujian Wajib (Demo & Laporan)

Mahasiswa wajib mendemonstrasikan dan mendokumentasikan tiga skenario pengujian berikut:

1. **Skenario Normal (*Valid Signature*):** Dokumen asli diverifikasi dengan berkas tanda tangan dan kunci publik yang tepat → hasil **VALID**.
2. **Skenario Manipulasi Dokumen (*Tampered Document*):** Mengubah 1 karakter atau 1 spasi pada isi dokumen setelah ditandatangani, lalu diverifikasi ulang → menunjukkan perubahan drastis nilai *hash* SHA-256 (*avalanche effect*) dan hasil **TIDAK VALID**.
3. **Skenario Pemalsuan Identitas (*Wrong Public Key / Signature*):** Memverifikasi dokumen menggunakan kunci publik milik pengguna lain atau berkas tanda tangan dari dokumen berbeda → hasil **TIDAK VALID**.

## 5. Luaran (*Deliverables*) dan Batas Waktu Pengumpulan

- Tautan repositori kode sumber (GitHub/GitLab) lengkap dengan instruksi instalasi (`README.md`).
- Tautan aplikasi web aktif (*deployed*)
- demo video berdurasi maksimal 5 menit. (link youtube, unlisted)
- Laporan teknis singkat (maksimal 5 halaman) yang menjelaskan arsitektur sistem, tangkapan layar hasil 3 skenario pengujian, dan analisis keamanan.
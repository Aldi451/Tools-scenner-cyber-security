# SecScan Lite

**SecScan Lite** adalah alat self-assessment keamanan website berbasis PHP. Antarmuka dijalankan di `index.html`, sedangkan pemeriksaan dan verifikasi domain dilakukan oleh `api.php`. Alat ini dirancang untuk pemeriksaan awal yang ringan dan non-destruktif—bukan pengganti pentest profesional.

> **Gunakan hanya pada domain milik sendiri atau domain yang izinnya sudah Anda dapatkan.** Kolom Access key dihapus agar pemakaian lebih sederhana, tetapi verifikasi kepemilikan tetap wajib. Memasukkan domain saja tidak membuka scan untuk situs pihak lain.

## Yang diperbaiki di repositori ini

- Kode backend yang sebelumnya tercampur dengan potongan dokumentasi di `config.php` sudah dipisahkan menjadi `api.php` dan `config.example.php`.
- `config.php` kini hanya loader tanpa secret. Konfigurasi rahasia dibuat sebagai `config.local.php` dari `config.example.php`, diabaikan oleh Git, dan API menolak berjalan jika secret belum diisi dengan benar.
- Ditambahkan aturan `.htaccess` untuk mencegah directory listing dan akses web langsung ke konfigurasi serta folder data.
- Pemeriksaan port yang tidak dapat dijangkau sekarang dilaporkan sebagai **INFO / tidak konklusif**, bukan dianggap pasti tertutup. Ini penting pada shared hosting seperti InfinityFree yang membatasi koneksi keluar.
- Panduan instalasi, alur verifikasi, penggunaan laporan, dan catatan kompatibilitas InfinityFree ditambahkan di README ini.

## Pemeriksaan yang tersedia

Secara ringkas, scan mencakup:

- Header keamanan, cookie, metode HTTP, redirect HTTPS, dan indikasi WAF/CDN.
- TLS, sertifikat, masa berlaku, rantai kepercayaan, dan OCSP stapling.
- DNS: SPF, DMARC, selector DKIM umum, CAA, dan DNSSEC.
- Sejumlah subdomain umum, kemungkinan dangling CNAME, dan port TCP yang dipilih.
- File/path sensitif, directory listing, source map, rute admin, telemetry/debug, dokumentasi API, GraphQL, dan beberapa endpoint AI.
- Probe ringan untuk open redirect, pesan error SQL, refleksi canary XSS, CORS, SRI, mixed content, serta bucket cloud yang terlihat pada halaman utama.
- `security.txt`, `robots.txt`, dan `llms.txt`.

Pemeriksaan memakai permintaan `GET`, `OPTIONS`, dan probe terbatas (termasuk tanda kutip tunggal, canary refleksi, serta satu permintaan introspeksi GraphQL). Beberapa path sensitif diperiksa dengan membaca respons berukuran terbatas di memori untuk mencocokkan signature; isi respons tidak disimpan sebagai laporan. Tool tidak mencoba login/brute force atau sengaja mengubah data, tetapi request dapat tercatat di log target. Jalankan hanya dengan izin dan, bila memungkinkan, uji lebih dulu di staging. Cakupan dan daftar path/subdomain bersifat terbatas, bukan pemindaian menyeluruh.

## Alur kerja

```mermaid
flowchart LR
  A[Pasang SecScan] --> B[Isi konfigurasi rahasia]
  B --> C[Masukkan domain yang diizinkan]
  C --> D[Generate token]
  D --> E[Buktikan kepemilikan: file atau DNS TXT]
  E --> F[Verifikasi dan jalankan scan]
  F --> G[Tinjau FAIL dan WARN]
  G --> H[Perbaiki, lalu scan ulang / ekspor laporan]
```

1. Siapkan hosting dan konfigurasi SecScan.
2. Masukkan **hostname** yang akan diuji, misalnya `contoh.com` atau `www.contoh.com`—tanpa `https://`, path, atau port.
3. Klik **Generate Token**.
4. Buktikan kendali atas hostname tersebut dengan file verifikasi atau DNS TXT.
5. Klik **Verifikasi & Mulai Scan**. Pemeriksaan berjalan bertahap; jangan tutup halaman sampai selesai.
6. Tinjau temuan **FAIL** lebih dahulu, lalu **WARN**. Perbaiki di staging bila memungkinkan, kemudian scan ulang.
7. Gunakan **Cetak / Simpan PDF**, **Unduh JSON**, atau salin snippet rekomendasi. Periksa snippet sebelum diterapkan.

## Persyaratan

- PHP **7.4 atau lebih baru**; PHP **8.1+ disarankan**.
- Ekstensi PHP **cURL**, **OpenSSL**, dan **mbstring** aktif.
- Fungsi `stream_socket_client()` dan `fsockopen()` tidak dinonaktifkan.
- Koneksi keluar HTTP/HTTPS (port 80/443) dari server PHP untuk menghubungi domain target dan resolver DNS-over-HTTPS.
- Hostname target harus memiliki alamat **IPv4 publik** yang dapat di-resolve; target IPv6-only belum didukung oleh versi ini.
- Folder `data/` tersedia dan dapat ditulis oleh PHP. Folder tersebut berisi state rate limit, bukan laporan scan.
- Hosting mendukung `.htaccess` agar perlindungan folder konfigurasi/data berjalan.

SecScan tidak memerlukan Composer, database, Node.js, atau framework frontend.

## Instalasi lokal untuk uji coba

Jalankan dari folder proyek:

```sh
cp config.example.php config.local.php
php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
```

Salin output perintah tersebut ke nilai `secret` di `config.local.php`. Secret harus tepat **64 karakter heksadesimal**. Setelah itu, jalankan server PHP lokal:

```sh
php -S 127.0.0.1:8000
```

Buka `http://127.0.0.1:8000`. Server lokal hanya melayani antarmuka SecScan; domain target tetap harus dapat diakses publik dan harus lolos verifikasi kepemilikan.

> `config.local.php` sengaja diabaikan oleh Git. Jangan menambahkan secret ke commit atau membagikannya. Secret ini untuk tanda tangan token/tiket server, bukan untuk dimasukkan ke halaman web.

## Deploy ke InfinityFree

SecScan dapat berjalan di InfinityFree sebagai aplikasi PHP biasa selama ekstensi yang dibutuhkan aktif dan koneksi keluar HTTPS diizinkan. Tidak perlu menjalankan server khusus atau memasang database.

### 1. Siapkan konfigurasi

Di komputer lokal, salin `config.example.php` menjadi `config.local.php`. Buat secret acak 64 karakter dengan perintah berikut, lalu tempel ke bagian `secret`:

```sh
php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
```

Contoh konfigurasi (gunakan secret acak milik Anda, jangan gunakan placeholder ini):

```php
<?php
declare(strict_types=1);

return [
    'secret' => 'GANTI_DENGAN_OUTPUT_64_HEX',
];
```

Tidak ada Access key untuk diisi di UI. `secret` hanya digunakan backend untuk membuat token/tiket bertanda tangan. Jika `config.local.php` lama masih memuat `access_key` atau `require_verify`, baris itu boleh dihapus; verifikasi kepemilikan tetap wajib di backend. Kewajiban izin tertulis untuk target pihak lain tetap berlaku.

### 2. Unggah file ke document root

Pilih versi PHP 8.1+ pada pengaturan hosting jika tersedia, lalu pastikan cURL, OpenSSL, dan mbstring aktif. Unggah file berikut ke document root website (umumnya bernama `htdocs/` atau folder domain yang berisi `htdocs/`):

```text
(document root)/
├── .htaccess
├── index.html
├── api.php
├── config.php             # loader tanpa secret, tersedia di repositori
├── config.local.php       # konfigurasi rahasia dari config.example.php
├── config.example.php     # template; opsional di server
└── data/
    ├── .htaccess
    └── index.html
```

`config.example.php` boleh ikut diunggah sebagai template, tetapi **bukan pengganti `config.local.php`**. README dan PDF contoh tidak diperlukan agar aplikasi berjalan. Pastikan file tersembunyi seperti `.htaccess` ikut terunggah; File Manager tertentu menyembunyikan file dengan awalan titik.

Pastikan folder `data/` dapat ditulis PHP. Izin `755` biasanya cukup; hindari `777`. Jangan menghapus `data/.htaccess`.

### 3. Pastikan aplikasi aktif

Buka `https://domain-anda/`. Jika konfigurasi belum siap, API akan menampilkan pesan JSON yang meminta Anda membuat `config.local.php` atau memperbaiki secret. Jika membuka `https://domain-anda/api.php` langsung menghasilkan JSON `Aksi tidak dikenal`, endpoint PHP merespons; untuk memakai tool, kembali ke halaman utama.

Gunakan HTTPS pada domain SecScan dan target. Jika InfinityFree atau lapisan keamanan hosting mengembalikan 403/timeout, cek log/pengaturan hosting dan pastikan request POST ke `api.php` tidak diblokir.

### Catatan khusus InfinityFree

- Kebijakan koneksi keluar InfinityFree membatasi port yang dapat dihubungi. Koneksi HTTP/HTTPS pada port 80/443 yang dipakai untuk mayoritas pemeriksaan didukung; koneksi ke port lain dibatasi (dengan pengecualian yang disebut oleh penyedia, seperti SMTP 587). Karena itu, port non-standar yang dipindai dapat diblokir atau timeout. Lihat [panduan koneksi keluar InfinityFree](https://forum.infinityfree.com/t/can-i-connect-to-other-servers-from-my-website-sockets-curl-and-apis/49348).
- Karena pembatasan tersebut, hasil port selain 80/443 yang tidak dapat dijangkau akan tampil sebagai **INFO**—artinya scanner tidak bisa membedakan port tertutup dari koneksi yang diblokir hosting. Jangan menafsirkannya sebagai bukti bahwa port target pasti tertutup.
- Resolver DNS-over-HTTPS dan target harus dapat dijangkau dari server. Jika hosting membatasi koneksi, hasil DNS/subdomain dapat menjadi tidak lengkap. Scan bisa lebih lambat di shared hosting; jalankan satu scan dalam satu waktu.
- Bila ingin menilai port non-standar secara akurat, jalankan scanner dari VPS/lab yang Anda kendalikan dan memang diizinkan melakukan koneksi tersebut. Jangan mencoba mengakali pembatasan InfinityFree.

## Cara membuktikan kepemilikan domain

SecScan menyediakan dua cara; pilih salah satu. Bukti harus dipasang pada **website/domain target**, bukan pada website scanner—kecuali keduanya memang domain yang sama.

### A. File verifikasi (paling mudah)

1. Setelah klik **Generate Token**, salin nama file yang ditampilkan, misalnya `secscan-<token>.txt`.
2. Buat file tersebut di root publik domain target (document root, misalnya `htdocs/`).
3. Isi file dengan token saja, persis seperti yang ditampilkan.
4. Klik **Verifikasi & Mulai Scan**.

### B. DNS TXT

Buat record TXT sesuai nilai yang tampil di UI, umumnya:

- **Nama/host:** `_secscan` (atau `_secscan.domain-anda` jika panel DNS meminta nama lengkap).
- **Nilai:** `secscan-verify=<token>`.

Tunggu propagasi DNS jika record baru dibuat, lalu ulangi verifikasi. Setelah selesai, file token atau TXT boleh dihapus. Anda perlu memasang bukti lagi sebelum scan berikutnya.

## Membaca hasil

- **PASS** — kontrol lolos pemeriksaan yang dilakukan; bukan jaminan website aman.
- **WARN** — ada konfigurasi yang sebaiknya ditinjau.
- **FAIL** — ada temuan yang perlu diprioritaskan dan divalidasi.
- **INFO** — informasi atau hasil yang tidak cukup pasti; tidak menambah/mengurangi skor.

Skor A–F dihitung dari kontrol berbobot yang berhasil diuji. Nilai tersebut adalah indikator heuristik, bukan sertifikasi kepatuhan atau bukti tidak adanya kerentanan. WAF, anti-bot, cache, konfigurasi shared hosting, dan respons khusus aplikasi dapat menghasilkan false positive/negative.

Snippet `.htaccess`/DNS yang dihasilkan adalah **saran**, bukan perubahan otomatis. Terapkan satu per satu setelah memahami dampaknya. Khususnya, `includeSubDomains` pada HSTS bisa memengaruhi semua subdomain, CSP dapat memutus script aplikasi, dan record SPF/DMARC harus disesuaikan dengan penyedia email yang benar.

## Pemecahan masalah

| Gejala | Yang perlu dicek |
|---|---|
| API mengeluhkan konfigurasi belum siap | Salin `config.example.php` menjadi `config.local.php`; pastikan `secret` tepat 64 karakter heksadesimal. |
| `data/` tidak dapat ditulis | Pastikan folder `data/` ada di samping `api.php` dan dapat ditulis oleh PHP; mulai dengan izin `755`. |
| Token tampil, tetapi verifikasi bermasalah | `config.local.php` hanya mengatur scanner; bukti verifikasi adalah file `secscan-<token>.txt` di root **hostname target** atau DNS TXT yang tampil di UI. Pastikan ekstensi cURL aktif. |
| Verifikasi file gagal | File harus berada di root publik **hostname target** dan namanya/isinya harus sama dengan yang tampil di UI. Coba hostname yang benar-benar melayani website. |
| Domain tidak resolve / target ditolak | Pastikan hostname memiliki record A menuju IPv4 publik; target IPv6-only belum didukung. |
| Verifikasi DNS gagal | Periksa host dan nilai TXT; tunggu propagasi DNS, lalu ulangi. |
| Hasil DNS/subdomain kosong atau timeout | Pastikan cURL aktif dan koneksi keluar HTTPS ke resolver tersedia; layanan hosting dapat membatasi koneksi. |
| Banyak port tampil INFO | Itu hasil yang tidak konklusif dari host scanner. Shared hosting dapat memblokir koneksi ke port tersebut. |
| Scan berhenti, 403, atau respons non-JSON | Pastikan PHP/cURL aktif, `api.php` dapat menerima POST, dan WAF/limit hosting tidak memblokir request. Coba lagi setelah beberapa saat. |

## Keamanan dan batas penggunaan

- API selalu mewajibkan bukti kepemilikan file/DNS sebelum membuat tiket scan; tidak ada mode scan hanya dengan memasukkan domain.
- Pada instance publik, hapus file verifikasi atau record TXT setelah scan agar bukti sementara tidak dapat dipakai ulang oleh pengunjung lain.
- Jangan menaruh konfigurasi rahasia di web yang dapat diunduh; `.htaccess` juga melindungi akses langsung ke file konfigurasi.
- Jika secret pernah terbuka, ganti secret di `config.local.php` dan pasang ulang bukti verifikasi dengan token baru.
- Patuhi aturan penyedia hosting dan dapatkan izin tertulis sebelum menguji domain milik pihak lain. Bukti teknis kepemilikan bukan pengganti izin untuk pentest.
- PDF `anggaran.page.gd-security-assessment.pdf` di repositori adalah contoh laporan. Periksa isinya sebelum membagikan atau memublikasikan ulang karena laporan keamanan dapat memuat informasi sensitif.

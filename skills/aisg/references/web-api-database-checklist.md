# Daftar Periksa Web, Backend/API, Database, Frontend, dan Infrastruktur

Gunakan daftar periksa ini untuk menemukan celah logika dan izin akses yang tidak terlihat oleh pemindai pola kode.

## 1. Autentikasi dan Sesi Masuk
- Setiap rute privat atau admin wajib memeriksa sesi atau token masuk di server sebelum menjalankan aksi.
- Penandatanganan token (seperti JWT) wajib mengambil kunci dari variabel lingkungan server, memverifikasi tanda tangan dengan algoritma yang ditetapkan (bukan `none` dan bukan `decode` saja), dan memeriksa waktu kedaluwarsa (`exp`).
- Kata sandi wajib diolah memakai fungsi hash khusus kata sandi (`bcrypt`, `argon2`, atau `scrypt`), bukan `md5` atau `sha1`, dan tidak pernah dikembalikan dalam respons API atau log.
- Token reset kata sandi wajib acak, berumur singkat, sekali pakai, dan terikat pada satu akun.
- Titik masuk login, pendaftaran, lupa kata sandi, dan OTP perlu pembatasan jumlah percobaan.

## 2. Otorisasi, Izin Akses, dan IDOR
- **Kepemilikan objek (IDOR):** Setiap rute yang menerima ID pesanan, pengguna, dokumen, alamat, atau transaksi wajib memeriksa apakah data tersebut benar milik akun yang sedang masuk (`record.userId === req.user.id`), kecuali akun adalah admin sah.
- **Hak akses admin:** Pemeriksaan peran (`admin`, `staff`) wajib ditegakkan di server pada setiap titik akhir admin, bukan hanya menyembunyikan tombol menu di tampilan browser.
- **Isolasi multi-pengguna/tenant:** Pencarian daftar, ekspor data, atau pembaruan massal harus membatasi hasil sesuai pemilik yang sah.

## 3. Database dan Masukan Pengguna
- Seluruh permintaan database harus memakai parameterized query atau ORM yang aman, tidak menempelkan masukan pengguna ke teks SQL atau metode raw unsafe.
- Hindari menerima nama kolom sortir, nama tabel, atau filter mentah langsung dari pengguna tanpa daftar nilai yang diizinkan.
- File cadangan database, file `.env`, atau kredensial database tidak boleh dapat diakses dari folder publik web.

## 4. Tampilan Depan (Frontend) dan Pengaturan Web
- Variabel rahasia server tidak boleh memakai awalan publik framework (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`).
- Hindari merender masukan pengguna sebagai HTML mentah (`dangerouslySetInnerHTML`, `innerHTML`, `document.write`).
- Hindari menyimpan token autentikasi sensitif di `localStorage` jika tersedia cookie `HttpOnly`, `Secure`, dan `SameSite`.
- Pengaturan CORS tidak boleh menggabungkan `origin: "*"` atau memantulkan `Origin` sembarangan bersama `credentials: true`.
- Pengambilan URL dari luar oleh server (SSRF) wajib membatasi domain tujuan dan memblokir alamat IP jaringan internal/lokal.

## 5. Infrastruktur dan Server
- Wadah Docker sebaiknya tidak berjalan sebagai pengguna `root` jika tidak dibutuhkan dan tidak menyalin file `.env` atau kunci rahasia ke dalam image.
- Titik debug, panel admin internal, atau dokumentasi API sensitif tidak boleh dibiarkan terbuka tanpa autentikasi di lingkungan produksi.
- Cookie sesi wajib memakai `HttpOnly`, `Secure` (di produksi), dan `SameSite` yang tepat agar tidak bisa dibaca skrip atau disalahgunakan lintas situs.

## 6. Hak Akses Minimum Database, Cadangan, dan Pemisahan Lingkungan
- Akun database yang dipakai aplikasi berjalan wajib memiliki hak akses minimum (least privilege) sesuai kebutuhan aplikasi, bukan akun admin super (`postgres`, `root`, atau pemilik penuh server database).
- Kredensial dan instance database untuk pengembangan (development), uji coba (staging), dan produksi wajib terpisah sepenuhnya.
- File cadangan database (`.sql`, `.dump`, arsip backup) wajib terenkripsi atau tersimpan di lokasi privat di luar folder web publik.
- Pemeriksaan AI pada tahap ini hanya membaca kode sumber dan pengaturan konfigurasi secara pasif; jangan pernah terhubung langsung ke database produksi.

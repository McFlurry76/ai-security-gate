# Panduan Pemula AiSG (Bahasa Manusia Biasa)

Panduan ini ditulis khusus untuk Anda atau anggota tim yang **tidak memahami pemrograman**, supaya bisa memakai **AiSG** (AI Security Gate) dengan aman sebelum aplikasi dipakai pelanggan atau ditayangkan ke internet.

---

## 1. Apa Fungsi AiSG?

Saat Anda membuat website atau toko online memakai AI, sering kali tampilannya langsung terlihat bagus tetapi diam-diam masih punya lubang berbahaya (misalnya kata sandi tertinggal di kode, kunci pembayaran terbaca pengunjung, pembeli bisa mengintip pesanan orang lain, atau harga barang bisa diakali).

AiSG bekerja seperti **pos pemeriksaan keamanan otomatis** sebelum aplikasi diluncurkan:
- Mengecek pola kode berbahaya (**Opengrep**).
- Mencari kata sandi, token, atau kunci rahasia yang tertinggal (**Gitleaks**).
- Mengecek komponen tambahan yang usang dan pengaturan server (**Trivy**, serta opsional **OSV-Scanner**).
- Mengetes website yang sedang dinyalakan di komputer Anda sendiri (**OWASP ZAP**, opsional).
- Memeriksa alur bisnis (login, izin akses, keranjang belanja, pembayaran) secara dua sisi: **AI Pencari** mencari dugaan masalah, lalu **AI Pembantah** mengecek ulang bukti kode agar tidak banyak laporan palsu.

---

## 2. Langkah Pasang dari Nol (Untuk Teman Baru)

### Syarat Awal
Pasang **Node.js** versi 20 atau lebih baru di komputer Anda (unduh dari situs resmi `nodejs.org`).

### Langkah A: Cek Kelengkapan Alat
Buka terminal (PowerShell di Windows atau Terminal di Mac/Linux), masuk ke folder AiSG, lalu ketik:

```bash
node src/cli.js check-tools
```

Jika `Opengrep`, `Gitleaks`, atau `Trivy` belum ada, minta izin dan jalankan pemasang otomatis:

```bash
node src/cli.js setup
```

*(AiSG selalu bertanya izin Anda sebelum mengunduh program apa pun.)*

### Langkah B: Pasang ke Antigravity (Opsional, 1 Langkah)
Jika memakai Google Antigravity dan ingin memanggil AiSG lewat obrolan atau tombol alat MCP:

```bash
node src/cli.js install-plugin
```

AiSG akan menampilkan folder tujuan lalu meminta persetujuan Anda sebelum menyalin plugin.

---

## 3. Cara Menjalankan Audit Pertama Kali

Untuk memeriksa satu folder proyek di komputer Anda:

```bash
node src/cli.js scan "C:\lokasi\folder-proyek-anda"
```

Atau di Antigravity, cukup katakan: **"Audit keamanan proyek ini pakai AiSG"**.

Setelah selesai, AiSG memberi Anda lokasi dua file laporan yang disimpan aman di folder pusat komputer Anda (`~/.aisg/reports/<nama-proyek>/`):
- `REPORT.md`: laporan bacaan manusia berbentuk **4 blok ringkas**.
- `findings.json`: catatan terstruktur untuk pengecekan ulang.

*(Folder proyek Anda tetap bersih, dan nilai kata sandi asli selalu disamarkan supaya tidak bocor bila laporan Anda bagikan.)*

---

## 4. Cara Membaca Laporan 4 Blok

Buka file `REPORT.md` dan lihat urutannya dari atas:

1. **Blok 1 (Ringkasan Status):**
   - **LOLOS:** Tidak ada celah Kritis atau Tinggi yang terbukti masih terbuka.
   - **DIBLOKIR:** Masih ada celah Kritis atau Tinggi yang terbukti berbahaya, atau salah satu alat wajib gagal selesai. Jangan tayangkan aplikasi sebelum beres.
2. **Blok 2 (Wajib Diperbaiki):** Daftar masalah yang **sudah terbukti nyata**. Ikuti bagian *Cara perbaikan* di setiap poinnya.
3. **Blok 3 (Perlu Dicek Ulang):** Daftar dugaan yang belum pasti. Perlu diperiksa manusia atau dites saat aplikasi berjalan.
4. **Blok 4 (Pengecualian & Riwayat):** Daftar masalah yang ditunda sementara karena alasan mendesak, serta catatan apakah perbaikan sebelumnya sudah terbukti selesai atau memunculkan masalah baru.

---

## 5. Cara Memperbaiki dengan Aman & Tes Ulang

Saat meminta AI membantu memperbaiki temuan:
- Gunakan setelan bawaan **Mode Seimbang (`balanced`)**: perbaikan kecil dirapikan langsung, sedangkan bagian sensitif (login, hak akses, harga, keranjang, pembayaran, database, file rahasia) **wajib menunggu izin Anda dulu** sesudah Anda melihat pratinjau penjelasannya (`fix-plan`).
- Setelah selesai diperbaiki, jalankan tes ulang resmi supaya AiSG membuktikan celah lama benar-benar hilang dan tidak ada masalah baru:

```bash
node src/cli.js verify-fix "C:\lokasi\folder-proyek-anda"
```

---

## 6. Menunda Sementara dengan Pengecualian Berbatas Waktu

Jika sebuah masalah terpaksa belum bisa diperbaiki hari ini karena alasan mendesak, buat file `.aisg-exceptions.json` di folder proyek Anda (contohnya ada di `templates/exceptions/.aisg-exceptions.example.json`) berisi 4 hal wajib: kode temuan, alasan penundaan, nama Anda yang menyetujui, dan tanggal berakhir (`YYYY-MM-DD`).

Begitu melewati tanggal berakhir, AiSG **otomatis mencabut izin tunda** dan mengunci gerbang kembali supaya tidak terlupakan selamanya.

---

## 7. Melihat Riwayat & Memasang Penjaga Otomatis di GitHub

- **Melihat perkembangan keamanan proyek dari awal hingga sekarang:**
  ```bash
  node src/cli.js history "C:\lokasi\folder-proyek-anda"
  ```
- **Memasang penjaga otomatis saat kode dikirim ke GitHub:**
  ```bash
  node src/cli.js init-ci "C:\lokasi\folder-proyek-anda"
  ```
  Tambahkan juga aturan abai dari `templates/gitignore/.aisg.gitignore.example` ke `.gitignore` proyek Anda agar file `.env` dan file rahasia tidak pernah ikut terkirim ke Git.

---

## 8. Hal yang Dilarang Keras

1. **Jangan pernah mengunggah file `.env`, kata sandi, atau kunci pribadi ke Git.**
2. **Jangan pernah mengarahkan perintah uji menyala (`scan-live`) ke website publik atau toko online sungguhan.** Gunakan hanya ke server uji di komputer Anda sendiri (`localhost` / `127.0.0.1`) atau alamat staging milik Anda yang terdaftar resmi.
3. **Jangan menandai celah sudah beres sebelum tes ulang membuktikannya.**

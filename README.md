# AiSG (AI Security Gate)

**AiSG** adalah sistem pemeriksaan keamanan otomatis lintas proyek untuk hasil kerja AI pembuat aplikasi sebelum dipakai orang banyak atau ditayangkan ke server umum.

Baru pertama kali memakai AiSG dan bukan programmer? Baca panduan langkah demi langkah di [docs/PANDUAN-PEMULA.md](docs/PANDUAN-PEMULA.md).

## Syarat Alat di Komputer

AiSG memakai tiga alat pemeriksa otomatis berikut secara penuh (wajib lengkap):
- **Opengrep** (pemeriksa pola kode berbahaya memakai aturan lokal MIT buatan AiSG)
- **Gitleaks** (pencari kata sandi dan kunci rahasia yang tertinggal)
- **Trivy** (pemeriksa cacat keamanan komponen luar dan pengaturan Docker)

Selain itu tersedia dua alat tambahan opsional (Tahap 3):
- **OSV-Scanner** (pemeriksa kerentanan komponen lapisan kedua berbasis basis data OSV; tidak menghalangi audit bila belum dipasang)
- **OWASP ZAP** (pemeriksa aplikasi yang sedang berjalan atau staging lokal melalui jalur pagar pengaman URL)

Selain itu diperlukan **Node.js** versi 20 ke atas.

## Perintah Utama

- Cek apakah seluruh alat wajib dan tambahan sudah terpasang:
  ```powershell
  node src/cli.js check-tools
  ```
- Pasang alat yang belum ada (selalu meminta izin Anda dulu):
  ```powershell
  node src/cli.js setup
  ```
- Pasang AiSG ke folder plugin Antigravity dalam satu langkah (meminta izin dulu):
  ```powershell
  node src/cli.js install-plugin
  ```
- Jalankan pemeriksaan keamanan pada satu folder proyek:
  ```powershell
  node src/cli.js scan "C:\lokasi\proyek-anda"
  ```
- Jalankan pemeriksaan pada aplikasi lokal/staging yang sedang berjalan (hanya `localhost`, `127.0.0.1`, atau host staging di `.aisg-live.json` dengan konfirmasi pemilik):
  ```powershell
  node src/cli.js scan-live "http://127.0.0.1:3000" --target "C:\lokasi\proyek-anda" --mode quick
  ```
- Susun pratinjau rencana perbaikan sesuai mode izin (`strict`, `balanced`, atau `auto`) tanpa menyentuh file sebelum diizinkan:
  ```powershell
  node src/cli.js fix-plan "C:\lokasi\proyek-anda" --fix-mode balanced
  ```
- Tes ulang otomatis sesudah perbaikan untuk membuktikan celah hilang dan cek anti-regresi:
  ```powershell
  node src/cli.js verify-fix "C:\lokasi\proyek-anda"
  ```
- Lihat riwayat audit keamanan proyek dari waktu ke waktu:
  ```powershell
  node src/cli.js history "C:\lokasi\proyek-anda"
  ```
- Salin template penjaga otomatis GitHub Actions ke proyek target (meminta izin dulu):
  ```powershell
  node src/cli.js init-ci "C:\lokasi\proyek-anda"
  ```
- Cek ulang status gerbang (Lolos atau Diblokir) dari file temuan dan catatan pengecualian:
  ```powershell
  node src/cli.js gate "C:\lokasi\proyek-anda" --findings "C:\lokasi\findings.json"
  ```

## Pelayan MCP Bawaan (Untuk Antigravity)

AiSG menyertakan pelayan MCP lokal (`src/mcp/server.js`) yang terdaftar di `mcp_config.json` dengan delapan alat: `aisg_check_tools`, `aisg_scan`, `aisg_scan_live`, `aisg_check_gate`, `aisg_read_report`, `aisg_fix_plan`, `aisg_verify_fix`, dan `aisg_history`.

## Penjaga Otomatis GitHub Actions

Salin template siap pakai di [templates/github-actions/aisg-gate.yml](templates/github-actions/aisg-gate.yml) (atau jalankan `node src/cli.js init-ci "<proyek>"`) untuk menahan penggabungan Pull Request otomatis jika masih ada temuan Kritis atau Tinggi terbukti tanpa pengecualian sah.

## Lokasi Penyimpanan Laporan

Seluruh hasil laporan (`findings.json`, `REPORT.md` 4 blok, dan `history.json`) disimpan di folder pusat terpisah pada komputer Anda:
`~/.aisg/reports/<nama-proyek>/run-<waktu>/`

Folder proyek yang diperiksa tetap bersih dan bebas risiko bocor ke Git.

## Pengecualian Sementara dan Lisensi

- Jika sebuah temuan Kritis atau Tinggi terpaksa ditunda sementara karena alasan mendesak, buat file `.aisg-exceptions.json` di folder proyek mengikuti contoh pada `templates/exceptions/.aisg-exceptions.example.json`. Pengecualian otomatis kedaluwarsa saat melewati tanggal `expires_at`.
- AiSG dirilis terbuka dan gratis di bawah lisensi MIT ([LICENSE](LICENSE)).

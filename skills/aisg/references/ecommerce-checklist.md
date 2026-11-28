# Daftar Periksa Toko Online, Keranjang, dan Pembayaran

Gunakan daftar periksa ini setiap kali proyek memiliki fitur produk, keranjang belanja, kupon/diskon, pesanan, atau pembayaran.

## 1. Integritas Harga dan Nominal Transaksi
- Server wajib menghitung ulang harga satuan, diskon, ongkos kirim, pajak, dan total bayar dari data resmi di database.
- Tolak atau abaikan field `price`, `total`, `totalAmount`, `discount`, atau `currency` yang dikirim langsung dari browser/aplikasi pembeli.
- Jumlah barang (`quantity`) harus divalidasi sebagai bilangan bulat positif (> 0) dan tidak melebihi batas stok yang tersedia.
- Pastikan nominal harga, diskon, atau jumlah barang tidak bisa diisi angka negatif untuk membalikkan tagihan atau menambah saldo.

## 2. Alur Keranjang, Kupon, dan Checkout
- Status pesanan hanya boleh berubah menjadi lunas/terbayar setelah verifikasi nyata dari penyedia pembayaran atau tanda tangan pesan balik yang sah, bukan dari rute sukses yang bisa dipanggil langsung oleh pembeli.
- Batasi pemakaian kupon/promo agar satu kupon tidak bisa dipakai berulang kali melebihi kuota atau ditumpuk tanpa batas.
- Cegah kondisi balapan (race condition) saat memakai saldo kredit, memotong stok, atau menukar kupon dengan pembaruan atomik (`UPDATE ... WHERE stok >= qty`) atau transaksi database dengan penguncian baris (`SELECT ... FOR UPDATE`).
- Pembuatan pesanan, pemakaian saldo, dan pengembalian dana (refund/pembatalan) perlu perlindungan idempotensi agar permintaan bersamaan atau klik ganda tidak menghasilkan potongan atau pengembalian dana berulang kali.

## 3. Kepemilikan Pesanan dan Pengiriman
- Melihat detail pesanan, riwayat transaksi, faktur, resi pengiriman, pembatalan pesanan, maupun konfirmasi penerimaan wajib memverifikasi bahwa pesanan tersebut milik pengguna yang sedang login.
- Pastikan pengguna tidak bisa melihat harga modal, catatan admin, atau data alamat pembeli lain dengan mengubah nomor ID pesanan.

## 4. Keamanan Webhook dan Rahasia Pembayaran
- Setiap jalur penerima pesan balik (webhook) pembayaran wajib memverifikasi tanda tangan kriptografis dari penyedia pembayaran memakai isi permintaan mentah (raw body), bukan objek JSON yang sudah diurai ulang, dengan perbandingan aman terhadap serangan waktu (`timingSafeEqual`).
- Jalur webhook harus menolak permintaan yang tidak memiliki tanda tangan atau memakai kunci lama yang tidak cocok, serta menyimpan `event_id` agar pengiriman ulang peristiwa yang sama bersifat idempoten dan tidak memproses pesanan dua kali.
- Kunci rahasia penyedia pembayaran (`secret key`, `webhook secret`) hanya boleh berada di variabel lingkungan server, tidak pernah dikirim ke browser.

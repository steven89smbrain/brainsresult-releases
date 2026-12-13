# 10. Business

> **Beta** sejak versi 0.9.7. Laporkan bila ada angka atau jurnal yang terasa salah: [buat issue](https://github.com/steven89smbrain/brainsresult-releases/issues/new/choose).

Business adalah pembukuan untuk usaha jasa, dagang, dan produksi: penawaran, faktur, pembayaran, pembelian, stok, dan laporan keuangan. Anda cukup mencatat **kejadian usaha**; jurnal akuntansinya (debit / kredit) dibuat otomatis.

Business cocok untuk usaha **non-PKP** (tanpa PPN) dengan satu mata uang, yaitu mata uang dasar Finance.

## Gambaran singkat

| Kejadian di usaha | Yang Anda klik | Yang tercatat otomatis |
|---|---|---|
| Pelanggan minta harga | *Quotes* → *New quote* | Belum ada (penawaran belum mengubah pembukuan) |
| Pekerjaan selesai / barang dikirim | *Invoices* → *New invoice* → *Issue…* | Piutang, pendapatan, stok keluar, HPP |
| Pelanggan membayar | Buka faktur → *Record payment…* | Kas / bank, PPh yang dipotong pelanggan, piutang berkurang |
| Anda membeli barang dari pemasok | *Purchases* → *Bills* → *New bill* | Stok masuk, utang ke pemasok |
| Anda membayar biaya (listrik, sewa) | *Purchases* → *Bills* → tab *Expenses* → *New expense* | Biaya, kas / bank keluar |
| Anda membayar pemasok | *Purchases* → *Supplier payments* → *Pay supplier* | Utang berkurang, kas / bank keluar |

Menu *Accounting* (Journal, Accounts, Periods) jarang dipakai: untuk saldo awal, koreksi, dan tutup buku.

## Hari pertama: persiapan sekali saja

1. Rail kiri → **Business** → *Settings*.
   - *Your business*: nama, alamat, dan kontak yang dicetak di faktur.
   - *Tax withheld by customers*: bila pelanggan Anda memotong pajak, *+ Add a kind*, misalnya `PPh 23` dengan `2` %. Klik *Save*.
2. *Products & services*: daftarkan yang Anda jual.
   - **Service** untuk jasa (mis. *Desain logo*, satuan `proyek`).
   - **Goods (kept in stock)** untuk barang yang disimpan dan dihitung stoknya.
   - Isi nama, satuan, dan harga, lalu klik *Add*.
3. *Customers*: ketik nama pelanggan, lalu klik *Add customer*. Pemasok ditambahkan di *Purchases* → *Suppliers*.
4. **Saldo awal** (bila usaha sudah berjalan sebelum memakai BrainsResult):
   - Buka *Accounting* → *Journal* → *Opening balances…*.
   - Isi tanggal mulai, uang di kas / bank, dan piutang / utang yang masih ada.
   - Klik *Balance* agar selisihnya masuk ke *Opening balance equity*, lalu *Post entry*.

## Usaha jasa: dari penawaran sampai lunas

1. **Penawaran**:
   - *Quotes* → *New quote* → pilih pelanggan dan baris jasa → *Save draft* → *Send…*.
   - Saat pelanggan setuju, tandai *Accepted*, lalu klik *Make invoice*.
2. **Faktur**:
   - Dari penawaran, atau langsung lewat *Invoices* → *New invoice*. Periksa barisnya, lalu klik *Issue…*.
   - Faktur mendapat nomor (mis. `INV-2026-0001`) dan **tidak bisa diubah lagi**. Perbaikan dilakukan dengan nota kredit atau *Void*.
   - *Save PDF…* menyimpan faktur untuk dikirim ke pelanggan.
3. **Pembayaran**:
   - Di faktur klik *Record payment…*, lalu pilih tanggal dan akun penerima (*Into*).
   - Bila pelanggan memotong PPh, pilih jenisnya di *Tax withheld by the customer*. BrainsResult menghitung jumlah yang dipotong dan yang diterima.
   - Satu pembayaran bisa melunasi beberapa faktur pelanggan yang sama. Kuitansi (`RCV-…`) bisa disimpan sebagai PDF.
4. **Nota kredit** (potongan harga atau pembatalan sebagian setelah faktur terbit):
   - Di faktur klik *New credit note for this customer*, isi jumlahnya, lalu *Issue…*.
   - Terapkan nota kredit itu ke faktur yang masih terbuka dengan *Apply*.

**Uang muka (DP)**: uang yang dibayar pelanggan sebelum ada faktur, atau kelebihan bayar.
- Terima DP: di halaman pelanggan (bagian *Advances*) atau di penawaran klik *Receive advance…*, isi *Kept as advance*.
- Pelanggan bayar lebih dari fakturnya: di *Record payment* isi sisanya di *Kept as advance*.
- Pakai DP untuk faktur: di faktur yang sudah terbit klik *Apply advance…*. Faktur PDF menulis *Less advance received* (*Dikurangi uang muka*).
- DP batal: di halaman pelanggan klik *Refund…*, pilih akun yang dipakai untuk mengembalikan.

Faktur yang lewat jatuh tempo muncul di *Home* (umur piutang) dan sebagai notifikasi.

**Catat waktu kerja** (jasa per jam): *Time* mencatat jam kerja per pelanggan. Waktu yang belum ditagih bisa dimasukkan ke faktur.

## Usaha dagang: barang dan stok

- **Barang masuk** lewat tagihan pemasok:
  - *Purchases* → *Bills* → *New bill* → pilih pemasok dan barang → *Issue bill*.
  - Stok bertambah dan nilainya dihitung dengan **rata-rata bergerak**.
- **Barang keluar** saat faktur terbit:
  - Stok berkurang dan **HPP** (harga pokok penjualan) tercatat otomatis.
  - Faktur ditolak bila stok tidak cukup.
- **Satuan beli** berbeda dengan satuan jual (mis. beli per *ekor*, pakai per *potong*):
  - Di *Products & services*, ubah barangnya dan isi *Bought in* `ekor` = `4` potong.
  - Tagihan lalu bisa diisi per ekor.
- **Stok opname**:
  - *Products & services* → tab *Stock* → *Count stock…*, lalu isi jumlah hasil hitungan.
  - Selisihnya dicatat sebagai *Stock differences*.
  - Barang rusak atau hilang dicatat lewat *Adjust stock…*.

## Pembelian dan biaya

- **Tagihan** (*Bills*): pembelian dari pemasok yang dibayar nanti, sehingga menjadi utang.
- **Biaya** (*Expenses*): pengeluaran yang langsung dibayar dari kas / bank, seperti listrik, sewa, atau bensin. Klik *Record expense*.
- **Bayar pemasok** (*Supplier payments* → *Pay supplier*): melunasi satu atau beberapa tagihan. Bila Anda memotong PPh dari pemasok, isi di *Tax we withhold*.
- **DP ke pemasok**: di halaman pemasok klik *Pay ahead…* (atau isi *Paid ahead* di *Pay supplier*). Pakai di tagihan dengan *Apply advance…*; bila pemasok mengembalikannya, klik *Returned…*.

## Produk dari bahan: resep, formula *(Pro)*

Untuk usaha yang menjual hasil olahan: warung dan restoran (resep), apotek racikan, usaha kimia atau pabrik (formula).

- Di *Products & services*, produk jenis *Service* bisa diberi **Materials**: bahan apa saja dan berapa banyak per satuan jual. Contoh menu *Nasi ayam goreng*: *Ayam* 1 potong + *Beras* 0,15 kg.
- Setiap satuan yang terjual memotong stok bahan secara otomatis. Stok bahan boleh minus; tagihan berikutnya akan meluruskannya.
- *Reports* → **Material cost**: biaya bahan dibanding penjualan per akun pendapatan (di dunia kuliner disebut *food cost*), dengan tanda *Too high* bila melewati batas di *Settings* → *Material cost limits*.
- *Reports* → **Material usage**: berapa bahan yang dibeli, terpakai, dan seharusnya tersisa. Bandingkan dengan hitungan fisik.
- **Cabang** *(Pro)*: tambahkan di *Settings* → *Branches*. Penjualan, laba rugi, dan biaya bahan lalu bisa dilihat per cabang.

## Akhir bulan

1. *Reports* menyediakan laporan berikut:
   - *Sales*: penjualan per bulan, pelanggan, dan jasa.
   - *Profit & loss*: laba rugi.
   - *Balance sheet*: neraca.
   - *Receivables* / *Payables*: piutang dan utang menurut umurnya.
   - *Cash & bank*: arus kas dan bank.
   - *Tax withheld*: PPh yang dipotong, beserta bukti potong yang belum diterima.
   - *Ledger*, *Journal*, dan *Trial balance*: untuk akuntan.

   Pilih periodenya di atas laporan.
2. **Tutup buku**:
   - *Accounting* → *Periods* → *Close the books through* bulan yang sudah selesai → *Close*.
   - Setelah ditutup, tidak ada transaksi baru atau perubahan bertanggal di bulan itu.
   - Bila perlu koreksi, gunakan *Reopen…* dengan alasan; alasannya tercatat.
3. **Backup** workspace (lihat [Backup & pindah komputer](05-backup.md)).

## Faktur berulang dan tampilan dokumen *(Pro)*

- *Invoices* → tab *Recurring* → *New recurring invoice*: faktur bulanan atau tahunan (mis. retainer, sewa) dibuat otomatis, sebagai draf atau langsung terbit.
- *Settings* → tab *Templates*: warna, huruf, ukuran kertas, kolom, syarat pembayaran, rekening tujuan, dan tanda tangan. Logo usaha diatur di *Settings*.

## Bekerja dalam tim *(Team)*

Pada workspace di server (lihat [Dipakai bersama di kantor](06-kantor.md)):

- **Peran**: setiap orang bisa diberi peran Business di *Settings* → tab *Roles*, mis. *Sales* (membuat faktur), *Billing* (mencatat pembayaran), atau *Accountant*. Peran bisa dibatasi ke cabang tertentu. Anggota **tanpa peran hanya bisa melihat**.
- **Batas diskon** per peran berlaku untuk faktur dan penawaran.
- **Persetujuan**: diskon besar, void, dan penghapusan piutang bisa diatur agar menunggu persetujuan (*Approvals*).
- **Audit log** mencatat siapa mengubah apa.

## Edisi

| | Free | Pro / Team |
|---|---|---|
| Penawaran, faktur, nota kredit, pembayaran, pembelian, stok, jurnal, tutup buku, laporan | ✅ tanpa batas | ✅ |
| Logo dan templat dokumen sendiri, faktur berulang | — | ✅ |
| Bahan per produk (resep / formula), Material cost, Material usage, cabang kedua | — | ✅ |
| Ekspor laporan ke CSV / Excel | — | ✅ |
| Peran, persetujuan, audit log | — | Team |

Bila lisensi berakhir, semua yang sudah dibuat tetap ada dan tetap berjalan. Yang terkunci hanya membuat atau mengubah fitur Pro.

## Istilah singkat

| Istilah | Artinya |
|---|---|
| Piutang (*receivable*) | Uang yang belum dibayar pelanggan |
| Utang (*payable*) | Uang yang belum Anda bayar ke pemasok |
| HPP (*cost of goods sold*) | Harga pokok barang yang terjual |
| Nota kredit (*credit note*) | Pengurang faktur yang sudah terbit |
| Uang muka (*advance*, DP) | Uang yang dibayar sebelum ada faktur / tagihan; dipakai kemudian atau dikembalikan |
| *Void* | Membatalkan dokumen terbit; jurnalnya dibalik, nomornya tetap tercatat |
| Tutup buku (*close period*) | Mengunci bulan yang sudah selesai |
| Saldo awal (*opening balance*) | Posisi uang, piutang, utang, dan stok saat mulai memakai BrainsResult |

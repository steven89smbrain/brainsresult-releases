# Pernyataan Privasi — BrainsResult

**Versi 1.0 · berlaku sejak <tanggal rilis>**

*English version below.*

**Ringkas: BrainsResult tidak mengirim data kerja Anda kepada Kami.** Tidak ada iklan dan tidak ada telemetri. Akun BrainsResult hanya diperlukan untuk membeli; edisi Free dipakai tanpa akun.

### Di aplikasi

| Data | Disimpan di | Dikirim ke |
|---|---|---|
| Tugas, catatan, file, keuangan, pengguna | Komputer Anda, atau server database / penyimpanan file (MySQL, S3, WebDAV, folder jaringan) yang **Anda** pilih | Hanya ke server yang Anda atur |
| Password | Hanya hash (scrypt) di database Anda; password server / penyimpanan dan tanda masuk akun BrainsResult dienkripsi Windows di komputer Anda | Tidak ke mana pun |
| Log aplikasi | `%APPDATA%\BrainsResult\logs` di komputer Anda, tanpa password, alamat server atau nama pengguna | Tidak ke mana pun, kecuali Anda sendiri menyalinnya ke laporan masalah |

**Koneksi internet yang dibuat aplikasi:**
- **Pemeriksaan pembaruan** ke GitHub (halaman rilis BrainsResult): GitHub menerima alamat IP dan versi aplikasi, seperti saat Anda membuka situs web. Versi Microsoft Store tidak memeriksa GitHub; pembaruannya datang dari Microsoft Store.
- **Server yang Anda atur sendiri** (database, penyimpanan file).
- **Server lisensi BrainsResult** (`brainsresult.com`), hanya bila Anda memakai lisensi berbayar, trial, atau masuk dengan akun BrainsResult. Yang dikirim: license key atau kode aktivasi, ID perangkat (acak, dibuat aplikasi), ID instalasi koneksi server, nama komputer (agar Anda mengenalinya di halaman akun), dan email akun saat masuk. Tidak ada data kerja yang dikirim.
- **Laporan masalah** membuka halaman GitHub di browser Anda; isi laporan Anda yang menentukan.

### Di website dan server lisensi (pembeli)

| Data | Untuk | Disimpan |
|---|---|---|
| Email akun, bahasa | Masuk dengan kode, kuitansi, pengingat perpanjangan | Selama akun ada |
| Order: paket, jumlah, waktu, status pembayaran, nomor transaksi dari penyedia pembayaran | Lisensi dan bukti penjualan | 10 tahun (kewajiban dokumen pajak) |
| Lisensi, ID perangkat, ID instalasi, nama komputer, waktu terakhir terlihat | Membatasi jumlah komputer / koneksi, menampilkannya di halaman akun | Selama lisensi ada; komputer yang dilepas dihapus |
| Alamat IP | Pembatasan percobaan masuk dan keamanan | Di log server, paling lama 30 hari |

**Data pembayaran** (kartu, rekening, e-wallet) diisi di halaman DOKU dan **tidak pernah melewati server Kami**.

**Pihak yang membantu Kami:** DOKU (pembayaran), Brevo (pengiriman email), DigitalOcean (server di Singapura), Backblaze (backup harian terenkripsi). Mereka hanya menerima data yang diperlukan untuk tugasnya. Kami tidak menjual atau membagikan data kepada pihak lain.

**Hak Anda:** melihat akun, lisensi, order, dan komputer yang memakainya di halaman akun; melepas komputer dan mengeluarkan aplikasi yang masuk; meminta data akun diperbaiki atau dihapus lewat support@brainsresult.com. Catatan order yang wajib disimpan untuk pajak tetap disimpan sampai masa simpannya berakhir.

Pertanyaan: support@brainsresult.com atau halaman [Issues](https://github.com/steven89smbrain/brainsresult-releases/issues).

---

# Privacy Statement — BrainsResult

**Version 1.0 · effective <release date>**

**In short: BrainsResult does not send your work data to Us.** There is no advertising and no telemetry. A BrainsResult account is only needed to buy; the Free edition is used without an account.

### In the app

| Data | Stored on | Sent to |
|---|---|---|
| Tasks, notes, files, finances, users | Your computer, or the database server / file storage (MySQL, S3, WebDAV, network folder) **you** choose | Only the servers you set up |
| Passwords | Only a hash (scrypt) in your database; server / storage passwords and the BrainsResult account sign-in encrypted by Windows on your computer | Nowhere |
| App log | `%APPDATA%\BrainsResult\logs` on your computer, without passwords, server addresses or user names | Nowhere, unless you copy it into a problem report |

**Internet connections the app makes:**
- **Update checks** to GitHub (the BrainsResult release page): GitHub receives your IP address and the app version, as when you visit a website. The Microsoft Store version does not check GitHub; it is updated by the Microsoft Store.
- **Servers you set up yourself** (database, file storage).
- **The BrainsResult license server** (`brainsresult.com`), only when you use a paid license, a trial, or sign in with a BrainsResult account. It receives: the license key or activation code, a device id (random, made by the app), the installation id of a server connection, the computer's name (so you recognise it on your account page), and the account e-mail when signing in. No work data is sent.
- **Problem reports** open a GitHub page in your browser; what you write is up to you.

### On the website and license server (buyers)

| Data | Used for | Kept |
|---|---|---|
| Account e-mail, language | Sign-in codes, receipts, renewal reminders | As long as the account exists |
| Orders: plan, amount, time, payment status, the payment provider's transaction number | Licenses and proof of sale | 10 years (tax record keeping) |
| Licenses, device ids, installation ids, computer names, last seen | Limiting computers / connections, showing them on your account page | As long as the license exists; removed computers are deleted |
| IP addresses | Sign-in attempt limits and security | In server logs, at most 30 days |

**Payment details** (card, bank account, e-wallet) are entered on DOKU's page and **never pass through Our server**.

**Who helps Us:** DOKU (payments), Brevo (sending e-mail), DigitalOcean (server in Singapore), Backblaze (encrypted daily backups). They receive only the data their task needs. We do not sell or share data with anyone else.

**Your rights:** see your account, licenses, orders and the computers using them on your account page; remove computers and sign apps out; ask for your account data to be corrected or deleted at support@brainsresult.com. Order records that must be kept for tax purposes are kept until that period ends.

Questions: support@brainsresult.com or the [Issues](https://github.com/steven89smbrain/brainsresult-releases/issues) page.

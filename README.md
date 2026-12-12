# BrainsResult

Aplikasi desktop untuk **tugas, catatan, file dan keuangan** dalam satu tempat — untuk pribadi maupun tim kantor (dengan server database bersama).

> **Versi beta (0.9.x).** Gratis untuk dicoba. Fitur dan edisi masih bisa berubah sebelum versi 1.0; data Anda tetap aman di komputer atau server Anda sendiri. Kami sangat berterima kasih atas laporan masalah dan saran.

📖 **[Panduan pengguna](https://brainsresult.com/panduan/)** di brainsresult.com (sumbernya folder [docs/](docs/README.md) di repo ini)

## Unduh

➡️ **[Unduh versi terbaru](../../releases/latest)** — pilih file `BrainsResult-<versi>-setup.exe` di bagian *Assets*.

| | |
|---|---|
| Sistem | Windows 10 / 11, 64-bit |
| Ruang disk | ± 500 MB |
| Internet | Tidak wajib untuk edisi Free. Dipakai untuk update otomatis dan aktivasi lisensi |

## Instalasi

1. Jalankan file `…-setup.exe` yang diunduh.
2. Bila muncul **"Windows protected your PC"** (SmartScreen), klik **More info → Run anyway**. Peringatan ini muncul pada aplikasi baru yang belum banyak diunduh.
3. Ikuti langkah instalasi, lalu buka BrainsResult. Wizard pertama kali membantu memilih tempat data (komputer ini atau server database kantor).

Data Anda disimpan di folder yang Anda pilih, **bukan** di folder program, sehingga update atau install ulang tidak menghapusnya.

## Update

BrainsResult memeriksa versi baru secara otomatis, mengunduhnya di belakang layar, lalu memasangnya saat aplikasi dibuka ulang. Riwayat perubahan setiap versi ada di halaman **[Releases](../../releases)**.

Pada kantor yang memakai server database bersama, perbarui semua komputer ke versi yang sama.

## Edisi selama beta

| | Tanpa lisensi (Free) | Dengan lisensi beta |
|---|---|---|
| Tasks, Notes, Attachments, Finance, backup | ✅ | ✅ |
| Workspace di komputer ini | 2 aktif | Tanpa batas |
| Server database kantor (MySQL) | Hanya bisa dilihat | ✅ sesuai jumlah pengguna di lisensi |
| Fitur tim (akses per orang, peran Viewer, kunci edit, komentar, penanggung jawab) | — | ✅ (lisensi Team) |
| Vault, brankas rahasia (Beta) | 25 item per workspace | Tanpa batas + file (Pro); koleksi bersama (Team) |
| Business, pembukuan usaha (Beta) | Tanpa batas | + logo & templat, faktur berulang, bahan per produk, cabang kedua, CSV (Pro); peran & persetujuan (Team) |

Butuh lisensi beta untuk mencoba server kantor atau fitur tim? [Buat issue](../../issues/new/choose) dengan judul *Lisensi beta*, sebutkan **installation id** (Manage workspaces → License → *Copy installation id*) atau **device id**. Jangan cantumkan data pribadi lain.

## Bantuan

| Keperluan | Tempat |
|---|---|
| Panduan | [brainsresult.com/panduan](https://brainsresult.com/panduan/) |
| Pertanyaan & diskusi | [Issues](../../issues) |
| Laporan masalah (bug) | [Buat issue](../../issues/new/choose) — **jangan** cantumkan data pribadi, data keuangan, password atau kunci lisensi |
| Celah keamanan | Lihat [SECURITY.md](SECURITY.md) — laporkan secara privat. Rancangan keamanan Vault untuk ditinjau: [security/vault](security/vault/README.md) |

## Lisensi

BrainsResult adalah perangkat lunak berbayar dengan edisi **Free**. Repo ini hanya berisi file rilis dan tempat laporan pengguna; kode sumbernya tidak publik. Syarat penggunaan: [EULA](https://brainsresult.com/eula/) · Privasi: [Pernyataan Privasi](https://brainsresult.com/privasi/) (sumber teks dan riwayat versinya: [EULA.md](EULA.md), [PRIVACY.md](PRIVACY.md)) · Komponen open-source: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

# 9. Vault (brankas rahasia) — Beta

Vault menyimpan password, kartu, rekening bank, API key, akses server, catatan rahasia dan file **terenkripsi di komputer Anda sebelum disimpan**, juga bila datanya ada di server kantor. Tanpa master password Anda, tidak ada yang bisa membukanya: tidak admin server, tidak rekan kerja, tidak developer BrainsResult.

> **Beta:** enkripsinya sudah ditinjau secara internal tetapi **belum diaudit pihak luar**. Rancangan keamanannya terbuka untuk ditinjau siapa saja: [security/vault](https://github.com/steven89smbrain/brainsresult-releases/tree/main/security/vault). Hanya ada di aplikasi desktop.

## Menyiapkan

1. Buka **Vault** di rail kiri → *Set up your vault*.
2. Pilih **master password**: minimal 10 karakter dan cukup kuat. Beberapa kata acak lebih mudah diingat dan sulit ditebak. Master password terpisah dari password sign-in dan **tidak bisa di-reset siapa pun**.
3. Simpan **kode pemulihan** (`BRV-…`) yang tampil sekali, di tempat aman di luar komputer ini. Hanya kode ini yang bisa membuka brankas bila master password lupa.

Lupa master password: layar terkunci → *Use your recovery code* → kode + master password baru. Anda mendapat kode pemulihan baru; yang lama tidak berlaku lagi.

## Item

- *New item*: Login, Card, Bank account, API key, Server, Secure note, Other. Field bisa ditambah dan dihapus.
- Rahasia tampil sebagai titik sampai *Show* (tersembunyi lagi setelah 20 detik). *Copy* menyalin; clipboard dikosongkan setelah 30 detik bila masih berisi rahasia itu, dan Windows diminta tidak menyimpannya di riwayat clipboard (`Win V`).
- Ikon generator membuat password atau passphrase acak; saat mengedit tampil kekuatan password.
- **History**: 5 versi sebelumnya per item, bisa dilihat dan dipulihkan. **Trash**: item terhapus bisa dipulihkan selama 30 hari.
- **Password health**: password lemah dan yang dipakai lebih dari sekali.
- **Files** (Pro): file dienkripsi sebelum disimpan. *Save a copy…* menulis salinan **tidak terenkripsi** ke tempat yang Anda pilih.
- **Ask for the master password** (saat mengedit item): master password diminta setiap kali rahasia item itu ditampilkan, disalin, atau filenya disimpan. Mematikannya juga meminta master password.
- **Don't allow copying**: rahasia item itu hanya bisa ditampilkan, tidak disalin (tertulis *Show only, no copying*).
- Item bisa ditautkan ke tugas, proyek dan klien (*Secrets* di detail tugas); judulnya hanya tampil saat brankas terbuka.

## Terkunci otomatis

Brankas terkunci saat tidak dipakai 10 menit (bisa diubah), saat Windows dikunci atau sleep, 1 menit setelah jendela disembunyikan ke tray, saat pindah workspace atau sign-out, dan dengan `Ctrl Shift L`. Selama halaman Vault terbuka, tangkapan dan berbagi layar menampilkan jendela hitam (bisa dimatikan di *Settings*).

Di *Settings* → *Locking* dan *Copying and screen* (berlaku untuk komputer ini):

- **Lock when minimized**: terkunci begitu jendela diminimalkan. **Lock when in another window**: terkunci setelah sekian lama Anda bekerja di program lain.
- **Lock after copying**: terkunci saat rahasia yang disalin dikosongkan dari clipboard, jadi masih ada waktu untuk menempelnya.
- **Never copy secrets on this computer**: rahasia hanya bisa ditampilkan.

*Quick unlock* (mati secara bawaan) membuka lagi tanpa master password selama 1 / 8 / 24 jam, paling banyak 5 kali. Ini melindungi dari pengguna Windows lain, **bukan** dari program jahat di akun Anda sendiri.

## Perlindungan tambahan

- **Key file** (Pro dan Team): *Settings* → *Key file* → *Add a key file…* membuat file `.brkey`. Sesudahnya brankas hanya terbuka dengan master password **dan** file itu. Simpan file di flashdisk atau tempat lain di luar komputer ini, dan buat cadangannya: bila file hilang, hanya kode pemulihan yang bisa membuka brankas (sekaligus melepas key file). Menambah key file mematikan *Quick unlock*. *Remove the key file* melepasnya lagi.
- **Key strength**: *Settings* → *Key strength* mengatur seberapa berat master password diolah: *Standard* (128 MB, ± ½ detik), *Strong*, *Very strong*, *Maximum* (1 GB, ± 4 detik). Makin tinggi makin sulit ditebak dengan komputer lain, tetapi membuka brankas sedikit lebih lama. Pilih yang masih nyaman di komputer paling lambat yang Anda pakai.

## Dipakai bersama tim (lisensi Team, server kantor dengan sign-in)

- *New shared collection* → tambah orang dengan peran **View** (melihat dan menyalin), **Edit** atau **Manage** (juga mengatur orang). Orang itu harus sudah menyiapkan brankasnya.
- **Cocokkan sidik jari** orang itu (tampil di dialog) dengan yang ia lihat di Vault → *Settings*, lewat telepon atau tatap muka. Ini memastikan tidak ada yang menukar kuncinya di server.
- Koleksi bersama bisa mewajibkan cek sidik jari (*Require a fingerprint check before sharing*): orang baru hanya bisa ditambahkan setelah sidik jarinya dicocokkan.
- **Vault rules** (administrator, *Manage workspaces* → *Users*): aturan untuk semua orang di server kantor, misalnya batas waktu terkunci, *Lock when minimized*, *Quick unlock* dan ekspor tidak terenkripsi boleh atau tidak, kekuatan kunci terendah, dan wajib key file. Aturan tim selalu menang bila lebih ketat dari pengaturan komputer.
- **Access log** mencatat siapa melihat, menyalin dan mengubah item (tanpa isinya).
- **Mengeluarkan orang** membuat kunci baru untuk seluruh koleksi dan menampilkan daftar item yang pernah ia buka. Yang sudah ia lihat tidak bisa ditarik kembali: ganti password aslinya.

## Impor, ekspor, backup

- *Settings* → *Import…*: CSV dari Bitwarden, 1Password, Chrome / Edge, atau file `.brvault`. Setelah impor CSV, pindahkan file CSV itu ke Recycle Bin lalu kosongkan.
- *Export…*: **Encrypted (.brvault)** dengan password file sendiri, atau CSV teks biasa (hanya setelah master password; siapa pun bisa membaca file itu).
- Backup workspace ikut membawa brankas dalam keadaan terenkripsi. Dipulihkan di komputer atau server lain, setiap orang membukanya sekali dengan **master password lamanya**.

## Edisi

| Free | Pro | Team |
|---|---|---|
| Brankas pribadi, 25 item per workspace | Item tanpa batas, file di item, key file | Ditambah koleksi bersama, peran, access log, Vault rules |

## Yang tetap terlihat tanpa master password

Siapa pun yang bisa membaca database melihat jumlah dan jenis item, kapan dibuat atau diubah dan oleh siapa, anggota koleksi, tautan ke pekerjaan, access log dan ukuran file. Isi, judul, nama koleksi, riwayat dan file selalu terenkripsi.

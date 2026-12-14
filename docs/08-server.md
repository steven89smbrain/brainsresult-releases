# 8. Server sendiri di VPS

Server BrainsResult sendiri untuk tim Anda, di VPS yang Anda sewa (mis. DigitalOcean). BrainsResult memasang semuanya sendiri: database MySQL terenkripsi, penyimpanan file, firewall, perlindungan dari tebakan password, backup malam terenkripsi, dan update keamanan otomatis. Anda tidak perlu mengetik perintah server.

[English version](08-server.en.md)

## Yang dibutuhkan

- VPS baru dan kosong: **Ubuntu 26.04 LTS** (atau lebih baru), x86-64, memori **1 GB** atau lebih (± US$6 / bulan di DigitalOcean). Cukup untuk sekitar 10 orang.
- BrainsResult di Windows (versi terbaru).
- **Lisensi Team** untuk dipakai bersama (bisa dicoba 14 hari): lihat [Lisensi untuk server](06-kantor.md#lisensi-untuk-server).

## Memasang dari aplikasi (± 15 menit)

1. *Manage workspaces* → *Connections* → **Set up a server…**. Klik **Copy** di kotak kunci SSH.
2. Di DigitalOcean: **Create → Droplets**, pilih **Ubuntu 26.04 LTS**, *Basic* **1 GB**, region terdekat. Di *Authentication* pilih **SSH Key → New SSH Key**, tempel kunci tadi, lalu **Create Droplet**. Tunggu sampai berjalan, salin **alamat IP**-nya.
   Penyedia lain juga bisa: buat server Ubuntu 26.04 dengan kunci SSH tadi. Bila user SSH-nya bukan `root`, ubah di *Change the SSH user* (user itu harus boleh `sudo` tanpa password).
3. Di BrainsResult: tempel alamat IP → **Connect**. Aplikasi menampilkan sistem, memori, dan **sidik jari server** (`SHA256:…`). Untuk memastikan Anda tersambung ke server Anda sendiri: buka konsol droplet (droplet → *Console*), jalankan `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, dan bandingkan bagian `SHA256:…`. Harus sama persis.
4. **Install BrainsResult server.** Langkahnya tercentang satu per satu (5–10 menit). Server baru biasanya memasang update-nya sendiri dulu, jadi pada awalnya bisa ada jeda. Bila koneksi terputus, BrainsResult menyambung lagi sendiri. Bila dialog tertutup, buka lagi *Set up a server…* dengan alamat yang sama: pemasangan diikuti lagi, tidak diulang dari awal.
5. **Kunci backup.** Salin kunci yang tampil ke password manager Anda. Hanya kunci ini yang bisa membuka backup server, dan kunci ini dihapus dari server setelah Anda mencentang *I saved the backup key somewhere safe*.
6. **Administrator.** BrainsResult menghapus kuncinya dari server, lalu membuka *Connect to a database server* dengan kode setup yang sudah terisi. Isi nama, username dan password Anda serta workspace pertama → **Set up and connect**.
7. *Manage workspaces* → *License*: pasang lisensi Team.

## Mengundang orang

1. *Manage workspaces* → *Users* → tambahkan orang itu → **Invite code**. Satu kode untuk satu orang, berlaku sekali.
2. Kirim kode itu lewat jalur pribadi (bukan grup).
3. Di komputernya: *Manage workspaces* → *Connections* → *Connect to a database server* → **With a code** → tempel kode, lalu login dengan akunnya.

Bila seseorang dinonaktifkan atau dihapus di *Users*, aksesnya ke server ikut dicabut.

## Keamanan yang sudah terpasang

- Database dan file hanya bisa dibuka lewat koneksi **terenkripsi**, dengan sertifikat milik server Anda sendiri. Kode undangan membawa sidik jari sertifikat itu, jadi aplikasi tidak bisa ditipu server lain.
- Setiap komputer punya akun database sendiri. Tidak ada password bersama.
- Password yang ditebak berulang kali dari internet membuat alamat itu diblokir sementara (fail2ban).
- Update keamanan Ubuntu dipasang otomatis.
- Backup terenkripsi setiap malam di server.

## Perintah di server (opsional)

Lewat konsol droplet, `sudo brainsresult-server <perintah>`:

| Perintah | Gunanya |
|---|---|
| `status` | Kesehatan server: layanan, disk, sertifikat, backup terakhir |
| `allow <ip>` | Hanya alamat itu (mis. IP kantor) yang boleh tersambung; `allow --any` membuka lagi. Pakai hanya bila kantor punya **IP tetap**: dengan internet yang IP-nya berganti (kebanyakan internet rumah dan HP), biarkan terbuka. Server tetap aman tanpanya (koneksi terenkripsi, akun database per komputer, fail2ban) |
| `backup` | Membuat backup sekarang |
| `restore <file>` | Memulihkan backup (meminta kunci backup). Di server baru: administrator lalu memakai kode setup dan masuk dengan akun lamanya; orang lain mendapat *Invite code* baru |
| `code` | Kode setup baru untuk administrator pertama (24 jam, sekali pakai) |
| `update` | Memasang versi server terbaru (tanda tangan diperiksa, backup dibuat dulu). Sejak Server 0.9.2 |
| `harden-ssh` | SSH hanya menerima kunci, bukan password; `harden-ssh --undo` mengembalikan. Jalankan hanya setelah kunci SSH Anda terpasang. Sejak Server 0.9.2 |

## Memasang lewat baris perintah (cadangan)

Bila tidak bisa memakai aplikasi: di konsol server baru, jalankan baris dari rilis server terbaru (halaman [Releases](https://github.com/steven89smbrain/brainsresult-releases/releases), rilis *Server x.y.z*). Baris ini memeriksa sidik jari installer sebelum menjalankannya, dan installer memeriksa tanda tangan paketnya:

```
curl -fsSLo br.sh https://github.com/steven89smbrain/brainsresult-releases/releases/download/server-v0.9.2/install.sh && echo "8a57e0dcb6d8d99c5bc382b1abbf2e653bc8094f15f607afa90c9139a92d09a8  br.sh" | sha256sum -c - && sudo bash br.sh
```

Di akhir, installer mencetak **kode setup** (`brs1-…`). Di BrainsResult: *Connect to a database server* → **With a code** → tempel kode itu. Kunci backup: `sudo brainsresult-server backup-key`, simpan, lalu `sudo brainsresult-server backup-key --saved`.

## Catatan

- Gunakan VPS khusus untuk BrainsResult. Installer menolak server yang sudah berisi database atau web server lain.
- Biaya VPS dibayar ke penyedia VPS, bukan ke BrainsResult.
- Ada masalah? [Buat issue](https://github.com/steven89smbrain/brainsresult-releases/issues/new/choose); lampirkan isi `~/.brainsresult-setup/install.log` dari server (tanpa password).

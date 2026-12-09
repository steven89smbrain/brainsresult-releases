## Baru

- `brainsresult-server update`: memasang versi server yang lebih baru langsung dari server, dengan tanda tangan diperiksa dan backup dibuat dulu. Versi yang lebih lama ditolak.
- `brainsresult-server harden-ssh`: SSH hanya menerima kunci, bukan password (`--undo` mengembalikan). Ditolak selama akun belum punya kunci SSH.
- Aplikasi bisa mengganti password database dan file komputernya sendiri di server (*Connection settings* → *Renew now*, dan otomatis setiap 90 hari). Perlu aplikasi versi berikutnya.

## Perbaikan

- Backup dan restore tidak lagi gagal untuk data di atas ± 480 MB di VPS 1 GB (folder sementara sekarang di disk, bukan di memori).
- Setelah restore berhasil, kunci backup tidak lagi tertinggal di server dan perintahnya tidak lagi keluar dengan error.
- Restore kini mengembalikan data persis seperti saat backup: workspace dan tabel yang dibuat sesudahnya ikut hilang.
- Restore ke **server baru**: kode setup meminta administrator masuk dengan akun lamanya (sebelumnya meminta membuat administrator baru), dan restore menjelaskan langkah berikutnya.
- `status` kini memperingatkan bila SSH masih menerima password.
- Menjalankan installer lagi mempertahankan port yang dipilih saat pertama dipasang.

## Memperbarui dari 0.9.1

Server 0.9.1 belum punya `update`: di BrainsResult, *Manage workspaces* → *Connections* → *Set up a server…* → *Repair / update*, atau jalankan baris perintah di panduan server. Data tetap ada. Sesudah itu: `sudo brainsresult-server update`.

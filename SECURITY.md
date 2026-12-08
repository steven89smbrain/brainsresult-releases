# Keamanan · Security

Bila Anda menemukan celah keamanan di BrainsResult (misalnya cara membuka data orang lain, melewati sign-in, membuka isi Vault tanpa master password, atau memalsukan lisensi), **jangan** membuat issue publik.

Laporkan secara privat lewat tab **Security → Report a vulnerability** di repo ini.

Sertakan versi aplikasi, langkah untuk mengulanginya, dan dampaknya. Jangan sertakan data pribadi, data keuangan atau rahasia sungguhan. Kami membalas dalam 7 hari kerja.

## Vault: tinjauan terbuka

Vault (brankas rahasia, Beta) **belum diaudit pihak luar**. Rancangan keamanan dan inti kriptografinya diterbitkan di [security/vault](security/vault/README.md) supaya siapa saja bisa meninjaunya. Pertanyaan tentang rancangan (tanpa celah konkret) boleh diajukan sebagai issue biasa.

---

## English

If you find a security problem in BrainsResult (for example a way to read someone else's data, bypass sign-in, open Vault contents without the master password, or forge a license), please **don't** open a public issue. Report it privately via **Security → Report a vulnerability** in this repository, with the app version, steps to reproduce and the impact. Don't include real personal or financial data or real secrets. We reply within 7 working days.

**Vault: open review.** The Vault (Beta) has **not been audited by a third party**. Its security design and cryptographic core are published in [security/vault](security/vault/README.md) so that anyone can review them. Questions about the design, without a concrete weakness, are welcome as normal issues.

There is no paid bug bounty. Reporters who wish are credited in the release notes.

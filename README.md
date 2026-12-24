# NexProxy
Web proxy gratis, tanpa dependency (tidak perlu npm install). Butuh Node.js 18+.

## Panel Pterodactyl
Upload isi ZIP, pilih egg Node.js, file utama `server.js`, lalu Start. Port panel terbaca otomatis.

## Android (Termux)
    pkg install nodejs unzip
    unzip nexproxy.zip && cd nexproxy
    node server.js
Buka http://localhost:3000. Untuk akses publik pakai tunnel, misalnya `cloudflared tunnel --url http://localhost:3000`.

## Pengaturan (environment)
- PORT: port server
- RATE_LIMIT: batas request per menit per IP (default 600; di belakang tunnel semua pengunjung berbagi IP, naikkan)

## Auto bersih
Tidak menulis file apa pun. Sesi dan cookie di RAM, dihapus setelah 30 menit tidak aktif (maks 2000 sesi).

## Batasan
- WebSocket belum didukung; video/aplikasi berat (YouTube, TikTok, game online) kemungkinan rusak.
- Login Google, CAPTCHA/Cloudflare, dan DRM umumnya gagal.
- Semua situs berbagi satu origin, jadi penyimpanan browser antar situs tidak terisolasi.
- Pakai HTTPS bila dipublikasikan.

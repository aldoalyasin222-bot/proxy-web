# NexProxy
Web proxy gratis, tanpa dependency (tidak perlu npm install). Butuh Node.js 20+.

## Panel Pterodactyl
Upload isi ZIP, pilih egg Node.js, file utama `server.js`, lalu Start. Port panel terbaca otomatis.

## Android (Termux)
    pkg install nodejs unzip
    unzip nexproxy.zip && cd nexproxy
    node server.js
Buka http://localhost:3000. Untuk akses publik pakai tunnel, misalnya `cloudflared tunnel --url http://localhost:3000`.

## VPS (Ubuntu/Debian)
Upload folder ini ke VPS, lalu jalankan `sudo bash install-vps.sh`. Buka port 80 di firewall penyedia, lalu akses `http://IP-VPS`.

## Hosting yang tidak cocok
Vercel melarang proxy, InfinityFree tidak mendukung Node.js, dan aturan Render melarang pemakaian untuk menembus pembatasan jaringan.

## Pengaturan (environment)
- PORT: port server (jika terpakai, otomatis coba port berikutnya; di panel tidak)
- RATE_LIMIT: batas request per menit per IP (default 3000; di belakang tunnel semua pengunjung berbagi IP, naikkan)

## Auto bersih
Tidak menulis file apa pun. Cache file statis di RAM (CACHE_MB, default 64). Sesi dan cookie di RAM, dihapus setelah 30 menit tidak aktif (maks 2000 sesi).

## Batasan
- YouTube, TikTok, Instagram dan aplikasi sejenis kemungkinan besar masih rusak.
- Sebagian request dari JavaScript bisa lolos langsung ke situs asli (IP pengunjung terlihat).
- Login Google, CAPTCHA/Cloudflare, dan DRM umumnya gagal.
- Semua situs berbagi satu origin, jadi penyimpanan browser antar situs tidak terisolasi.
- Pakai HTTPS bila dipublikasikan.

# surat

Webmail kecil di Cloudflare Workers: terima email lewat Email Routing, kirim lewat Brevo, simpan di D1 dan R2.

![Kotak masuk](docs/inbox.jpg)

| Masuk | Tulis email |
|---|---|
| ![Halaman masuk](docs/login.jpg) | ![Tulis email](docs/tulis.jpg) |

Semua data di gambar adalah data contoh.

## Pasang

```sh
npm install
npx wrangler d1 create surat-db      # salin database_id ke wrangler.toml
npx wrangler r2 bucket create surat-attachments
npm run db:init:remote
npx wrangler secret put BREVO_API_KEY
ADMIN_PASSWORD='sandi-anda' npm run admin -- admin@domainanda.com
npx wrangler d1 execute surat-db --remote --file=admin.sql
rm admin.sql
npm run deploy
```

Terakhir, di Cloudflare Email Routing arahkan alamat email domain Anda ke worker `surat`.

Catatan: login belum punya pembatas percobaan. Tambahkan rate limit sebelum dipakai serius.

Lisensi: MIT

# 3 Lab Dasar Kerentanan JWT — versi Web UI

Lab ini punya tampilan web biasa: halaman daftar lab, form login, dashboard,
dan panel admin.

**Peringatan:** sengaja rentan. Jangan dipasang di server publik.

## Menjalankan (tanpa Docker)
    python -m venv venv
    source venv/bin/activate      # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    python app.py

## Menjalankan (dengan Docker)
    docker build -t jwt-lab-web .
    docker run -d --name jwt-lab-web -p 5000:5000 jwt-lab-web

## Daftar lab

### Lab 1 — Signature tidak diverifikasi
Token disimpan di cookie `token_lab1`. Login **budi** / **budi123**, lalu coba
buka Panel Admin (ditolak). Intersep request `/lab1/admin` di Burp, buka tab
"JSON Web Token" (extension dari BApp Store), ubah `role` jadi `admin`, kirim
ulang -- signature lama tetap dipakai karena server tidak memverifikasinya.

### Lab 2 — Serangan `alg: none`
Sama seperti Lab 1, tapi di sini signature memang diverifikasi -- KECUALI
kalau header `alg` diubah jadi `none`, karena server mempercayai nilai `alg`
dari token itu sendiri. Gunakan fitur "Attack > None Algorithm" di tab JWT,
atau ubah manual header & kosongkan signature.

### Lab 3 — Broken Access Control (IDOR) via JWT Bearer
Beda dari dua lab sebelumnya: di sini **signature token diverifikasi dengan
benar**. Ada dua akun:
- **budi** / **budi123** (uid 1)
- **sari** / **sari456** (uid 2)

Setiap akun punya catatan pribadi sendiri (`/lab3/api/notes/<uid>`). Token
disimpan di `localStorage` dan dikirim lewat header `Authorization: Bearer`
(bukan cookie), meniru pola aplikasi SPA pada umumnya.

**Langkah eksploitasi (versi A -- id di URL path):**
1. Login sebagai **budi**, masuk ke dashboard.
2. Dashboard versi lama memanggil `GET /lab3/api/notes/<uid>` -- endpoint ini
   masih aktif untuk dicoba manual. Di Burp, buat request ke
   `GET /lab3/api/notes/1` dengan header `Authorization: Bearer <token budi>`.
3. Kirim ke Repeater, ubah URL dari `/lab3/api/notes/1` menjadi
   `/lab3/api/notes/2` -- biarkan header `Authorization: Bearer` tetap token
   milik budi, JANGAN diganti.
4. Kirim -- server akan mengembalikan catatan pribadi **sari**, termasuk flag,
   padahal token yang dipakai jelas-jelas bukan milik sari.
5. Bisa juga dicoba dengan method `PUT` ke `/lab3/api/notes/2` (body JSON
   `{"content": "..."}`) untuk membuktikan budi bisa **mengubah** catatan sari
   juga, bukan cuma membaca.

**Langkah eksploitasi (versi B -- lewat parameter request, bukan URL):**

Dashboard sekarang secara default memanggil `GET /lab3/api/notes/me` dan
`PUT /lab3/api/notes/me` -- perhatikan, **tidak ada id apa pun di URL-nya**,
jadi versi A di atas tidak bisa langsung dipakai di sini.

1. Login sebagai **budi**, masuk ke dashboard -- aplikasi memanggil
   `GET /lab3/api/notes/me` dengan `Authorization: Bearer <token budi>`.
2. Di Burp, intersep/kirim request itu ke Repeater.
3. Tambahkan parameter query `?uid=2` di URL-nya, jadi
   `GET /lab3/api/notes/me?uid=2` -- token Bearer tetap milik budi, TIDAK
   diganti dan TIDAK diedit sama sekali.
4. Kirim -- server tetap mengembalikan catatan pribadi **sari**, karena
   endpoint ini mempercayai parameter `uid` dari klien untuk menentukan data
   siapa yang dibuka, bukan hanya dari klaim `uid` di dalam token yang sudah
   diverifikasi.
5. Untuk `PUT /lab3/api/notes/me`, lakukan hal serupa lewat body JSON:
   `{"content": "isi jahil", "uid": 2}` -- field `"uid"` di body dipakai
   sebagai override dan akan MENGUBAH catatan sari.

Ini menunjukkan: memverifikasi signature JWT dengan benar **tidak cukup**, dan
celahnya juga tidak harus ada di URL path. Server wajib memeriksa bahwa
identitas yang dipakai untuk mengambil/mengubah data benar-benar berasal dari
`claims["uid"]` yang sudah diverifikasi -- bukan dari parameter lain (query
string, body, header tambahan, dsb.) yang dikirim begitu saja oleh klien.

## Perbaikan (baca setelah selesai)
- Lab 1: selalu verifikasi dengan `jwt.decode(token, key, algorithms=["HS256"])`.
- Lab 2: tetapkan daftar algoritma di server, jangan percaya `alg` dari token.
- Lab 3: setiap endpoint yang menerima parameter ID (`uid`, `id`, dst.) --
  baik dari URL path, query string, maupun body -- harus membandingkan ID itu
  dengan identitas di dalam token yang sudah diverifikasi
  (`claims["uid"] == uid`), atau menerapkan pengecekan peran/kepemilikan di
  level otorisasi -- bukan cuma mengandalkan signature valid. Endpoint
  `/lab3/api/notes/me` yang "benar" seharusnya SELALU memakai `claims["uid"]`
  dan mengabaikan/menolak setiap override `uid` yang datang dari klien.

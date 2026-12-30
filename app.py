"""LAB LATIHAN JWT (versi web UI). Sengaja rentan — jalankan hanya di lokal."""
import secrets
import time

import jwt
from flask import Flask, jsonify, make_response, redirect, render_template_string, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Lab 1 & 2: signature tidak diverifikasi / alg: none (tidak berubah)
# ---------------------------------------------------------------------------
KEYS = {
    1: secrets.token_hex(32),
    2: secrets.token_hex(32),
}
FLAGS = {
    1: "FLAG{signature_wajib_diverifikasi}",
    2: "FLAG{alg_none_harus_ditolak}",
}
LAB_TITLES = {
    1: "Lab 1 — Signature Tidak Diverifikasi",
    2: "Lab 2 — Serangan alg: none",
    3: "Lab 3 — Broken Access Control (IDOR via JWT)",
}
LAB_HINTS = {
    1: "Perhatikan: apakah server memeriksa jika isi token diubah?",
    2: "Perhatikan header token. Siapa yang menentukan algoritma verifikasi?",
    3: "Signature token ini valid dan diverifikasi dengan benar. Tapi apakah "
       "server mengecek token itu MILIK SIAPA saat mengambil data user lain?",
}

# ---------------------------------------------------------------------------
# Lab 3: dua user, broken access control (IDOR) lewat Authorization: Bearer
# ---------------------------------------------------------------------------
LAB3_KEY = secrets.token_hex(32)  # secret kuat -- BUKAN di sini celahnya
LAB3_FLAG = "FLAG{otorisasi_bukan_cuma_soal_signature_valid}"

USERS = {
    "budi": {"password": "budi123", "uid": 1},
    "sari": {"password": "sari456", "uid": 2},
}
NOTES = {
    1: "Ingat: beli susu & bayar listrik bulan ini.",
    2: "Rencana kejutan ulang tahun untuk Budi. Jangan bilang siapa-siapa!\n\n"
       + LAB3_FLAG,
}

BASE_CSS = """
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:0}
  .wrap{max-width:640px;margin:60px auto;padding:32px;background:#1e293b;border-radius:12px;
        box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{font-size:1.4rem;margin-top:0}
  a{color:#38bdf8}
  .lab-list a{display:block;padding:14px 18px;margin:10px 0;background:#334155;border-radius:8px;
              text-decoration:none;color:#f1f5f9}
  .lab-list a:hover{background:#475569}
  input,textarea{width:100%;padding:10px;margin:6px 0 16px;border-radius:6px;border:1px solid #475569;
        background:#0f172a;color:#e2e8f0;box-sizing:border-box;font-family:inherit}
  textarea{font-family:monospace;font-size:.85rem}
  button{background:#0ea5e9;color:#fff;border:none;padding:10px 20px;border-radius:6px;
         cursor:pointer;font-size:1rem}
  button:hover{background:#0284c7}
  .hint{color:#94a3b8;font-size:.9rem;margin-top:18px}
  .err{color:#f87171}
  .flag{background:#064e3b;border:1px solid #10b981;padding:16px;border-radius:8px;
        font-family:monospace;font-size:1.05rem;color:#6ee7b7;white-space:pre-wrap}
  .denied{background:#450a0a;border:1px solid #ef4444;padding:16px;border-radius:8px;color:#fca5a5}
  .note-box{background:#0f172a;border:1px solid #334155;padding:16px;border-radius:8px;
        font-family:monospace;font-size:.9rem;white-space:pre-wrap;min-height:60px}
  .badge{display:inline-block;padding:2px 10px;border-radius:999px;background:#334155;font-size:.8rem}
  .nav{margin-bottom:18px}
  code{background:#0f172a;padding:2px 6px;border-radius:4px}
  .token-box{font-family:monospace;font-size:.75rem;word-break:break-all;background:#0f172a;
        border:1px solid #334155;padding:10px;border-radius:6px;color:#94a3b8}
</style>
"""


def decode_lab(lab, token):
    if lab == 1:
        # RENTAN: signature tidak diverifikasi
        return jwt.decode(token, options={"verify_signature": False})
    if lab == 2:
        # RENTAN: algoritma dipilih berdasarkan header dari klien
        if str(jwt.get_unverified_header(token).get("alg", "")).lower() == "none":
            return jwt.decode(token, options={"verify_signature": False})
    return jwt.decode(token, KEYS[lab], algorithms=["HS256"])


@app.get("/")
def index():
    links = "".join(
        f'<a href="/lab{n}">{LAB_TITLES[n]}</a>' for n in (1, 2, 3)
    )
    return render_template_string(
        BASE_CSS + """
        <div class="wrap">
          <h1>3 Lab Dasar Kerentanan JWT</h1>
          <p>Pilih lab untuk mulai berlatih.</p>
          <div class="lab-list">{{ links|safe }}</div>
        </div>
        """,
        links=links,
    )


# ---------------------------------------------------------------------------
# Lab 1 & 2: login via cookie (tidak berubah dari versi sebelumnya)
# ---------------------------------------------------------------------------
@app.route("/lab<int:lab>", methods=["GET", "POST"])
def lab_login(lab):
    if lab not in (1, 2):
        return redirect("/lab3")

    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == "budi" and password == "budi123":
            payload = {"sub": username, "role": "user", "exp": int(time.time()) + 3600}
            token = jwt.encode(payload, KEYS[lab], algorithm="HS256")
            resp = make_response(redirect(f"/lab{lab}/dashboard"))
            resp.set_cookie(f"token_lab{lab}", token, httponly=False)
            return resp
        error = "Username atau password salah."

    return render_template_string(
        BASE_CSS + """
        <div class="wrap">
          <div class="nav"><a href="/">&larr; Daftar lab</a></div>
          <h1>{{ title }}</h1>
          {% if error %}<p class="err">{{ error }}</p>{% endif %}
          <form method="post">
            <label>Username</label>
            <input type="text" name="username" autocomplete="off">
            <label>Password</label>
            <input type="password" name="password" autocomplete="off">
            <button type="submit">Masuk</button>
          </form>
          <p class="hint">Login dengan <b>budi</b> / <b>budi123</b>.<br>{{ hint }}</p>
        </div>
        """,
        title=LAB_TITLES[lab], hint=LAB_HINTS[lab], error=error,
    )


@app.get("/lab<int:lab>/dashboard")
def dashboard(lab):
    if lab not in (1, 2):
        return redirect("/lab3")
    token = request.cookies.get(f"token_lab{lab}")
    if not token:
        return redirect(f"/lab{lab}")
    try:
        claims = decode_lab(lab, token)
    except jwt.PyJWTError:
        return redirect(f"/lab{lab}")

    return render_template_string(
        BASE_CSS + """
        <div class="wrap">
          <div class="nav"><a href="/">&larr; Daftar lab</a></div>
          <h1>{{ title }}</h1>
          <p>Selamat datang, <b>{{ sub }}</b> &nbsp;<span class="badge">role: {{ role }}</span></p>
          <p><a href="/lab{{ lab }}/admin">Buka Panel Admin &rarr;</a></p>
          <p class="hint">Token Anda tersimpan di cookie <code>token_lab{{ lab }}</code>.
             Coba intersep atau Repeater di Burp, lalu ubah isi JWT-nya.</p>
        </div>
        """,
        title=LAB_TITLES[lab], sub=claims.get("sub", "?"), role=claims.get("role", "?"), lab=lab,
    )


@app.get("/lab<int:lab>/admin")
def admin(lab):
    if lab not in (1, 2):
        return redirect("/lab3")
    token = request.cookies.get(f"token_lab{lab}")
    if not token:
        return redirect(f"/lab{lab}")
    try:
        claims = decode_lab(lab, token)
    except jwt.PyJWTError:
        return redirect(f"/lab{lab}")

    if claims.get("role") != "admin":
        return render_template_string(
            BASE_CSS + """
            <div class="wrap">
              <div class="nav"><a href="/lab{{ lab }}/dashboard">&larr; Dashboard</a></div>
              <h1>Panel Admin</h1>
              <div class="denied">Akses ditolak — role Anda saat ini: <b>{{ role }}</b>.
              Panel ini khusus untuk role <b>admin</b>.</div>
            </div>
            """,
            lab=lab, role=claims.get("role", "?"),
        )

    return render_template_string(
        BASE_CSS + """
        <div class="wrap">
          <div class="nav"><a href="/lab{{ lab }}/dashboard">&larr; Dashboard</a></div>
          <h1>Panel Admin</h1>
          <p>Berhasil masuk sebagai admin. Berikut flag-nya:</p>
          <div class="flag">{{ flag }}</div>
        </div>
        """,
        lab=lab, flag=FLAGS[lab],
    )


# ---------------------------------------------------------------------------
# Lab 3: BAC / IDOR via JWT Bearer -- dua user, beda uid
# ---------------------------------------------------------------------------
@app.get("/lab3")
def lab3_page():
    return render_template_string(
        BASE_CSS + """
        <div class="wrap">
          <div class="nav"><a href="/">&larr; Daftar lab</a></div>
          <h1>{{ title }}</h1>
          <p class="err" id="err" style="display:none"></p>
          <label>Username</label>
          <input type="text" id="username" autocomplete="off">
          <label>Password</label>
          <input type="password" id="password" autocomplete="off">
          <button onclick="login()">Masuk</button>
          <p class="hint">Dua akun tersedia: <b>budi</b> / <b>budi123</b> dan
          <b>sari</b> / <b>sari456</b>. Masing-masing punya catatan pribadi sendiri.<br><br>
          {{ hint }}</p>
        </div>
        <script>
        async function login() {
          const username = document.getElementById('username').value;
          const password = document.getElementById('password').value;
          const res = await fetch('/lab3/api/login', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({username, password})
          });
          const data = await res.json();
          if (!res.ok) {
            const e = document.getElementById('err');
            e.style.display = 'block';
            e.textContent = data.error || 'Login gagal';
            return;
          }
          localStorage.setItem('token_lab3', data.token);
          location.href = '/lab3/dashboard';
        }
        </script>
        """,
        title=LAB_TITLES[3], hint=LAB_HINTS[3],
    )


@app.post("/lab3/api/login")
def lab3_api_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify(error="Username atau password salah."), 401
    payload = {
        "sub": username,
        "uid": user["uid"],
        "role": "user",
        "exp": int(time.time()) + 3600,
    }
    token = jwt.encode(payload, LAB3_KEY, algorithm="HS256")
    return jsonify(token=token)


@app.get("/lab3/dashboard")
def lab3_dashboard():
    # Halaman ini murni shell HTML; semua data diambil lewat fetch() dari
    # localStorage + header Authorization, seperti aplikasi SPA pada umumnya.
    return render_template_string(
        BASE_CSS + """
        <div class="wrap">
          <div class="nav"><a href="/">&larr; Daftar lab</a></div>
          <h1>Dashboard</h1>
          <p id="who">Memuat sesi...</p>

          <p class="hint">Token Anda (disimpan di <code>localStorage</code>,
          dikirim lewat header <code>Authorization: Bearer</code>):</p>
          <div class="token-box" id="tokenBox">-</div>

          <h1 style="margin-top:28px;font-size:1.1rem">Catatan Saya</h1>
          <div class="note-box" id="noteBox">Memuat...</div>

          <h1 style="margin-top:28px;font-size:1.1rem">Edit Catatan Saya</h1>
          <textarea id="editBox" rows="4"></textarea>
          <button onclick="saveNote()">Simpan</button>
          <p id="saveMsg" class="hint"></p>

          <p class="hint" style="margin-top:24px">
          Aplikasi ini memanggil <code>GET /lab3/api/notes/me</code> dan
          <code>PUT /lab3/api/notes/me</code> -- perhatikan, <b>tidak ada id di
          URL-nya</b>. Coba intersep salah satu request itu di Burp: untuk GET
          tambahkan parameter <code>?uid=2</code>, untuk PUT tambahkan field
          <code>"uid": 2</code> di body JSON-nya. Token <code>Authorization:
          Bearer</code> tetap milik Anda sendiri, tidak usah diganti.<br><br>
          (Versi lama yang pakai id di URL, <code>/lab3/api/notes/&lt;uid&gt;</code>,
          masih aktif juga kalau mau dicoba.)</p>
        </div>
        <script>
        const token = localStorage.getItem('token_lab3');
        if (!token) { location.href = '/lab3'; }
        document.getElementById('tokenBox').textContent = token;

        function parseJwt(t) {
          const payload = t.split('.')[1];
          return JSON.parse(atob(payload.replace(/-/g,'+').replace(/_/g,'/')));
        }
        const claims = parseJwt(token);
        const myUid = claims.uid;
        document.getElementById('who').innerHTML =
          'Login sebagai <b>' + claims.sub + '</b> <span class="badge">uid: ' + myUid + '</span>';

        async function loadNote() {
          const res = await fetch('/lab3/api/notes/me', {
            headers: {'Authorization': 'Bearer ' + token}
          });
          const data = await res.json();
          document.getElementById('noteBox').textContent = data.content || data.error;
          document.getElementById('editBox').value = data.content || '';
        }
        async function saveNote() {
          const content = document.getElementById('editBox').value;
          const res = await fetch('/lab3/api/notes/me', {
            method: 'PUT',
            headers: {
              'Authorization': 'Bearer ' + token,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({content})
          });
          const data = await res.json();
          document.getElementById('saveMsg').textContent =
            res.ok ? 'Tersimpan.' : (data.error || 'Gagal menyimpan.');
          loadNote();
        }
        loadNote();
        </script>
        """,
    )


def _auth_claims():
    """Verifikasi signature JWT Bearer. (Bagian ini SUDAH benar / tidak rentan.)"""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        return jwt.decode(auth[7:], LAB3_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


@app.get("/lab3/api/notes/<int:uid>")
def lab3_get_note(uid):
    claims = _auth_claims()
    if claims is None:
        return jsonify(error="Token tidak valid."), 401
    if uid not in NOTES:
        return jsonify(error="User tidak ada."), 404
    # RENTAN (BAC/IDOR): signature token diverifikasi dengan benar, tapi server
    # tidak mengecek apakah claims["uid"] == uid sebelum mengembalikan data.
    return jsonify(uid=uid, content=NOTES[uid])


@app.put("/lab3/api/notes/<int:uid>")
def lab3_put_note(uid):
    claims = _auth_claims()
    if claims is None:
        return jsonify(error="Token tidak valid."), 401
    if uid not in NOTES:
        return jsonify(error="User tidak ada."), 404
    data = request.get_json(silent=True) or {}
    # RENTAN (BAC/IDOR): sama seperti GET, tidak ada pengecekan kepemilikan,
    # sehingga token milik user mana pun bisa MENGUBAH catatan user lain.
    NOTES[uid] = data.get("content", NOTES[uid])
    return jsonify(ok=True, uid=uid, content=NOTES[uid])


# ---------------------------------------------------------------------------
# Lab 3b: varian IDOR yang SAMA SEKALI tidak bergantung pada id di URL.
# Endpoint "/me" ini secara default mengambil uid dari claims token yang
# SUDAH diverifikasi dengan benar (claims["uid"]) -- jadi secara default ia
# aman. Celahnya: demi "fleksibilitas" (mis. dipakai tim support/QA untuk
# intip data user lain), endpoint ini menerima override uid lewat parameter
# request (query string untuk GET, body JSON untuk PUT) dan MEMPERCAYAINYA
# begitu saja tanpa mencocokkan dengan claims["uid"] milik token yang login.
# Signature token tetap sah, token tetap milik si penyerang sendiri -- yang
# diserang adalah parameter di request-nya, bukan signature atau URL path.
# ---------------------------------------------------------------------------
@app.get("/lab3/api/notes/me")
def lab3_get_note_me():
    claims = _auth_claims()
    if claims is None:
        return jsonify(error="Token tidak valid."), 401

    # Default yang BENAR: identitas diambil dari token yang sudah diverifikasi.
    uid = claims.get("uid")

    # RENTAN (BAC/IDOR lewat parameter request, bukan URL): override ini
    # diterima apa adanya dari klien, tanpa mengecek apakah uid tsb memang
    # milik pemegang token.
    override_uid = request.args.get("uid", type=int)
    if override_uid is not None:
        uid = override_uid

    if uid not in NOTES:
        return jsonify(error="User tidak ada."), 404
    return jsonify(uid=uid, content=NOTES[uid])


@app.put("/lab3/api/notes/me")
def lab3_put_note_me():
    claims = _auth_claims()
    if claims is None:
        return jsonify(error="Token tidak valid."), 401

    data = request.get_json(silent=True) or {}

    # Default yang BENAR: identitas diambil dari token yang sudah diverifikasi.
    uid = claims.get("uid")

    # RENTAN (BAC/IDOR lewat body request, bukan URL): field "uid" di body
    # dipakai sebagai override tanpa validasi kepemilikan -- token Bearer yang
    # dipakai tetap sah dan tetap milik penyerang sendiri.
    override_uid = data.get("uid")
    if override_uid is not None:
        try:
            uid = int(override_uid)
        except (TypeError, ValueError):
            return jsonify(error="uid harus berupa angka."), 400

    if uid not in NOTES:
        return jsonify(error="User tidak ada."), 404
    NOTES[uid] = data.get("content", NOTES[uid])
    return jsonify(ok=True, uid=uid, content=NOTES[uid])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)

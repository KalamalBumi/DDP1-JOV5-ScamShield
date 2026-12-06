# Mengubah hasil analisis URL (istilah teknis) menjadi penjelasan bahasa sehari-hari
# untuk orang awam. Tidak bergantung pada Streamlit, jadi mudah dites.
#
# Cara pakai:
#     from url_explainer import explain_url_result
#     penjelasan = explain_url_result(analyze_url(url, live=True))
#
# Catatan keamanan: sebagian alasan memuat teks yang berasal dari situs yang diperiksa
# (mis. nama domain tujuan redirect). Semua teks seperti itu dibersihkan dulu
# (_clean) supaya tidak bisa menyelipkan markdown/tautan palsu ke tampilan aplikasi.

import re

THRESHOLD_TINGGI = 60
THRESHOLD_SEDANG = 30

ICONS = {"bahaya": "🔴", "waspada": "🟠", "info": "🟡"}
SEVERITY_ORDER = {"bahaya": 0, "waspada": 1, "info": 2}


def _clean(value, limit: int = 60) -> str:
    """Sisakan hanya huruf, angka, titik, dan strip."""
    return re.sub(r"[^A-Za-z0-9.\-]", "", value or "")[:limit]


def _code(value) -> str:
    """Domain/kata dari luar, dibersihkan lalu dibungkus format kode supaya tidak pernah
    menjadi tautan yang bisa diklik di tampilan."""
    return f"`{_clean(value)}`"


def _clean_list(value) -> str:
    parts = [_clean(p) for p in (value or "").split(",")]
    return ", ".join(f"`{p}`" for p in parts if p)


def _clean_sentence(value: str, limit: int = 150) -> str:
    """Untuk alasan yang tidak dikenali: buang karakter pembentuk markdown/HTML dan
    tanda ':' '/' supaya tidak ada teks yang berubah menjadi tautan."""
    return re.sub(r"[`*_\[\]()<>#|~:/\\]", "", value or "").strip()[:limit]


# (pola alasan teknis, tingkat, fungsi pembuat kalimat awam, kategori untuk saran)
_RULES = [
    # ---------- Pemeriksaan bentuk alamat (url_checker.py) ----------
    (r"^Menggunakan protokol HTTP", "waspada",
     lambda m: "Alamat ini tidak memakai gembok keamanan (HTTPS). Apa pun yang Anda ketik di "
               "sana bisa dibaca pihak lain.", None),
    (r"^Menggunakan domain pemendek/hosting .* \((?P<d>.*)\)", "waspada",
     lambda m: "Alamat ini memakai layanan pemendek atau hosting yang tujuan akhirnya perlu diperiksa "
               f"({_clean_list(m['d'])}).", None),
    (r"^Menggunakan alamat IP langsung", "waspada",
     lambda m: "Alamatnya berupa deretan angka, bukan nama situs. Situs resmi hampir tidak "
               "pernah memakai alamat seperti ini.", None),
    (r"^Memiliki (?P<n>\d+) bagian subdomain", "waspada",
     lambda m: "Alamatnya panjang dan bertumpuk-tumpuk. Ini trik umum untuk menyamar: nama bank "
               "atau toko ditaruh di depan, padahal situs aslinya ada di ujung alamat.", None),
    (r"^URL mengarah pada ekstensi file berisiko", "bahaya",
     lambda m: "Link ini mengarah ke file yang bisa memasang aplikasi atau program berbahaya "
               "(misalnya .apk atau .exe). Jangan diunduh atau dipasang.", "file"),
    (r"^Mengandung kata kunci pancingan pada URL \((?P<k>.*)\)", "waspada",
     lambda m: f"Alamatnya memuat kata pancingan ({_clean_list(m['k'])}) yang sering dipakai "
               "penipu agar korban panik atau tergoda.", None),

    (r"^Menggunakan TLD yang sering disalahgunakan \(\.(?P<t>[a-z0-9-]+)\)", "waspada",
     lambda m: f"Alamat ini berakhir dengan TLD .{m['t']}, yang perlu diperiksa lebih teliti.", None),
    (r"^Hostname memakai karakter mirip huruf lain .*\((?P<b>[^)]*)\)", "bahaya",
     lambda m: f"Sebagian huruf pada alamat menyerupai merek {_clean(m['b'])}, tetapi memakai karakter yang berbeda.", "tiruan"),
    (r"^URL menggabungkan kata tindakan akun", "waspada",
     lambda m: "Alamat menggabungkan kata terkait tindakan akun dengan konteks hadiah, tagihan, atau pengiriman. Periksa alamat resminya dahulu.", None),
    # ---------- Hasil membuka halaman (url_inspector.py) ----------
    (r"^\[Live\] Tautan dialihkan (?P<n>\d+) kali", "waspada",
     lambda m: "Saat dibuka, link ini melempar Anda ke beberapa alamat berbeda sebelum sampai "
               "tujuan. Ini cara penipu menyembunyikan situs aslinya.", None),
    (r"^\[Live\] Pengalihan melebihi batas", "waspada",
     lambda m: "Link ini berputar-putar tanpa ujung, tanda bahwa dibuat dengan sengaja untuk "
               "mengelabui.", None),
    (r"^\[Live\] Tautan berakhir di domain berbeda \((?P<f>[^)]*)\) dari yang tertulis \((?P<i>[^)]*)\)",
     "waspada",
     lambda m: f"Link yang tertulis ({_code(m['i'])}) ternyata berujung di situs lain "
               f"({_code(m['f'])}).", None),
    (r"^\[Live\] Sertifikat HTTPS", "waspada",
     lambda m: "Gembok keamanan situs ini bermasalah atau tidak tepercaya, jadi identitas situsnya "
               "tidak bisa dipastikan.", None),
    (r"^\[Live\] Tautan mengalihkan ke alamat yang tidak aman", "bahaya",
     lambda m: "Link ini mencoba mengarahkan ke alamat jaringan internal. Itu tidak wajar dan "
               "biasanya tanda niat buruk.", None),
    (r"^\[Live\] Tautan langsung mengunduh file berisiko", "bahaya",
     lambda m: "Begitu diklik, link ini langsung mengunduh file berbahaya (misalnya .apk). "
               "Isi file tidak kami unduh, jadi aman untuk Anda.", "file"),
    (r"^\[Live\] Halaman menyediakan tautan unduh file berisiko", "bahaya",
     lambda m: "Halamannya menawarkan unduhan file yang bisa memasang program berbahaya.", "file"),
    (r"^\[Live\] Halaman meminta password", "waspada",
     lambda m: "Halaman ini meminta kata sandi Anda. Pastikan dulu bahwa ini benar-benar situs resmi "
               "sebelum mengisi.", "data"),
    (r"^\[Live\] Halaman meminta data sensitif", "bahaya",
     lambda m: "Halaman ini meminta data rahasia seperti OTP, PIN, nomor kartu, atau KTP. Layanan "
               "resmi tidak pernah meminta ini lewat link.", "data"),
    (r"^\[Live\] Data formulir dikirim ke domain lain \((?P<d>[^)]*)\)", "bahaya",
     lambda m: "Data yang Anda ketik di halaman ini akan dikirim ke situs lain "
               f"({_code(m['d'])}), bukan ke situs yang tampil di layar.", "tiruan"),
    (r"^\[Live\] Halaman login/formulir menyebut merek '(?P<b>[^']*)', tetapi berada di domain lain "
     r"\((?P<d>[^)]*)\)", "bahaya",
     lambda m: f"Halaman ini mengaku sebagai {_clean(m['b']).upper()}, tetapi alamatnya "
               f"({_code(m['d'])}) bukan milik mereka. Ini ciri khas situs tiruan (phishing).", "tiruan"),
    (r"^\[Live\] Halaman mengalihkan otomatis ke domain lain", "waspada",
     lambda m: "Halaman ini memindahkan Anda ke situs lain secara otomatis, tanpa Anda klik apa pun.", None),
    (r"^\[Live\] Halaman memuat iframe tersembunyi", "waspada",
     lambda m: "Ada bagian tersembunyi di halaman ini yang memuat isi dari tempat lain tanpa Anda sadari.", None),
    (r"^\[Live\] Isi teks halaman memuat pola penipuan", "waspada",
     lambda m: "Kata-kata di halaman ini mirip pola penipuan, misalnya hadiah, ancaman blokir akun, "
               "atau permintaan kode.", None),
]
_COMPILED = [(re.compile(p), sev, fn, cat) for p, sev, fn, cat in _RULES]


def _level(score: int) -> str:
    if score >= THRESHOLD_TINGGI:
        return "tinggi"
    if score >= THRESHOLD_SEDANG:
        return "sedang"
    return "rendah"


def explain_url_result(result: dict) -> dict:
    """Ubah hasil analyze_url() menjadi penjelasan awam.

    Return dict:
        tone     : "error" | "warning" | "success"  (untuk st.error/warning/success)
        headline : kesimpulan satu baris
        summary  : 1-2 kalimat penjelasan
        points   : [{"icon", "text"}]  alasan sederhana, yang paling berbahaya di atas
        advice   : [str]               langkah yang disarankan
        notes    : [str]               catatan tambahan (mis. halaman tidak bisa dibuka)
    """
    score = int(result.get("score", 0) or 0)
    level = _level(score)
    live = result.get("live")
    analysis_status = result.get("analysis_status")
    inspection_status = (live or {}).get("inspection_status")
    incomplete = (
        analysis_status == "invalid"
        or analysis_status in {"unreachable", "security_blocked", "insufficient"}
        or inspection_status in {"unreachable", "security_blocked", "insufficient"}
    )

    findings, categories, seen = [], set(), set()
    for reason in result.get("reasons", []):
        if reason.startswith("[Live] Info:") or reason.startswith("Info:"):
            continue
        for pattern, severity, build, category in _COMPILED:
            match = pattern.search(reason)
            if match:
                text = build(match)
                if text not in seen:
                    seen.add(text)
                    findings.append((severity, text))
                if category:
                    categories.add(category)
                break
        else:
            text = _clean_sentence(reason)
            if text and text not in seen:
                seen.add(text)
                findings.append(("info", text))

    findings.sort(key=lambda item: SEVERITY_ORDER[item[0]])
    points = [{"icon": ICONS[sev], "text": text} for sev, text in findings]

    if level == "tinggi":
        tone = "error"
        headline = "🚫 Jangan dibuka. Kemungkinan besar ini penipuan."
        summary = "Link ini punya beberapa ciri yang biasa dipakai penipu. Sebaiknya jangan diklik."
    elif level == "sedang" or incomplete:
        tone = "warning"
        headline = (
            "⚠️ URL belum dapat dipastikan aman."
            if incomplete else "⚠️ Hati-hati. Ada tanda yang mencurigakan."
        )
        if analysis_status == "invalid":
            summary = "Format URL tidak valid, jadi URL ini tidak dapat diperiksa."
        elif incomplete:
            summary = "Pemeriksaan halaman tidak selesai atau dibatasi demi keamanan. Hasil ini belum cukup untuk menyatakan situs aman."
        else:
            summary = ("Belum tentu penipuan, tetapi ada hal yang janggal. Jangan buru-buru klik atau "
                       "mengisi data.")
    else:
        tone = "success"
        headline = "✅ Tidak ada tanda bahaya yang jelas."
        summary = ("Kami tidak menemukan ciri penipuan yang umum. Ini bukan jaminan 100% aman, "
                   "jadi tetap waspada.")

    advice = []
    if level == "tinggi":
        advice += ["Jangan klik atau buka link ini, dan jangan isi data apa pun.",
                   "Hapus pesannya dan jangan teruskan ke orang lain."]
    elif level == "sedang":
        advice += ["Jangan klik dulu. Buka situs atau aplikasi resminya dengan mengetik sendiri alamatnya.",
                   "Tanyakan ke orang yang Anda percaya, atau hubungi pihak terkait lewat nomor resmi."]
    else:
        advice += ["Tetap jangan bagikan OTP, PIN, atau kata sandi lewat link mana pun."]

    if "file" in categories:
        advice.append("Jangan pasang aplikasi atau file dari link. Pasang aplikasi hanya dari "
                      "Play Store atau App Store.")
    if "data" in categories or "tiruan" in categories:
        advice.append("Jangan masukkan kata sandi, OTP, PIN, atau nomor kartu di halaman ini.")
    if level != "rendah":
        advice.append("Kalau sudah terlanjur klik dan mengisi data: segera ganti kata sandi, hubungi "
                      "bank atau penyedia layanan lewat kontak resmi, lalu laporkan ke IC4.")

    notes = []
    if analysis_status == "invalid":
        notes.append("Periksa ejaan URL dan pastikan alamat dimulai dengan hostname yang valid.")
    if live is not None and not live.get("reachable"):
        notes.append("Halaman tidak berhasil dibuka, jadi penilaian ini hanya berdasarkan bentuk "
                     "alamatnya. Situs yang tidak bisa dibuka belum tentu aman.")
    elif live is not None and live.get("error"):
        notes.append(f"Pemeriksaan langsung belum lengkap: {live['error']}")
    if inspection_status == "security_blocked" and live and live.get("error"):
        notes.append("Halaman dihentikan oleh perlindungan keamanan sebelum kontennya diperiksa.")

    return {"tone": tone, "headline": headline, "summary": summary,
            "points": points, "advice": advice, "notes": notes}

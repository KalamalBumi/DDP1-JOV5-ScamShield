# Logika cek file mencurigakan (undangan palsu, APK penipu, dokumen berbahaya)
import hashlib
import io
import os
import zipfile

DANGEROUS_EXT = {
    ".apk": 45, ".exe": 45, ".msi": 45, ".scr": 45, ".bat": 40,
    ".vbs": 40, ".lnk": 40, ".jar": 35, ".js": 25,
}
SAFE_LOOKING_EXT = [".pdf", ".jpg", ".jpeg", ".png", ".doc", ".docx", ".xlsx", ".txt"]

# kata umpan yang sering dipakai penipu di nama file
LURE_WORDS = [
    "undangan", "nikah", "pernikahan", "wedding", "resi", "paket", "kurir",
    "tilang", "bpjs", "pajak", "tagihan", "lamaran", "surat", "foto", "hadiah",
]

# izin Android yang sering disalahgunakan aplikasi penipu
DANGEROUS_PERMISSIONS = {
    "READ_SMS": "membaca SMS (bisa mencuri kode OTP)",
    "RECEIVE_SMS": "menerima SMS (bisa mencuri kode OTP)",
    "SEND_SMS": "mengirim SMS tanpa sepengetahuan kamu",
    "BIND_ACCESSIBILITY_SERVICE": "mengendalikan layar HP lewat Accessibility",
    "SYSTEM_ALERT_WINDOW": "menampilkan layar palsu di atas aplikasi bank",
    "REQUEST_INSTALL_PACKAGES": "memasang aplikasi lain diam-diam",
    "READ_CONTACTS": "membaca daftar kontak",
    "READ_CALL_LOG": "membaca riwayat panggilan",
    "RECORD_AUDIO": "merekam suara",
}

# jenis file yang seharusnya dimiliki tiap ekstensi
EXPECTED_KIND = {
    ".apk": "apk", ".exe": "exe", ".pdf": "pdf",
    ".jpg": "gambar", ".jpeg": "gambar", ".png": "gambar",
    ".docx": "office", ".xlsx": "office",
}


def _detect_kind(data: bytes):
    """Tebak jenis asli file dari isinya (bukan dari namanya). Return (jenis, daftar_isi_zip)."""
    if data.startswith(b"MZ"):
        return "exe", []
    if data.startswith(b"%PDF"):
        return "pdf", []
    if data.startswith(b"\x89PNG") or data.startswith(b"\xff\xd8\xff"):
        return "gambar", []
    if data.startswith(b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
        except zipfile.BadZipFile:
            return "zip", []
        if "AndroidManifest.xml" in names:
            return "apk", names
        if "[Content_Types].xml" in names:
            return "office", names
        return "zip", names
    return "tidak dikenali", []


def _apk_permissions(data: bytes) -> list:
    found = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            manifest = z.read("AndroidManifest.xml")
    except (zipfile.BadZipFile, KeyError):
        return found
    for perm, desc in DANGEROUS_PERMISSIONS.items():
        # manifest APK berformat biner, teksnya bisa UTF-16 atau biasa
        if perm.encode("utf-16-le") in manifest or perm.encode() in manifest:
            found.append((perm, desc))
    return found


def analyze_file(file_name: str, data: bytes) -> dict:
    score = 0
    reasons = []

    name_lower = file_name.lower()
    ext = os.path.splitext(name_lower)[1]
    parts = name_lower.split(".")
    kind, zip_names = _detect_kind(data)

    # 1. Ekstensi berbahaya
    if ext in DANGEROUS_EXT:
        score += DANGEROUS_EXT[ext]
        reasons.append(f"Ekstensi file berisiko tinggi ({ext}): file ini adalah program, bukan dokumen")

    # 2. Ekstensi ganda, contoh: undangan.pdf.apk
    if len(parts) >= 3 and f".{parts[-2]}" in SAFE_LOOKING_EXT and ext in DANGEROUS_EXT:
        score += 30
        reasons.append(f"Ekstensi ganda untuk menyamar: terlihat seperti .{parts[-2]} padahal sebenarnya {ext}")

    # 3. Nama file pakai umpan, hanya dihitung kalau filenya juga mencurigakan
    lures = [w for w in LURE_WORDS if w in name_lower]
    if lures and (ext in DANGEROUS_EXT or kind in ("apk", "exe")):
        score += 15
        reasons.append(f"Nama file memakai umpan penipuan ({', '.join(lures)}) tetapi filenya berupa program")

    # 4. Ekstensi tidak sesuai isi asli
    expected = EXPECTED_KIND.get(ext)
    if expected and kind != expected and kind in ("apk", "exe", "zip"):
        score += 40
        reasons.append(f"Namanya {ext} tetapi isi aslinya {kind.upper()}: file ini menyamar")
    elif ext not in EXPECTED_KIND and kind in ("apk", "exe") and ext not in DANGEROUS_EXT:
        score += 35
        reasons.append(f"Isi aslinya {kind.upper()} walau ekstensinya {ext or 'kosong'}")

    # 5. Pemeriksaan khusus APK
    if kind == "apk":
        perms = _apk_permissions(data)
        if perms:
            score += min(len(perms) * 10, 40)
            for perm, desc in perms:
                reasons.append(f"Izin berbahaya {perm}: {desc}")
        else:
            reasons.append("Ini aplikasi Android (APK). Undangan atau dokumen asli tidak pernah dikirim dalam bentuk APK")

    # 6. Pemeriksaan khusus PDF
    if kind == "pdf":
        for sign, desc in [
            (b"/JavaScript", "berisi JavaScript"),
            (b"/JS", "berisi JavaScript"),
            (b"/OpenAction", "menjalankan sesuatu otomatis saat dibuka"),
            (b"/Launch", "mencoba membuka program lain"),
        ]:
            if sign in data:
                score += 25
                reasons.append(f"PDF mencurigakan: {desc}")
                break
        link_count = data.count(b"/URI")
        if link_count:
            score += 10
            reasons.append(f"PDF mengandung {link_count} tautan tersembunyi")

    # 7. Pemeriksaan khusus Word/Excel: macro
    if kind == "office" and any(n.endswith("vbaProject.bin") for n in zip_names):
        score += 45
        reasons.append("Dokumen Office berisi macro tersembunyi (sering dipakai untuk menyebar virus)")

    score = min(score, 100)
    if score >= 60:
        level = "Tinggi (Indikasi Kuat Berbahaya)"
    elif score >= 30:
        level = "Sedang (Perlu Waspada)"
    else:
        level = "Rendah (Cenderung Aman)"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "kind": kind,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_kb": round(len(data) / 1024, 1),
    }
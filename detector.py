# Logika deteksi pesan scam dan perhitungan skor risiko
import re

SCAM_INDICATORS = {
    "Permintaan Data Sensitif (OTP/PIN/Password)": {
        "keywords": ["otp", "pin", "password", "kata sandi", "cvv", "kode verifikasi", "kode rahasia"],
        "weight": 40,
    },
    "File Berbahaya (.apk / Unduhan)": {
        "keywords": [".apk", "unduh aplikasi", "install aplikasi", "lihat foto paket", "surat tilang"],
        "weight": 45,
    },
    "Iming-iming Hadiah / Uang": {
        "keywords": ["selamat anda menang", "hadiah", "undian", "dana kaget", "saldo gratis", "jackpot", "pinjaman tanpa syarat"],
        "weight": 30,
    },
    "Urgensi / Ancaman Pemblokiran": {
        "keywords": ["segera", "hari ini juga", "akun diblokir", "rekening dibekukan", "kadaluarsa", "terakhir hari ini", "urgent"],
        "weight": 25,
    },
    "Permintaan Transfer / Biaya Admin": {
        "keywords": ["transfer ke", "biaya admin", "biaya pendaftaran", "tebus", "kirim dana", "rekening tujuan"],
        "weight": 30,
    },
}

SUSPICIOUS_DOMAINS = ["bit.ly", "tinyurl", "s.id", "t.me", "wa.me", "ngrok", "blogspot", "xyz", "top", "icu"]


def analyze_message(message: str) -> dict:
    """
    Menganalisis teks pesan dan mengembalikan hasil skor risiko beserta alasan deteksi.
    """
    if not message or not message.strip():
        return {
            "score": 0,
            "level": "Aman",
            "reasons": [],
            "urls": [],
        }

    text_lower = message.lower()
    score = 0
    reasons = []

    # 1. Cek kategori kata kunci penipuan
    for category, data in SCAM_INDICATORS.items():
        matched = [kw for kw in data["keywords"] if kw in text_lower]
        if matched:
            score += data["weight"]
            reasons.append(f"{category}: terdeteksi kata kunci ({', '.join(matched)})")

    # 2. Cek keberadaan URL / tautan
    urls = re.findall(r"(https?://\S+|www\.\S+)", text_lower)
    if urls:
        score += 20
        reasons.append(f"Terdapat tautan/link di dalam pesan ({len(urls)} tautan)")

        # Cek domain pemendek URL atau ekstensi berisiko
        if any(domain in url for url in urls for domain in SUSPICIOUS_DOMAINS):
            score += 20
            reasons.append("Tautan menggunakan pemendek URL atau domain yang sering dipakai untuk phishing")

    # 3. Cek penggunaan huruf kapital berlebihan (taktik panik)
    letters = [c for c in message if c.isalpha()]
    if len(letters) >= 15:
        caps_ratio = sum(1 for c in letters if c.isupper()) / len(letters)
        if caps_ratio > 0.6:
            score += 10
            reasons.append("Penggunaan huruf kapital berlebihan untuk memicu kepanikan")

    # Batasi skor maksimal di 100
    score = min(score, 100)

    # Tentukan kategori risiko
    if score >= 60:
        level = "Tinggi (Indikasi Kuat Scam)"
    elif score >= 30:
        level = "Sedang (Perlu Waspada)"
    else:
        level = "Rendah (Cenderung Aman)"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "urls": urls,
    }
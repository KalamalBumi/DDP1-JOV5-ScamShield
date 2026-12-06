# Logika pengecekan URL / tautan mencurigakan secara langsung
import re
from urllib.parse import urlparse

IC4_REPORT_URL = "https://www.ic4.id/layanan/laporkan-penipuan"

SUSPICIOUS_DOMAINS = [
    "bit.ly", "tinyurl.com", "tinyurl", "s.id", "t.me", "wa.me",
    "ngrok", "blogspot.com", "blogspot", "xyz", "top", "icu", "click", "zip"
]

DANGEROUS_URL_EXTENSIONS = [
    ".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".jar", ".js"
]

SUSPICIOUS_URL_KEYWORDS = [
    "login", "verify", "verifikasi", "update", "blokir", "rekening",
    "hadiah", "undian", "klaim", "dana-kaget", "danakaget",
    "kurir", "resi", "tilang", "bpjs", "pajak", "tagihan"
]


def normalize_url(raw_url: str) -> str:
    """Membersihkan spasi dan menambahkan skema http:// jika belum ada."""
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        cleaned = "http://" + cleaned
    return cleaned


def score_to_level(score: int) -> str:
    """Mengonversi skor risiko (0-100) menjadi label tingkat risiko."""
    if score >= 60:
        return "Tinggi (Indikasi Kuat Scam)"
    elif score >= 30:
        return "Sedang (Perlu Waspada)"
    return "Rendah (Cenderung Aman)"


def _merge_live_result(result: dict) -> dict:
    """Buka URL dengan aman (url_inspector.py) lalu gabungkan temuannya ke hasil statis."""
    try:
        from url_inspector import inspect_live
    except ImportError:
        result["live"] = {
            "reachable": False,
            "error": "Modul pengecekan langsung belum siap (jalankan: pip install requests).",
        }
        return result

    live = inspect_live(result["target"])
    score = min(result["score"] + live["points"], 100)
    result["score"] = score
    result["level"] = score_to_level(score)
    result["reasons"] = result["reasons"] + live["reasons"]
    result["live"] = live
    return result


def analyze_url(url: str, live: bool = False) -> dict:
    """
    Menganalisis satu URL dan mengembalikan skor risiko, status level,
    daftar alasan/indikator, serta tautan referensi pelaporan IC4.

    live=False : hanya memeriksa struktur URL (cepat, tidak membuka situs).
    live=True  : juga membuka halaman secara aman dan menganalisis isinya.
    """
    if not url or not url.strip():
        return {
            "target": "",
            "score": 0,
            "level": "Rendah (Cenderung Aman)",
            "reasons": [],
            "report_url": IC4_REPORT_URL,
        }

    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    host = (parsed.netloc or "").lower()
    host_only = host.split(":")[0]
    path_and_query = f"{parsed.path} {parsed.query}".lower()
    full_lower = normalized.lower()

    score = 0
    reasons = []

    # 1. Cek protokol HTTP (tanpa enkripsi HTTPS)
    if parsed.scheme == "http":
        score += 15
        reasons.append("Menggunakan protokol HTTP (tidak terenkripsi HTTPS)")

    # 2. Cek domain pemendek URL atau domain/TLD yang sering disalahgunakan
    matched_domains = [d for d in SUSPICIOUS_DOMAINS if d in host_only]
    if matched_domains:
        score += 35
        reasons.append(f"Domain/shortener berisiko terdeteksi ({', '.join(matched_domains)})")

    # 3. Cek penggunaan alamat IP langsung sebagai host
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host_only):
        score += 35
        reasons.append("Menggunakan alamat IP langsung alih-alih nama domain resmi")

    # 4. Cek jumlah subdomain berlebih (sering dipakai meniru situs resmi)
    subdomain_parts = [p for p in host_only.split(".") if p]
    if len(subdomain_parts) >= 4:
        score += 20
        reasons.append(f"Memiliki {len(subdomain_parts)} bagian subdomain (rawan penyamaran domain)")

    # 5. Cek ekstensi file berbahaya pada path URL
    matched_ext = [ext for ext in DANGEROUS_URL_EXTENSIONS if ext in path_and_query]
    if matched_ext:
        score += 45
        reasons.append(f"URL mengarah pada ekstensi file berisiko ({', '.join(matched_ext)})")

    # 6. Cek kata kunci umpan/phising pada URL
    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in full_lower]
    if matched_kw:
        score += 20
        reasons.append(f"Mengandung kata kunci pancingan pada URL ({', '.join(matched_kw)})")

    score = min(score, 100)

    result = {
        "target": normalized,
        "score": score,
        "level": score_to_level(score),
        "reasons": reasons,
        "report_url": IC4_REPORT_URL,
    }
    if live:
        result = _merge_live_result(result)
    return result
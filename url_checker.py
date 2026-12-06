# Pemeriksaan struktur URL tanpa membuka halaman.
import ipaddress
import re
from urllib.parse import urlsplit

from detector import BRAND_NAMES, CONFUSABLES

IC4_REPORT_URL = "https://www.ic4.id/layanan/laporkan-penipuan"

SUSPICIOUS_HOSTS = {
    "bit.ly", "tinyurl.com", "s.id", "t.me", "wa.me", "ngrok.io",
    "blogspot.com", "cutt.ly", "is.gd", "rb.gy", "shorturl.at",
}
SUSPICIOUS_TLDS = {"xyz", "top", "icu", "click", "zip"}
DANGEROUS_URL_EXTENSIONS = (
    ".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".jar", ".js"
)
SUSPICIOUS_URL_KEYWORDS = {
    "login", "verify", "verifikasi", "update", "blokir", "rekening",
    "hadiah", "undian", "klaim", "dana-kaget", "danakaget", "kurir",
    "resi", "tilang", "bpjs", "pajak", "tagihan",
}


def normalize_url(raw_url: str) -> str:
    """Normalisasi URL; input tanpa skema menggunakan HTTPS."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL mengandung spasi.")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", cleaned):
        cleaned = "https://" + cleaned
    parts = urlsplit(cleaned)
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Skema URL harus http atau https.")
    if not parts.hostname:
        raise ValueError("URL tidak memiliki hostname yang valid.")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("Nomor port pada URL tidak valid.") from exc
    return parts._replace(scheme=parts.scheme.lower(), fragment="").geturl()


def score_to_level(score: int) -> str:
    if score >= 60:
        return "Tinggi (Indikasi Kuat Scam)"
    if score >= 30:
        return "Sedang (Perlu Waspada)"
    return "Rendah (Cenderung Aman)"


def _invalid_result(raw: str, error: str) -> dict:
    return {
        "target": raw,
        "score": 0,
        "level": "Tidak dapat dianalisis",
        "reasons": [f"URL tidak valid: {error}"],
        "report_url": IC4_REPORT_URL,
        "analysis_status": "invalid",
    }


def _host_matches(host: str, candidate: str) -> bool:
    """Cocokkan hostname utuh atau subdomain dengan batas label yang benar."""
    return host == candidate or host.endswith("." + candidate)


def _homoglyph_brand(host: str) -> str | None:
    """Tandai karakter Cyrillic yang menyerupai nama merek pada hostname."""
    mapped = []
    changed = False
    for char in host:
        replacement = CONFUSABLES.get(char)
        if replacement:
            mapped.append(replacement[0])
            changed = True
        else:
            mapped.append(char)
    if not changed:
        return None
    latin_host = "".join(mapped).lower()
    for brand in BRAND_NAMES:
        if brand in latin_host and brand not in host:
            return brand
    return None


def _merge_live_result(result: dict) -> dict:
    try:
        from url_inspector import inspect_live
    except ImportError:
        result["live"] = {
            "reachable": False,
            "inspection_status": "insufficient",
            "error": "Modul pemeriksaan langsung belum siap.",
            "points": 0,
            "reasons": [],
        }
        result["analysis_status"] = "insufficient"
        return result

    live = inspect_live(result["target"])
    result["live"] = live
    result["reasons"].extend(live.get("reasons", []))

    score = min(result["score"] + int(live.get("points", 0)), 100)
    severe_markers = (
        "[Live] Halaman meminta data sensitif",
        "[Live] Data formulir dikirim ke domain lain",
        "[Live] Halaman login/formulir menyebut merek",
        "[Live] Tautan mengalihkan ke alamat yang tidak aman",
        "[Live] Sertifikat HTTPS",
    )
    if any(any(marker in reason for marker in severe_markers)
           for reason in live.get("reasons", [])):
        score = max(score, 60)

    result["score"] = score
    result["level"] = score_to_level(score)
    result["analysis_status"] = live.get("inspection_status", "insufficient")
    return result


def analyze_url(url: str, live: bool = False) -> dict:
    """Analisis URL. live=True menjalankan inspeksi halaman yang dibatasi."""
    raw = (url or "").strip()
    if not raw:
        return {
            "target": "",
            "score": 0,
            "level": "Tidak dapat dianalisis",
            "reasons": ["URL kosong."],
            "report_url": IC4_REPORT_URL,
            "analysis_status": "invalid",
        }

    try:
        normalized = normalize_url(raw)
    except ValueError as exc:
        return _invalid_result(raw, str(exc))

    parsed = urlsplit(normalized)
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return _invalid_result(raw, "hostname tidak ditemukan.")

    path = parsed.path.lower()
    score = 0
    reasons = []

    if parsed.scheme == "http":
        score += 15
        reasons.append("Menggunakan protokol HTTP (tidak terenkripsi HTTPS)")

    suspicious_hosts = sorted(
        domain for domain in SUSPICIOUS_HOSTS if _host_matches(host, domain)
    )
    if suspicious_hosts:
        score += 25
        reasons.append(
            "Menggunakan domain pemendek/hosting yang tujuan akhirnya perlu diperiksa "
            f"({', '.join(suspicious_hosts)})"
        )

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        score = max(score, 30)
        reasons.append("Menggunakan alamat IP langsung alih-alih nama domain")

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        score += 20
        reasons.append(f"Menggunakan TLD yang sering disalahgunakan (.{tld})")

    brand = _homoglyph_brand(host)
    if brand:
        score = max(score, 60)
        reasons.append(
            f"Hostname memakai karakter mirip huruf lain untuk menyerupai merek ({brand})"
        )

    # Periksa ekstensi hanya di akhir path URL, bukan pada query.
    matched_ext = next(
        (ext for ext in DANGEROUS_URL_EXTENSIONS if path.endswith(ext)),
        None,
    )
    if matched_ext:
        score = max(score, 60)
        reasons.append(f"URL mengarah pada ekstensi file berisiko ({matched_ext})")

    # Kata umum tidak dihitung sendiri. Skor baru diberikan bila beberapa sinyal
    # muncul bersamaan di hostname/path, agar 'login' atau 'hadiah' saja tidak cukup.
    path_host_text = f"{host} {path}".lower()
    matched_keywords = sorted(
        keyword for keyword in SUSPICIOUS_URL_KEYWORDS
        if re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", path_host_text)
    )
    has_action_and_lure = (
        bool(set(matched_keywords) & {"login", "verify", "verifikasi", "update"})
        and bool(set(matched_keywords) & {
            "blokir", "rekening", "hadiah", "undian", "klaim", "resi",
            "tilang", "bpjs", "pajak", "tagihan",
        })
    )
    if has_action_and_lure:
        score += 15
        reasons.append(
            "URL menggabungkan kata tindakan akun dengan konteks hadiah, tagihan, "
            f"atau pengiriman ({', '.join(matched_keywords)})"
        )

    score = min(score, 100)
    result = {
        "target": normalized,
        "score": score,
        "level": score_to_level(score),
        "reasons": reasons,
        "report_url": IC4_REPORT_URL,
        "analysis_status": "static",
    }
    if live:
        result = _merge_live_result(result)
    return result


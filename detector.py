# ============================================================
# 1. IMPORT DAN KONFIGURASI DASAR
# ============================================================

import re
import unicodedata
from functools import lru_cache
from urllib.parse import urlparse



LEVEL_RENDAH = "Rendah (Cenderung Aman)"
LEVEL_SEDANG = "Sedang (Perlu Waspada)"
LEVEL_TINGGI = "Tinggi (Indikasi Kuat Scam)"
THRESHOLD_SEDANG = 30
THRESHOLD_TINGGI = 60


WEAK_WEIGHT = 8
WEAK_TOTAL_CAP = 16
URL_PRESENT_POINTS = 10
SUSPICIOUS_DOMAIN_POINTS = 15
IP_HOST_POINTS = 15
USERINFO_URL_POINTS = 10
LOGIN_LINK_POINTS = 15
STRONG_WITH_URL_POINTS = 10
TWO_CATEGORIES_POINTS = 10
THREE_CATEGORIES_POINTS = 20
PRIZE_WITH_FEE_POINTS = 15
CAPS_POINTS = 10


HOMOGLYPH_TEXT_POINTS = 15
HOMOGLYPH_MULTI_CHAR_POINTS = 5
HOMOGLYPH_BRAND_POINTS = 15
HOMOGLYPH_URL_MIXED_POINTS = 30
HOMOGLYPH_URL_WHOLE_POINTS = 20
HOMOGLYPH_CAP = 50
HOMOGLYPH_PHISHING_BONUS = 15
EDUCATIONAL_FACTOR = 2

MAX_ANALYZED_CHARS = 20000


# ============================================================
# 2. KONVERSI SKOR MENJADI LEVEL RISIKO
# ============================================================

def score_to_level(score: int) -> str:
    """Ubah skor 0-100 menjadi label level (ambang sama dengan url_checker.py)."""
    if score >= THRESHOLD_TINGGI:
        return LEVEL_TINGGI
    if score >= THRESHOLD_SEDANG:
        return LEVEL_SEDANG
    return LEVEL_RENDAH




# ============================================================
# 3. INDIKATOR SCAM DAN KATA KUNCI
# ============================================================

SCAM_INDICATORS = {
    "Permintaan Data Sensitif (OTP/PIN/Password)": {
        "id": "credential",
        "weight": 30,
        "keywords": [
            "verify your account", "verifikasi akun anda", "konfirmasi data akun",
            "perbarui data akun", "update your account",
        ],
        "weak_keywords": [
            "pin", "account verification", "login verification", "reset password",
            "security alert", "verifikasi akun",
        ],
        "context": "request",
        "context_keywords": [
            "otp", "kode otp", "one time password", "password", "kata sandi", "cvv",
            "kode verifikasi", "kode rahasia", "passcode", "kode pin",
            "pin anda", "pin kamu", "pin atm", "pin kartu", "pin bank",
            "pin mobile banking", "pin m-banking", "pin rekening", "your pin",
        ],
    },
    "File Berbahaya (.apk / Unduhan)": {
        "id": "file",
        "weight": 40,
        "keywords": [".apk", ".exe", ".scr", ".msi", "download apk", "unduh apk", "file apk"],
        "weak_keywords": [],
        "context": "link",
        "context_keywords": [
            "unduh aplikasi", "install aplikasi", "instal aplikasi",
            "download aplikasi", "pasang aplikasi", "install the app",
        ],
    },
    "Iming-iming Hadiah / Uang": {
        "id": "prize",
        "weight": 30,
        "keywords": [
            "selamat anda menang", "selamat kamu menang", "anda menang undian",
            "kamu menang undian", "anda memenangkan", "kamu memenangkan",
            "anda terpilih", "kamu terpilih", "klaim hadiah", "claim your reward",
            "claim your prize", "you have won", "bonus gratis", "saldo gratis",
            "pemenang undian", "pinjaman tanpa syarat",
        ],
        "weak_keywords": ["hadiah", "undian", "giveaway", "bonus", "dana kaget", "jackpot"],
    },
    "Urgensi / Ancaman Pemblokiran": {
        "id": "urgency",
        "weight": 25,
        "keywords": [
            "akun diblokir", "akun anda diblokir", "akun kamu diblokir", "akan diblokir",
            "rekening dibekukan", "akun dibekukan", "akan dibekukan",
            "akun anda ditangguhkan", "akan ditangguhkan",
            "account suspended", "will be suspended", "will be blocked",
        ],
        "weak_keywords": [
            "segera", "hari ini juga", "terakhir hari ini", "kadaluarsa", "kedaluwarsa",
            "urgent", "immediately", "dalam 24 jam", "sekarang juga",
        ],
    },
    "Permintaan Transfer / Biaya Admin": {
        "id": "financial",
        "weight": 30,
        "keywords": [
            "biaya admin", "biaya administrasi", "admin fee", "processing fee",
            "rekening tujuan", "kirim dana", "tebus",
        ],
        "weak_keywords": [
            "transfer ke", "transfer", "refund", "pengembalian dana",
            "pembayaran tertunda", "biaya pendaftaran", "payment pending",
        ],
    },
    "Penipuan Paket / Pengiriman": {
        "id": "delivery",
        "weight": 25,
        "keywords": [
            "paket tertahan", "paket anda tertahan", "paket kamu tertahan",
            "pengiriman gagal", "delivery failed", "failed delivery",
            "lihat foto paket", "paket tidak dapat dikirim",
            "parcel on hold", "package on hold",
        ],
        "weak_keywords": [
            "konfirmasi alamat", "biaya pengiriman", "nomor resi", "no resi",
            "parcel tracking", "tracking number", "kurir", "cek resi",
        ],
    },
    "Penyamaran Institusi Resmi": {
        "id": "impersonation",
        "weight": 30,
        "keywords": [
            "surat tilang", "e-tilang", "tilang elektronik", "denda administrasi",
            "verifikasi identitas", "verify your identity", "tunggakan bpjs",
            "tunggakan pajak",
        ],
        "weak_keywords": [
            "bpjs", "pajak", "pembayaran pajak", "tilang", "pihak bank", "petugas bank",
            "tim keamanan", "customer service", "call center", "kepolisian",
        ],
    },
    "Penipuan Investasi": {
        "id": "investment",
        "weight": 30,
        "keywords": [
            "profit dijamin", "keuntungan dijamin", "keuntungan tetap", "tanpa risiko",
            "bebas risiko", "risk-free", "investasi pasti untung", "pasti untung",
            "guaranteed return", "guaranteed profit", "profit harian", "return harian",
        ],
        "weak_keywords": ["investasi", "profit", "cuan", "trading", "crypto", "kripto"],
    },
    "Penipuan Lowongan Kerja": {
        "id": "job",
        "weight": 25,
        "keywords": [
            "komisi harian", "deposit pekerjaan", "deposit kerja", "guaranteed income",
            "gaji harian", "komisi per tugas", "kerja online gaji",
        ],
        "weak_keywords": [
            "lowongan kerja", "lowongan", "komisi", "kerja sampingan",
            "kerja paruh waktu", "part time", "work from home",
        ],
    },
    "Menghindari Saluran Resmi / Kerahasiaan": {
        "id": "secrecy",
        "weight": 25,
        "keywords": [
            "jangan hubungi bank", "jangan menghubungi pihak bank",
            "jangan hubungi customer service", "jangan lapor", "jangan beritahu keluarga",
            "jangan beritahu pihak bank", "rahasiakan percakapan", "rahasiakan ini",
            "jangan konfirmasi ke", "do not contact your bank", "don't contact your bank",
            "do not call the bank", "keep this confidential",
            "hanya lewat tautan ini", "jangan tutup panggilan", "jangan matikan telepon",
        ],
        "weak_keywords": ["rahasiakan", "confidential"],
    },
}


# ============================================================
# 4. POLA KONTEKS PESAN
# ============================================================

WARNING_PHRASES = [
    "jangan berikan", "jangan bagikan", "jangan beri tahu", "jangan beritahu",
    "jangan sebarkan", "jangan bocorkan", "jangan pernah", "jangan klik",
    "tidak pernah meminta", "tidak akan meminta", "tidak pernah minta",
    "tips keamanan", "edukasi", "sosialisasi", "modus penipuan", "contoh modus",
    "waspada penipuan", "waspadai", "never share", "do not share", "don't share",
    "never ask", "will never ask", "security tip", "be aware of", "beware of",
]


SEND_VERBS = [
    "kirim", "kirimkan", "mengirim", "mengirimkan", "berikan", "memberikan",
    "bagikan", "membagikan", "sebutkan", "menyebutkan", "informasikan", "balas",
    "membalas", "minta", "meminta", "butuh", "kami butuh",
    "send", "share", "provide", "reply", "tell us", "give", "need your",
]


ENTER_VERBS = [
    "masukkan", "memasukkan", "ketik", "ketikkan", "isikan", "input",
    "konfirmasikan", "enter", "submit", "confirm",
]


LOGIN_ACTION_PHRASES = [
    "login", "log in", "sign in", "masuk ke akun", "pulihkan akun", "pemulihan akun",
    "recover your account", "reset password", "atur ulang kata sandi",
]



# ============================================================
# 5. DAFTAR DOMAIN, BRAND, DAN EKSTENSI URL
# ============================================================

BRAND_NAMES = {
    "paypal", "google", "gmail", "facebook", "instagram", "whatsapp", "telegram",
    "tokopedia", "shopee", "lazada", "bukalapak", "gopay", "ovo", "dana", "linkaja",
    "bca", "bni", "bri", "mandiri", "cimb", "btn", "permata", "jenius", "seabank",
    "apple", "icloud", "microsoft", "amazon", "netflix", "spotify", "tiktok",
    "binance", "bpjs", "jne", "sicepat", "anteraja", "telkomsel", "indosat", "pln",
}



SHORTENER_OR_HOSTING_DOMAINS = ["bit.ly", "tinyurl", "s.id", "t.me", "wa.me", "ngrok", "blogspot"]
SUSPICIOUS_TLDS = ["xyz", "top", "icu"]
SUSPICIOUS_DOMAINS = SHORTENER_OR_HOSTING_DOMAINS + SUSPICIOUS_TLDS

DANGEROUS_URL_EXTENSIONS = (".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".jar")


# ============================================================
# 6. KONFIGURASI HOMOGLYPH DAN KARAKTER KHUSUS
# ============================================================

_CONFUSABLE_PAIRS = [
    ("\u0430", "a", "tinggi"),
    ("\u0435", "e", "tinggi"),
    ("\u043e", "o", "tinggi"),
    ("\u0440", "p", "tinggi"),
    ("\u0441", "c", "tinggi"),
    ("\u0445", "x", "tinggi"),
    ("\u0443", "y", "sedang"),
    ("\u0456", "i", "tinggi"),
    ("\u0458", "j", "tinggi"),
    ("\u0455", "s", "tinggi"),
    ("\u043a", "k", "rendah"),
    ("\u043c", "m", "rendah"),
    ("\u0442", "t", "rendah"),
    ("\u0432", "b", "rendah"),
]


def _build_confusables():
    """Bangun dict {huruf_cyrillic: (huruf_latin, tingkat)} termasuk versi kapital."""
    table = {}
    for cyrillic, latin, level in _CONFUSABLE_PAIRS:
        table[cyrillic] = (latin, level)
        upper = cyrillic.upper()
        if upper != cyrillic:
            table[upper] = (latin.upper(), "tinggi" if level == "rendah" else level)
    table["\u041d"] = ("H", "tinggi")
    return table


CONFUSABLES = _build_confusables()


_INVISIBLE_CHARS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s"})



# ============================================================
# 7. POLA REGEX UNTUK DETEKSI URL
# ============================================================

_URL_STOP = r"\s<>\"'\u201c\u201d\u2018\u2019\u00ab\u00bb"
SCHEME_URL_PATTERN = re.compile(r"(?<!\w)(?:https?://|www\.)[^" + _URL_STOP + r"]+", re.IGNORECASE)


BARE_DOMAIN_PATTERN = re.compile(
    r"(?<![\w@./:-])(?:[^\W_][\w-]*\.)+[^\W\d_]{2,}/[^" + _URL_STOP + r"]*"
)

IPV4_BARE_PATTERN = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/[^" + _URL_STOP + r"]*")


KNOWN_BARE_TLDS = {
    "com", "net", "org", "info", "biz", "id", "ly", "me", "io", "co", "cc", "gl", "gd",
    "xyz", "top", "icu", "click", "link", "site", "online", "shop", "store", "app",
    "dev", "tv", "ws", "vip", "live", "club", "work", "fun", "cn", "ru",
}

OFFICIAL_STORE_HOSTS = {"play.google.com", "apps.apple.com", "appgallery.huawei.com"}
_SCHEME_START = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)

TOKEN_PATTERN = re.compile(r"[^\W_]+")

URL_MARK = "urltoken"

_TRAILING_PUNCT = ".,;:!?'\"\u2026\u201d\u2019\u00bb"
_CLOSING_BRACKETS = {")": "(", "]": "[", "}": "{"}


# ============================================================
# 8. KOMPILASI POLA DAN PENCARIAN FRASA
# ============================================================

def _compile_phrases(phrases):
    """Gabungkan daftar frasa jadi satu regex dengan batas kata.
    Spasi/tanda hubung dalam frasa boleh berupa spasi atau '-'. Frasa terpanjang diutamakan."""
    if not phrases:
        return None
    parts = []
    for phrase in sorted({p.lower() for p in phrases}, key=len, reverse=True):
        words = [re.escape(w) for w in re.split(r"[\s-]+", phrase) if w]
        left = r"(?<!\w)" if phrase[0].isalnum() else ""
        parts.append(left + r"[\s\-]+".join(words) + r"(?!\w)")
    return re.compile("|".join(parts))


_PATTERNS = {
    name: {
        "strong": _compile_phrases(data.get("keywords")),
        "weak": _compile_phrases(data.get("weak_keywords")),
        "context": _compile_phrases(data.get("context_keywords")),
    }
    for name, data in SCAM_INDICATORS.items()
}
FILE_CATEGORY = next(n for n, d in SCAM_INDICATORS.items() if d["id"] == "file")
_WARNING_REGEX = _compile_phrases(WARNING_PHRASES)
_SEND_REGEX = _compile_phrases(SEND_VERBS)
_ENTER_REGEX = _compile_phrases(ENTER_VERBS)
_LOGIN_REGEX = _compile_phrases(LOGIN_ACTION_PHRASES)


def _find_phrases(regex, text):
    """Daftar frasa unik (urutan muncul) yang cocok; list kosong jika regex None."""
    if regex is None:
        return []
    found = []
    for match in regex.finditer(text):
        phrase = " ".join(match.group(0).split())
        if phrase not in found:
            found.append(phrase)
    return found
@lru_cache(maxsize=4096)

# ============================================================
# 9. PEMERIKSAAN UNICODE DAN HOMOGLYPH
# ============================================================

def get_script(char: str):
    """Tebak script huruf (LATIN, CYRILLIC, GREEK, ...) dari nama Unicode-nya.
    Return None jika bukan huruf. Ini pendekatan sederhana, bukan Scripts.txt."""
    if not char.isalpha():
        return None
    try:
        return unicodedata.name(char).split(" ")[0]
    except ValueError:
        return "UNKNOWN"


def find_confusable_chars(text: str, offset: int = 0) -> list:
    """Cari huruf Cyrillic yang mirip Latin. 'position' = indeks (mulai 0) di teks
    asli, dihitung dari 'offset'."""
    found = []
    for index, char in enumerate(text):
        if char in CONFUSABLES:
            latin, level = CONFUSABLES[char]
            found.append({
                "char": char,
                "codepoint": f"U+{ord(char):04X}",
                "looks_like": latin,
                "confidence": level,
                "position": offset + index,
            })
    return found


def replace_confusables(text: str) -> str:
    """Salinan teks dengan huruf Cyrillic mirip diganti Latin (untuk ANALISIS saja)."""
    return "".join(CONFUSABLES[c][0] if c in CONFUSABLES else c for c in text)


def find_mixed_script_tokens(text: str) -> list:
    """Cari kata yang mencampur huruf Latin dan Cyrillic DAN memuat minimal satu
    huruf Cyrillic yang mirip Latin. Kata Cyrillic murni (bahasa Rusia biasa)
    tidak pernah dilaporkan di sini."""
    results = []
    for match in TOKEN_PATTERN.finditer(text):
        token = match.group(0)
        scripts = {get_script(c) for c in token if c.isalpha()}
        if "LATIN" in scripts and "CYRILLIC" in scripts:
            chars = find_confusable_chars(token, offset=match.start())
            if chars:
                results.append({
                    "token": token,
                    "start": match.start(),
                    "end": match.end(),
                    "scripts": sorted(scripts),
                    "chars": chars,
                    "lookalike": replace_confusables(token),
                })
    return results


def _describe_chars(chars: list) -> str:
    """Kalimat singkat: karakter apa yang ditemukan dan mirip huruf apa."""
    pieces = []
    for item in chars[:4]:
        note = "" if item["confidence"] == "tinggi" else ", kemiripan tergantung font"
        pieces.append(f"'{item['char']}' ({item['codepoint']}, mirip '{item['looks_like']}'{note})")
    if len(chars) > 4:
        pieces.append(f"dan {len(chars) - 4} lainnya")
    return "; ".join(pieces)





# ============================================================
# 10. EKSTRAKSI DAN PEMERIKSAAN URL
# ============================================================

def _strip_invisible(text: str) -> str:
    """Buang karakter tak terlihat (zero-width dsb.) pada salinan teks."""
    return text.translate(_INVISIBLE_CHARS)


def _find_url_spans(text: str) -> list:
    """Posisi (awal, akhir) semua URL: ber-skema/www dulu, lalu IPv4 dan domain tanpa skema.
    Domain tanpa skema harus berakhiran TLD yang dikenal (KNOWN_BARE_TLDS)."""
    spans = [(m.start(), m.end()) for m in SCHEME_URL_PATTERN.finditer(text)]

    def overlaps(match) -> bool:
        return any(match.start() < end and start < match.end() for start, end in spans)

    for pattern in (BARE_DOMAIN_PATTERN, IPV4_BARE_PATTERN):
        for match in pattern.finditer(text):
            if overlaps(match):
                continue
            if pattern is BARE_DOMAIN_PATTERN:
                tld = match.group(0).split("/", 1)[0].lower().rsplit(".", 1)[-1]
                if tld not in KNOWN_BARE_TLDS:
                    continue
            spans.append((match.start(), match.end()))
    return sorted(spans)


def _mask_spans(text: str, spans: list, keep_length: bool) -> str:
    """Ganti bagian URL: dengan spasi sama panjang (posisi huruf tetap sama)
    atau dengan penanda URL_MARK (untuk analisis kalimat)."""
    out, last = [], 0
    for start, end in spans:
        out.append(text[last:start])
        out.append(" " * (end - start) if keep_length else f" {URL_MARK} ")
        last = end
    out.append(text[last:])
    return "".join(out)


def _clean_url(raw: str) -> str:
    """Buang tanda baca di ujung URL (titik, koma, kurung penutup yang tidak
    berpasangan) tanpa mengubah bagian URL yang valid."""
    url = _strip_invisible(raw)
    while url:
        stripped = url.rstrip(_TRAILING_PUNCT)
        if stripped != url:
            url = stripped
            continue
        last = url[-1]
        if last in _CLOSING_BRACKETS and url.count(last) > url.count(_CLOSING_BRACKETS[last]):
            url = url[:-1]
            continue
        break
    return unicodedata.normalize("NFKC", url)


def _url_key(url: str) -> str:
    """Kunci pembanding URL: abaikan skema (http/https), 'www.', huruf besar/kecil pada
    host, dan garis miring di ujung. 'HTTP://A.com/x/' dan 'www.a.com/x' dianggap sama."""
    rest = re.sub(r"^(?:https?://)?(?:www\.)?", "", url, flags=re.IGNORECASE)
    host, _, path = rest.partition("/")
    path = path.rstrip("/")
    return host.lower() + ("/" + path if path else "")


def extract_urls(text: str) -> list:
    """Ambil semua URL unik (tanpa membuka/mengunjunginya), urutan kemunculan."""
    urls, seen = [], set()
    for start, end in _find_url_spans(text):
        url = _clean_url(text[start:end])
        key = _url_key(url)
        if url and key not in seen:
            seen.add(key)
            urls.append(url)
    return urls


def decode_host_labels(host: str):
    """Pecah hostname jadi label. Label 'xn--...' (punycode) diterjemahkan ke Unicode
    supaya homoglyph yang tersembunyi tetap terlihat. Return (labels, ada_punycode)."""
    labels, had_punycode = [], False
    for label in host.rstrip(".").split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
                had_punycode = True
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return labels, had_punycode


def match_suspicious_domains(labels: list) -> list:
    """Cocokkan label hostname dengan daftar domain mencurigakan SECARA TEPAT
    (label utuh), bukan potongan string: 'kompas.id' tidak cocok dengan 's.id'."""
    matches = []
    for entry in SHORTENER_OR_HOSTING_DOMAINS:
        parts = entry.split(".")
        size = len(parts)
        if any(labels[i:i + size] == parts for i in range(len(labels) - size + 1)):
            matches.append(entry)
    if labels and labels[-1] in SUSPICIOUS_TLDS:
        matches.append("." + labels[-1])
    return matches


def find_url_homoglyphs(labels: list) -> list:
    """Periksa tiap label domain:
       - 'mixed'        : campuran Latin+Cyrillic dalam satu label (mis. pаypal)
       - 'whole_script' : Cyrillic murni, SEMUA hurufnya mirip Latin (mis. 'сор'),
                          panjang >= 3 huruf."""
    findings = []

    tld_is_cyrillic = bool(labels) and any(get_script(c) == "CYRILLIC" for c in labels[-1])
    for label in labels:
        chars = find_confusable_chars(label)
        if not chars:
            continue
        letters = [c for c in label if c.isalpha()]
        scripts = {get_script(c) for c in letters}
        if "LATIN" in scripts and "CYRILLIC" in scripts:
            kind = "mixed"
        elif (scripts == {"CYRILLIC"} and not tld_is_cyrillic and len(letters) >= 3
              and all(c in CONFUSABLES for c in letters)):
            kind = "whole_script"
        else:
            continue
        lookalike = replace_confusables(label).lower()
        findings.append({
            "label": label,
            "kind": kind,
            "chars": chars,
            "lookalike": lookalike,
            "brand": any(part in BRAND_NAMES for part in lookalike.split("-")),
        })
    return findings


def inspect_url(url: str) -> dict:
    """Indikator DASAR sebuah URL (tanpa jaringan). Hasil lengkap/reputasi = url_checker.py."""
    info = {
        "url": url, "labels": [], "is_ip": False, "has_userinfo": False,
        "has_idn": False, "suspicious_matches": [], "homoglyphs": [],
        "dangerous_extension": "",
    }
    candidate = url if _SCHEME_START.match(url) else "http://" + url
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
        info["has_userinfo"] = "@" in parsed.netloc
        path = parsed.path.lower()
    except ValueError:
        return info
    labels, _ = decode_host_labels(host)
    info["labels"] = labels
    info["is_ip"] = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))
    info["has_idn"] = any(ord(c) > 127 for label in labels for c in label)
    info["suspicious_matches"] = match_suspicious_domains(labels)
    info["homoglyphs"] = find_url_homoglyphs(labels)
    for ext in DANGEROUS_URL_EXTENSIONS:
        if path.endswith(ext):
            info["dangerous_extension"] = ext
            break
    return info





# ============================================================
# 11. NORMALISASI DAN PEMROSESAN TEKS
# ============================================================

def _normalize_token(token: str) -> str:
    """Normalisasi satu kata untuk pencocokan kata kunci:
       - kata campuran Latin+Cyrillic -> huruf Cyrillic mirip diganti Latin
       - kata huruf+angka (mis. 0tp, h4diah) -> angka diganti huruf
       Kata Cyrillic murni (bahasa Rusia biasa) TIDAK diubah."""
    scripts = {get_script(c) for c in token if c.isalpha()}
    if "LATIN" in scripts and "CYRILLIC" in scripts:
        return replace_confusables(token)
    if (len(token) >= 3 and scripts == {"LATIN"} and any(c.isdigit() for c in token)):
        return token.translate(_LEET_MAP)
    return token


def build_analysis_text(text: str) -> str:
    """Salinan teks untuk analisis (huruf kecil, NFKC, tanpa karakter tak terlihat).
    Teks asli pengguna tidak diubah."""
    cleaned = unicodedata.normalize("NFKC", _strip_invisible(text))
    return TOKEN_PATTERN.sub(lambda m: _normalize_token(m.group(0)), cleaned).lower()


def split_sentences(text: str) -> list:
    """Pecah teks jadi kalimat (setelah . ! ? atau baris baru)."""
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


def _has_warning_context(sentence: str) -> bool:
    """True jika kalimat berupa peringatan/edukasi keamanan."""
    normalized = unicodedata.normalize("NFKC", sentence).lower()
    return bool(_WARNING_REGEX.search(normalized))


def _sentence_at(text: str, position: int) -> str:
    """Ambil kalimat (dibatasi . ! ? atau baris baru) yang memuat posisi tertentu."""
    for match in re.finditer(r"[^.!?\n]+", text):
        if match.start() <= position < match.end():
            return match.group(0)
    return ""





# ============================================================
# 12. PEMINDAIAN KATA KUNCI SCAM
# ============================================================

def scan_keywords(sentences: list, message_has_url: bool, url_file_hits: list):
    """Pindai kalimat per kategori. Return (hits, ada_kalimat_peringatan_yang_dilewati).
    hits = {nama_kategori: {"strong": [...], "weak": [...]}}"""
    hits = {name: {"strong": [], "weak": []} for name in SCAM_INDICATORS}
    warning_skipped = False

    for sentence in sentences:
        is_warning = _has_warning_context(sentence)
        has_send = bool(_SEND_REGEX.search(sentence))
        has_enter = bool(_ENTER_REGEX.search(sentence))
        has_request = has_send or (has_enter and message_has_url)

        for name, data in SCAM_INDICATORS.items():
            patterns = _PATTERNS[name]
            strong = _find_phrases(patterns["strong"], sentence)
            weak = _find_phrases(patterns["weak"], sentence)
            context = _find_phrases(patterns["context"], sentence)
            if context:
                context_ok = has_request if data.get("context") == "request" else message_has_url
                (strong if context_ok else weak).extend(context)
            if not (strong or weak):
                continue
            if is_warning:
                warning_skipped = True
                continue
            for target, found in (("strong", strong), ("weak", weak)):
                for phrase in found:
                    if phrase not in hits[name][target]:
                        hits[name][target].append(phrase)


    if url_file_hits:
        for phrase in url_file_hits:
            if phrase not in hits[FILE_CATEGORY]["strong"]:
                hits[FILE_CATEGORY]["strong"].append(phrase)
    return hits, warning_skipped





# ============================================================
# 13. PENYUSUNAN HASIL DAN PERHITUNGAN SKOR
# ============================================================

def _add(findings: list, points: int, reason: str):
    """Catat satu temuan: poin + alasan. Poin 0 = informasi saja."""
    findings.append({"points": points, "reason": reason})


def _build_result(findings: list, urls: list, homoglyphs: dict) -> dict:
    total = sum(f["points"] for f in findings)
    score = max(0, min(100, total))
    if total != score:
        findings = findings + [{
            "points": score - total,
            "reason": f"Info: total poin {total} dibatasi menjadi {score} (skor selalu 0-100).",
        }]
    return {
        "score": score,
        "level": score_to_level(score),
        "reasons": [f["reason"] for f in findings],
        "urls": urls,
        "breakdown": findings,
        "homoglyphs": homoglyphs,
    }


def _empty_homoglyphs() -> dict:
    return {"text_tokens": [], "url_findings": []}





# ============================================================
# 14. FUNGSI UTAMA ANALISIS PESAN
# ============================================================

def analyze_message(message: str) -> dict:
    """
    Menganalisis teks pesan dan mengembalikan skor risiko beserta alasannya.

    Return:
        score      : int 0-100 (poin indikator, BUKAN probabilitas)
        level      : "Rendah (Cenderung Aman)" / "Sedang (Perlu Waspada)" /
                     "Tinggi (Indikasi Kuat Scam)"
        reasons    : list alasan (teks) - termasuk catatan informasi berpoin 0
        urls       : list URL unik yang ditemukan (tidak dikunjungi)
        breakdown  : list {"points", "reason"} (rincian skor)
        homoglyphs : {"text_tokens": [...], "url_findings": [...]} (posisi & karakter)
    """

    if not isinstance(message, str) or not message.strip():
        return _build_result([], [], _empty_homoglyphs())

    findings = []
    text = message[:MAX_ANALYZED_CHARS]
    if len(message) > MAX_ANALYZED_CHARS:
        _add(findings, 0, f"Info: pesan sangat panjang, hanya {MAX_ANALYZED_CHARS} karakter pertama dianalisis.")


    spans = _find_url_spans(text)
    urls = extract_urls(text)
    url_infos = [inspect_url(u) for u in urls]
    positional_text = _mask_spans(text, spans, keep_length=True)
    analysis_text = build_analysis_text(_mask_spans(text, spans, keep_length=False))
    sentences = split_sentences(analysis_text)
    has_url = bool(urls)

    context_url = any(".".join(i["labels"]) not in OFFICIAL_STORE_HOSTS for i in url_infos)


    login_link = any(
        URL_MARK in s and not _has_warning_context(s) and _LOGIN_REGEX.search(s)
        for s in sentences
    )


    url_file_hits = [f"{i['dangerous_extension']} (pada tautan)" for i in url_infos if i["dangerous_extension"]]
    hits, warning_skipped = scan_keywords(sentences, context_url, url_file_hits)
    strong_ids, any_ids = set(), set()
    weak_budget = WEAK_TOTAL_CAP
    for name, data in SCAM_INDICATORS.items():
        if hits[name]["strong"]:
            _add(findings, data["weight"],
                 f"{name}: terdeteksi kata kunci ({', '.join(hits[name]['strong'])})")
            strong_ids.add(data["id"])
            any_ids.add(data["id"])
        elif hits[name]["weak"]:
            if data["id"] == "credential" and login_link:
                continue
            points = min(WEAK_WEIGHT, weak_budget)
            weak_budget -= points
            note = "" if points else " [tidak menambah skor: batas total kata umum sudah tercapai]"
            _add(findings, points,
                 f"{name}: ada kata yang umum dipakai penipu ({', '.join(hits[name]['weak'])}), "
                 f"tetapi tanpa konteks yang kuat sehingga hanya dihitung kecil{note}")
            any_ids.add(data["id"])
    if warning_skipped:
        _add(findings, 0, "Info: ada kalimat peringatan/edukasi keamanan; kata kunci pada kalimat "
                          "tersebut tidak dihitung sebagai indikator penipuan.")


    if has_url:
        _add(findings, URL_PRESENT_POINTS, f"Terdapat tautan/link di dalam pesan ({len(urls)} tautan)")
        domains = sorted({m for i in url_infos for m in i["suspicious_matches"]})
        if domains:
            _add(findings, SUSPICIOUS_DOMAIN_POINTS,
                 f"Tautan memakai pemendek URL atau domain yang sering disalahgunakan ({', '.join(domains)})")
        if any(i["is_ip"] for i in url_infos):
            _add(findings, IP_HOST_POINTS, "Tautan memakai alamat IP langsung, bukan nama domain")
        if any(i["has_userinfo"] for i in url_infos):
            _add(findings, USERINFO_URL_POINTS,
                 "Tautan memuat tanda '@' pada alamatnya sehingga tujuan sebenarnya bisa tersamar")

    if login_link:
        _add(findings, LOGIN_LINK_POINTS, "Tautan disertai ajakan login/verifikasi/pemulihan akun")


    if len(strong_ids) >= 3:
        _add(findings, THREE_CATEGORIES_POINTS,
             f"{len(strong_ids)} pola penipuan kuat muncul bersamaan (saling memperkuat)")
    elif len(strong_ids) == 2:
        _add(findings, TWO_CATEGORIES_POINTS, "2 pola penipuan kuat muncul bersamaan (saling memperkuat)")


    evidence_ids = set(strong_ids)
    if "file" in evidence_ids and all(p.endswith("(pada tautan)") for p in hits[FILE_CATEGORY]["strong"]):
        evidence_ids.discard("file")
    if evidence_ids and has_url:
        _add(findings, STRONG_WITH_URL_POINTS, "Pola penipuan disertai tautan")
    if "prize" in any_ids and "financial" in strong_ids:
        _add(findings, PRIZE_WITH_FEE_POINTS, "Hadiah disertai permintaan biaya/pembayaran")


    letters = [c for c in positional_text if c.isalpha()]
    if len(letters) >= 15 and sum(1 for c in letters if c.isupper()) / len(letters) > 0.6:
        _add(findings, CAPS_POINTS, "Penggunaan huruf kapital berlebihan untuk memicu kepanikan")


    homoglyphs = _empty_homoglyphs()
    homoglyph_points = _score_homoglyphs(positional_text, url_infos, findings, homoglyphs)

    phishing_context = strong_ids & {"credential", "urgency", "financial", "impersonation"} or login_link
    if homoglyph_points > 0 and phishing_context:
        _add(findings, HOMOGLYPH_PHISHING_BONUS,
             "Huruf mirip (homoglyph) muncul bersamaan dengan pola phishing seperti permintaan data, "
             "ancaman pemblokiran, pembayaran, atau tautan login")

    return _build_result(findings, urls, homoglyphs)


# ============================================================
# 15. PERHITUNGAN SKOR HOMOGLYPH
# ============================================================

def _score_homoglyphs(positional_text: str, url_infos: list, findings: list, homoglyphs: dict) -> int:
    """Hitung poin homoglyph (teks + URL), tambahkan ke 'findings', dan isi 'homoglyphs'.
    Return total poin homoglyph yang ditambahkan.
    Tingkatan: Cyrillic biasa (info, 0) < campuran dalam kata < domain URL < + pola phishing."""
    remaining = HOMOGLYPH_CAP
    added = 0


    tokens = find_mixed_script_tokens(positional_text)
    homoglyphs["text_tokens"] = tokens
    if tokens:
        points = HOMOGLYPH_TEXT_POINTS
        if any(len(t["chars"]) >= 2 for t in tokens):
            points += HOMOGLYPH_MULTI_CHAR_POINTS
        brand_tokens = [t for t in tokens if t["lookalike"].lower() in BRAND_NAMES]
        if brand_tokens:
            points += HOMOGLYPH_BRAND_POINTS
        shown = "; ".join(f"\"{t['token']}\" -> {_describe_chars(t['chars'])}" for t in tokens[:3])
        reason = ("Campuran huruf Latin dan Cyrillic dalam satu kata, teknik untuk menyamarkan kata/merek "
                  f"atau mengelabui filter: {shown}")
        if brand_tokens:
            reason += f". Kata itu tampak seperti '{brand_tokens[0]['lookalike'].lower()}'"
        educational = all(_has_warning_context(_sentence_at(positional_text, t["start"])) for t in tokens)
        if educational:
            points //= EDUCATIONAL_FACTOR
            reason += " (konteks edukasi/peringatan: poin dikurangi)"
        capped = min(points, remaining)
        if capped < points:
            reason += " [poin dibatasi oleh batas total homoglyph]"
        _add(findings, capped, reason)
        remaining -= capped
        added += capped
    elif any(get_script(c) == "CYRILLIC" for c in positional_text):
        _add(findings, 0, "Info: pesan memuat huruf Cyrillic (alfabet yang dipakai bahasa Rusia dan "
                          "lainnya). Ini wajar dan bukan indikator penipuan; tidak ada pencampuran "
                          "dengan huruf Latin dalam satu kata.")


    url_findings = []
    for info in url_infos:
        for item in info["homoglyphs"]:
            url_findings.append(dict(item, url=info["url"]))
    homoglyphs["url_findings"] = url_findings
    if url_findings:
        mixed = any(f["kind"] == "mixed" for f in url_findings)
        points = HOMOGLYPH_URL_MIXED_POINTS if mixed else HOMOGLYPH_URL_WHOLE_POINTS
        if any(f["brand"] for f in url_findings):
            points += HOMOGLYPH_BRAND_POINTS
        first = url_findings[0]
        kind_text = ("mencampur huruf Latin dan Cyrillic" if first["kind"] == "mixed"
                     else "seluruhnya memakai huruf Cyrillic yang mirip huruf Latin")
        reason = (f"Domain pada tautan {kind_text} (bagian \"{first['label']}\" pada {first['url']}): "
                  f"{_describe_chars(first['chars'])}. Teknik ini (IDN homograph) dipakai untuk meniru "
                  "situs asli; periksa alamat dengan teliti")
        if first["brand"]:
            reason += f". Bagian itu tampak seperti '{first['lookalike']}'"
        if len(url_findings) > 1:
            reason += f" (ada {len(url_findings) - 1} temuan lain pada tautan)"
        capped = min(points, remaining)
        if capped < points:
            reason += " [poin dibatasi oleh batas total homoglyph]"
        _add(findings, capped, reason)
        added += capped
    else:

        if any(i["has_idn"] for i in url_infos):
            _add(findings, 0, "Info: ada domain yang memakai karakter non-ASCII (IDN). Ini bisa wajar; "
                              "pastikan alamat sesuai situs yang dimaksud.")
    return added

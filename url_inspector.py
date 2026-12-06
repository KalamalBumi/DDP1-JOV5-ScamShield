# Inspeksi URL secara langsung: membuka halaman dengan aman lalu menganalisis isinya.
#
# Prinsip keamanan (karena server kita membuka alamat yang dikirim orang lain):
#   - Hanya http/https dan port umum (ALLOWED_PORTS).
#   - Setiap alamat (termasuk setiap redirect) di-resolve dulu; kalau mengarah ke IP
#     privat/localhost/link-local (mis. 127.0.0.1, 192.168.x.x, 169.254.169.254) -> DITOLAK.
#   - IP yang benar-benar tersambung dicek lagi saat koneksi dibuka (anti DNS rebinding).
#   - Redirect diikuti manual, maksimal MAX_REDIRECTS kali.
#   - Batas waktu, batas ukuran halaman, dan file unduhan TIDAK pernah diunduh isinya.
#   - JavaScript halaman TIDAK dijalankan: HTML hanya dibaca sebagai teks.
#
# Catatan: ini perlindungan lapis pertama. Untuk produksi, jalankan juga di container/VM
# tanpa akses ke jaringan internal.

import ipaddress
import re
import socket
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import RequestException, SSLError, Timeout
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

from detector import BRAND_NAMES, analyze_message

# ============================================================
# 1. KONFIGURASI
# ============================================================

CONNECT_TIMEOUT = 4          # detik, untuk membuka koneksi
READ_TIMEOUT = 8             # detik, menunggu data
MAX_TOTAL_SECONDS = 15       # batas total semua redirect + unduh halaman
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 512 * 1024  # 512 KB pertama saja
ALLOWED_PORTS = {80, 443, 8080, 8443}
USER_AGENT = "Mozilla/5.0 (compatible; ScamShieldBot/1.0; pengecekan URL edukasi)"

SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "s.id", "cutt.ly", "is.gd", "rb.gy", "shorturl.at"}
SECOND_LEVEL_LABELS = {"co", "com", "net", "org", "go", "ac", "or", "sch", "web", "my", "mil"}

HTML_TYPES = {"text/html", "application/xhtml+xml", "text/plain", ""}
DOWNLOAD_TYPES = {
    "application/vnd.android.package-archive", "application/x-msdownload",
    "application/x-msi", "application/java-archive", "application/x-dosexec",
    "application/octet-stream",
}
DANGEROUS_FILE_EXT = (".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".jar")

# Domain resmi beberapa merek (bisa kamu tambah). Dipakai untuk mendeteksi halaman
# login yang menyebut merek tersebut tetapi berada di domain lain.
OFFICIAL_DOMAINS = {
    "bca": {"bca.co.id", "klikbca.com"},
    "bri": {"bri.co.id"},
    "bni": {"bni.co.id"},
    "mandiri": {"bankmandiri.co.id"},
    "shopee": {"shopee.co.id", "shopee.com"},
    "tokopedia": {"tokopedia.com"},
    "gopay": {"gopay.co.id", "gojek.com"},
    "ovo": {"ovo.id"},
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.id"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "telkomsel": {"telkomsel.com"},
    "netflix": {"netflix.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
}
AMBIGUOUS_BRANDS = {"dana"}  # "dana" juga kata biasa (= uang), terlalu sering salah deteksi

SENSITIVE_TOKENS = {"otp", "pin", "cvv", "cvc", "cc", "nik", "ktp"}
SENSITIVE_SUBSTRINGS = ("cardnumber", "card_number", "kartu", "rekening", "one-time-code")

# Poin temuan (total akan digabung dengan skor struktur URL di url_checker.py)
REDIRECT_CHAIN_POINTS = 10
DOMAIN_CHANGE_POINTS = 10
TLS_ERROR_POINTS = 15
INTERNAL_REDIRECT_POINTS = 20
DOWNLOAD_POINTS = 45
APK_LINK_POINTS = 15
PASSWORD_FIELD_POINTS = 15
SENSITIVE_FIELD_POINTS = 25
BRAND_MISMATCH_POINTS = 30
CROSS_DOMAIN_FORM_POINTS = 20
AUTO_REDIRECT_POINTS = 10
HIDDEN_IFRAME_POINTS = 10
PAGE_TEXT_MAX_POINTS = 25


# ============================================================
# 2. PROTEKSI SSRF
# ============================================================

class UnsafeTarget(Exception):
    """Alamat ditolak karena tidak aman dibuka (mis. jaringan internal)."""


class UnresolvableHost(Exception):
    """Nama domain tidak ditemukan di DNS."""


def _is_public_ip(ip_text: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def _check_host(host: str) -> list:
    """Resolve hostname; tolak jika ADA satu saja alamat non-publik. Return daftar IP."""
    if not host:
        raise UnsafeTarget("alamat tidak punya nama host")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise UnresolvableHost(host)
    ips = sorted({info[4][0] for info in infos})
    for ip in ips:
        if not _is_public_ip(ip):
            raise UnsafeTarget(f"'{host}' mengarah ke alamat non-publik/jaringan internal ({ip})")
    return ips


def _base_domain(host: str) -> str:
    """Domain induk sederhana: example.com, atau example.co.id untuk TLD bertingkat."""
    host = (host or "").lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL_LABELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _verify_peer(sock):
    """Dipanggil tepat setelah koneksi TCP terbuka dan SEBELUM ada data yang dikirim:
    pastikan IP yang benar-benar tersambung itu publik (mencegah DNS rebinding, yaitu
    domain yang tadi mengarah ke IP publik lalu berganti ke IP internal)."""
    peer = sock.getpeername()[0]
    if not _is_public_ip(peer):
        sock.close()
        raise UnsafeTarget(f"koneksi tersambung ke alamat non-publik ({peer})")
    return sock


class _SafeHTTPConnection(HTTPConnection):
    def _new_conn(self):
        return _verify_peer(super()._new_conn())


class _SafeHTTPSConnection(HTTPSConnection):
    def _new_conn(self):
        return _verify_peer(super()._new_conn())


class _SafeHTTPPool(HTTPConnectionPool):
    ConnectionCls = _SafeHTTPConnection


class _SafeHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _SafeHTTPSConnection


class _SafeAdapter(HTTPAdapter):
    """Adapter requests yang memvalidasi IP tujuan di setiap koneksi baru."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _SafeHTTPPool, "https": _SafeHTTPSPool}


# ============================================================
# 3. MEMBUKA URL (IKUTI REDIRECT SECARA MANUAL)
# ============================================================

def _fetch(url: str, state: dict) -> None:
    """Buka URL dengan session tertutup otomatis dan tanpa proxy environment."""
    with requests.Session() as session:
        session.trust_env = False
        session.mount("http://", _SafeAdapter())
        session.mount("https://", _SafeAdapter())
        _fetch_with_session(url, state, session)


def _fetch_with_session(url: str, state: dict, session) -> None:
    """Buka URL dan isi 'state' (hops, html, download, dll). Raise UnsafeTarget /
    UnresolvableHost / RequestException jika gagal. 'state' diisi bertahap supaya hasil
    sebagian (mis. rantai redirect) tetap bisa dibaca saat terjadi error."""
    deadline = time.monotonic() + MAX_TOTAL_SECONDS
    current = url

    for _ in range(MAX_REDIRECTS + 1):
        if time.monotonic() > deadline:
            raise Timeout("melebihi batas waktu total")

        parsed = urlparse(current)
        if parsed.scheme not in ("http", "https"):
            raise UnsafeTarget(f"skema '{parsed.scheme}' tidak diizinkan")
        host = parsed.hostname
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            raise UnsafeTarget("nomor port tidak valid")
        if port not in ALLOWED_PORTS:
            raise UnsafeTarget(f"port {port} tidak diizinkan")

        ips = _check_host(host)

        # Bangun ulang URL tanpa user:password@ (tidak pernah kita kirim ke server).
        netloc = f"[{host}]" if ":" in host else host
        if parsed.port:
            netloc += f":{parsed.port}"
        clean_url = parsed._replace(netloc=netloc, fragment="").geturl()

        headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"}
        remaining = max(0.1, deadline - time.monotonic())
        # Sertifikat yang gagal diverifikasi menghentikan inspeksi. Tidak ada fallback
        # verify=False karena itu akan melewati perlindungan TLS.
        resp = session.get(
            clean_url,
            headers=headers,
            allow_redirects=False,
            stream=True,
            timeout=(min(CONNECT_TIMEOUT, remaining), min(READ_TIMEOUT, remaining)),
            verify=True,
        )

        try:
            state["hops"].append({"url": clean_url, "status": resp.status_code, "ips": ips})
            state["final_url"] = clean_url
            state["status"] = resp.status_code

            location = resp.headers.get("Location")
            if resp.status_code in (301, 302, 303, 307, 308) and location:
                current = urljoin(clean_url, location)
                continue

            header_type = resp.headers.get("Content-Type", "")
            ctype = header_type.split(";")[0].strip().lower()
            disposition = resp.headers.get("Content-Disposition", "").lower()
            filename = ""
            match = re.search(r'filename\*?=(?:utf-8\'\')?"?([^";]+)', disposition)
            if match:
                filename = match.group(1).strip()
            path_name = parsed.path.rsplit("/", 1)[-1].lower()
            is_download = (
                ctype in DOWNLOAD_TYPES - {"application/octet-stream"}
                or "attachment" in disposition
                or filename.lower().endswith(DANGEROUS_FILE_EXT)
                or path_name.endswith(DANGEROUS_FILE_EXT)
            )
            if is_download:
                # Isi file TIDAK diunduh; cukup dicatat bahwa tautan ini membagikan file.
                state["download"] = filename or path_name or ctype
                return

            if ctype in HTML_TYPES:
                chunks, total = [], 0
                for chunk in resp.iter_content(chunk_size=16384):
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= MAX_BODY_BYTES or time.monotonic() > deadline:
                        state["truncated"] = True
                        break
                raw = b"".join(chunks)[:MAX_BODY_BYTES]
                encoding = resp.encoding if "charset" in header_type.lower() else "utf-8"
                try:
                    state["html"] = raw.decode(encoding or "utf-8", errors="replace")
                except LookupError:
                    state["html"] = raw.decode("utf-8", errors="replace")
            else:
                state["other_type"] = ctype
            return
        finally:
            resp.close()

    state["too_many_redirects"] = True


# ============================================================
# 4. PARSER HTML (TANPA MENJALANKAN JAVASCRIPT)
# ============================================================

_MAX_SCRIPT_CHARS = 100_000


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.text_parts = []
        self.scripts = []
        self.forms = []
        self.inputs = []
        self.hidden_iframes = 0
        self.meta_refresh = ""
        self.apk_links = []
        self._in_title = False
        self._skip = ""
        self._form = None
        self._script_chars = 0

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in ("script", "style"):
            self._skip = tag
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea"):
            item = {
                "type": (a.get("type") or "text").lower(),
                "label": " ".join(
                    a.get(k, "") for k in ("name", "id", "placeholder", "autocomplete", "aria-label")
                ).lower(),
            }
            self.inputs.append(item)
            if self._form is not None:
                self._form["inputs"].append(item)
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = a.get("content", "")
        elif tag == "iframe":
            style = a.get("style", "").lower().replace(" ", "")
            tiny = a.get("width", "") in ("0", "1") or a.get("height", "") in ("0", "1")
            if tiny or "display:none" in style or "visibility:hidden" in style:
                self.hidden_iframes += 1
        elif tag == "a":
            href = a.get("href", "").lower().split("?")[0]
            if href.endswith(DANGEROUS_FILE_EXT):
                self.apk_links.append(href)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("script", "style") and self._skip == tag:
            self._skip = ""
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self._skip == "script":
            if self._script_chars < _MAX_SCRIPT_CHARS:
                self.scripts.append(data)
                self._script_chars += len(data)
        elif not self._skip:
            self.text_parts.append(data)


_JS_REDIRECT = re.compile(
    r"""location(?:\.href)?\s*=\s*['"]([^'"]+)['"]|location\.(?:replace|assign)\(\s*['"]([^'"]+)['"]"""
)


def _input_flags(inputs: list) -> tuple:
    """(ada_password, ada_data_sensitif) dari daftar input."""
    has_password = any(i["type"] == "password" for i in inputs)
    sensitive = False
    for item in inputs:
        tokens = set(re.split(r"[^a-z0-9]+", item["label"]))
        if tokens & SENSITIVE_TOKENS or any(s in item["label"] for s in SENSITIVE_SUBSTRINGS):
            sensitive = True
    return has_password, sensitive


# ============================================================
# 5. PENILAIAN TEMUAN
# ============================================================

def _add(findings: list, points: int, reason: str):
    findings.append({"points": points, "reason": reason})


def _analyze_chain(state: dict, initial_url: str, findings: list):
    hops = state["hops"]
    redirects = max(len(hops) - 1, 0)
    if redirects >= 3:
        _add(findings, REDIRECT_CHAIN_POINTS,
             f"[Live] Tautan dialihkan {redirects} kali berantai sebelum sampai ke halaman akhir")

    initial_base = _base_domain(urlparse(initial_url).hostname or "")
    final_base = _base_domain(urlparse(state["final_url"]).hostname or "")
    if initial_base and final_base and initial_base != final_base and initial_base not in SHORTENER_DOMAINS:
        _add(findings, DOMAIN_CHANGE_POINTS,
             f"[Live] Tautan berakhir di domain berbeda ({final_base}) dari yang tertulis ({initial_base})")

    if state.get("tls_error"):
        _add(findings, TLS_ERROR_POINTS, "[Live] Sertifikat HTTPS situs tidak valid/tidak tepercaya")


def _analyze_html(html: str, final_url: str, findings: list, live: dict):
    parser = _PageParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        _add(findings, 0, "[Live] Info: struktur HTML halaman rusak sehingga sebagian isi tidak terbaca")

    title = " ".join(parser.title.split())[:200]
    text = " ".join(" ".join(parser.text_parts).split())
    live["title"] = title

    final_host = (urlparse(final_url).hostname or "").lower()
    final_base = _base_domain(final_host)
    has_password, sensitive = _input_flags(parser.inputs)
    live["has_password_field"] = has_password

    # Pengalihan otomatis lewat <meta refresh> atau JavaScript ke domain lain
    targets = []
    match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", parser.meta_refresh, re.IGNORECASE)
    if match:
        targets.append(match.group(1).strip())
    for m in _JS_REDIRECT.finditer("\n".join(parser.scripts)):
        targets.append(m.group(1) or m.group(2))
    for target in targets:
        target_host = urlparse(urljoin(final_url, target)).hostname or ""
        if target_host and _base_domain(target_host) != final_base:
            _add(findings, AUTO_REDIRECT_POINTS,
                 f"[Live] Halaman mengalihkan otomatis ke domain lain ({_base_domain(target_host)})")
            break

    if parser.hidden_iframes:
        _add(findings, HIDDEN_IFRAME_POINTS, "[Live] Halaman memuat iframe tersembunyi")

    if parser.apk_links:
        _add(findings, APK_LINK_POINTS, "[Live] Halaman menyediakan tautan unduh file berisiko (.apk/.exe, dll.)")

    # Formulir data sensitif
    if has_password:
        _add(findings, PASSWORD_FIELD_POINTS, "[Live] Halaman meminta password/kata sandi")
    if sensitive:
        _add(findings, SENSITIVE_FIELD_POINTS,
             "[Live] Halaman meminta data sensitif (OTP/PIN/CVV/nomor kartu/KTP, dll.)")

    if has_password or sensitive:
        for form in parser.forms:
            f_password, f_sensitive = _input_flags(form["inputs"])
            action_host = urlparse(urljoin(final_url, form["action"])).hostname or ""
            if (f_password or f_sensitive) and action_host and _base_domain(action_host) != final_base:
                _add(findings, CROSS_DOMAIN_FORM_POINTS,
                     f"[Live] Data formulir dikirim ke domain lain ({_base_domain(action_host)})")
                break

        # Menyebut merek terkenal tetapi bukan di domain resminya
        words = set(re.findall(r"[a-z0-9]+", f"{title} {text[:2000]}".lower()))
        host_tokens = set(re.split(r"[.\-]", final_host))
        for brand in sorted((BRAND_NAMES - AMBIGUOUS_BRANDS) & words):
            official = OFFICIAL_DOMAINS.get(brand)
            impersonating = (final_base not in official) if official else (brand not in host_tokens)
            if impersonating:
                _add(findings, BRAND_MISMATCH_POINTS,
                     f"[Live] Halaman login/formulir menyebut merek '{brand}', tetapi berada di "
                     f"domain lain ({final_base})")
                break

    # Isi teks halaman dianalisis dengan detektor pesan yang sudah ada
    if text or title:
        page_result = analyze_message(f"{title}. {text[:3000]}")
        if page_result["score"] >= 30:
            points = min(PAGE_TEXT_MAX_POINTS, round(page_result["score"] * 0.4))
            _add(findings, points,
                 f"[Live] Isi teks halaman memuat pola penipuan (skor teks {page_result['score']}/100)")


# ============================================================
# 6. FUNGSI UTAMA
# ============================================================

def inspect_live(url: str) -> dict:
    """Buka URL dengan aman, lalu kembalikan temuan.

    Return dict:
        reachable  : bool, halaman berhasil dibuka
        error      : str, penjelasan jika gagal (kosong jika sukses)
        final_url  : URL akhir setelah redirect
        hops       : [{"url", "status", "ips"}]
        title      : judul halaman (TEKS TIDAK TEPERCAYA, jangan dirender sebagai markdown/HTML)
        points     : total poin tambahan untuk skor risiko
        reasons    : list alasan (teks)
    """
    live = {
        "reachable": False, "error": "", "final_url": url, "hops": [], "title": "",
        "status": None, "tls_error": False, "has_password_field": False,
        "points": 0, "reasons": [], "inspection_status": "insufficient",
    }
    state = {"hops": [], "final_url": url, "status": None, "tls_error": False}
    findings = []

    try:
        _fetch(url, state)
    except UnsafeTarget as exc:
        live["error"] = f"Halaman tidak dibuka karena alasan keamanan: {exc}."
        live["inspection_status"] = "security_blocked"
        _add(findings, INTERNAL_REDIRECT_POINTS,
             f"[Live] Tautan mengalihkan ke alamat yang tidak aman dibuka ({exc})")
    except UnresolvableHost:
        live["error"] = "Nama domain tidak ditemukan (mungkin salah ketik atau situsnya sudah dimatikan)."
        live["inspection_status"] = "unreachable"
    except Timeout:
        live["error"] = "Situs terlalu lama merespons sehingga pemeriksaan dihentikan."
        live["inspection_status"] = "unreachable"
    except SSLError:
        state["tls_error"] = True
        live["error"] = "Sertifikat/koneksi HTTPS tidak dapat diverifikasi; inspeksi dihentikan."
        live["inspection_status"] = "security_blocked"
        if not state["hops"]:
            _add(findings, TLS_ERROR_POINTS, "[Live] Sertifikat HTTPS tidak valid; inspeksi dihentikan")
    except RequestsConnectionError:
        live["error"] = "Tidak bisa tersambung ke situs (ditolak atau tidak aktif)."
        live["inspection_status"] = "unreachable"
    except RequestException:
        live["error"] = "Halaman tidak dapat dibuka karena kesalahan jaringan."
        live["inspection_status"] = "unreachable"

    live["hops"] = state["hops"]
    live["final_url"] = state["final_url"]
    live["status"] = state["status"]
    live["tls_error"] = state["tls_error"]

    if state["hops"]:
        live["reachable"] = True
        if live["inspection_status"] == "insufficient":
            live["inspection_status"] = "checked"
        _analyze_chain(state, url, findings)
        if state.get("too_many_redirects"):
            live["inspection_status"] = "insufficient"
            _add(findings, REDIRECT_CHAIN_POINTS,
                 f"[Live] Pengalihan melebihi batas {MAX_REDIRECTS} kali (kemungkinan sengaja berputar-putar)")
        if state.get("download"):
            _add(findings, DOWNLOAD_POINTS,
                 f"[Live] Tautan langsung mengunduh file berisiko ({state['download'][:80]}); isinya tidak diunduh")
        if state.get("html"):
            _analyze_html(state["html"], state["final_url"], findings, live)
        elif not state.get("download"):
            live["inspection_status"] = "insufficient"
            live["error"] = live.get("error") or "Halaman dapat dijangkau, tetapi konten yang didukung tidak tersedia."
        if state.get("truncated"):
            _add(findings, 0, "[Live] Info: halaman sangat besar, hanya bagian awal yang dianalisis")

    live["points"] = sum(f["points"] for f in findings)
    live["reasons"] = [f["reason"] for f in findings]
    return live

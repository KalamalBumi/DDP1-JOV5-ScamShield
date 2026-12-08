# ScamShield 🛡️

**Smart Scam Message Detection System** — aplikasi web berbasis analisis heuristik dan inspeksi multi-lapis untuk mendeteksi indikasi penipuan pada pesan teks, tautan (URL), tangkapan layar (*screenshot*), dan dokumen digital. Dikembangkan sebagai Proyek Akhir DDP 1 oleh **Kelompok JOV 5**.

> **Catatan:** ScamShield adalah alat bantu edukasi berbasis indikator dan aturan heuristik. Skor **Rendah** bukan jaminan keamanan mutlak—selalu verifikasi informasi melalui kanal resmi sebelum bertindak.

---

## Features

- **Multi-Layer Message Analysis (`detector.py`):** Mendeteksi pola rekayasa sosial seperti urgensi waktu, iming-iming hadiah, permintaan OTP/kata sandi, penyamaran institusi, hingga tawaran investasi/lowongan palsu.
- **Static & Live URL Inspection (`url_checker.py`, `url_inspector.py`):** Memeriksa struktur domain, TLD berisiko, *typosquatting* merek, dan pemendek tautan secara statis, dengan opsi mode *live* untuk melacak rantai pengalihan (*redirect*) secara aman.
- **Human-Readable Risk Explainer (`url_explainer.py`):** Menerjemahkan indikator teknis URL menjadi penjelasan bahasa sehari-hari beserta rujukan pelaporan resmi ke **IC4 Indonesia**.
- **Deep File & Binary Inspection (`file_checker.py`):** Memvalidasi kesesuaian ekstensi dengan *magic bytes* file, mendeteksi ekstensi ganda, izin berbahaya pada `.apk`, skrip aktif pada `.pdf`, serta *macro* pada dokumen Office.
- **Bilingual OCR Screenshot Scanner (`screenshot_scanner.py`):** Mengekstrak teks dari gambar menggunakan **Tesseract OCR** (`ind+eng`) untuk langsung diteruskan ke mesin analisis pesan.
- **Batch Processing (`batch_checker.py`):** Memindai hingga 10 file (maks. 5 MB/file) dan daftar URL secara bersamaan dalam satu kali permintaan.

---

## Tech Stack & Architecture Highlights

| Layer | Technology | Peran & Alasan Pemilihan |
| --- | --- | --- |
| **Backend & Web** | Python 3.10+ · Flask | Menyediakan *routing* halaman web dan REST API ringan untuk pemrosesan *in-memory* tanpa menyimpan data pribadi ke database. |
| **OCR Engine** | Tesseract OCR · `pytesseract` · Pillow | Ekstraksi teks dwibahasa (`ind+eng`) dari *screenshot* bukti percakapan penipuan. |
| **Network & HTTP** | `requests` · `urllib3` | Inspeksi *header* HTTP dan pelacakan *redirect* URL pada mode *live* dengan kontrol *timeout* ketat. |
| **Frontend** | Jinja2 Templates · Vanilla CSS & JS | Antarmuka interaktif responsif tanpa dependensi *build step* eksternal. |

### Risk Scoring Matrix

| Skor | Tingkat Risiko | Interpretasi |
| ---: | --- | --- |
| **0 – 29** | Rendah | Cenderung aman; tidak ditemukan indikator penipuan signifikan. |
| **30 – 59** | Sedang | Perlu waspada; ditemukan beberapa pola mencurigakan. |
| **60 – 100** | Tinggi | Indikasi kuat penipuan atau file/tautan berbahaya. |

---

## Quick Start

### 1. Prasyarat Sistem
- **Python 3.10+** dan **Git**
- **Tesseract OCR** terpasang di sistem dengan paket bahasa **`ind`** dan **`eng`** (pastikan perintah `tesseract --version` terbaca di terminal).

### 2. Clone & Install Dependencies

**Windows (PowerShell):**
```powershell
git clone https://github.com/KalamalBumi/DDP1-JOV5-ScamShield.git
cd DDP1-JOV5-ScamShield

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**macOS / Linux:**
```bash
git clone https://github.com/KalamalBumi/DDP1-JOV5-ScamShield.git
cd DDP1-JOV5-ScamShield

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Run Application

```bash
python app.py
```

Buka **[http://127.0.0.1:5000](http://127.0.0.1:5000)** di browser.

---

## Web Pages & API Reference

### Web Pages

| URL | Deskripsi |
| --- | --- |
| `/` | Halaman utama (*landing page*) dengan ringkasan fitur dan akses cepat pemindaian. |
| `/scanner` | Halaman interaktif pemindaian pesan, URL, file, *screenshot*, dan *batch*. |

### REST API Endpoints

| Endpoint | Method | Payload / Input | Deskripsi |
| --- | --- | --- | --- |
| `/api/scan/message` | `POST` | JSON: `{"text": "..."}` | Menganalisis teks pesan dan mengembalikan skor serta indikator. |
| `/api/scan/url` | `POST` | JSON: `{"url": "...", "live": false}` | Memeriksa struktur URL (dan inspeksi halaman jika `live: true`). |
| `/api/scan/file` | `POST` | `multipart/form-data` (`file`) | Memeriksa *magic bytes*, struktur internal, dan potensi bahaya file. |
| `/api/scan/screenshot` | `POST` | `multipart/form-data` (`image`) | Mengekstrak teks gambar via OCR dan menganalisis isinya. |
| `/api/scan/batch` | `POST` | `multipart/form-data` (`urls`, `files`, `live`) | Pemindaian massal (maks. 10 file @ 5 MB, total maks. 25 MB). |

---

## Project Structure

```text
DDP1-JOV5-ScamShield/
├── app.py                   # Entry point Flask, routing halaman web, dan REST API
├── detector.py              # Mesin analisis heuristik dan kamus indikator pesan
├── url_checker.py           # Validasi struktur URL, TLD, dan kemiripan domain
├── url_inspector.py         # Pelacakan redirect dan inspeksi HTTP mode live
├── url_explainer.py         # Generator penjelasan risiko URL & rujukan IC4
├── file_checker.py          # Analisis signature file, APK, PDF, dan macro Office
├── screenshot_scanner.py    # Integrasi Tesseract OCR (ind+eng) untuk gambar
├── batch_checker.py         # Orkestrasi pemindaian massal URL dan file
├── templates/
│   ├── base.html            # Kerangka layout utama Jinja2
│   ├── index.html           # Halaman beranda aplikasi
│   └── scanner.html         # Antarmuka pemindai multi-fitur
├── static/
│   ├── css/                 # Stylesheet tema dan tata letak (home, style, theme)
│   └── js/                  # Logika interaksi scanner dan animasi UI
└── requirements.txt         # Daftar dependensi Python
```

---

## Security & Limitations

- **Privasi Terjaga:** Pemrosesan dilakukan di memori tanpa menyimpan riwayat pesan atau file pengguna ke database.
- **Batas Heuristik:** Aplikasi tidak mengeksekusi file biner dan bukan pengganti antivirus; *false positive* maupun *false negative* tetap dapat terjadi.
- **Kualitas OCR:** Akurasi pemindaian *screenshot* bergantung pada resolusi, orientasi, dan keterbacaan teks pada gambar.

---

## Configuration (Environment Variables)

| Variable | Default | Deskripsi |
| --- | --- | --- |
| `FLASK_DEBUG` | `0` | Ubah ke `1` untuk mengaktifkan mode *debug* saat pengembangan lokal (jangan aktifkan di publik). |

---

## Team — Kelompok JOV 5

| Nama Anggota | NPM | Fokus Kontribusi |
| --- | ---: | --- |
| **Kalamal Nan Bumi** | `2606806502` | `batch_checker.py`, pemeriksaan URL & integrasi rujukan IC4, serta kamus indikator pesan. |
| **Reifan Fauzan Putra Sebayang** | `2606860076` | `file_checker.py` (inspeksi biner/dokumen) dan `screenshot_scanner.py` (OCR). |
| **Vanessa Josephin Gwi** | `2606749051` | Arsitektur UI/UX Flask (`templates/`, `static/`), integrasi frontend-API, dan kamus pesan. |
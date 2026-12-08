# ScamShield 🛡️

**Smart Scam Message Detection System** — aplikasi web untuk membantu mengenali tanda-tanda pesan, tautan, dan file yang berpotensi berbahaya. Proyek DDP 1 Kelompok JOV 5.

> ScamShield adalah alat bantu edukasi berbasis indikator dan heuristik. Hasil “Rendah” bukan jaminan bahwa pesan, situs, atau file aman. Periksa kembali melalui kanal resmi sebelum mengambil tindakan.

## Tentang

Pesan penipuan sering memakai tekanan waktu, hadiah, tautan login palsu, atau file yang menyamar sebagai dokumen. ScamShield menggabungkan beberapa pemeriksaan dalam satu aplikasi agar pengguna dapat melihat alasan di balik sebuah hasil, bukan hanya menerima label risiko.

Aplikasi menyediakan pemeriksaan cepat untuk satu masukan dan pemeriksaan batch untuk beberapa URL atau file. Untuk URL, pemeriksaan struktur berjalan tanpa membuka situs; opsi live dapat menambahkan pemeriksaan halaman secara terbatas.

## Fitur

| Fitur | Yang diperiksa |
|---|---|
| **Analisis pesan** | Indikator seperti permintaan OTP atau kata sandi, urgensi, hadiah, transfer, penyamaran institusi, lowongan, investasi, dan tautan mencurigakan |
| **Pemeriksaan URL** | Struktur hostname dan URL, protokol HTTP, alamat IP, domain pemendek/hosting, TLD, kata pancingan, ekstensi file berisiko, dan karakter mirip pada nama merek |
| **Pemeriksaan URL live (opsional)** | Pemeriksaan halaman dan pengalihan secara terbatas untuk mencari indikator tambahan. Proses ini mengakses alamat yang diperiksa |
| **Pemeriksaan file** | Ekstensi dibandingkan dengan isi file, pola ekstensi ganda, APK dan izinnya, indikator PDF aktif, serta macro Office |
| **Scan screenshot** | Mengambil teks dari gambar menggunakan OCR Bahasa Indonesia dan Inggris; hasil teks dapat dilanjutkan untuk diperiksa |
| **Pemeriksaan batch** | Memeriksa beberapa URL dan file sekaligus. Maksimal 10 file; file di atas 5 MB dilewati |
| **Penjelasan hasil URL** | Mengubah indikator teknis menjadi penjelasan yang lebih mudah dibaca dan menyertakan tautan pelaporan IC4 |

### Tingkat risiko

| Skor | Label |
|---:|---|
| 0–29 | Rendah (Cenderung Aman) |
| 30–59 | Sedang (Perlu Waspada) |
| 60–100 | Tinggi (Indikasi Kuat Scam/Berbahaya) |

Skor berasal dari aturan heuristik. False positive dan false negative tetap mungkin terjadi.

## Teknologi

- Python 3.10+
- [Flask](https://flask.palletsprojects.com/) untuk aplikasi web dan API
- Pillow untuk membaca gambar
- [pytesseract](https://pypi.org/project/pytesseract/) sebagai penghubung OCR
- [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) dengan data bahasa Indonesia dan Inggris
- Requests dan urllib3 untuk pemeriksaan URL

## Menjalankan aplikasi

### Prasyarat

- Git
- Python 3.10 atau lebih baru
- Tesseract OCR terpasang dan dapat dipanggil dari terminal
- Data bahasa Tesseract `ind` dan `eng` untuk OCR Bahasa Indonesia dan Inggris

Pasang Tesseract sesuai sistem operasi yang digunakan. Pastikan perintah `tesseract --version` berjalan. Di Windows, jika Tesseract belum tersedia di `PATH`, tambahkan folder instalasinya ke `PATH`.

### Instalasi

```bash
git clone https://github.com/KalamalBumi/DDP1-JOV5-ScamShield.git
cd DDP1-JOV5-ScamShield

python -m venv .venv
```

Aktifkan virtual environment:

```bash
# Windows PowerShell
.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate
```

Pasang dependensi dan jalankan aplikasi:

```bash
python -m pip install -r requirements.txt
python app.py
```

Buka [http://127.0.0.1:5000](http://127.0.0.1:5000) di browser.

### Konfigurasi development

Debug Flask mati secara default. Untuk menyalakannya saat pengembangan lokal:

```powershell
$env:FLASK_DEBUG = "1"
python app.py
```

Jangan aktifkan debug server untuk penggunaan publik.

## API

Semua endpoint berada di aplikasi Flask lokal.

| Endpoint | Metode | Masukan |
|---|---|---|
| `/api/scan/message` | POST | JSON: `{"text": "isi pesan"}` |
| `/api/scan/url` | POST | JSON: `{"url": "contoh.com", "live": false}` |
| `/api/scan/file` | POST | Multipart form dengan field `file` |
| `/api/scan/screenshot` | POST | Multipart form dengan field `image` |
| `/api/scan/batch` | POST | Multipart form dengan field `urls`, `files`, dan opsional `live` |

Endpoint scan mengembalikan hasil JSON. URL batch diisi satu URL per baris. Pemeriksaan batch menerima maksimal 10 file dan membatasi ukuran tiap file hingga 5 MB. Total upload satu request dibatasi 25 MB.

## Struktur proyek

```text
DDP1-JOV5-ScamShield/
├── app.py                 # Aplikasi Flask, halaman web, dan endpoint API
├── detector.py            # Analisis indikator scam pada pesan
├── url_checker.py         # Pemeriksaan struktur URL dan skor awal
├── url_inspector.py       # Pemeriksaan URL live secara terbatas
├── url_explainer.py       # Penjelasan hasil URL dalam bahasa sehari-hari
├── file_checker.py        # Analisis tipe, ekstensi, dan indikator file
├── screenshot_scanner.py  # OCR screenshot dengan Tesseract
├── batch_checker.py       # Pemeriksaan beberapa URL dan file
├── requirements.txt       # Dependensi Python
├── templates/
│   ├── base.html
│   ├── index.html
│   └── scanner.html
└── static/
    ├── css/               # Gaya halaman dan tema
    └── js/                # Interaksi scanner dan efek antarmuka
```

## Catatan keamanan dan privasi

- Pemeriksaan pesan dan file dilakukan oleh kode aplikasi; aplikasi tidak menyimpan riwayat scan ke database.
- Pemeriksaan URL biasa menilai struktur alamat tanpa membuka halaman tujuan.
- Mode live menghubungi URL yang dimasukkan untuk memeriksa respons/pengalihan. Gunakan hanya untuk alamat yang memang ingin diperiksa.
- Screenshot diproses untuk mengambil teks OCR; jangan unggah gambar yang memuat informasi pribadi atau rahasia.
- File dianalisis dari byte yang diunggah dan tidak dijalankan oleh pemeriksa.
- Hindari mengirim OTP, PIN, kata sandi, atau informasi rekening ke siapa pun, termasuk ke situs yang mencurigakan.
- Jika menemukan dugaan penipuan, verifikasi melalui kanal resmi. ScamShield juga menyediakan rujukan pelaporan ke [IC4 Indonesia](https://www.ic4.id/layanan/laporkan-penipuan).

## Batasan

- Deteksi menggunakan aturan dan indikator, bukan jaminan atau vonis keamanan.
- File tidak dijalankan dan aplikasi bukan pengganti antivirus atau analisis malware khusus.
- Hasil OCR bergantung pada kualitas, orientasi, dan keterbacaan screenshot.
- Pemeriksaan live dibatasi dan tidak dapat memastikan keamanan seluruh halaman, unduhan, atau perilaku situs.

## Tim

Proyek akhir mata kuliah DDP 1 oleh **Kelompok JOV 5**.

| Anggota | NPM | Fokus tugas |
|---|---:|---|
| **Kalamal Nan Bumi** | `2606806502` | Batch checker, pemeriksaan URL dan rujukan pelaporan IC4, serta kamus pesan |
| **Reifan Fauzan Putra Sebayang** | `2606860076` | Pemeriksaan file dan screenshot message scanner (OCR) |
| **Vanessa Josephin Gwi** | `2606749051` | UI/UX dan kamus pesan |

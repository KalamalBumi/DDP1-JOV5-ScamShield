import io
import os
from flask import Flask, render_template, request, jsonify
from PIL import Image

from detector import analyze_message
from url_checker import IC4_REPORT_URL, analyze_url
from url_explainer import explain_url_result
from file_checker import analyze_file
from screenshot_scanner import extract_text
from batch_checker import (
    MAX_BATCH_FILES,
    MAX_FILE_SIZE_MB,
    parse_urls_from_text,
    run_batch_check,
)

app = Flask(__name__)

# SECRET_KEY diambil dari environment variable. Kalau belum diset, dibuat acak setiap aplikasi dijalankan.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(24).hex()
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # Batas total upload per request: 25 MB

# Batas dimensi gambar screenshot (sekitar 5000 x 5000 piksel).
# Mencegah gambar yang sangat besar memakan banyak memori (decompression bomb).
MAX_IMAGE_PIXELS = 25_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class FlaskFileAdapter:
    """Menyesuaikan objek file Flask agar cocok dengan batch_checker.py tanpa mengubah backend."""
    def __init__(self, storage):
        self.name = storage.filename or "tanpa_nama"
        self._data = storage.read()

    def getvalue(self):
        return self._data


def _text_field(data: dict, key: str) -> str:
    """Ambil field teks dari JSON. Mengembalikan string kosong jika tipenya bukan string."""
    value = data.get(key)
    return value.strip() if isinstance(value, str) else ""


# --- RUTE HALAMAN HTML ---
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scanner")
def scanner():
    return render_template(
        "scanner.html",
        max_batch_files=MAX_BATCH_FILES,
        max_file_size_mb=MAX_FILE_SIZE_MB,
        report_url=IC4_REPORT_URL,
    )


# --- API ENDPOINTS (MENYAMBUNG KE BACKEND KELOMPOK) ---
@app.route("/api/scan/message", methods=["POST"])
def api_scan_message():
    data = request.get_json(silent=True) or {}
    text = _text_field(data, "text")
    if not text:
        return jsonify({"error": "Silakan masukkan teks pesan terlebih dahulu."}), 400
    return jsonify(analyze_message(text))


@app.route("/api/scan/url", methods=["POST"])
def api_scan_url():
    data = request.get_json(silent=True) or {}
    url = _text_field(data, "url")
    # Terima true (boolean) maupun "true" (string) agar tidak salah membaca nilai live
    live = str(data.get("live", "")).lower() == "true"
    if not url:
        return jsonify({"error": "Silakan masukkan alamat URL terlebih dahulu."}), 400

    res = analyze_url(url, live=live)
    res["explanation"] = explain_url_result(res)
    return jsonify(res)


@app.route("/api/scan/file", methods=["POST"])
def api_scan_file():
    if "file" not in request.files or not request.files["file"].filename:
        return jsonify({"error": "Pilih file yang mau diperiksa terlebih dahulu."}), 400

    uploaded = request.files["file"]
    result = analyze_file(uploaded.filename, uploaded.read())
    return jsonify(result)


@app.route("/api/scan/screenshot", methods=["POST"])
def api_scan_screenshot():
    if "image" not in request.files or not request.files["image"].filename:
        return jsonify({"error": "Pilih gambar screenshot terlebih dahulu."}), 400

    try:
        raw = request.files["image"].read()
        with Image.open(io.BytesIO(raw)) as img:
            if img.width * img.height > MAX_IMAGE_PIXELS:
                return jsonify({
                    "error": "Ukuran gambar terlalu besar. Gunakan screenshot dengan resolusi lebih kecil."
                }), 400
            extracted = extract_text(img)
        return jsonify({"text": extracted})
    except Image.DecompressionBombError:
        return jsonify({"error": "Gambar terlalu besar untuk diproses."}), 400
    except Exception as e:
        return jsonify({"error": f"Gagal membaca gambar: {str(e)}"}), 500


@app.route("/api/scan/batch", methods=["POST"])
def api_scan_batch():
    raw_urls = request.form.get("urls", "")
    live = request.form.get("live", "false").lower() == "true"
    uploaded_files = request.files.getlist("files")

    urls_to_check = parse_urls_from_text(raw_urls)
    adapted_files = [FlaskFileAdapter(f) for f in uploaded_files if f.filename]

    if not urls_to_check and not adapted_files:
        return jsonify({"error": "Masukkan minimal satu URL atau unggah minimal satu file."}), 400

    batch_res = run_batch_check(urls=urls_to_check, files=adapted_files, live=live)
    for item in batch_res.get("urls", []):
        item["explanation"] = explain_url_result(item)

    return jsonify(batch_res)


if __name__ == "__main__":
    # Debug mati secara default. Untuk mengaktifkannya saat development:
    #   PowerShell: $env:FLASK_DEBUG="1"
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", port=5000)
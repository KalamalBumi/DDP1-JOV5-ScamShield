# Logika pengecekan massal (Batch Checker) untuk banyak URL dan/atau file

from file_checker import analyze_file
from url_checker import IC4_REPORT_URL, analyze_url, score_to_level

MAX_BATCH_FILES = 10
MAX_FILE_SIZE_MB = 5
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024


def parse_urls_from_text(raw_text: str) -> list[str]:
    """Memecah teks multi-baris menjadi daftar URL tanpa baris kosong."""
    if not raw_text:
        return []

    urls = []
    for line in raw_text.splitlines():
        cleaned = line.strip()
        if cleaned:
            urls.append(cleaned)

    return urls


def check_url_batch(urls: list[str], live: bool = False) -> list[dict]:
    """
    Memeriksa banyak URL.

    live=False: memeriksa struktur URL saja.
    live=True: membuka halaman secara langsung dengan analyze_url().
    """
    results = []

    for raw_url in urls:
        cleaned = raw_url.strip()
        if cleaned:
            results.append(analyze_url(cleaned, live=live))

    return results


def check_file_batch(uploaded_files: list) -> tuple[list[dict], list[str]]:
    """
    Memeriksa banyak file menggunakan analyze_file().
    Membatasi jumlah dan ukuran file agar aplikasi tidak terbebani.
    """
    results = []
    warnings = []

    if not uploaded_files:
        return results, warnings

    files_to_process = uploaded_files

    if len(uploaded_files) > MAX_BATCH_FILES:
        warnings.append(
            f"Jumlah file melebihi batas ({len(uploaded_files)} file). "
            f"Hanya {MAX_BATCH_FILES} file pertama yang diproses."
        )
        files_to_process = uploaded_files[:MAX_BATCH_FILES]

    for uploaded_file in files_to_process:
        file_name = uploaded_file.name
        file_bytes = uploaded_file.getvalue()
        size_bytes = len(file_bytes)
        size_kb = round(size_bytes / 1024, 1)

        if size_bytes > MAX_FILE_SIZE_BYTES:
            results.append({
                "target": file_name,
                "score": 0,
                "level": "Diabaikan (Melebihi Batas Ukuran)",
                "reasons": [
                    f"Ukuran file melebihi batas maksimal {MAX_FILE_SIZE_MB} MB"
                ],
                "kind": "dibatasi",
                "size_kb": size_kb,
                "sha256": "",
            })
            continue

        analysis = analyze_file(file_name, file_bytes)

        results.append({
            "target": file_name,
            "score": analysis.get("score", 0),
            "level": analysis.get(
                "level",
                score_to_level(analysis.get("score", 0)),
            ),
            "reasons": analysis.get("reasons", []),
            "kind": analysis.get("kind", "tidak dikenali"),
            "size_kb": analysis.get("size_kb", size_kb),
            "sha256": analysis.get("sha256", ""),
        })

    return results, warnings


def run_batch_check(
    urls: list[str] | None = None,
    files: list | None = None,
    live: bool = False,
) -> dict:
    """Memeriksa URL dan/atau file sekaligus."""
    url_results = check_url_batch(urls or [], live=live)
    file_results, file_warnings = check_file_batch(files or [])

    return {
        "urls": url_results,
        "files": file_results,
        "warnings": file_warnings,
        "report_url": IC4_REPORT_URL,
    }
import streamlit as st
from batch_checker import (
    MAX_BATCH_FILES,
    MAX_FILE_SIZE_MB,
    parse_urls_from_text,
    run_batch_check,
)
from detector import analyze_message
from file_checker_ui import render_cek_file
from screenshot_scanner_ui import render_screenshot_scanner
from result_view import show_live_info, show_url_explanation
from url_checker import IC4_REPORT_URL, analyze_url
from url_explainer import explain_url_result

st.set_page_config(
    page_title="ScamShield - Deteksi Penipuan Digital",
    page_icon="🛡️",
    layout="centered",
)

st.title("🛡️ ScamShield")
st.subheader("Smart Scam Detection System — Proyek DDP 1 Kelompok JOV 5")

tab_pesan, tab_url, tab_batch, tab_file, tab_ss = st.tabs([
    "💬 Deteksi Pesan",
    "🔗 Cek URL Langsung",
    "📦 Batch Checker",
    "📁 Cek File",
    "📸 Screenshot Scanner",
])

# --- TAB 1: DETEKSI PESAN ---
with tab_pesan:
    st.write(
        "Tempelkan isi pesan (SMS, WhatsApp, atau email) di bawah ini "
        "untuk memeriksa potensi penipuan digital."
    )

    with st.expander("Coba contoh pesan"):
        col1, col2 = st.columns(2)

        with col1:
            if st.button("Contoh Pesan Scam (Paket APK)"):
                st.session_state["input_msg"] = (
                    "Halo kak, ini dari kurir paket. Tolong cek resi dan lihat foto paket "
                    "melalui aplikasi berikut segera: http://bit.ly/cek-paket-anda.apk"
                )

        with col2:
            if st.button("Contoh Pesan Aman"):
                st.session_state["input_msg"] = (
                    "Halo, jangan lupa rapat kelompok DDP1 hari ini jam 15.00 WIB "
                    "di perpustakaan ya."
                )

    message_input = st.text_area(
        "Isi Pesan:",
        value=st.session_state.get("input_msg", ""),
        height=150,
        placeholder="Masukkan atau tempel teks pesan yang ingin diperiksa...",
    )

    if st.button("Analisis Pesan", type="primary", use_container_width=True):
        if not message_input.strip():
            st.warning("Silakan masukkan teks pesan terlebih dahulu.")
        else:
            result = analyze_message(message_input)
            score = result["score"]
            level = result["level"]
            reasons = result["reasons"]

            st.divider()
            st.metric(label="Skor Risiko Penipuan", value=f"{score} / 100")
            st.progress(score / 100)

            if score >= 60:
                st.error(f"**Status Risiko:** {level}")
            elif score >= 30:
                st.warning(f"**Status Risiko:** {level}")
            else:
                st.success(f"**Status Risiko:** {level}")

            if reasons:
                st.markdown("### Indikator yang Terdeteksi:")
                for reason in reasons:
                    st.write(f"- {reason}")
            else:
                st.info(
                    "Tidak ditemukan pola atau kata kunci penipuan umum pada pesan ini."
                )

# --- TAB 2: CEK URL LANGSUNG ---
with tab_url:
    st.write("Periksa satu tautan/URL secara langsung sebelum dibuka.")
    st.caption(
        f"Referensi layanan & pelaporan penipuan: "
        f"[IC4 - Laporkan Penipuan]({IC4_REPORT_URL})"
    )

    url_input = st.text_input(
        "Alamat URL / Link:",
        placeholder="Contoh: http://bit.ly/klaim-hadiah-gratis atau https://example.com",
    )

    live_mode = st.checkbox(
        "Buka & analisis halaman secara langsung (lebih akurat, tapi lebih lambat)",
        help=(
            "Server membuka tautan dengan aman (tanpa menjalankan JavaScript, "
            "tanpa mengunduh file, alamat jaringan internal diblokir) lalu "
            "memeriksa isi halamannya."
        ),
    )

    if st.button("Cek URL Sekarang", type="primary", use_container_width=True):
        if not url_input.strip():
            st.warning("Silakan masukkan alamat URL terlebih dahulu.")
        else:
            spinner_text = (
                "Membuka dan menganalisis halaman..."
                if live_mode
                else "Menganalisis URL..."
            )

            with st.spinner(spinner_text):
                url_res = analyze_url(url_input, live=live_mode)

            u_score = url_res["score"]
            u_level = url_res["level"]
            u_reasons = url_res["reasons"]

            st.divider()
            st.write(f"**Target:** `{url_res['target']}`")
            st.metric(label="Skor Risiko URL", value=f"{u_score} / 100")
            st.progress(u_score / 100)

            st.caption(f"Tingkat risiko: {u_level}")
            show_url_explanation(explain_url_result(url_res))

            with st.expander("Detail teknis (untuk yang penasaran)"):
                if u_reasons:
                    for reason in u_reasons:
                        st.text(f"- {reason}")
                else:
                    st.text("Tidak ada indikator teknis yang terdeteksi.")

                if live_mode and url_res.get("live"):
                    show_live_info(url_res["live"])

            if u_score >= 30:
                st.info(
                    "Jika terindikasi penipuan, cek panduan pelaporan di "
                    f"[IC4 - Laporkan Penipuan]({url_res['report_url']})."
                )

# --- TAB 3: BATCH CHECKER ---
with tab_batch:
    st.write(
        "Periksa **beberapa URL** dan/atau **beberapa file** sekaligus "
        "dalam satu kali klik."
    )
    st.caption(
        f"Batas batch: maksimal **{MAX_BATCH_FILES} file**, "
        f"ukuran maksimal **{MAX_FILE_SIZE_MB} MB per file**."
    )

    batch_live_mode = st.checkbox(
        "Buka & analisis setiap halaman URL secara langsung",
        value=True,
        help=(
            "URL akan dibuka dan diperiksa seperti di tab Cek URL Langsung. "
            "Proses ini bisa lebih lambat."
        ),
    )

    batch_urls_text = st.text_area(
        "Daftar URL (satu URL per baris):",
        height=130,
        placeholder=(
            "https://s.id/cek-resi-paket\n"
            "http://192.168.1.10/login\n"
            "https://www.ic4.id/layanan/laporkan-penipuan"
        ),
    )

    batch_files = st.file_uploader(
        "Unggah beberapa file sekaligus:",
        accept_multiple_files=True,
    )

    if st.button(
        "Jalankan Batch Checker",
        type="primary",
        use_container_width=True,
    ):
        urls_to_check = parse_urls_from_text(batch_urls_text)
        files_to_check = batch_files or []

        if not urls_to_check and not files_to_check:
            st.warning("Masukkan minimal satu URL atau unggah minimal satu file.")
        else:
            spinner_text = (
                "Membuka dan menganalisis URL serta memeriksa file..."
                if batch_live_mode and urls_to_check
                else "Menganalisis URL dan memeriksa file..."
            )

            with st.spinner(spinner_text):
                batch_res = run_batch_check(
                    urls=urls_to_check,
                    files=files_to_check,
                    live=batch_live_mode,
                )

            for warning in batch_res["warnings"]:
                st.warning(warning)

            if batch_res["urls"]:
                st.markdown("### Hasil Cek URL")
                st.caption(
                    f"Referensi layanan & pelaporan penipuan: "
                    f"[IC4 - Laporkan Penipuan]({IC4_REPORT_URL})"
                )

                for index, item in enumerate(batch_res["urls"], start=1):
                    st.divider()
                    st.markdown(f"#### URL {index}")
                    st.text(f"Target: {item['target']}")

                    st.metric(
                        label="Skor Risiko URL",
                        value=f"{item['score']} / 100",
                    )
                    st.progress(item["score"] / 100)
                    st.caption(f"Tingkat risiko: {item['level']}")

                    show_url_explanation(explain_url_result(item))

                    with st.expander("Detail teknis (untuk yang penasaran)"):
                        if item["reasons"]:
                            for reason in item["reasons"]:
                                st.text(f"- {reason}")
                        else:
                            st.text("Tidak ada indikator teknis yang terdeteksi.")

                        if batch_live_mode and item.get("live"):
                            show_live_info(item["live"])

                    if item["score"] >= 30:
                        st.info(
                            "Jika terindikasi penipuan, cek panduan pelaporan di "
                            f"[IC4 - Laporkan Penipuan]({item['report_url']})."
                        )

            if batch_res["files"]:
                st.markdown("### Hasil Cek File")

                for item in batch_res["files"]:
                    st.write(
                        f"- **`{item['target']}`** ({item['size_kb']} KB) — "
                        f"Skor: **{item['score']}/100** | {item['level']}"
                    )

                    for reason in item["reasons"]:
                        st.write(f"  - {reason}")

# --- TAB 4: CEK FILE ---
with tab_file:
    render_cek_file()

# --- TAB 5: SCREENSHOT SCANNER ---
with tab_ss:
    render_screenshot_scanner()
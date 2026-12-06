import streamlit as st
from file_checker import analyze_file
from result_view import show_result


def render_cek_file():
    st.write(
        "Dapat file dari orang tidak dikenal, misalnya undangan pernikahan, resi paket, atau surat tilang? "
        "Unggah di sini sebelum dibuka. File hanya dibaca, **tidak pernah dijalankan**."
    )

    uploaded = st.file_uploader("Pilih file yang mau diperiksa", key="cek_file_upload")

    if uploaded is not None:
        if st.button("Periksa File", type="primary", use_container_width=True, key="btn_cek_file"):
            result = analyze_file(uploaded.name, uploaded.getvalue())

            col1, col2 = st.columns(2)
            col1.metric("Jenis Asli File", result["kind"].upper())
            col2.metric("Ukuran", f"{result['size_kb']} KB")
            st.caption(f"Sidik jari SHA-256: `{result['sha256']}`")

            show_result(
                result["score"],
                result["level"],
                result["reasons"],
                "Tidak ditemukan ciri file berbahaya umum. Tetap hati-hati kalau file dari orang tidak dikenal.",
            )
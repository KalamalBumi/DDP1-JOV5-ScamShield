import streamlit as st
from PIL import Image
from detector import analyze_message
from screenshot_scanner import extract_text
from result_view import show_result


def render_screenshot_scanner():
    st.write(
        "Dapat chat, SMS, atau email yang mencurigakan? Unggah screenshot-nya, "
        "teksnya akan dibaca otomatis lalu dianalisis."
    )

    uploaded = st.file_uploader(
        "Pilih screenshot", type=["png", "jpg", "jpeg"], key="ss_upload"
    )

    if uploaded is not None:
        image = Image.open(uploaded)
        st.image(image, caption="Screenshot yang diunggah", use_container_width=True)

        if st.button("Baca Teks dari Screenshot", type="primary",
                     use_container_width=True, key="btn_ss_scan"):
            with st.spinner("Membaca teks dari gambar..."):
                try:
                    st.session_state["ss_text"] = extract_text(image)
                except Exception as e:
                    st.session_state["ss_text"] = ""
                    st.error(f"Gagal membaca gambar: {e}")

        if "ss_text" in st.session_state:
            text = st.text_area(
                "Teks hasil scan (boleh diedit kalau ada yang salah baca):",
                st.session_state["ss_text"],
                height=150,
                key="ss_text_area",
            )

            if st.button("Analisis Teks", use_container_width=True, key="btn_ss_analyze"):
                if not text.strip():
                    st.warning("Tidak ada teks yang terbaca. Coba screenshot yang lebih jelas.")
                else:
                    result = analyze_message(text)
                    show_result(
                        result["score"],
                        result["level"],
                        result["reasons"],
                        "Tidak ditemukan pola atau kata kunci penipuan umum pada pesan ini.",
                    )
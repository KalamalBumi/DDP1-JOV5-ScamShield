# Aplikasi utama antarmuka web Streamlit
import streamlit as st
from detector import analyze_message

st.set_page_config(
    page_title="ScamShield - Deteksi Pesan Penipuan",
    page_icon="🛡️",
    layout="centered",
)

st.title("🛡️ ScamShield")
st.subheader("Smart Scam Message Detection System — Proyek DDP 1 Kelompok JOV 5")
st.write("Tempelkan isi pesan (SMS, WhatsApp, atau email) di bawah ini untuk memeriksa potensi penipuan digital.")

# Contoh pesan cepat untuk pengujian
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
                "Halo, jangan lupa rapat kelompok DDP1 hari ini jam 15.00 WIB di perpustakaan ya."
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
            st.info("Tidak ditemukan pola atau kata kunci penipuan umum pada pesan ini.")
import streamlit as st


def show_result(score: int, level: str, reasons: list, empty_msg: str):
    st.divider()
    st.metric(label="Skor Risiko", value=f"{score} / 100")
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
        st.info(empty_msg)


def show_url_explanation(expl: dict):
    """Tampilkan penjelasan bahasa awam dari url_explainer.explain_url_result().
    Semua teks di sini dibuat oleh aplikasi sendiri (teks dari situs sudah dibersihkan)."""
    box = {"error": st.error, "warning": st.warning, "success": st.success}[expl["tone"]]
    box(f"**{expl['headline']}**\n\n{expl['summary']}")

    for note in expl["notes"]:
        st.info(note)

    if expl["points"]:
        st.markdown("#### Kenapa hasilnya begini?")
        for point in expl["points"]:
            st.markdown(f"{point['icon']} {point['text']}")

    st.markdown("#### Sebaiknya Anda:")
    for item in expl["advice"]:
        st.markdown(f"- {item}")


def show_live_info(live: dict):
    """Tampilkan hasil pembukaan halaman. Judul/URL berasal dari situs yang diperiksa
    (tidak tepercaya), jadi memakai st.text agar tidak dirender sebagai markdown."""
    st.markdown("### Hasil Pembukaan Halaman")

    if not live.get("reachable"):
        st.info(f"{live.get('error', 'Halaman tidak dapat dibuka.')} "
                "Skor di atas hanya berdasarkan struktur URL, jadi bukan berarti situsnya aman.")
        return

    st.text(f"URL akhir: {live['final_url']}")
    if live.get("title"):
        st.text(f"Judul halaman: {live['title']}")
    if live.get("status"):
        st.text(f"Status HTTP: {live['status']}")
    if live.get("error"):
        st.warning(live["error"])

    hops = live.get("hops", [])
    if len(hops) > 1:
        with st.expander(f"Rantai pengalihan ({len(hops) - 1} kali)"):
            for number, hop in enumerate(hops, start=1):
                st.text(f"{number}. {hop['url']} (HTTP {hop['status']})")
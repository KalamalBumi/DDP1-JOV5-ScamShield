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
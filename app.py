"""
app.py
------
Interfaz web mínima con Streamlit para header-analyzer.

Ejecutar con:
    streamlit run app.py
"""

from __future__ import annotations

import io
from datetime import datetime
from pathlib import Path

import streamlit as st

from core.scanner import scan_url
from core.rules import analyze, Severity
from core.report_generator import generate_docx_report


st.set_page_config(
    page_title="Header Analyzer",
    page_icon="🛡️",
    layout="centered",
)

SEVERITY_EMOJI = {
    "Alta": "🔴",
    "Media": "🟠",
    "Baja": "🟡",
    "Informativa": "⚪",
}


def render_header() -> None:
    st.title("🛡️ Analizador de Cabeceras de Seguridad HTTP")
    st.caption(
        "Escanea una URL, compara sus cabeceras de seguridad contra buenas "
        "prácticas (HSTS, CSP, X-Frame-Options, cookies Secure/HttpOnly...) "
        "y genera un informe descargable."
    )
    st.warning(
        "⚠️ **Uso responsable:** utiliza esta herramienta únicamente contra "
        "dominios de tu propiedad o para los que tengas autorización "
        "explícita de auditoría. El escaneo es pasivo (una sola petición "
        "GET), pero el uso ético es responsabilidad de quien la ejecuta.",
        icon="⚠️",
    )


def render_score_gauge(score: int) -> None:
    if score >= 80:
        color = "🟢"
    elif score >= 50:
        color = "🟡"
    else:
        color = "🔴"

    col1, col2 = st.columns([1, 3])
    with col1:
        st.metric("Puntuación", f"{score}/100", label_visibility="visible")
    with col2:
        st.markdown(f"### {color} Higiene de seguridad")
        st.progress(score / 100)


def render_findings(analysis) -> None:
    by_sev = analysis.findings_by_severity

    tabs = st.tabs(["Todos", "🔴 Alta", "🟠 Media", "🟡 Baja", "⚪ Informativa"])

    all_problem_findings = [f for f in analysis.findings if not f.is_ok]

    with tabs[0]:
        if not all_problem_findings:
            st.success("✅ No se detectaron incidencias. Todas las cabeceras evaluadas están correctamente configuradas.")
        for f in sorted(all_problem_findings, key=lambda x: x.severity.sort_order):
            _render_finding_card(f)

    for tab, sev_name in zip(tabs[1:], ["Alta", "Media", "Baja", "Informativa"]):
        with tab:
            findings = by_sev.get(sev_name, [])
            if not findings:
                st.info(f"No hay hallazgos de severidad {sev_name}.")
            for f in findings:
                _render_finding_card(f)


def _render_finding_card(finding) -> None:
    emoji = SEVERITY_EMOJI.get(finding.severity.value, "⚪")
    cookie_tag = f" · cookie: `{finding.cookie_name}`" if finding.is_cookie_finding else ""

    with st.expander(f"{emoji} **{finding.header_name}**{cookie_tag} — {finding.severity.value}"):
        st.markdown(f"**Descripción:** {finding.description}")
        st.code(finding.current_value or "(cabecera no encontrada)", language=None)
        st.markdown(f"**Recomendación:** {finding.recommendation}")


def main() -> None:
    render_header()

    url_input = st.text_input(
        "URL a analizar",
        placeholder="https://ejemplo.com",
        help="Puedes escribir con o sin https:// — se asumirá HTTPS por defecto.",
    )

    col_a, col_b = st.columns([1, 1])
    with col_a:
        use_llm = st.checkbox(
            "Redactar hallazgos con IA",
            value=True,
            help=(
                "Si está activado, se intentará usar el LLM configurado "
                "(ver .env) para redactar los hallazgos en prosa de "
                "informe profesional. Si no hay API key configurada o "
                "falla la llamada, se usan automáticamente las "
                "descripciones predefinidas — la herramienta nunca falla "
                "por esto."
            ),
        )
    with col_b:
        analyze_btn = st.button("🔍 Analizar", type="primary", use_container_width=True)

    if analyze_btn:
        if not url_input.strip():
            st.error("Introduce una URL para analizar.")
            return

        with st.spinner(f"Escaneando {url_input} ..."):
            scan_result = scan_url(url_input)

        if not scan_result.success:
            st.error(f"❌ No se pudo completar el escaneo: {scan_result.error}")
            return

        analysis = analyze(scan_result)

        st.divider()
        st.subheader(f"Resultado para `{analysis.scan.final_url}`")

        render_score_gauge(analysis.score)
        st.divider()

        render_findings(analysis)

        st.divider()
        st.subheader("📄 Generar informe descargable")

        with st.spinner("Generando informe Word..."):
            safe_name = (
                analysis.scan.final_url.replace("https://", "")
                .replace("http://", "")
                .replace("/", "_")
                .rstrip("_")
            )
            out_path = Path("outputs") / f"informe_{safe_name}.docx"
            result = generate_docx_report(analysis, out_path, use_llm=use_llm)

        modo_txt = "redactado con IA" if result["llm_used"] else "con descripciones predefinidas (sin IA disponible/configurada)"
        st.success(f"✅ Informe generado ({modo_txt}).")

        with open(result["path"], "rb") as fh:
            st.download_button(
                label="⬇️ Descargar informe (.docx)",
                data=fh.read(),
                file_name=result["path"].name,
                mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                use_container_width=True,
            )


if __name__ == "__main__":
    main()

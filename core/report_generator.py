"""
core/report_generator.py
-------------------------
Responsabilidad: coger un AnalysisReport (de rules.py) y generar un
informe Word (.docx) profesional.

Este módulo funciona en DOS modos:
  1. FALLBACK (sin LLM): usa directamente las descripciones y
     recomendaciones cortas que ya vienen definidas en el YAML de
     configuración. Siempre funciona, no depende de ninguna API externa.
  2. CON LLM (se añade en el siguiente paso): usa un modelo de lenguaje
     para redactar cada hallazgo en prosa de informe profesional,
     usando las descripciones del YAML como base/contexto, no como
     sustituto.

En este paso del plan de trabajo SOLO implementamos el modo (1),
para tener una herramienta funcional de extremo a extremo antes de
añadir la dependencia del LLM.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

from core.rules import AnalysisReport, Severity, Status
from core.llm_client import generate_findings_prose, parse_llm_response_to_dict


# Colores por severidad (para las celdas de la tabla resumen)
SEVERITY_COLORS = {
    Severity.ALTA: "C0392B",         # rojo
    Severity.MEDIA: "E67E22",        # naranja
    Severity.BAJA: "F1C40F",         # amarillo
    Severity.INFORMATIVA: "7F8C8D",  # gris
}

DARK_BLUE = RGBColor(0x1F, 0x38, 0x64)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)


def _shade_cell(cell, hex_color: str) -> None:
    """python-docx no expone shading de celdas directamente; se hace a bajo nivel XML."""
    shading_elm = OxmlElement("w:shd")
    shading_elm.set(qn("w:fill"), hex_color)
    cell._tc.get_or_add_tcPr().append(shading_elm)


def _set_cell_text(cell, text: str, bold: bool = False, color: RGBColor | None = None, size: int = 10) -> None:
    cell.text = ""
    p = cell.paragraphs[0]
    run = p.add_run(text)
    run.bold = bold
    run.font.size = Pt(size)
    if color:
        run.font.color.rgb = color


def _add_heading(doc: Document, text: str, level: int = 1) -> None:
    heading = doc.add_heading(text, level=level)
    for run in heading.runs:
        run.font.color.rgb = DARK_BLUE


def _add_cover_page(doc: Document, url: str, scanned_at: str) -> None:
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run("Informe de Análisis de Cabeceras de Seguridad HTTP")
    run.bold = True
    run.font.size = Pt(22)
    run.font.color.rgb = DARK_BLUE

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run2 = subtitle.add_run(url)
    run2.font.size = Pt(14)
    run2.italic = True

    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta_run = meta.add_run(f"Generado el {scanned_at}")
    meta_run.font.size = Pt(10)
    meta_run.font.color.rgb = RGBColor(0x88, 0x88, 0x88)

    doc.add_page_break()


def _add_executive_summary(doc: Document, analysis: AnalysisReport) -> None:
    _add_heading(doc, "Resumen Ejecutivo", level=1)

    doc.add_paragraph(
        f"Se ha analizado la URL {analysis.scan.final_url} evaluando la presencia y "
        f"correcta configuración de {len(analysis.findings)} controles de seguridad "
        f"a nivel de cabeceras HTTP y cookies. "
        f"Puntuación de higiene de seguridad obtenida: {analysis.score}/100."
    )

    total_cookies, cookies_ok = analysis.cookie_summary
    if total_cookies > 0:
        cookies_word = "cookie" if total_cookies == 1 else "cookies"
        ok_clause = (
            "no presentó ningún problema de configuración"
            if cookies_ok == 1
            else "no presentaron ningún problema de configuración"
        )
        doc.add_paragraph(
            f"Se evaluaron {total_cookies} {cookies_word} en total, de las "
            f"cuales {cookies_ok} {ok_clause}."
        )

    table = doc.add_table(rows=1, cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Light Grid Accent 1"

    hdr = table.rows[0].cells
    _set_cell_text(hdr[0], "Severidad", bold=True, color=WHITE)
    _set_cell_text(hdr[1], "Nº de hallazgos", bold=True, color=WHITE)
    for c in hdr:
        _shade_cell(c, "1F3864")

    by_sev = analysis.findings_by_severity
    for sev in [Severity.ALTA, Severity.MEDIA, Severity.BAJA, Severity.INFORMATIVA]:
        count = len(by_sev.get(sev.value, []))
        row = table.add_row().cells
        _set_cell_text(row[0], sev.value)
        _set_cell_text(row[1], str(count))
        _shade_cell(row[0], SEVERITY_COLORS[sev] + "40")  # +40 = algo de transparencia simulada

    doc.add_paragraph()


def _add_finding_section(
    doc: Document,
    analysis: AnalysisReport,
    use_llm: bool = True,
) -> tuple[bool, int]:
    """
    Redacta la sección de hallazgos. Si use_llm=True, intenta primero
    generar la prosa con el LLM configurado (core.llm_client); para
    cualquier hallazgo que el LLM no haya devuelto o si el LLM no
    respondió en absoluto, se usa la descripción/recomendación corta
    del YAML (fallback).

    Devuelve (llm_fue_usado, num_hallazgos_redactados_por_llm) para
    poder informar al usuario en la CLI/web de qué modo se usó
    realmente.
    """
    _add_heading(doc, "Detalle de Hallazgos", level=1)

    ordered = sorted(
        [f for f in analysis.findings if not f.is_ok],
        key=lambda f: f.severity.sort_order,
    )

    if not ordered:
        doc.add_paragraph(
            "No se han detectado incidencias en los controles evaluados. "
            "Todas las cabeceras de seguridad revisadas están presentes y "
            "correctamente configuradas."
        )
        return False, 0

    llm_lookup: dict[str, dict] = {}
    llm_was_used = False

    if use_llm:
        scanned_at = datetime.now().strftime("%d/%m/%Y %H:%M")
        llm_text = generate_findings_prose(ordered, url=analysis.scan.final_url, scanned_at=scanned_at)
        if llm_text:
            llm_lookup = parse_llm_response_to_dict(llm_text)
            llm_was_used = bool(llm_lookup)

    llm_hits = 0

    for i, finding in enumerate(ordered, start=1):
        cookie_suffix = f" (cookie: {finding.cookie_name})" if finding.is_cookie_finding else ""
        _add_heading(doc, f"{i}. {finding.header_name}{cookie_suffix}", level=2)

        sev_para = doc.add_paragraph()
        sev_run = sev_para.add_run(f"Severidad: {finding.severity.value}")
        sev_run.bold = True
        sev_run.font.color.rgb = RGBColor.from_string(SEVERITY_COLORS[finding.severity])

        status_map = {
            Status.MISSING: "No presente",
            Status.MISCONFIGURED: "Presente, pero mal configurada",
            Status.PRESENT_BAD: "Presente (se recomienda eliminarla)",
        }
        doc.add_paragraph(f"Estado: {status_map.get(finding.status, finding.status.value)}")

        # Buscamos si el LLM redactó este hallazgo concreto. Coincidencia
        # aproximada por nombre de cabecera, ya que el LLM puede variar
        # ligeramente el título exacto.
        llm_entry = None
        for llm_title, llm_data in llm_lookup.items():
            if finding.header_name.split("[")[0].lower() in llm_title.lower():
                llm_entry = llm_data
                break

        if llm_entry and llm_entry.get("descripcion"):
            description_text = llm_entry["descripcion"]
            recommendation_text = llm_entry.get("recomendacion") or finding.recommendation
            evidence_text = llm_entry.get("evidencia") or (finding.current_value or "(ausente)")
            llm_hits += 1
        else:
            description_text = finding.description
            recommendation_text = finding.recommendation
            evidence_text = finding.current_value or "(cabecera no encontrada en la respuesta HTTP)"

        doc.add_paragraph("Descripción:", style="Intense Quote")
        doc.add_paragraph(description_text)

        doc.add_paragraph("Evidencia:", style="Intense Quote")
        ev_para = doc.add_paragraph()
        ev_run = ev_para.add_run(evidence_text[:500] + ("..." if len(evidence_text) > 500 else ""))
        ev_run.font.name = "Courier New"
        ev_run.font.size = Pt(9)

        doc.add_paragraph("Recomendación:", style="Intense Quote")
        doc.add_paragraph(recommendation_text)

        doc.add_paragraph()

    return llm_was_used, llm_hits


def _add_raw_headers_appendix(doc: Document, analysis: AnalysisReport) -> None:
    doc.add_page_break()
    _add_heading(doc, "Apéndice: Cabeceras HTTP Completas Recibidas", level=1)

    if not analysis.scan.success:
        doc.add_paragraph(f"No aplica: el escaneo falló ({analysis.scan.error}).")
        return

    table = doc.add_table(rows=1, cols=2)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    _set_cell_text(hdr[0], "Cabecera", bold=True, color=WHITE)
    _set_cell_text(hdr[1], "Valor", bold=True, color=WHITE)
    for c in hdr:
        _shade_cell(c, "1F3864")

    for name, value in sorted(analysis.scan.headers.items()):
        row = table.add_row().cells
        _set_cell_text(row[0], name, size=8)
        display_value = value if len(value) < 300 else value[:300] + "..."
        _set_cell_text(row[1], display_value, size=8)


def generate_docx_report(
    analysis: AnalysisReport,
    output_path: str | Path,
    use_llm: bool = True,
) -> dict:
    """
    Punto de entrada principal del módulo.

    Genera un fichero .docx en `output_path` a partir de un
    AnalysisReport ya calculado.

    Si use_llm=True (por defecto), intenta enriquecer la redacción de
    los hallazgos con el LLM configurado en .env; si no hay proveedor
    configurado o la llamada falla, cae automáticamente en las
    descripciones cortas del YAML sin que el usuario tenga que hacer
    nada distinto.

    Devuelve un dict con metadatos útiles para la interfaz (CLI o
    web):
        {
            "path": Path del fichero generado,
            "llm_used": bool,
            "llm_findings_count": int,
        }
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    doc = Document()

    scanned_at = datetime.now().strftime("%d/%m/%Y %H:%M")

    _add_cover_page(doc, analysis.scan.url, scanned_at)
    _add_executive_summary(doc, analysis)
    llm_used, llm_hits = _add_finding_section(doc, analysis, use_llm=use_llm)
    _add_raw_headers_appendix(doc, analysis)

    doc.save(str(output_path))

    return {
        "path": output_path,
        "llm_used": llm_used,
        "llm_findings_count": llm_hits,
    }


# ------------------------------------------------------------
# Prueba manual: pipeline completo scanner -> rules -> docx
#
#   python -m core.report_generator https://github.com
# ------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from core.scanner import scan_url
    from core.rules import analyze

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"

    print(f"[*] Escaneando: {target}")
    scan_result = scan_url(target)

    print("[*] Analizando cabeceras...")
    analysis = analyze(scan_result)

    safe_name = target.replace("https://", "").replace("http://", "").replace("/", "_")
    out_file = Path("outputs") / f"informe_{safe_name}.docx"

    print(f"[*] Generando informe Word en {out_file} ...")
    result = generate_docx_report(analysis, out_file)

    modo = "con LLM" if result["llm_used"] else "sin LLM (fallback YAML)"
    print(f"[✓] Informe generado: {result['path'].resolve()}  [{modo}]")
    print(f"    Puntuación: {analysis.score}/100  |  Hallazgos: {analysis.total_issues}")
    if result["llm_used"]:
        print(f"    Hallazgos redactados por el LLM: {result['llm_findings_count']}")

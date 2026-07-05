"""
server.py
---------
Backend web de header-analyzer: expone la lógica ya existente en
core/ (scanner, rules, report_generator) como una API JSON consumida
por el frontend estático en static/ (ver static/app.js).

Sustituye a la antigua interfaz Streamlit (app.py): el diseño de alta
fidelidad acordado (tema oscuro, tipografía Inter/JetBrains Mono,
animaciones, tarjetas de hallazgos expandibles) no es viable de forma
fiel dentro de las restricciones de Streamlit, así que se sirve como
HTML/CSS/JS estático + esta API.

Ejecutar con:
    uvicorn server:app --reload
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from core.scanner import scan_url
from core.rules import analyze, Severity, AnalysisReport
from core.report_generator import generate_docx_report


STATIC_DIR = Path(__file__).parent / "static"
OUTPUTS_DIR = Path(__file__).parent / "outputs"

app = FastAPI(title="Header Analyzer API")


class ScanRequest(BaseModel):
    url: str


class ReportRequest(BaseModel):
    url: str


def _safe_filename(url: str) -> str:
    return (
        url.replace("https://", "")
        .replace("http://", "")
        .replace("/", "_")
        .rstrip("_")
    )


def _severity_slug(sev: Severity) -> str:
    return {
        Severity.ALTA: "alta",
        Severity.MEDIA: "media",
        Severity.BAJA: "baja",
        Severity.INFORMATIVA: "informativa",
    }[sev]


def _serialize_analysis(analysis: AnalysisReport, host: str) -> dict:
    by_sev = analysis.findings_by_severity

    groups = []
    for sev in Severity:
        findings = by_sev.get(sev.value, [])
        if not findings:
            continue
        items = []
        for i, f in enumerate(findings):
            header = f.header_name
            if f.is_cookie_finding and f.cookie_name:
                header = f"{header} · {f.cookie_name}"
            items.append(
                {
                    "id": f"{_severity_slug(sev)}-{i}",
                    "header": header,
                    "description": f.description,
                    "recommendation": f.recommendation,
                }
            )
        groups.append({"severity": _severity_slug(sev), "label": sev.value, "items": items})

    severity_counts = {_severity_slug(sev): len(by_sev.get(sev.value, [])) for sev in Severity}

    return {
        "success": True,
        "host": host,
        "finalUrl": analysis.scan.final_url,
        "score": analysis.score,
        "grade": analysis.grade,
        "totalIssues": analysis.total_issues,
        "severityCounts": severity_counts,
        "groups": groups,
    }


@app.post("/api/scan")
def api_scan(req: ScanRequest) -> dict:
    scan = scan_url(req.url)

    if not scan.success:
        return {"success": False, "error": scan.error}

    analysis = analyze(scan)
    host = urlparse(scan.final_url).hostname or req.url
    return _serialize_analysis(analysis, host)


@app.post("/api/report")
def api_report(req: ReportRequest):
    scan = scan_url(req.url)

    if not scan.success:
        raise HTTPException(status_code=422, detail=scan.error)

    analysis = analyze(scan)

    safe_name = _safe_filename(scan.final_url)
    out_path = OUTPUTS_DIR / f"informe_{safe_name}.docx"

    result = generate_docx_report(analysis, out_path, use_llm=True)

    return FileResponse(
        path=result["path"],
        filename=result["path"].name,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )


# Debe montarse al final: actúa de catch-all y sirve static/index.html
# en "/", además de static/styles.css y static/app.js por su nombre.
app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")

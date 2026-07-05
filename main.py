"""
main.py
-------
Punto de entrada CLI de header-analyzer.

Uso:
    python main.py https://ejemplo.com
    python main.py https://ejemplo.com --output informe.docx
    python main.py https://ejemplo.com --no-llm
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from core.scanner import scan_url
from core.rules import analyze, Severity
from core.report_generator import generate_docx_report


AVISO_ETICO = (
    "\n⚠️  Usa esta herramienta solo contra dominios de tu propiedad o con\n"
    "   autorización explícita para auditar. El análisis realizado es\n"
    "   pasivo (una única petición GET), pero el uso responsable es tu\n"
    "   responsabilidad.\n"
)


def _print_summary(analysis) -> None:
    print(f"\n{'=' * 60}")
    print(f"  URL analizada     : {analysis.scan.final_url}")
    print(f"  Código de estado  : {analysis.scan.status_code}")
    print(f"  Puntuación        : {analysis.score}/100")
    print(f"  Total hallazgos   : {analysis.total_issues}")
    print(f"{'=' * 60}\n")

    by_sev = analysis.findings_by_severity
    for sev in [Severity.ALTA, Severity.MEDIA, Severity.BAJA, Severity.INFORMATIVA]:
        findings = by_sev.get(sev.value, [])
        if not findings:
            continue
        print(f"[{sev.value.upper()}] ({len(findings)})")
        for f in findings:
            cookie_tag = f" (cookie: {f.cookie_name})" if f.is_cookie_finding else ""
            print(f"  - {f.header_name}{cookie_tag}")
        print()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analizador automático de cabeceras de seguridad HTTP."
    )
    parser.add_argument("url", help="URL a analizar, ej. https://ejemplo.com")
    parser.add_argument(
        "--output", "-o",
        help="Ruta del informe .docx a generar (por defecto: outputs/informe_<dominio>.docx)",
        default=None,
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Desactiva la redacción con LLM y usa siempre las descripciones cortas del YAML.",
    )
    args = parser.parse_args()

    print(AVISO_ETICO)
    print(f"[*] Escaneando {args.url} ...")

    scan_result = scan_url(args.url)

    if not scan_result.success:
        print(f"[!] No se pudo completar el escaneo: {scan_result.error}")
        # Continuamos igualmente: rules.analyze() genera un hallazgo
        # informativo con el error, y se puede generar un informe
        # mínimo indicándolo.

    analysis = analyze(scan_result)
    _print_summary(analysis)

    if args.output:
        out_path = Path(args.output)
    else:
        safe_name = (
            args.url.replace("https://", "")
            .replace("http://", "")
            .replace("/", "_")
            .rstrip("_")
        )
        out_path = Path("outputs") / f"informe_{safe_name}.docx"

    print(f"[*] Generando informe en {out_path} ...")
    result = generate_docx_report(analysis, out_path, use_llm=not args.no_llm)

    modo = "con LLM" if result["llm_used"] else "sin LLM (descripciones predefinidas)"
    print(f"[✓] Informe generado: {result['path'].resolve()}  [{modo}]")

    return 0


if __name__ == "__main__":
    sys.exit(main())

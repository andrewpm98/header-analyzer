"""
core/llm_client.py
-------------------
Capa de abstracción sobre el proveedor de LLM. El resto del código
(report_generator.py) no necesita saber si estamos usando Claude o
Gemini: solo llama a `generate_findings_prose(...)` y recibe texto
de vuelta, o None si no hay LLM disponible/configurado (en cuyo caso
el llamador debe usar el fallback del YAML).

Diseño deliberado: si CUALQUIER cosa falla aquí (falta la API key,
error de red, error de la librería), devolvemos None en vez de lanzar
una excepción. La herramienta nunca debe dejar de generar un informe
solo porque el LLM no responda.
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROMPT_TEMPLATE_PATH = Path(__file__).parent.parent / "templates" / "finding_prompt.txt"

DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-5"
DEFAULT_GEMINI_MODEL = "gemini-2.0-flash"


def _load_prompt_template() -> str:
    with open(PROMPT_TEMPLATE_PATH, "r", encoding="utf-8") as fh:
        return fh.read()


def _format_findings_for_prompt(findings: list) -> str:
    """Convierte la lista de Finding (de rules.py) en texto plano legible
    para incluir dentro del prompt. Deliberadamente estructurado en
    key: value para que el LLM no tenga que "adivinar" el formato."""
    blocks = []
    for f in findings:
        cookie_info = f" (cookie afectada: {f.cookie_name})" if f.is_cookie_finding else ""
        blocks.append(
            f"- Cabecera/control: {f.header_name}{cookie_info}\n"
            f"  Estado: {f.status.value}\n"
            f"  Severidad: {f.severity.value}\n"
            f"  Valor actual recibido: {f.current_value or '(ausente)'}\n"
            f"  Descripción base: {f.description}\n"
            f"  Recomendación base: {f.recommendation}\n"
        )
    return "\n".join(blocks)


def _call_anthropic(prompt: str) -> str | None:
    try:
        import anthropic
    except ImportError:
        return None

    api_key = os.getenv("ANTHROPIC_API_KEY")
    if not api_key:
        return None

    model = os.getenv("LLM_MODEL") or DEFAULT_ANTHROPIC_MODEL

    try:
        client = anthropic.Anthropic(api_key=api_key)
        response = client.messages.create(
            model=model,
            max_tokens=4000,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text
    except Exception as exc:  # noqa: BLE001 - fallback deliberado, cualquier fallo -> None
        print(f"[!] Aviso: fallo al llamar a Anthropic ({exc}). Usando fallback sin LLM.")
        return None


def _call_gemini(prompt: str) -> str | None:
    try:
        import google.generativeai as genai
    except ImportError:
        return None

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None

    model_name = os.getenv("LLM_MODEL") or DEFAULT_GEMINI_MODEL

    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel(model_name)
        response = model.generate_content(prompt)
        return response.text
    except Exception as exc:  # noqa: BLE001
        print(f"[!] Aviso: fallo al llamar a Gemini ({exc}). Usando fallback sin LLM.")
        return None


def generate_findings_prose(
    findings: list,
    url: str,
    scanned_at: str,
) -> str | None:
    """
    Punto de entrada principal. Construye el prompt a partir de la
    plantilla + los hallazgos, llama al proveedor configurado en
    LLM_PROVIDER (.env), y devuelve el texto generado.

    Devuelve None si:
      - no hay hallazgos que redactar (lista vacía),
      - no hay proveedor configurado o falla la llamada,
      - la librería del proveedor no está instalada.

    En todos esos casos, report_generator.py debe usar las
    descripciones cortas del YAML como fallback.
    """
    if not findings:
        return None

    provider = (os.getenv("LLM_PROVIDER") or "").strip().lower()

    template = _load_prompt_template()
    findings_data = _format_findings_for_prompt(findings)
    prompt = template.format(findings_data=findings_data, url=url, scanned_at=scanned_at)

    if provider == "anthropic":
        return _call_anthropic(prompt)
    elif provider == "gemini":
        return _call_gemini(prompt)
    else:
        # Sin proveedor configurado explícitamente: no forzamos ninguno.
        return None


def parse_llm_response_to_dict(llm_text: str) -> dict[str, dict]:
    """
    Parsea el texto devuelto por el LLM (en el formato TÍTULO/SEVERIDAD/
    DESCRIPCIÓN/EVIDENCIA/RECOMENDACIÓN pedido en el prompt) a un
    diccionario indexado por título, para poder cruzarlo de nuevo con
    los Finding originales en report_generator.py.

    Si el parseo falla parcial o totalmente (el LLM no respetó el
    formato), devuelve lo que haya podido extraer; report_generator.py
    debe seguir usando el fallback del YAML para lo que falte.
    """
    blocks = llm_text.strip().split("TÍTULO:")
    parsed: dict[str, dict] = {}

    for block in blocks:
        block = block.strip()
        if not block:
            continue

        lines = block.split("\n")
        title = lines[0].strip()

        current_field = None
        data = {"severidad": "", "descripcion": "", "evidencia": "", "recomendacion": ""}
        field_map = {
            "SEVERIDAD:": "severidad",
            "DESCRIPCIÓN:": "descripcion",
            "EVIDENCIA:": "evidencia",
            "RECOMENDACIÓN:": "recomendacion",
        }

        for line in lines[1:]:
            matched = False
            for prefix, field_key in field_map.items():
                if line.strip().startswith(prefix):
                    current_field = field_key
                    data[field_key] = line.strip()[len(prefix):].strip()
                    matched = True
                    break
            if not matched and current_field:
                data[current_field] += " " + line.strip()

        parsed[title] = data

    return parsed


# ------------------------------------------------------------
# Prueba manual rápida (requiere tener .env configurado con una
# API key real):
#
#   python -m core.llm_client
# ------------------------------------------------------------
if __name__ == "__main__":
    from core.scanner import scan_url
    from core.rules import analyze
    from datetime import datetime

    scan = scan_url("https://github.com")
    analysis = analyze(scan)
    problem_findings = [f for f in analysis.findings if not f.is_ok]

    print(f"[*] {len(problem_findings)} hallazgos a redactar con LLM...")
    prose = generate_findings_prose(
        problem_findings,
        url=scan.final_url,
        scanned_at=datetime.now().strftime("%d/%m/%Y %H:%M"),
    )

    if prose is None:
        print("[!] No se generó texto (revisa .env: LLM_PROVIDER y API key).")
    else:
        print("[✓] Respuesta del LLM:\n")
        print(prose)

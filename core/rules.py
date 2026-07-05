"""
core/rules.py
-------------
Responsabilidad única: coger el ScanResult crudo de scanner.py y el
YAML de config/expected_headers.yaml, y producir una lista de
"Finding" (hallazgo) estructurados: qué cabecera, qué estado tiene,
qué severidad, y los datos crudos que sustentan la evidencia.

IMPORTANTE: este módulo NO redacta texto explicativo largo con prosa
de informe — eso lo hace report_generator.py (con o sin LLM). Aquí
solo generamos datos + la descripción/recomendación corta que ya
viene definida en el YAML, que sirve como fallback si el LLM no está
disponible.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from enum import Enum

import yaml

from core.scanner import ScanResult


DEFAULT_CONFIG_PATH = Path(__file__).parent.parent / "config" / "expected_headers.yaml"


class Severity(str, Enum):
    ALTA = "Alta"
    MEDIA = "Media"
    BAJA = "Baja"
    INFORMATIVA = "Informativa"

    @property
    def sort_order(self) -> int:
        # Para poder ordenar hallazgos de más a menos crítico
        return {"Alta": 0, "Media": 1, "Baja": 2, "Informativa": 3}[self.value]


class Status(str, Enum):
    OK = "OK"                    # la cabecera está y está bien configurada
    MISSING = "MISSING"          # la cabecera no está presente
    MISCONFIGURED = "MISCONFIGURED"  # está presente pero con un valor inseguro
    PRESENT_BAD = "PRESENT_BAD"  # (para el check "absence") está presente y no debería


@dataclass
class Finding:
    """Un hallazgo individual, listo para pasar a redacción de informe."""
    header_name: str
    status: Status
    severity: Severity
    current_value: str | None        # valor recibido, o None si falta
    description: str                  # explicación corta (del YAML, fallback)
    recommendation: str               # recomendación corta (del YAML, fallback)
    is_cookie_finding: bool = False
    cookie_name: str | None = None    # si aplica, a qué cookie concreta afecta

    @property
    def is_ok(self) -> bool:
        return self.status == Status.OK


@dataclass
class AnalysisReport:
    """Resultado completo del análisis de reglas sobre un ScanResult."""
    scan: ScanResult
    findings: list[Finding] = field(default_factory=list)

    @property
    def findings_by_severity(self) -> dict[str, list[Finding]]:
        buckets: dict[str, list[Finding]] = {s.value: [] for s in Severity}
        for f in self.findings:
            if not f.is_ok:
                buckets[f.severity.value].append(f)
        return buckets

    @property
    def total_issues(self) -> int:
        return sum(1 for f in self.findings if not f.is_ok)

    @property
    def score(self) -> int:
        """
        Puntuación simple 0-100. No pretende ser una fórmula perfecta,
        solo dar una cifra rápida para el resumen ejecutivo.
        Penaliza más las severidades altas.
        """
        penalty_weights = {"Alta": 20, "Media": 10, "Baja": 4, "Informativa": 1}
        penalty = sum(
            penalty_weights[f.severity.value] for f in self.findings if not f.is_ok
        )
        return max(0, 100 - penalty)


def _load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    with open(config_path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _get_header_value(headers: dict[str, str], name: str) -> str | None:
    """Los headers HTTP son case-insensitive; buscamos sin importar mayúsculas."""
    name_lower = name.lower()
    for k, v in headers.items():
        if k.lower() == name_lower:
            return v
    return None


# ------------------------------------------------------------
# Cada "check" del YAML tiene una función evaluadora aquí.
# Todas devuelven una tupla: (status, current_value)
# ------------------------------------------------------------

def _check_presence(value: str | None, params: dict) -> tuple[Status, str | None]:
    if value is None:
        return Status.MISSING, None
    return Status.OK, value


def _check_absence(value: str | None, params: dict) -> tuple[Status, str | None]:
    # Aquí "estar presente" es lo malo
    if value is not None:
        return Status.PRESENT_BAD, value
    return Status.OK, None


def _check_allowed_values(value: str | None, params: dict) -> tuple[Status, str | None]:
    if value is None:
        return Status.MISSING, None
    allowed = [a.lower() for a in params.get("allowed", [])]
    if value.strip().lower() not in allowed:
        return Status.MISCONFIGURED, value
    return Status.OK, value


def _check_forbidden_substrings(value: str | None, params: dict) -> tuple[Status, str | None]:
    if value is None:
        return Status.MISSING, None
    forbidden = params.get("forbidden", [])
    lowered = value.lower()
    for bad in forbidden:
        if bad.lower() in lowered:
            return Status.MISCONFIGURED, value
    return Status.OK, value


def _check_min_max_age(value: str | None, params: dict) -> tuple[Status, str | None]:
    """Específico para Strict-Transport-Security: max-age=NNN; includeSubDomains"""
    if value is None:
        return Status.MISSING, None

    min_seconds = params.get("min_seconds", 0)
    require_subdomains = params.get("require_include_subdomains", False)

    max_age = None
    for part in value.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                max_age = 0

    has_subdomains = "includesubdomains" in value.lower().replace(" ", "")

    if max_age is None or max_age < min_seconds:
        return Status.MISCONFIGURED, value
    if require_subdomains and not has_subdomains:
        return Status.MISCONFIGURED, value

    return Status.OK, value


CHECK_FUNCTIONS = {
    "presence": _check_presence,
    "absence": _check_absence,
    "allowed_values": _check_allowed_values,
    "forbidden_substrings": _check_forbidden_substrings,
    "min_max_age": _check_min_max_age,
}


def _evaluate_header_rule(rule: dict, headers: dict[str, str]) -> Finding:
    name = rule["name"]
    severity = Severity(rule["severity"])
    check_name = rule["check"]
    params = rule.get("params", {})

    current_value = _get_header_value(headers, name)
    check_fn = CHECK_FUNCTIONS[check_name]
    status, value = check_fn(current_value, params)

    return Finding(
        header_name=name,
        status=status,
        severity=severity,
        current_value=value,
        description=rule["description"].strip(),
        recommendation=rule["recommendation"].strip(),
    )


def _evaluate_cookie_rules(cookie_rules: list[dict], scan: ScanResult) -> list[Finding]:
    """
    A diferencia de las cabeceras normales (una por respuesta), las
    cookies pueden ser varias. Evaluamos cada flag esperado contra
    CADA cookie recibida, generando un hallazgo por cookie afectada.
    Si no hay cookies en absoluto, no generamos hallazgos de cookies
    (no aplica: la web podría no usar sesiones).
    """
    findings: list[Finding] = []

    if not scan.cookies:
        return findings

    for cookie in scan.cookies:
        for rule in cookie_rules:
            flag_name = rule["name"]
            severity = Severity(rule["severity"])

            if flag_name == "Secure":
                ok = cookie.has_secure
                current = "Secure" if ok else "(ausente)"
            elif flag_name == "HttpOnly":
                ok = cookie.has_httponly
                current = "HttpOnly" if ok else "(ausente)"
            elif flag_name == "SameSite":
                ok = cookie.samesite is not None and cookie.samesite.lower() in ("strict", "lax")
                current = cookie.samesite or "(ausente)"
            else:
                continue

            findings.append(
                Finding(
                    header_name=f"Set-Cookie[{flag_name}]",
                    status=Status.OK if ok else Status.MISSING,
                    severity=severity,
                    current_value=current,
                    description=rule["description"].strip(),
                    recommendation=rule["recommendation"].strip(),
                    is_cookie_finding=True,
                    cookie_name=cookie.name,
                )
            )

    return findings


def analyze(scan: ScanResult, config_path: Path = DEFAULT_CONFIG_PATH) -> AnalysisReport:
    """
    Punto de entrada principal del módulo.

    Recibe un ScanResult (de scanner.py) y devuelve un AnalysisReport
    con la lista completa de Finding, tanto si el escaneo tuvo éxito
    como si no.
    """
    report = AnalysisReport(scan=scan)

    if not scan.success:
        # El escaneo falló (timeout, DNS, TLS...). Generamos un único
        # hallazgo informativo que explica el fallo, para que el resto
        # del pipeline (generación de informe) tenga algo consistente
        # que mostrar en vez de crashear.
        report.findings.append(
            Finding(
                header_name="Conectividad",
                status=Status.MISSING,
                severity=Severity.INFORMATIVA,
                current_value=None,
                description=f"No fue posible completar el análisis: {scan.error}",
                recommendation=(
                    "Verifica que la URL es correcta y accesible públicamente, "
                    "y vuelve a intentar el análisis."
                ),
            )
        )
        return report

    config = _load_config(config_path)

    for rule in config.get("headers", []):
        report.findings.append(_evaluate_header_rule(rule, scan.headers))

    cookie_findings = _evaluate_cookie_rules(config.get("cookie_flags", []), scan)
    report.findings.extend(cookie_findings)

    return report


# ------------------------------------------------------------
# Prueba manual: encadena scanner.py -> rules.py contra una URL real.
#
#   python -m core.rules https://github.com
# ------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from core.scanner import scan_url

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"

    print(f"[*] Escaneando y analizando: {target}\n")
    scan_result = scan_url(target)
    analysis = analyze(scan_result)

    print(f"Puntuación de higiene de seguridad: {analysis.score}/100")
    print(f"Total de problemas detectados: {analysis.total_issues}\n")

    for severity_name, findings in analysis.findings_by_severity.items():
        if not findings:
            continue
        print(f"--- Severidad: {severity_name} ({len(findings)}) ---")
        for f in findings:
            cookie_tag = f" [cookie: {f.cookie_name}]" if f.is_cookie_finding else ""
            print(f"  [{f.status.value}] {f.header_name}{cookie_tag}")
            print(f"      Valor actual: {f.current_value}")
        print()

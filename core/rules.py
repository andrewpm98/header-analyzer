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

import math
from dataclasses import dataclass, field
from pathlib import Path
from enum import Enum

import yaml

from core.scanner import ScanResult


# Pesos por severidad + constante de decaimiento de la fórmula de score
# (ver AnalysisReport.score para la explicación completa).
SEVERITY_PENALTY_WEIGHTS = {"Alta": 20, "Media": 10, "Baja": 4, "Informativa": 1}
SCORE_DECAY_K = 90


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
        Puntuación 0-100 con rendimientos decrecientes por hallazgo
        repetido de la misma severidad + decaimiento exponencial global,
        en vez del clamp lineal original (que hacía que 5+ hallazgos Alta
        siempre dieran 0, perdiendo toda capacidad de comparación entre
        sitios "muy malos" y "catastróficos").

        1. Por severidad: contribution_s = weight_s * sqrt(n_s), donde
           n_s es el nº de hallazgos no-OK de esa severidad. La raíz
           cuadrada hace que el primer hallazgo de una severidad cueste
           el peso completo, pero cada hallazgo adicional de la MISMA
           severidad pese cada vez menos (evita que, ej. 6 cookies sin
           Secure, hundan el score igual que 6 problemas distintos).
        2. Se suman las contribuciones de las 4 severidades: R.
        3. score = 100 * exp(-R / SCORE_DECAY_K): decae exponencialmente
           en vez de restar y recortar en 0, así que la puntuación es
           estrictamente decreciente en R y nunca dos sitios distintos
           empatan en 0 solo por tener "muchos" problemas. La constante
           90 está calibrada para que 1 solo hallazgo Alta siga dando
           80/100, igual que con la fórmula lineal anterior.
        """
        contributions = 0.0
        for sev in Severity:
            n = sum(1 for f in self.findings if not f.is_ok and f.severity == sev)
            if n:
                contributions += SEVERITY_PENALTY_WEIGHTS[sev.value] * math.sqrt(n)

        return round(100 * math.exp(-contributions / SCORE_DECAY_K))

    @property
    def grade(self) -> str:
        """Letra de grado A-F derivada de `score`, para mostrar junto al número."""
        s = self.score
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 40:
            return "D"
        return "F"

    @property
    def cookie_summary(self) -> tuple[int, int]:
        """
        (total_cookies_evaluadas, cookies_sin_ningún_hallazgo). Una cookie
        cuenta como "sin problemas" solo si TODOS sus flags (Secure/
        HttpOnly/SameSite) evaluados están OK. Sirve para dejar claro en
        el resumen ejecutivo que no todas las cookies fallan igual.
        """
        cookie_names = {f.cookie_name for f in self.findings if f.is_cookie_finding}
        total = len(cookie_names)
        ok_count = sum(
            1
            for name in cookie_names
            if all(
                f.is_ok
                for f in self.findings
                if f.is_cookie_finding and f.cookie_name == name
            )
        )
        return total, ok_count


def _load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    with open(config_path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _get_header_value(
    headers: dict[str, str], name: str, aliases: list[str] | None = None
) -> str | None:
    """
    Los headers HTTP son case-insensitive; buscamos sin importar mayúsculas.

    Algunos servicios envían una cabecera equivalente bajo otro nombre
    (ej. Shopify manda "powered-by" en vez de "X-Powered-By"). `aliases`
    permite declarar esas variantes en el YAML (campo `aliases` de la
    regla) sin tocar código: se prueba primero el nombre principal y,
    si no aparece, cada alias en orden.
    """
    for candidate in [name, *(aliases or [])]:
        candidate_lower = candidate.lower()
        for k, v in headers.items():
            if k.lower() == candidate_lower:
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


def _check_csp_must_restrict_scripts(value: str | None, params: dict) -> tuple[Status, str | None, str | None]:
    """
    Específico para Content-Security-Policy: no basta con que la cabecera
    exista, tiene que restringir realmente el origen de los scripts. Una
    CSP sin 'script-src' ni 'default-src' no impone ninguna restricción
    y da una falsa sensación de seguridad.
    """
    if value is None:
        return Status.MISSING, None, None

    directives = [d.strip().lower() for d in value.split(";") if d.strip()]
    has_restricting_directive = any(
        d.startswith("script-src") or d.startswith("default-src") for d in directives
    )

    if not has_restricting_directive:
        return (
            Status.MISCONFIGURED,
            value,
            "La cabecera Content-Security-Policy está presente, pero no "
            "define ninguna directiva 'script-src' ni 'default-src', por lo "
            "que no restringe en absoluto el origen desde el que se pueden "
            "cargar scripts. La política existe solo de nombre: no aporta "
            "ninguna protección real frente a ataques de Cross-Site "
            "Scripting (XSS).",
        )

    forbidden = params.get("forbidden", [])
    lowered = value.lower()
    for bad in forbidden:
        if bad.lower() in lowered:
            return Status.MISCONFIGURED, value, None

    return Status.OK, value, None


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
    "csp_must_restrict_scripts": _check_csp_must_restrict_scripts,
}


def _evaluate_header_rule(rule: dict, headers: dict[str, str]) -> Finding:
    name = rule["name"]
    severity = Severity(rule["severity"])
    check_name = rule["check"]
    params = rule.get("params", {})

    current_value = _get_header_value(headers, name, rule.get("aliases"))
    check_fn = CHECK_FUNCTIONS[check_name]
    result = check_fn(current_value, params)

    # La mayoría de los checks devuelven (status, value). Algunos, como
    # csp_must_restrict_scripts, necesitan explicar un motivo concreto
    # distinto de la descripción genérica del YAML, y devuelven un tercer
    # elemento opcional con esa descripción específica.
    if len(result) == 3:
        status, value, description_override = result
    else:
        status, value = result
        description_override = None

    return Finding(
        header_name=name,
        status=status,
        severity=severity,
        current_value=value,
        description=description_override or rule["description"].strip(),
        recommendation=rule["recommendation"].strip(),
    )


SENSITIVE_COOKIE_NAME_SUBSTRINGS = [
    "session", "sess", "token", "auth", "csrf", "sid", "login",
]


def _is_sensitive_cookie(name: str) -> bool:
    """
    Heurística simple por nombre: si la cookie parece de sesión/
    autenticación, el riesgo de que le falte Secure/HttpOnly es mucho
    mayor (robo de sesión) que el de una cookie cualquiera (ej. de
    preferencias, idioma, moneda...), que no compromete la identidad
    del usuario.
    """
    name_lower = name.lower()
    return any(sub in name_lower for sub in SENSITIVE_COOKIE_NAME_SUBSTRINGS)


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
        is_sensitive = _is_sensitive_cookie(cookie.name)

        for rule in cookie_rules:
            flag_name = rule["name"]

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

            # Para cookies no sensibles, algunas reglas (Secure/HttpOnly)
            # definen una severidad/descripción alternativa más suave en
            # el YAML (non_sensitive_severity/non_sensitive_description).
            # Si la regla no las define (ej. SameSite), se usa siempre la
            # severidad/descripción por defecto, sin importar el nombre.
            if not is_sensitive and rule.get("non_sensitive_severity"):
                severity = Severity(rule["non_sensitive_severity"])
                description = rule["non_sensitive_description"].strip()
            else:
                severity = Severity(rule["severity"])
                description = rule["description"].strip()

            findings.append(
                Finding(
                    header_name=f"Set-Cookie[{flag_name}]",
                    status=Status.OK if ok else Status.MISSING,
                    severity=severity,
                    current_value=current,
                    description=description,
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

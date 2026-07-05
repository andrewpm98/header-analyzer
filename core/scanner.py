"""
core/scanner.py
----------------
Responsabilidad única: hacer una petición HTTP GET a la URL objetivo
y devolver un diccionario estructurado con las cabeceras de respuesta
y las cookies recibidas, sin aplicar ninguna lógica de reglas todavía.

Este módulo no sabe nada sobre "qué es seguro o inseguro" — eso vive
en rules.py. Aquí solo recolectamos datos crudos.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

import requests
from requests.exceptions import (
    ConnectionError,
    SSLError,
    Timeout,
    TooManyRedirects,
    RequestException,
)


DEFAULT_TIMEOUT = 10  # segundos
DEFAULT_USER_AGENT = (
    "HeaderAnalyzer/1.0 (+educational security audit tool; "
    "https://github.com/tu-usuario/header-analyzer)"
)


@dataclass
class CookieInfo:
    """Representa una cookie individual recibida en Set-Cookie."""
    name: str
    raw: str  # la cabecera Set-Cookie completa, tal cual llegó
    has_secure: bool
    has_httponly: bool
    samesite: str | None  # "Strict" | "Lax" | "None" | None si no está


@dataclass
class ScanResult:
    """Resultado crudo de escanear una URL. Sin juicios de seguridad aún."""
    url: str
    final_url: str  # tras seguir redirecciones (puede diferir de 'url')
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[CookieInfo] = field(default_factory=list)
    response_time_ms: float | None = None
    used_https: bool = False
    redirect_chain: list[str] = field(default_factory=list)
    error: str | None = None  # si algo falló, se describe aquí

    @property
    def success(self) -> bool:
        return self.error is None and self.status_code is not None


def _normalize_url(url: str) -> str:
    """
    Asegura que la URL tiene esquema. Si el usuario escribe
    "example.com" a secas, asumimos https:// por defecto (buena práctica:
    intentar siempre lo más seguro primero).
    """
    url = url.strip()
    parsed = urlparse(url)
    if not parsed.scheme:
        url = "https://" + url
    return url


def _parse_set_cookie_headers(raw_response) -> list[CookieInfo]:
    """
    requests colapsa múltiples Set-Cookie en un solo objeto de cookies,
    por lo que para inspeccionar flags (Secure/HttpOnly/SameSite) por
    cookie individual necesitamos leer las cabeceras crudas de la
    respuesta HTTP subyacente (urllib3).
    """
    cookies: list[CookieInfo] = []

    # raw_response.raw.headers es un objeto tipo email.Message que sí
    # permite obtener TODAS las apariciones de una cabecera repetida.
    try:
        raw_set_cookie_values = raw_response.raw.headers.get_all("Set-Cookie") or []
    except AttributeError:
        raw_set_cookie_values = []

    for raw_cookie in raw_set_cookie_values:
        name = raw_cookie.split("=", 1)[0].strip()
        lower = raw_cookie.lower()

        has_secure = "secure" in [p.strip() for p in lower.split(";")]
        has_httponly = "httponly" in [p.strip() for p in lower.split(";")]

        samesite = None
        for part in raw_cookie.split(";"):
            part = part.strip()
            if part.lower().startswith("samesite="):
                samesite = part.split("=", 1)[1].strip()

        cookies.append(
            CookieInfo(
                name=name,
                raw=raw_cookie,
                has_secure=has_secure,
                has_httponly=has_httponly,
                samesite=samesite,
            )
        )

    return cookies


def scan_url(url: str, timeout: int = DEFAULT_TIMEOUT, verify_tls: bool = True) -> ScanResult:
    """
    Punto de entrada principal del módulo.

    Hace un GET a `url`, sigue redirecciones, y devuelve un ScanResult
    con todo lo recolectado. Nunca lanza una excepción hacia arriba:
    cualquier fallo de red se captura y se refleja en `ScanResult.error`,
    para que el resto del pipeline (rules.py, report_generator.py) pueda
    seguir funcionando y generar un hallazgo tipo "no se pudo conectar"
    en vez de crashear la herramienta entera.
    """
    normalized_url = _normalize_url(url)

    result = ScanResult(url=normalized_url, final_url=normalized_url)

    headers_to_send = {"User-Agent": DEFAULT_USER_AGENT}

    start = time.perf_counter()
    try:
        response = requests.get(
            normalized_url,
            headers=headers_to_send,
            timeout=timeout,
            allow_redirects=True,
            verify=verify_tls,
        )
    except SSLError as exc:
        result.error = f"Error de certificado TLS/SSL: {exc}"
        return result
    except Timeout:
        result.error = f"Timeout tras {timeout}s esperando respuesta del servidor."
        return result
    except TooManyRedirects:
        result.error = "Demasiadas redirecciones (bucle de redirección)."
        return result
    except ConnectionError as exc:
        result.error = f"No se pudo conectar (¿dominio inexistente o caído?): {exc}"
        return result
    except RequestException as exc:
        result.error = f"Error de red inesperado: {exc}"
        return result

    elapsed_ms = (time.perf_counter() - start) * 1000

    result.status_code = response.status_code
    result.final_url = response.url
    result.headers = dict(response.headers)  # case-insensitive dict de requests -> dict normal
    result.response_time_ms = round(elapsed_ms, 1)
    result.used_https = urlparse(response.url).scheme == "https"
    result.redirect_chain = [r.url for r in response.history]
    result.cookies = _parse_set_cookie_headers(response)

    return result


# ------------------------------------------------------------
# Prueba manual rápida: ejecutar como script para comprobar que
# el escáner funciona contra una URL real antes de seguir con
# rules.py.
#
#   python -m core.scanner https://example.com
# ------------------------------------------------------------
if __name__ == "__main__":
    import sys
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"

    print(f"[*] Escaneando: {target}\n")
    scan = scan_url(target)

    if not scan.success:
        print(f"[!] ERROR: {scan.error}")
        sys.exit(1)

    print(f"URL final tras redirecciones : {scan.final_url}")
    print(f"Código de estado             : {scan.status_code}")
    print(f"HTTPS usado                  : {scan.used_https}")
    print(f"Tiempo de respuesta          : {scan.response_time_ms} ms")
    print(f"Cadena de redirecciones      : {scan.redirect_chain or '(ninguna)'}")
    print(f"\nCabeceras recibidas ({len(scan.headers)}):")
    print(json.dumps(scan.headers, indent=2, ensure_ascii=False))

    print(f"\nCookies recibidas ({len(scan.cookies)}):")
    for c in scan.cookies:
        print(
            f"  - {c.name}: Secure={c.has_secure} "
            f"HttpOnly={c.has_httponly} SameSite={c.samesite}"
        )

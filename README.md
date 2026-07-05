# 🛡️ Header Analyzer

Analizador automático de cabeceras de seguridad HTTP. Dada una URL,
comprueba si están presentes y bien configuradas las cabeceras de
seguridad recomendadas (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
flags de cookies Secure/HttpOnly/SameSite, etc.) y genera un informe
en Word con hallazgos, severidad, evidencia y recomendación — en el
mismo formato que un informe de pentest.

Construido como práctica del Máster en Ciberseguridad & IA, aplicando
lo trabajado en las sesiones de HTTP/HTTPS/TLS y forense de red.

Repositorio: [github.com/andrewpm98/header-analyzer](https://github.com/andrewpm98/header-analyzer)

---

## ⚠️ Uso responsable

Esta herramienta realiza un **análisis pasivo** (una única petición
HTTP GET a la URL indicada). No explota ninguna vulnerabilidad ni
envía payloads maliciosos. Aun así:

> **Úsala solo contra dominios de tu propiedad o para los que tengas
> autorización explícita de auditoría.**

---

## Instalación

```bash
# Clona o descarga el proyecto, luego dentro de la carpeta:
python3 -m venv venv
source venv/bin/activate          # En Windows: venv\Scripts\activate

pip install -r requirements.txt

# Configura (opcionalmente) tu API key de LLM
cp .env.example .env
# Edita .env y añade tu ANTHROPIC_API_KEY o GEMINI_API_KEY
```

> **Nota:** la herramienta funciona perfectamente **sin ninguna API key
> configurada**. En ese caso, los informes se generan con descripciones
> y recomendaciones predefinidas (igual de correctas, pero con prosa
> fija en vez de redactada dinámicamente por un LLM).

### Sobre la API key y este repositorio

El fichero `.env` con tu API key real **nunca se sube a GitHub** (está
en `.gitignore` a propósito). Lo único que hay en el repositorio
público es `.env.example`, la plantilla sin secretos. Esto significa
que, si clonas este repo, el modo IA estará desactivado hasta que
generes tu propia key y la pongas en tu `.env` local:

- Anthropic (Claude): https://console.anthropic.com/
- Google Gemini (gratis, recomendado para empezar):
  https://aistudio.google.com/app/apikey — genera la key directamente
  ahí (no desde un proyecto de Google Cloud existente) para asegurarte
  cupo gratuito activo.

Sin ese paso, la herramienta sigue siendo completamente funcional:
simplemente usa el modo fallback descrito arriba.

---

## Uso — línea de comandos

```bash
# Análisis básico, genera outputs/informe_<dominio>.docx
python main.py https://ejemplo.com

# Especificar ruta de salida
python main.py https://ejemplo.com --output mi_informe.docx

# Forzar el modo sin LLM (solo descripciones predefinidas)
python main.py https://ejemplo.com --no-llm
```

## Uso — interfaz web

```bash
uvicorn server:app --reload
```

Se abrirá en `http://localhost:8000`. Introduce una URL, pulsa
**Analizar**, revisa los hallazgos por severidad en pantalla (con
tarjetas expandibles por hallazgo) y descarga el informe en Word.

---

## Arquitectura del proyecto

```
header-analyzer/
├── main.py                    # Punto de entrada CLI
├── server.py                   # Backend web (FastAPI): expone core/
│                                 como API JSON para el frontend estático
├── static/                     # Frontend web (HTML/CSS/JS estático)
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── core/
│   ├── scanner.py              # Hace el GET, extrae cabeceras y cookies
│   ├── rules.py                 # Compara contra expected_headers.yaml
│   │                             y genera hallazgos estructurados
│   ├── llm_client.py            # Abstracción sobre Anthropic/Gemini,
│   │                             con fallback automático a None
│   └── report_generator.py      # Genera el informe .docx (con o sin LLM)
├── config/
│   └── expected_headers.yaml    # Tabla editable de cabeceras esperadas
├── templates/
│   └── finding_prompt.txt       # Prompt usado para pedir al LLM que
│                                 redacte los hallazgos
├── outputs/                     # Informes generados (no versionado)
├── requirements.txt
├── .env.example
└── README.md
```

### Flujo de datos

```
URL
 │
 ▼
scanner.py  ──►  ScanResult (headers crudos, cookies, status code)
 │
 ▼
rules.py    ──►  AnalysisReport (lista de Finding: cabecera, estado,
 │                severidad, valor actual, descripción/recomendación
 │                de fallback)
 ▼
report_generator.py
 │    │
 │    ├──► llm_client.py (opcional) ──► redacta cada hallazgo en
 │    │                                  prosa profesional
 │    │
 │    └──► si no hay LLM disponible, usa las descripciones del YAML
 ▼
informe.docx
```

### Principio de diseño: nunca depender 100% del LLM

Si `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` no están configuradas, si la
librería no está instalada, o si la llamada a la API falla por
cualquier motivo (rate limit, timeout, etc.), la herramienta **sigue
generando un informe completo y correcto**, usando las descripciones
y recomendaciones ya definidas en `config/expected_headers.yaml`. El
LLM es una mejora de redacción, no una dependencia crítica.

---

## Cabeceras evaluadas

| Cabecera / Control | Severidad si falta/mal configurada |
|---|---|
| Strict-Transport-Security (HSTS) | Alta |
| Content-Security-Policy (CSP) | Alta |
| Cookie flag `Secure` | Alta |
| Cookie flag `HttpOnly` | Alta |
| X-Frame-Options | Media |
| X-Content-Type-Options | Media |
| Cookie flag `SameSite` | Media |
| Referrer-Policy | Baja |
| Permissions-Policy | Baja |
| `Server` / `X-Powered-By` (fuga de info) | Informativa |

La tabla completa, con las reglas de validación exactas, está en
[`config/expected_headers.yaml`](config/expected_headers.yaml) —
añadir una cabecera nueva no requiere tocar ningún fichero `.py`.

---

## Roadmap (próximas ampliaciones)

- [ ] Histórico de escaneos en SQLite (comparar evolución de un dominio)
- [ ] Escaneo en lote (batch) desde un fichero `.txt` con varias URLs
- [ ] Integración con `testssl.sh` para añadir hallazgos de TLS al
      mismo informe (conectando con la Sesión 12 del máster)
- [ ] Exportación adicional a PDF con `reportlab`

---

## Créditos

Proyecto desarrollado aplicando buenas prácticas de seguridad
ofensiva y defensiva en aplicaciones web, en el marco de una
formación especializada en Ciberseguridad & IA.

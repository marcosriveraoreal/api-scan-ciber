# apiscan — Auditor de seguridad de APIs (OWASP API Top 10)

Herramienta de análisis dinámico de seguridad (DAST) para APIs REST, pensada para
ejecutarse **antes de desplegar a producción** como puerta de calidad (gate) en CI/CD.
Toma una especificación **OpenAPI/Swagger (JSON)**, ejecuta comprobaciones mapeadas al
**OWASP API Security Top 10 (2023)** y genera informes profesionales en cuatro formatos.

> ⚠️ **Uso autorizado únicamente.** Esta herramienta envía tráfico de prueba (incluidas
> sondas de control de acceso e inyección). Ejecútala **solo** contra APIs propias o con
> autorización por escrito. Requiere `authorized: true` y una allowlist de hosts.

---

## Instalación

```bash
cd apiscan
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Requiere Python 3.9+. Dependencias mínimas: `requests`, `PyYAML`.

## Uso básico

1. Copia `config.example.yaml` a `config.yaml` y edítalo (objetivo, spec, identidades).
2. Exporta los tokens como variables de entorno (no los pongas en el fichero):

```bash
export TOKEN_USER_A="eyJhbG..."
export TOKEN_USER_B="eyJhbG..."
```

3. Ejecuta:

```bash
python -m apiscan.cli -c config.yaml --out-dir reports --name informe
```

Genera `reports/informe.{html,json,sarif,junit.xml}` y devuelve un **código de salida**
que bloquea el pipeline si hay hallazgos por encima del umbral configurado.

## Qué comprueba (mapeo OWASP API Top 10 2023)

| Categoría | Comprobación |
|-----------|--------------|
| **API1** Broken Object Level Authorization | Acceso cruzado entre usuarios (IDOR/BOLA) con 2 identidades; enumeración de IDs |
| **API2** Broken Authentication | Acceso anónimo a rutas protegidas; JWT `alg=none`; firma no verificada |
| **API3** Broken Object Property Level Auth | Mass assignment (inyección de `isAdmin`, `role`, etc.) |
| **API4** Unrestricted Resource Consumption | Ausencia de rate limiting; cuerpos sobredimensionados |
| **API5** Broken Function Level Authorization | Acceso de usuario de bajo privilegio a rutas administrativas |
| **API8** Security Misconfiguration | TLS/cert, cabeceras de seguridad, CORS, métodos peligrosos, fuga de stack traces |
| **API9** Improper Inventory Management | Fuga de versión en cabecera `Server`; (Schemathesis) |
| **General / Resiliencia** | Manejo de JSON malformado |

## Perfiles de intensidad

| Perfil | Incluye | Efecto |
|--------|---------|--------|
| `safe` | TLS, cabeceras, CORS, acceso anónimo, fuga de errores | Solo lectura, no intrusivo |
| `standard` | + rate limit, métodos HTTP, JWT, BOLA/BFLA, malformados | Requiere 2 identidades para BOLA/BFLA |
| `aggressive` | + sondas de inyección, mass assignment, payloads grandes | **Escribe datos**: usar solo en pre-producción |

Las sondas de inyección son **deliberadamente benignas** (detección por firma de error,
sin cargas destructivas) y se marcan como `Tentative`: requieren verificación manual.

## Integración en CI/CD

El gate se controla con `fail_on` (`CRITICAL|HIGH|MEDIUM|LOW|NEVER`). Código de salida:
- `0` → sin hallazgos por encima del umbral (build pasa)
- `1` → hallazgos bloqueantes (build falla)
- `2` → error de configuración / dependencias
- `3` → autorización no concedida o host fuera de alcance

Ejemplo GitHub Actions:

```yaml
- name: API security gate
  env:
    TOKEN_USER_A: ${{ secrets.TOKEN_USER_A }}
    TOKEN_USER_B: ${{ secrets.TOKEN_USER_B }}
  run: |
    python -m apiscan.cli -c config.yaml --out-dir reports --name api --fail-on HIGH
- name: Upload SARIF to code scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/api.sarif
```

El `*.junit.xml` se integra con la mayoría de plataformas (GitLab, Jenkins, Azure DevOps)
para mostrar cada hallazgo como un test fallido.

## Integraciones externas (opcionales)

- **OWASP ZAP** (modo daemon): pon `zap_url: "http://localhost:8080"` para incorporar sus alertas.
- **Nuclei**: `run_nuclei: true` (debe estar instalado en el PATH).
- **Schemathesis**: `run_schemathesis: true` para fuzzing por contrato.

Si la herramienta no está disponible, la integración se omite con elegancia.

## Formatos de salida

- **HTML** — informe ejecutivo con grado de riesgo, resumen por severidad, hallazgos
  agrupados por categoría OWASP, evidencia y remediación.
- **JSON** — resultado completo legible por máquina.
- **SARIF 2.1.0** — para GitHub Code Scanning y similares.
- **JUnit XML** — para reporte de tests en pipelines.

## Arquitectura

```
apiscan/
├── cli.py            # entrada y gate de CI/CD
├── scanner.py        # orquestador (concurrencia, integraciones)
├── config.py         # carga YAML + autorización + alcance
├── spec.py           # parser OpenAPI 3.x / Swagger 2.0
├── http_client.py    # cliente con rate limiting y control de alcance
├── models.py         # severidades, OWASP, Finding, scoring de riesgo
├── integrations.py   # ZAP / Nuclei / Schemathesis
├── reporting.py      # JSON / SARIF / JUnit
├── report_html.py    # informe HTML ejecutivo
└── checks/           # comprobaciones (transporte, auth, acceso, inyección, …)
```

Añadir una comprobación nueva = crear una clase que herede de `BaseCheck` y registrarla
en `checks/__init__.py`.

## Limitaciones y buenas prácticas

- Las sondas automatizadas tienen falsos positivos/negativos: confirma manualmente los
  hallazgos `Tentative` y combínalas con revisión de código y pentesting manual.
- Ejecuta primero en `safe`, luego sube de perfil en un entorno de pruebas dedicado.
- No es un sustituto de un pentest profesional ni de ZAP/Burp; es una **puerta de calidad
  reproducible** que detecta regresiones de seguridad antes del despliegue.

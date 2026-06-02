# Guía de puesta en marcha — apiscan

Guía completa para dejar el script funcionando, desde cero. Sigue los pasos en orden.
Al final hay una **prueba rápida** para verificar que todo funciona antes de apuntarlo a
tu API real, y una sección de **errores comunes**.

---

## 0. Requisitos previos

- **Python 3.9 o superior**. Compruébalo con:
  ```bash
  python --version
  ```
  Si dice `python: command not found`, prueba `python3 --version` y usa `python3` en el resto de comandos.
- Tu **especificación OpenAPI en formato JSON** (el fichero que describe tu API).
- La **URL de tu API en un entorno de pruebas / staging** (no producción).
- Si tu API requiere login: uno o dos **tokens** de acceso (Bearer).

---

## 1. Coloca los ficheros

Descarga la carpeta `apiscan` y entra en ella desde la terminal:

```bash
cd ruta/donde/lo/descargaste/apiscan
```

Comprueba que ves esta estructura:

```bash
ls
# apiscan/  config.example.yaml  requirements.txt  README.md  informe-ejemplo.html
```

> Importante: ejecuta siempre los comandos desde **dentro** de la carpeta `apiscan`
> (la que contiene `config.example.yaml`), no desde la subcarpeta interna.

---

## 2. Instala las dependencias

Usa un entorno virtual para no ensuciar tu Python del sistema:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Cuando el entorno está activo verás `(.venv)` al inicio de la línea. Para salir más tarde:
`deactivate`.

---

## 3. Crea tu configuración

Copia el ejemplo:

```bash
cp config.example.yaml config.yaml
```

Abre `config.yaml` en un editor y ajusta estos campos (los mínimos para arrancar):

```yaml
base_url: "https://staging-api.tuempresa.com"   # tu API de PRUEBAS
spec_path: "openapi.json"                        # ruta a tu JSON de OpenAPI
authorized: true                                 # confirma que tienes permiso
allowed_hosts:
  - "staging-api.tuempresa.com"                  # el host de base_url
profile: "safe"                                   # empieza siempre por "safe"
fail_on: "HIGH"
```

Deja `identities` vacío de momento (lo configuras en el paso 6). Para la primera prueba,
el perfil `safe` no necesita tokens.

> `spec_path` puede ser una ruta relativa (respecto a donde lanzas el comando) o absoluta.
> Si tu fichero está en `/home/yo/specs/api.json`, pon esa ruta completa.

---

## 4. Primera ejecución (perfil seguro, sin autenticación)

```bash
python -m apiscan.cli -c config.yaml --out-dir reports --name informe
```

Si todo va bien verás algo como:

```
INFO  Iniciando escaneo de https://staging-api.tuempresa.com (perfil: safe)
INFO  Spec: Mi API v1.0 — 12 endpoints
INFO  Escaneo completado: 5 hallazgos | riesgo 18/100 (grado B) | 40 peticiones
INFO  Reportes en: reports/informe.{html,json,sarif,junit.xml}
```

---

## 5. Abre el informe

```bash
# macOS
open reports/informe.html
# Linux
xdg-open reports/informe.html
# Windows
start reports/informe.html
```

Verás el grado de riesgo, el resumen por severidad y cada hallazgo con su evidencia y la
remediación recomendada.

---

## 6. Activar pruebas de control de acceso (BOLA/IDOR, JWT)

Estas pruebas necesitan credenciales reales. **No escribas los tokens en el fichero**;
pásalos por variables de entorno.

En `config.yaml`:

```yaml
profile: "standard"
identities:
  - name: "usuario_a"
    headers:
      Authorization: "Bearer ${TOKEN_USER_A}"
    owned_ids:                 # IDs de objetos que ESTE usuario posee
      id: "1001"               # el nombre (id) debe coincidir con el parámetro de ruta
  - name: "usuario_b"
    headers:
      Authorization: "Bearer ${TOKEN_USER_B}"
```

Antes de lanzar, exporta los tokens en la misma terminal:

```bash
export TOKEN_USER_A="eyJhbGciOi..."        # Windows PowerShell: $env:TOKEN_USER_A="..."
export TOKEN_USER_B="eyJhbGciOi..."
python -m apiscan.cli -c config.yaml --out-dir reports --name informe
```

La clave para que BOLA funcione: `owned_ids` debe contener un objeto que el `usuario_a`
**posee de verdad**, y el `usuario_b` debe ser otra cuenta distinta. El escáner comprueba
si el usuario B puede acceder al objeto del usuario A.

---

## 7. Escalar a perfil agresivo (solo en entorno de pruebas)

```yaml
profile: "aggressive"
skip_destructive: true     # mantenlo en true salvo que sepas lo que haces
```

`aggressive` añade sondas de inyección, mass assignment y payloads grandes; **escribe
datos**, así que úsalo solo contra un entorno desechable, nunca producción.

---

## Prueba rápida (verifica que el script funciona sin tu API)

Si quieres confirmar que la instalación es correcta antes de tener tu API lista, crea un
mini-spec y apunta a una API pública de pruebas:

```bash
cat > smoke.json << 'EOF'
{
  "openapi": "3.0.0",
  "info": {"title": "Smoke Test", "version": "1.0"},
  "paths": {"/get": {"get": {"security": []}}}
}
EOF

cat > smoke.yaml << 'EOF'
base_url: "https://httpbin.org"
spec_path: "smoke.json"
authorized: true
allowed_hosts: ["httpbin.org"]
profile: "safe"
fail_on: "NEVER"
EOF

python -m apiscan.cli -c smoke.yaml --out-dir reports --name smoke
```

Si genera `reports/smoke.html` sin errores, el script está correctamente instalado.

---

## Integración en CI/CD (opcional)

El comando devuelve un **código de salida** que bloquea el pipeline:

| Código | Significado |
|--------|-------------|
| `0` | Sin hallazgos por encima del umbral → build pasa |
| `1` | Hallazgos bloqueantes (≥ `fail_on`) → build falla |
| `2` | Error de configuración o falta una dependencia |
| `3` | `authorized` no es true, o el host no está en `allowed_hosts` |

Ejemplo GitHub Actions:

```yaml
- name: API security gate
  env:
    TOKEN_USER_A: ${{ secrets.TOKEN_USER_A }}
    TOKEN_USER_B: ${{ secrets.TOKEN_USER_B }}
  run: python -m apiscan.cli -c config.yaml --out-dir reports --name api --fail-on HIGH

- name: Subir SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/api.sarif
```

---

## Errores comunes

**`No module named apiscan`**
Estás fuera de la carpeta correcta. Sitúate en la carpeta que contiene `config.example.yaml`
y la subcarpeta `apiscan/`, y vuelve a lanzar el comando.

**`Falta PyYAML` o `No module named 'requests'`**
No instalaste las dependencias o el entorno virtual no está activo. Ejecuta:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

**Sale `[ABORTADO] El campo 'authorized' debe ser true` (código 3)**
Pon `authorized: true` en tu `config.yaml`. Es la salvaguarda que confirma que tienes
permiso para escanear el objetivo.

**`[ABORTADO] El host '...' no está en allowed_hosts` (código 3)**
El host de `base_url` debe aparecer tal cual en `allowed_hosts`. Si `base_url` es
`https://staging-api.tuempresa.com:8443`, el host es `staging-api.tuempresa.com`.

**`Connection refused` o `Max retries exceeded`**
La API no está accesible desde donde ejecutas el script: comprueba que está levantada, que
la URL es correcta y que no hay un firewall/VPN de por medio.

**El informe sale con 0 endpoints**
El `spec_path` no apunta a un OpenAPI válido o la ruta es incorrecta. Verifica que el
fichero existe y es JSON OpenAPI 3.x / Swagger 2.0.

**No detecta BOLA aunque sabes que es vulnerable**
Revisa que `owned_ids` use el **mismo nombre** que el parámetro de ruta del spec (p.ej. si
la ruta es `/users/{userId}`, la clave debe ser `userId`), que haya **dos** identidades y
que el perfil sea `standard` o `aggressive`.

**Tarda mucho / muchas peticiones**
Baja `rate_limit_rps` y `max_concurrency` en la config, o reduce el perfil. En APIs grandes
es normal que `aggressive` envíe cientos de peticiones.

---

## Resumen de un vistazo

```bash
cd apiscan
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp config.example.yaml config.yaml      # edita base_url, spec_path, authorized:true
python -m apiscan.cli -c config.yaml --out-dir reports --name informe
open reports/informe.html
```

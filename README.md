# 🛡️ Auditoría de Seguridad Web

[![Pruebas](https://github.com/Edwinbm/auditoria-seguridad-web/actions/workflows/pruebas.yml/badge.svg)](https://github.com/Edwinbm/auditoria-seguridad-web/actions/workflows/pruebas.yml)
[![Docker](https://github.com/Edwinbm/auditoria-seguridad-web/actions/workflows/docker.yml/badge.svg)](https://github.com/Edwinbm/auditoria-seguridad-web/pkgs/container/auditoria-seguridad-web)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-000000?logo=owasp&logoColor=white)

**Herramienta de línea de comandos para auditar la seguridad de aplicaciones web y APIs REST**, más
una **metodología de auditoría en 9 capas**. La creé para certificar productos SaaS en producción
(salud y movilidad urbana) después de cada despliegue, y la publico para que cualquiera pueda usarla.

> 🇺🇸 *Command-line security auditing tool for web apps and REST APIs (TLS, security headers, broken
> access control, rate limiting, SQL injection, CORS, path traversal, exposed secrets, user
> enumeration and load), with Markdown reports and CI/CD exit codes, plus a 9-layer audit methodology.*

> ⚠️ **Uso ético:** envía pruebas de intrusión reales. Úsala **solo en sistemas propios o con
> autorización por escrito** del dueño. Por eso exige la opción `--autorizado`.

## ✨ Qué revisa

| # | Chequeo | Detecta |
|---|---------|---------|
| 0 | **Subdominios** | Enumera subdominios vía Certificate Transparency (crt.sh), resuelve su IP y **audita cada uno** (headers/TLS; completo con `--subdominios-completo`) |
| 1 | **TLS** | HTTP sin cifrar, TLS < 1.2, certificados inválidos o por vencer |
| 2 | **Headers HTTP** | Falta de HSTS, CSP, X-Frame-Options, etc.; `Server`/`X-Powered-By` que revelan versiones |
| 3 | **Control de acceso** | Endpoints privados que responden sin token (OWASP A01) |
| 4 | **Rate limiting** | Login sin límite de intentos; escala a una ráfaga mayor y detecta bloqueo de red/IP antes de reportar falsa ausencia de protección; honeypot anti-bots |
| 5 | **Inyección SQL** | Booleana, por error (con identificación del motor de BD) y por bypass de login, comparando siempre contra una línea base (OWASP A03) |
| 5b | **Inyección SQL por tiempo** | `SLEEP`/`pg_sleep`/`WAITFOR DELAY`/`DBMS_LOCK.SLEEP` por motor, con payload de control y confirmación por correlación de dos delays distintos |
| 6 | **CORS** | Orígenes reflejados o `*`, sobre todo con credenciales |
| 7 | **Path traversal** | Lectura de `/etc/passwd` con rutas codificadas |
| 8 | **Archivos sensibles** | `.env`, `.git/config`, respaldos SQL expuestos |
| 9 | **Docs de API** | Swagger / ReDoc / OpenAPI públicos en producción |
| 10 | **Enumeración de usuarios** | Mensajes de login distintos para cuentas reales e inexistentes |
| 11 | **XSS reflejado** | Parámetros de query que devuelven HTML sin escapar |
| 12 | **DOM: análisis estático** | Busca sumideros peligrosos (`innerHTML`, `eval`, `document.write`...) en el HTML/JS del mismo origen, sin navegador |
| 12b | **XSS en el DOM, real** *(opcional, `--dom-xss`)* | Ejecuta la página en el Chrome real del sistema (headless, vía SeleniumBase) para confirmar que el JavaScript inyectado corre de verdad, no solo que el texto se refleja |
| 13-14 | **Tecnologías y CVE** | Identifica software/versión por headers, cookies y HTML, busca CVE públicos en el NVD y prioriza los de CVSS ≥ 7.0 con remediación inmediata concreta por tecnología |
| 14b | **Consola Werkzeug/Flask expuesta** | Verificación activa y no destructiva de uno de los CVE críticos más comunes: la consola de depuración activa en producción (RCE sin autenticación) |
| 15 | **Puertos de BD** *(opcional, `--puertos-bd`)* | Verifica si PostgreSQL/MySQL/Mongo/Redis/MSSQL/Elasticsearch están expuestos a internet |
| 16 | **Carga** *(opcional, `--carga`)* | Errores 5xx y latencia P95 con peticiones concurrentes |

Cada hallazgo tiene **severidad** (crítico, alto, medio, bajo, info), **código**, **recomendación** y,
cuando aplica, **evidencia reproducible**: un comando `curl` exacto y un fragmento de la respuesta para
que puedas confirmar el hallazgo a mano antes de reportarlo. Los chequeos que piden más tráfico de lo
normal (8, 9 y 7) primero comparan contra una ruta inexistente: si el sitio responde igual a todo (patrón
SPA/catch-all), el hallazgo se descarta en vez de reportarse como falso positivo.

## 🐳 Uso con Docker (sin instalar nada)

```bash
docker run --rm ghcr.io/edwinbm/auditoria-seguridad-web --target https://mi-app.com --autorizado
```

Para guardar el reporte en tu carpeta actual y usar tu propia configuración:

```bash
docker run --rm -v "$PWD:/reportes" --user "$(id -u)" \
  ghcr.io/edwinbm/auditoria-seguridad-web \
  --target https://mi-app.com --config config.json --autorizado
```

La imagen es multiplataforma (amd64 y arm64: PC, Mac con Apple Silicon, Raspberry Pi y servidores ARM)
y corre **sin privilegios de root**. Antes de publicarse, cada versión se prueba automáticamente
contra el laboratorio.

## 🚀 Uso con Python

```bash
git clone https://github.com/Edwinbm/auditoria-seguridad-web.git
cd auditoria-seguridad-web
pip install -r requirements.txt

# Auditoría básica
python3 auditoria_web.py --target https://mi-app.com --autorizado

# Adaptada a tu API, con cuenta de prueba y prueba de carga
python3 auditoria_web.py --target https://mi-app.com --config config.json \
    --correo-existente prueba@mi-app.com --carga 50 --autorizado

# Auditoría completa: + confirmación real de XSS en el DOM y escaneo de puertos de BD
python3 auditoria_web.py --target https://mi-app.com --config config.json \
    --dom-xss --puertos-bd --autorizado
```

La configuración (`config.ejemplo.json`) define la ruta de la API, los endpoints que deben estar
protegidos, los campos del login y el honeypot opcional.

### Flags opcionales

| Flag | Qué hace | Por qué es opcional |
|---|---|---|
| `--sin-subdominios` | Desactiva la enumeración de subdominios vía crt.sh | Depende de una consulta externa (crt.sh); por omisión está **activada** |
| `--sin-cves` | Desactiva la búsqueda de CVE en el NVD | Depende de red externa y puede tardar (límite de tasa del NVD); por omisión está **activada** |
| `--dom-xss` | Confirma XSS ejecutando la página en el Chrome real del sistema (SeleniumBase) | Requiere `pip install seleniumbase` (usa tu Chrome ya instalado); por omisión está **desactivada** |
| `--puertos-bd` | Verifica si puertos de BD comunes están expuestos a internet | Es un escaneo de puertos (connect + banner, sin exploits); por omisión está **desactivada** |
| `--subdominios-completo` | Corre la batería completa de chequeos contra cada subdominio encontrado | Solo se aplica a los que resuelven a la misma IP que el target principal; por omisión solo se revisan headers/TLS |

### Códigos de salida (para CI/CD)

| Código | Significado |
|---|---|
| `0` | Sin hallazgos críticos ni altos |
| `1` | Hay hallazgos **altos** |
| `2` | Hay hallazgos **críticos** |
| `3` | Uso incorrecto o falta `--autorizado` |

Ejemplo: bloquear un despliegue si aparece algo crítico.

```yaml
- name: Auditoría de seguridad post-despliegue
  run: |
    docker run --rm -v "$PWD:/reportes" --user "$(id -u)" ghcr.io/edwinbm/auditoria-seguridad-web \
      --target https://staging.mi-app.com --config config.json --autorizado
```

## 📄 Reportes de ejemplo

Generados contra el servidor de laboratorio incluido (nunca contra sistemas reales):

- [App vulnerable a propósito](ejemplos/reporte_laboratorio_inseguro.md): 21 hallazgos, 9 críticos
- [App bien configurada](ejemplos/reporte_laboratorio_segura.md): solo falta HTTPS (es un servidor local)

## 📚 Metodología

[`docs/metodologia.md`](docs/metodologia.md) describe el proceso completo en **9 capas**:
reconocimiento pasivo, configuración y headers, dependencias y CVEs, OWASP Top 10, autenticación y
sesiones (JWT, revocación, cron), infraestructura (Docker, Nginx, variables de entorno), revisión de
código, estrés, y bloqueo de IPs con fail2ban detrás de Cloudflare. Incluye comandos listos para usar
y una tabla de qué partes automatiza el script.

## 🧪 Pruebas

Un servidor de laboratorio local (`tests/servidor_demo.py`) simula una app **vulnerable** y una
**segura**. Las pruebas verifican que la herramienta detecte cada vulnerabilidad y no dé falsos
positivos. Corren en GitHub Actions en Linux, macOS y Windows.

```bash
pip install pytest
python3 -m pytest -v tests
```

## 🗺️ Próximas mejoras

- Pruebas de JWT (algoritmo `none`, expiración, revocación tras logout)
- Detección de IDOR con dos cuentas de prueba
- Reporte en HTML y JSON
- Paquete en PyPI (`pip install auditoria-web`)
- Enumeración activa de subdominios (brute-force de wordlist) además de la pasiva (crt.sh)
- Escaneo de puertos de aplicación/admin (no solo bases de datos)

## 👤 Autor

**Ing. Edwin Bautista Martinez**: Ingeniero Electrónico, desarrollador de software SaaS e integrador
de sistemas · [github.com/Edwinbm](https://github.com/Edwinbm) · ing.edwinbm@gmail.com

## Licencia

[MIT](LICENSE). Libre para usar, modificar y compartir. El autor no se hace responsable del uso
indebido de esta herramienta.

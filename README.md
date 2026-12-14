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
| 1 | **TLS** | HTTP sin cifrar, TLS < 1.2, certificados inválidos o por vencer |
| 2 | **Headers HTTP** | Falta de HSTS, CSP, X-Frame-Options, etc.; `Server`/`X-Powered-By` que revelan versiones |
| 3 | **Control de acceso** | Endpoints privados que responden sin token (OWASP A01) |
| 4 | **Rate limiting** | Login sin límite de intentos (fuerza bruta) y honeypot anti-bots |
| 5 | **Inyección SQL** | Payloads booleanos, de error y *time-based* en el login (OWASP A03) |
| 6 | **CORS** | Orígenes reflejados o `*`, sobre todo con credenciales |
| 7 | **Path traversal** | Lectura de `/etc/passwd` con rutas codificadas |
| 8 | **Archivos sensibles** | `.env`, `.git/config`, respaldos SQL expuestos |
| 9 | **Docs de API** | Swagger / ReDoc / OpenAPI públicos en producción |
| 10 | **Enumeración de usuarios** | Mensajes de login distintos para cuentas reales e inexistentes |
| 11 | **Carga** *(opcional)* | Errores 5xx y latencia P95 con peticiones concurrentes |

Cada hallazgo tiene **severidad** (crítico, alto, medio, bajo), **código** y **recomendación**.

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
```

La configuración (`config.ejemplo.json`) define la ruta de la API, los endpoints que deben estar
protegidos, los campos del login y el honeypot opcional.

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
- Escaneo de puertos expuestos (bases de datos, paneles de administración)

## 👤 Autor

**Ing. Edwin Bautista Martinez**: Ingeniero Electrónico, desarrollador de software SaaS e integrador
de sistemas · [github.com/Edwinbm](https://github.com/Edwinbm) · ing.edwinbm@gmail.com

## Licencia

[MIT](LICENSE). Libre para usar, modificar y compartir. El autor no se hace responsable del uso
indebido de esta herramienta.

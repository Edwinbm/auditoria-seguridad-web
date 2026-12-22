#!/usr/bin/env python3
"""
auditoria_web.py: auditoría automática de seguridad para aplicaciones web y APIs REST.

Qué revisa (todo corre por defecto salvo que se indique lo contrario):
    1.  TLS / certificado: HTTP sin cifrar, versión de TLS, vencimiento del certificado.
    2.  Headers de seguridad HTTP (HSTS, CSP, X-Frame-Options, nosniff, etc.) y fuga de
        versión en Server/X-Powered-By.
    3.  Control de acceso: endpoints protegidos que responden sin token.
    4.  Rate limiting del login: ráfaga inicial, escalado a una ráfaga mayor, y detección
        de bloqueo a nivel de red/IP aunque no devuelva 429 explícito. + honeypot anti-bots.
    5.  Inyección SQL: booleana, por error (identifica el motor de BD) y por bypass de
        login, siempre comparado contra una línea base.
    5b. Inyección SQL por tiempo (multi-motor: MySQL/MariaDB, PostgreSQL, SQL Server,
        Oracle), con payload de control y confirmación por correlación de dos delays.
    6.  CORS: orígenes reflejados o '*', sobre todo con credenciales.
    7.  Path traversal (con línea base anti falsos-positivos de SPA/catch-all).
    8.  Archivos sensibles expuestos (.env, .git/config, backups) — misma línea base.
    9.  Documentación de API pública (Swagger/ReDoc/OpenAPI) — misma línea base.
    10. Enumeración de usuarios: mismo mensaje/tiempo para cuenta real e inexistente.
    11. XSS reflejado en parámetros de query comunes.
    12. DOM: análisis estático de sumideros peligrosos (innerHTML, eval, document.write,
        dangerouslySetInnerHTML...) en el HTML/JS del mismo origen; sube de severidad si
        no hay ninguna librería de sanitización (DOMPurify, etc.) en todo el código.
    12b.XSS en el DOM, ejecución REAL (opcional, --dom-xss, requiere SeleniumBase): abre el
        Chrome real del sistema en headless y confirma si el JavaScript inyectado corre de
        verdad, no solo que el texto se refleja.
    13. Identificación de tecnologías/versiones (headers, cookies, meta generator).
    14. Búsqueda de CVE públicos en el NVD para cada tecnología con versión detectada.
    14b.Verificación ACTIVA y no destructiva de la consola de depuración Werkzeug/Flask
        expuesta en producción (RCE sin autenticación si queda activa).
    14c.Priorización de los CVE con CVSS ≥ 7.0 (HIGH/CRITICAL) con remediación inmediata
        concreta por tecnología.
    0/0b.Subdominios vía Certificate Transparency (crt.sh, pasivo) + auditoría de cada uno
        que resuelve (headers/TLS; completa con --subdominios-completo, solo si comparte
        la misma IP que el target principal).
    15. Puertos de bases de datos expuestos a internet (opcional, --puertos-bd).
    16. Carga concurrente (opcional, --carga N).

Genera un reporte Markdown con evidencia reproducible (PoC: comando curl + fragmento de la
respuesta) por cada hallazgo, y devuelve un código de salida apto para CI/CD.

⚠️  Úsalo SOLO en sistemas propios o con autorización por escrito del dueño.

Uso:
    python3 auditoria_web.py --target https://mi-app.com --autorizado

    python3 auditoria_web.py --target https://mi-app.com --config config.json --correo-existente yo@mi-app.com --carga 50 --autorizado

    # Con confirmación real de XSS en el DOM (requiere: pip install seleniumbase):
    python3 auditoria_web.py --target https://mi-app.com --dom-xss --autorizado

    # Auditoría más completa: subdominios con batería completa + puertos de BD + DOM real:
    python3 auditoria_web.py --target https://mi-app.com --subdominios-completo --puertos-bd --dom-xss --autorizado

Opciones (ver también --help):
    --target URL              Obligatorio. URL base del sitio, ej. https://mi-app.com
    --config ARCHIVO.json      Rutas de la API/login/endpoints protegidos (config.ejemplo.json)
    --output ARCHIVO.md        Dónde guardar el reporte (por defecto, con la fecha de hoy)
    --correo-existente EMAIL   Cuenta de prueba propia, para el chequeo 10 (enumeración)
    --carga N                  Prueba de carga con N peticiones simultáneas (chequeo 16)
    --sin-subdominios          Desactiva los chequeos 0/0b (no consulta crt.sh)
    --subdominios-completo     Batería completa (no solo headers) en cada subdominio encontrado
    --sin-cves                 Desactiva los chequeos 14/14c (no consulta el NVD)
    --dom-xss                  Activa el chequeo 12b (requiere 'pip install seleniumbase')
    --puertos-bd               Activa el chequeo 15 (escaneo de puertos de BD)
    --sin-color                Salida sin colores ANSI
    --autorizado               Obligatorio para que corra: confirmas que tienes permiso
    --version                  Muestra la versión e ignora todo lo demás

Códigos de salida:  0 = sin hallazgos críticos/altos · 1 = altos · 2 = críticos · 3 = uso incorrecto
"""

import argparse
import datetime
import json
import re
import socket
import ssl
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    print("Falta la dependencia 'requests':  pip install requests")
    sys.exit(3)

try:  # certifi viene con requests; evita fallos de CA en Python de macOS/Windows
    import certifi
    _CA = certifi.where()
except ImportError:  # pragma: no cover
    _CA = None

__version__ = "1.2.0"

SEVERIDADES = ["CRITICO", "ALTO", "MEDIO", "BAJO", "INFO"]
ICONOS = {"CRITICO": "🔴", "ALTO": "🟠", "MEDIO": "🟡", "BAJO": "🔵", "INFO": "⚪"}

CONFIG_POR_DEFECTO = {
    # Ruta de la API relativa al target (o URL absoluta)
    "api": "/api/v1",
    # Endpoints que deben exigir autenticación (GET sin token → 401/403)
    "endpoints_protegidos": ["/auth/me", "/users/", "/admin/", "/settings/"],
    "login": {"ruta": "/auth/login", "campo_usuario": "email", "campo_clave": "password"},
    # Prueba opcional de honeypot anti-bots en el registro
    "honeypot": None,  # {"ruta": "/auth/register", "campo": "website", "datos": {...}}
    "intentos_rate_limit": 6,
    "timeout": 12,
}

HEADERS_REQUERIDOS = {
    "Strict-Transport-Security": "HSTS",
    "X-Content-Type-Options": "Protección contra MIME sniffing",
    "X-Frame-Options": "Protección contra clickjacking",
    "Content-Security-Policy": "Content Security Policy",
    "Referrer-Policy": "Referrer Policy",
    "Permissions-Policy": "Permissions Policy",
}

PAYLOADS_SQLI = [
    "' OR '1'='1",
    "admin'--",
    "' UNION SELECT 1,2,3--",
    "1; DROP TABLE users--",
    "' OR 1=1#",
]

# Plantillas de inyección por tiempo, una por motor de BD, con "{d}" como los segundos de retraso.
# Se usan SIEMPRE en pareja control (d=0, debe responder rápido) vs. prueba (d=N) y se confirma con
# un segundo delay distinto antes de reportar: así se descarta jitter de red y falsos positivos
# (ver revisar_sqli_tiempo). Delays cortos (pocos segundos) para no generar carga real en el target.
PAYLOADS_SQLI_TIEMPO = {
    "MySQL / MariaDB": "' AND SLEEP({d})-- -",
    "PostgreSQL": "'; SELECT pg_sleep({d})-- -",
    "SQL Server / MSSQL": "'; WAITFOR DELAY '0:0:{d:02d}'--",
    "Oracle": "' AND 1=DBMS_LOCK.SLEEP({d})-- -",
    # SQLite no tiene sleep nativo y simularlo requiere cómputo pesado (riesgo de carga real para
    # el servidor); se omite deliberadamente del time-based.
}

# Firmas de errores de motor de BD filtrados en la respuesta: permiten identificar
# el tipo de base de datos sin más acceso que las respuestas HTTP (OWASP WSTG-INPV-05).
FIRMAS_ERROR_SQL = {
    "MySQL / MariaDB": ["you have an error in your sql syntax", "mysql_fetch", "warning: mysql",
                        "mysqlsyntaxerrorexception"],
    "PostgreSQL": ["pg_query", "pg_exec", "psqlexception", "syntax error at or near", "postgresql"],
    "SQLite": ["sqlite3.operationalerror", "sqlite_error", "unrecognized token", "near \"\": syntax error"],
    "SQL Server / MSSQL": ["unclosed quotation mark", "microsoft sql server", "system.data.sqlclient",
                           "sqlsrv_"],
    "Oracle": ["ora-00933", "ora-01756", "ora-00936", "oracle error"],
}

RUTAS_TRAVERSAL = [
    "/../../../etc/passwd",
    "/..%2F..%2Fetc%2Fpasswd",
    "/%2e%2e/%2e%2e/etc/passwd",
    "/static/../../../etc/passwd",
]

RUTAS_DOCS = ["/docs", "/redoc", "/openapi.json", "/api/docs", "/api/v1/docs",
              "/swagger", "/swagger-ui", "/swagger.json"]

ARCHIVOS_SENSIBLES = {
    "/.env": [r"[A-Z_]{3,}\s*=\s*\S+", r"SECRET", r"PASSWORD", r"API_KEY"],
    "/.git/config": [r"\[core\]", r"repositoryformatversion"],
    "/config.json": [r'"password"', r'"secret"', r'"api_key"'],
    "/.DS_Store": [r"Bud1"],
    "/backup.sql": [r"CREATE TABLE", r"INSERT INTO"],
}

# Parámetros de query comunes donde probar reflexión/XSS sin tocar formularios reales.
PARAMETROS_XSS = ["q", "search", "query", "s", "redirect", "next", "url", "callback", "return", "id", "name"]

# Patrones de "sumidero" DOM peligroso: análisis estático del HTML/JS servido, sin navegador.
# No prueba que sean explotables (para eso está --dom-xss con Playwright); solo señala dónde
# mirar a mano. Deliberadamente no sigue scripts de terceros/CDN para no generarles tráfico.
PATRONES_DOM_PELIGROSOS = [
    (re.compile(r"\.innerHTML\s*="), "asignación directa a .innerHTML"),
    (re.compile(r"\.outerHTML\s*="), "asignación directa a .outerHTML"),
    (re.compile(r"document\.write(ln)?\s*\("), "document.write()"),
    (re.compile(r"(?<!\.)\beval\s*\("), "eval()"),
    (re.compile(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML (React, sin sanitizar)"),
    (re.compile(r"\$\([^)]*\)\s*\.\s*html\s*\("), "jQuery .html() con contenido dinámico"),
    (re.compile(r"\bnew Function\s*\("), "new Function() (equivalente a eval)"),
    (re.compile(r"location\.(hash|search)\b"), "lectura de location.hash/search (revisar a dónde va)"),
]

# Firmas de librerías de sanitización HTML conocidas. Si el bundle tiene sumideros peligrosos pero
# NINGUNA de estas firmas, sube la confianza del hallazgo: no solo hay un sumidero, sino que no existe
# ninguna herramienta de sanitización disponible en todo el código servido para protegerlo.
FIRMAS_SANITIZACION = ["dompurify", "sanitize-html", "sanitizehtml", "xss(", "escapehtml",
                       "html-escaper", "he.encode", "_.escape(", "lodash.escape", "insane("]

# Huellas de tecnología a partir de headers y cuerpo (no intrusivo: solo lectura de la respuesta normal)
PATRONES_TECNOLOGIA = [
    (re.compile(r"nginx/?([\d.]+)?", re.I), "nginx"),
    (re.compile(r"apache/?([\d.]+)?", re.I), "Apache httpd"),
    (re.compile(r"werkzeug/?([\d.]+)?", re.I), "Werkzeug"),
    (re.compile(r"express", re.I), "Express"),
    (re.compile(r"\bphp/?([\d.]+)?", re.I), "PHP"),
    (re.compile(r"openssl/?([\d.]+)?", re.I), "OpenSSL"),
    (re.compile(r"cloudflare", re.I), "Cloudflare"),
    (re.compile(r"iis/?([\d.]+)?", re.I), "Microsoft IIS"),
]

COOKIES_FINGERPRINT = {
    "phpsessid": "PHP", "jsessionid": "Java (Servlet)", "laravel_session": "Laravel",
    "csrftoken": "Django", "connect.sid": "Express (Node.js)", "asp.net_sessionid": "ASP.NET",
    "__cfduid": "Cloudflare", "wordpress_logged_in": "WordPress",
}

# Dominio usado para construir correos de prueba inexistentes. OJO: los dominios reservados por
# RFC 2606 (ejemplo.invalid, example.invalid) nunca resuelven por DNS; si la API valida el email
# con un chequeo de deliverability (MX), los rechaza en la capa de validación (ej. HTTP 422) ANTES
# de llegar a la lógica de autenticación o de rate limiting, dando un falso positivo (parece que no
# hay rate limiting o que hay enumeración de usuarios, cuando en realidad nunca se probó el login
# real). Por eso se usa un dominio con MX real: no se envía ningún correo, solo se usa como texto
# en el cuerpo de la petición de login.
DOMINIO_PRUEBA_VALIDO = "gmail.com"

# Puertos de bases de datos / paneles que nunca deberían ser alcanzables desde internet.
# Solo se analizan si se pasa --puertos-bd: es un connect() TCP + lectura pasiva del banner,
# sin autenticación ni consultas, pero sigue siendo un escaneo y requiere --autorizado.
PUERTOS_BD = {5432: "PostgreSQL", 3306: "MySQL/MariaDB", 27017: "MongoDB", 6379: "Redis",
              1433: "SQL Server", 9200: "Elasticsearch", 11211: "Memcached"}

# Remediación inmediata por tecnología, para el informe de CVEs críticos (ver analizar_cves_criticos).
# Es orientación general del tipo de corrección; el parche exacto depende de la versión/CVE puntual.
REMEDIACION_POR_TECNOLOGIA = {
    "nginx": "Actualizar al paquete nginx estable más reciente del sistema operativo y recargar "
             "(`nginx -s reload` tras actualizar, o reiniciar el contenedor). Ver el changelog de "
             "seguridad en nginx.org/en/security_advisories.html para la versión mínima parcheada.",
    "Apache httpd": "Actualizar httpd a la última versión estable y reiniciar el servicio. Ver "
                    "httpd.apache.org/security/vulnerabilities_24.html para el CVE puntual.",
    "Werkzeug": "Actualizar (`pip install -U werkzeug`) y volver a desplegar. Confirmar además que "
               "`debug=False` / `FLASK_ENV=production` en cualquier instancia expuesta a internet: "
               "la consola de depuración activa es en sí misma un RCE sin autenticación.",
    "OpenSSL": "Actualizar el paquete OpenSSL del sistema operativo y REINICIAR todos los procesos "
              "que lo enlazan (actualizar la librería no basta si el proceso sigue corriendo con la "
              "versión vieja cargada en memoria). Si el CVE permite fuga de memoria (p. ej. "
              "Heartbleed/CVE-2014-0160), rotar también los certificados y claves privadas TLS.",
    "PHP": "Actualizar a una rama de PHP con soporte activo (ver php.net/supported-versions.php) y "
          "reiniciar php-fpm o el servidor web.",
    "Express": "Actualizar Express y sus dependencias (`npm audit fix` / `npm update express`) y "
              "volver a desplegar.",
    "Microsoft IIS": "Aplicar las actualizaciones de Windows Server/IIS pendientes (Windows Update) "
                     "y reiniciar el servicio IIS.",
}


class Colores:
    def __init__(self, activos):
        f = (lambda c: c) if activos else (lambda c: "")
        self.verde, self.amarillo, self.rojo = f("\033[92m"), f("\033[93m"), f("\033[91m")
        self.negrita, self.tenue, self.fin = f("\033[1m"), f("\033[2m"), f("\033[0m")


class Auditoria:
    """Ejecuta los chequeos contra un objetivo y acumula hallazgos."""

    def __init__(self, target, config=None, correo_existente=None, silencioso=False, colores=True):
        self.target = target.rstrip("/")
        self.config = dict(CONFIG_POR_DEFECTO)
        self.config.update(config or {})
        api = self.config["api"]
        self.api = api.rstrip("/") if api.startswith("http") else self.target + api.rstrip("/")
        self.timeout = self.config["timeout"]
        self.correo_existente = correo_existente
        self.silencioso = silencioso
        self.c = Colores(colores and not silencioso)
        self.hallazgos = []
        self.resultados = {}
        self.sesion = requests.Session()
        self.sesion.headers["User-Agent"] = "auditoria-web/%s" % __version__
        self._base404_cache = None

    # ── salida ────────────────────────────────────────────────────────────────
    def _p(self, texto):
        if not self.silencioso:
            print(texto)

    def ok(self, m):
        self._p("  %s✅ %s%s" % (self.c.verde, m, self.c.fin))

    def aviso(self, m):
        self._p("  %s⚠️  %s%s" % (self.c.amarillo, m, self.c.fin))

    def info(self, m):
        self._p("  %sℹ️  %s%s" % (self.c.tenue, m, self.c.fin))

    def seccion(self, titulo):
        self._p("\n%s━━━ %s ━━━%s" % (self.c.negrita, titulo, self.c.fin))

    def hallazgo(self, severidad, codigo, categoria, descripcion, recomendacion="", evidencia=None):
        self.hallazgos.append({
            "severidad": severidad, "codigo": codigo, "categoria": categoria,
            "descripcion": descripcion, "recomendacion": recomendacion, "evidencia": evidencia,
        })
        self._p("  %s [%s] %s: %s" % (ICONOS[severidad], severidad, codigo, descripcion))
        if evidencia and evidencia.get("curl"):
            self.info("PoC: %s" % evidencia["curl"])

    def codigos(self):
        return {h["codigo"] for h in self.hallazgos}

    # ── utilidades de evidencia / PoC no destructiva ────────────────────────────
    def _curl(self, metodo, url, json_body=None, headers=None):
        """Arma un comando curl copiar-y-pegar para que cualquiera reproduzca el hallazgo a mano."""
        partes = ["curl -s -i -X", metodo, "'%s'" % url]
        for k, v in (headers or {}).items():
            partes += ["-H", "'%s: %s'" % (k, v)]
        if json_body is not None:
            partes += ["-H", "'Content-Type: application/json'", "-d", "'%s'" % json.dumps(json_body, ensure_ascii=False)]
        return " ".join(partes)

    def _evidencia(self, metodo, url, r, payload=None, json_body=None, headers=None, tiempo_ms=None):
        ev = {
            "curl": self._curl(metodo, url, json_body=json_body, headers=headers),
            "status": r.status_code,
            "fragmento_respuesta": (r.text or "")[:300],
        }
        if payload is not None:
            ev["payload"] = payload
        if tiempo_ms is not None:
            ev["tiempo_ms"] = tiempo_ms
        return ev

    def _base_404(self):
        """Respuesta base del sitio a una ruta inexistente. Sirve para detectar apps tipo SPA/
        catch-all que devuelven HTTP 200 para cualquier ruta, la causa más común de falsos
        positivos en escáneres automáticos (archivos sensibles, docs, path traversal)."""
        if self._base404_cache is not None:
            return self._base404_cache
        ruta = "/__auditoria_inexistente_%s__" % uuid.uuid4().hex[:10]
        try:
            r = self.sesion.get(self.target + ruta, timeout=self.timeout, allow_redirects=False)
            self._base404_cache = (r.status_code, len(r.content or b""))
        except requests.RequestException:
            self._base404_cache = (None, 0)
        return self._base404_cache

    def _es_respuesta_generica(self, r):
        """True si la respuesta es indistinguible de la respuesta 'catch-all' del sitio a una
        ruta que no existe (mismo status y tamaño ±15 bytes): evita marcar como hallazgo algo
        que en realidad es el comportamiento normal de una SPA."""
        base_status, base_len = self._base_404()
        if base_status is None:
            return False
        return r.status_code == base_status and abs(len(r.content or b"") - base_len) < 15

    def _firma_error_sql(self, texto):
        t = (texto or "").lower()
        for motor, firmas in FIRMAS_ERROR_SQL.items():
            if any(f in t for f in firmas):
                return motor
        return None

    # ── reconocimiento ───────────────────────────────────────────────────────
    def enumerar_subdominios(self):
        self.seccion("0. Subdominios (Certificate Transparency - crt.sh)")
        dominio = urlparse(self.target).hostname
        res = {"dominio": dominio, "subdominios": [], "error": None}
        if not dominio or dominio.replace(".", "").isdigit() or dominio in ("localhost",) or \
                re.match(r"^[0-9.]+$", dominio) or ":" in dominio:
            self.info("El target es una IP/localhost; se omite la enumeración de subdominios")
            return res
        try:
            r = requests.get("https://crt.sh/", params={"q": "%%.%s" % dominio, "output": "json"},
                             timeout=25, headers={"User-Agent": self.sesion.headers["User-Agent"]})
            r.raise_for_status()
            entradas = r.json()
        except Exception as e:
            res["error"] = str(e)
            self.aviso("No se pudo consultar crt.sh (red o límite de tasa): %s" % e)
            return res
        patron_host = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
        nombres = {dominio}
        for entrada in entradas:
            for n in str(entrada.get("name_value", "")).split("\n"):
                n = n.strip().lower().lstrip("*.")
                # Evita falsos positivos: nombres de CA, direcciones de correo en el SAN, o
                # dominios distintos que casualmente terminan en la misma cadena (ej. "testexample.com"
                # contiene "example.com" pero no es un subdominio real; por eso exige un '.' delimitador).
                if n and (n == dominio or n.endswith("." + dominio)) and patron_host.match(n):
                    nombres.add(n)
        self.info("%d subdominio(s) único(s) encontrados en logs de certificados" % len(nombres))

        def resolver(host):
            try:
                return host, socket.gethostbyname(host)
            except OSError:
                return host, None

        with ThreadPoolExecutor(max_workers=20) as ex:
            resueltos = list(ex.map(resolver, sorted(nombres)))
        for host, ip in resueltos:
            res["subdominios"].append({"host": host, "ip": ip})
            if ip:
                self.ok("%s → %s" % (host, ip))
            else:
                self.info("%s → no resuelve (CT log histórico o subdominio caído)" % host)
        return res

    def auditar_subdominios(self, subdominios, completo=False):
        """Revisa cada subdominio que SÍ resolvió (se descartan los que no, y el dominio raíz que ya
        se audita como target principal). Por omisión es una revisión ligera y no intrusiva (TLS +
        headers de seguridad). Con completo=True (--subdominios-completo) corre la batería completa
        de chequeos -- pero SOLO contra los que resuelven a la MISMA IP que el target principal, para
        no lanzar pruebas de intrusión contra infraestructura que podría ser de un tercero (p. ej. un
        proveedor de correo/CDN) sin que esa autorización cubra ese otro sistema."""
        self.seccion("0b. Revisión de subdominios encontrados")
        dominio_principal = urlparse(self.target).hostname
        try:
            ip_principal = socket.gethostbyname(dominio_principal) if dominio_principal else None
        except OSError:
            ip_principal = None
        resultados = {}
        for entrada in subdominios:
            host, ip = entrada["host"], entrada["ip"]
            if not ip or host == dominio_principal:
                continue
            url_sub = "https://%s" % host
            mismo_servidor = ip == ip_principal
            info = {"ip": ip, "mismo_servidor": mismo_servidor}
            try:
                r = requests.get(url_sub, timeout=8, allow_redirects=True,
                                 headers={"User-Agent": self.sesion.headers["User-Agent"]})
                info["status"] = r.status_code
                info["server"] = r.headers.get("Server", "")
                faltan = [h for h in HEADERS_REQUERIDOS if not r.headers.get(h)]
                if faltan:
                    self.hallazgo("MEDIO" if mismo_servidor else "BAJO", "SUB-01", "Subdominios",
                                  "%s no tiene %d header(s) de seguridad: %s" % (host, len(faltan), ", ".join(faltan)),
                                  "Aplicar los mismos headers de seguridad que el dominio principal",
                                  evidencia=self._evidencia("GET", url_sub, r))
                else:
                    self.ok("%s: headers de seguridad presentes" % host)
            except requests.RequestException as e:
                info["status"] = "error: %s" % type(e).__name__
                self.info("%s: %s" % (host, type(e).__name__))
                resultados[host] = info
                continue
            if completo:
                if not mismo_servidor:
                    self.aviso("%s resuelve a una IP distinta (%s) de la del target principal (%s); se omite "
                              "la auditoría completa -- podría ser infraestructura de un tercero (correo, CDN, "
                              "SaaS) no cubierta por tu autorización. Audítalo aparte con --target si es tuyo."
                              % (host, ip, ip_principal))
                else:
                    self.info("Auditoría completa de %s (--subdominios-completo)..." % host)
                    sub = Auditoria(url_sub, self.config, self.correo_existente,
                                    silencioso=self.silencioso, colores=False)
                    sub.sesion.headers["User-Agent"] = self.sesion.headers["User-Agent"]
                    sub.ejecutar(subdominios=False, cves=False)
                    for h in sub.hallazgos:
                        h2 = dict(h)
                        h2["descripcion"] = "[%s] %s" % (host, h2["descripcion"])
                        self.hallazgos.append(h2)
                    info["hallazgos_propios"] = len(sub.hallazgos)
            resultados[host] = info
        if not resultados:
            self.info("No hay subdominios que resuelvan (aparte del dominio principal) para revisar")
        return resultados

    def identificar_tecnologias(self):
        self.seccion("13. Identificación de tecnologías y versiones")
        tecnologias = {}
        try:
            r = self.sesion.get(self.target, timeout=self.timeout)
        except requests.RequestException as e:
            self.info("No se pudo identificar tecnologías: %s" % type(e).__name__)
            return tecnologias
        fuente = " ".join(filter(None, [r.headers.get("Server"), r.headers.get("X-Powered-By")]))
        for patron, nombre in PATRONES_TECNOLOGIA:
            m = patron.search(fuente)
            if m:
                tecnologias[nombre] = (m.group(1) or "") if m.groups() else ""
        for c in r.cookies:
            tec = COOKIES_FINGERPRINT.get(c.name.lower())
            if tec:
                tecnologias.setdefault(tec, "")
        m = re.search(r'<meta[^>]+generator[^>]+content=["\']([^"\']+)', r.text or "", re.I)
        if m:
            tecnologias.setdefault(m.group(1).strip(), "")
        if tecnologias:
            for nombre, version in tecnologias.items():
                self.info("Detectado: %s %s" % (nombre, version or "(versión no visible en headers)"))
        else:
            self.info("No se identificó tecnología específica en headers/cookies/HTML")
        return tecnologias

    def buscar_cves(self, tecnologias):
        self.seccion("14. Búsqueda de CVE públicos (NVD)")
        hallados = {}
        con_version = {n: v for n, v in tecnologias.items() if v}
        if not con_version:
            self.info("Ninguna tecnología detectada expone una versión; se omite la búsqueda de CVE")
            return hallados
        for i, (nombre, version) in enumerate(con_version.items()):
            termino = "%s %s" % (nombre, version)
            try:
                r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                 params={"keywordSearch": termino, "resultsPerPage": 5},
                                 timeout=15, headers={"User-Agent": self.sesion.headers["User-Agent"]})
                if r.status_code != 200:
                    self.info("NVD respondió HTTP %d para '%s'; se omite" % (r.status_code, termino))
                    continue
                datos = r.json()
                encontrados = []
                for v in datos.get("vulnerabilities", []):
                    cve = v.get("cve", {})
                    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                    score = None
                    for clave in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        m = cve.get("metrics", {}).get(clave)
                        if m:
                            score = m[0]["cvssData"]["baseScore"]
                            break
                    encontrados.append({"id": cve.get("id"), "score": score, "resumen": desc[:220]})
                hallados[termino] = encontrados
                if encontrados:
                    self.hallazgo("INFO", "CVE-01", "CVE conocidos",
                                  "%s tiene %d CVE público(s) que coinciden por palabra clave (confirmar versión "
                                  "exacta y aplicabilidad): %s" % (
                                      termino, len(encontrados),
                                      ", ".join(c["id"] for c in encontrados if c["id"])),
                                  "Confirmar la versión exacta desplegada y aplicar los parches de seguridad correspondientes")
                else:
                    self.ok("%s: sin CVE encontrados en NVD por esa búsqueda" % termino)
            except requests.RequestException as e:
                self.info("NVD: %s al buscar '%s'" % (type(e).__name__, termino))
            # Cortesía del límite de tasa pública de NVD sin API key (~5 peticiones/30s)
            if i < len(con_version) - 1:
                time.sleep(6)
        return hallados

    def verificar_werkzeug_debug(self):
        """Verificación ACTIVA y no destructiva de uno de los CVE críticos más comunes y más fáciles
        de confirmar sin exploit real: la consola de depuración de Werkzeug/Flask (debug=True) activa
        en producción, que da ejecución remota de código sin autenticación a quien la encuentre. La
        prueba solo provoca un 404 normal contra una ruta inventada y mira si la respuesta trae el
        traceback interactivo de Werkzeug -- no ejecuta ningún comando ni toca la consola."""
        self.seccion("14b. Verificación activa: consola de depuración Werkzeug/Flask expuesta")
        ruta = "/__auditoria_provoca_error_%s__" % uuid.uuid4().hex[:8]
        try:
            r = self.sesion.get(self.target + ruta, timeout=self.timeout)
        except requests.RequestException as e:
            self.info("No se pudo probar: %s" % type(e).__name__)
            return {}
        texto = (r.text or "").lower()
        marcadores = ("werkzeug debugger", "/?__debugger__=yes", "console.png",
                     "werkzeug traceback", "class=\"traceback\"")
        if any(m in texto for m in marcadores):
            self.hallazgo("CRITICO", "CVE-WERKZEUG-DEBUG", "CVE crítico confirmado activamente",
                          "La consola de depuración de Werkzeug/Flask está ACTIVA en producción: "
                          "da ejecución remota de código sin autenticación a cualquiera que provoque "
                          "un error (acceso a una consola Python interactiva desde el navegador)",
                          REMEDIACION_POR_TECNOLOGIA["Werkzeug"],
                          evidencia=self._evidencia("GET", r.url, r))
            return {"vulnerable": True}
        self.ok("Consola de depuración de Werkzeug/Flask no detectada (no expuesta, o no es Flask)")
        return {"vulnerable": False}

    def analizar_cves_criticos(self, cves):
        """Prioriza los CVE de buscar_cves() por severidad (CVSS ≥ 7.0 = HIGH/CRITICAL) y agrega,
        para cada uno, remediación inmediata concreta por tecnología. No intenta explotar CVEs
        arbitrarios encontrados por palabra clave (muchos son RCE/corrupción de memoria y un PoC
        mal calibrado podría tumbar el servicio); en vez de eso da severidad + causa + corrección
        exacta, y deja la confirmación de explotabilidad para una revisión manual dirigida a ese
        CVE puntual."""
        self.seccion("14c. CVE críticos: priorización y remediación inmediata")
        criticos = []
        for termino, lista in (cves or {}).items():
            for c in lista:
                if c.get("score") is not None and c["score"] >= 7.0:
                    criticos.append(dict(c, termino=termino))
        criticos.sort(key=lambda c: c["score"], reverse=True)
        if not criticos:
            self.ok("Ningún CVE encontrado alcanza severidad HIGH/CRITICAL (CVSS ≥ 7.0) para priorizar")
            return criticos
        for c in criticos:
            producto = c["termino"].rsplit(" ", 1)[0]
            remediacion = REMEDIACION_POR_TECNOLOGIA.get(
                producto, "Actualizar '%s' a la última versión estable y volver a desplegar. "
                "Confirma la versión EXACTA desplegada antes de dar este hallazgo por cerrado: "
                "la búsqueda es por palabra clave en el NVD, no una coincidencia exacta de versión."
                % producto)
            nivel = "CRITICO" if c["score"] >= 9.0 else "ALTO"
            self.hallazgo(nivel, "CVE-CRIT-%s" % (c["id"] or "sin-id"), "CVE crítico priorizado",
                          "%s en %s (CVSS %.1f): %s" % (c["id"] or "CVE sin id", c["termino"],
                                                        c["score"], c["resumen"]),
                          remediacion)
        return criticos

    # ── chequeos ──────────────────────────────────────────────────────────────
    def revisar_tls(self):
        self.seccion("1. TLS / certificado")
        url = urlparse(self.target)
        if url.scheme != "https":
            self.hallazgo("ALTO", "TLS-00", "TLS", "El sitio no usa HTTPS",
                          "Servir todo el tráfico por HTTPS y redirigir HTTP → HTTPS")
            return {}
        host, puerto = url.hostname, url.port or 443
        try:
            ctx = ssl.create_default_context(cafile=_CA)
            with socket.create_connection((host, puerto), timeout=self.timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host) as t:
                    cert, proto = t.getpeercert(), t.version()
            vence = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            dias = (vence - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).days
            res = {"protocolo": proto, "vence": cert["notAfter"], "dias_restantes": dias}
            if proto == "TLSv1.3":
                self.ok("Protocolo TLSv1.3")
            elif proto == "TLSv1.2":
                self.hallazgo("BAJO", "TLS-02", "TLS", "Se negoció TLSv1.2; TLSv1.3 es preferible")
            else:
                self.hallazgo("ALTO", "TLS-03", "TLS", "Protocolo inseguro: %s" % proto,
                              "Deshabilitar TLS < 1.2 en el servidor web")
            if dias > 30:
                self.ok("Certificado válido: %d días restantes" % dias)
            elif dias > 7:
                self.hallazgo("MEDIO", "TLS-01", "TLS", "El certificado vence en %d días" % dias,
                              "Verificar la renovación automática (ej. certbot renew --dry-run)")
            else:
                self.hallazgo("CRITICO", "TLS-01", "TLS", "El certificado vence en %d días" % dias,
                              "Renovar el certificado de inmediato")
            return res
        except Exception as e:
            self.hallazgo("CRITICO", "TLS-04", "TLS", "No se pudo validar el certificado: %s" % e,
                          "Revisar la cadena de certificados y el nombre del host")
            return {"error": str(e)}

    def revisar_headers(self):
        self.seccion("2. Headers de seguridad HTTP")
        res = {}
        try:
            r = self.sesion.get(self.target, timeout=self.timeout)
        except Exception as e:
            self.hallazgo("ALTO", "HDR-00", "Headers", "No se pudo conectar: %s" % e)
            return res
        for header, nombre in HEADERS_REQUERIDOS.items():
            valor = r.headers.get(header)
            res[header] = valor
            if valor:
                self.ok("%s: %s" % (nombre, valor[:70]))
            else:
                self.hallazgo("ALTO" if header in ("Strict-Transport-Security", "Content-Security-Policy")
                              else "MEDIO", "HDR-01", "Headers",
                              "Falta el header de seguridad %s" % header,
                              "Agregar '%s' en el servidor web o proxy inverso" % header)
        servidor = r.headers.get("Server", "")
        res["Server"] = servidor
        if any(ch.isdigit() for ch in servidor) or any(
                t in servidor.lower() for t in ("uvicorn", "python", "werkzeug", "express", "php")):
            self.hallazgo("BAJO", "HDR-02", "Headers", "El header Server revela tecnología/versión: %s" % servidor,
                          "Ocultar la versión (nginx: server_tokens off)")
        elif servidor:
            self.ok("Server: %s" % servidor)
        if r.headers.get("X-Powered-By"):
            self.hallazgo("BAJO", "HDR-04", "Headers", "X-Powered-By expone: %s" % r.headers["X-Powered-By"],
                          "Eliminar el header X-Powered-By")
        if "unsafe-inline" in r.headers.get("Content-Security-Policy", ""):
            self.hallazgo("BAJO", "HDR-03", "Headers", "La CSP permite 'unsafe-inline'",
                          "Migrar a nonces o hashes")
        return res

    def revisar_control_acceso(self):
        self.seccion("3. Control de acceso: endpoints sin autenticación")
        res = {}
        for ruta in self.config["endpoints_protegidos"]:
            try:
                r = self.sesion.get(self.api + ruta, timeout=self.timeout)
                res[ruta] = r.status_code
                if r.status_code in (401, 403):
                    self.ok("GET %s → %d (protegido)" % (ruta, r.status_code))
                elif r.status_code in (404, 405):
                    self.info("GET %s → %d (no existe)" % (ruta, r.status_code))
                elif r.status_code in (301, 302, 303, 307, 308):
                    self.info("GET %s → %d (redirige)" % (ruta, r.status_code))
                else:
                    self.hallazgo("CRITICO", "AUTH-01", "Control de acceso",
                                  "Responde sin autenticación: GET %s → HTTP %d" % (ruta, r.status_code),
                                  "Exigir autenticación en el endpoint",
                                  evidencia=self._evidencia("GET", self.api + ruta, r))
            except requests.RequestException as e:
                res[ruta] = "error"
                self.info("GET %s → %s" % (ruta, type(e).__name__))
        return res

    def _login(self, usuario, clave, timeout=None):
        l = self.config["login"]
        return self.sesion.post(self.api + l["ruta"], timeout=timeout or self.timeout,
                                json={l["campo_usuario"]: usuario, l["campo_clave"]: clave})

    def _rafaga_login(self, n, pausa=0.1):
        codigos, cuerpos = [], []
        for i in range(n):
            try:
                r = self._login("ratetest%d-%d@%s" % (n, i, DOMINIO_PRUEBA_VALIDO), "incorrecta")
                codigos.append(r.status_code)
                cuerpos.append(r.text or "")
            except requests.RequestException:
                codigos.append(0)  # conexión cortada: suele ser un bloqueo
                cuerpos.append("")
            time.sleep(pausa)
        return codigos, cuerpos

    def revisar_rate_limit(self):
        self.seccion("4. Rate limiting en el login")
        codigos, cuerpos = self._rafaga_login(self.config["intentos_rate_limit"])
        res = {"codigos": codigos}
        # Red de seguridad anti-falso-positivo: si TODAS las respuestas son idénticas y además
        # parecen un rechazo de formato (no de autenticación), nunca llegamos a probar el login
        # real y el resultado no es concluyente, no una ausencia confirmada de rate limiting.
        rechazo_formato = any(k in (cuerpos[0] if cuerpos else "").lower()
                              for k in ("valid email", "email address", "formato de correo", "value_error"))
        if all(c in (404, 405) for c in codigos):
            self.info("No existe la ruta de login configurada; se omite")
        elif any(c in (429, 0) for c in codigos):
            self.ok("Rate limiting activo (códigos: %s)" % codigos)
        elif len(set(codigos)) == 1 and rechazo_formato:
            self.aviso("No concluyente: la API rechaza el formato de email de prueba (%s) antes de "
                      "llegar a la autenticación; no se probó el rate limiting real. Ajusta el correo "
                      "de prueba o usa --config." % codigos[0])
            res["no_concluyente"] = True
        else:
            # El umbral de bloqueo puede ser más alto que la ráfaga inicial (p. ej. protección por
            # volumen a nivel de WAF/CDN/firewall, no solo por intentos de login). Antes de concluir
            # que no hay protección, se prueba una ráfaga mayor y, si tampoco la detona, se verifica
            # si el sitio directamente dejó de responder (bloqueo de red/IP sin 429 explícito).
            self.info("Sin bloqueo en %d intentos; probando una ráfaga mayor (umbral más alto)..." % len(codigos))
            codigos2, _ = self._rafaga_login(20, pausa=0.05)
            res["codigos_escalado"] = codigos2
            if any(c in (429, 0) for c in codigos2):
                self.ok("Rate limiting activo con un umbral más alto (bloqueado dentro de %d intentos)"
                       % len(codigos2))
            else:
                try:
                    requests.get(self.target, timeout=6,
                                headers={"User-Agent": self.sesion.headers["User-Agent"]})
                    bloqueo_red = False
                except requests.RequestException:
                    bloqueo_red = True
                if bloqueo_red:
                    self.ok("El sitio dejó de responder tras la ráfaga: bloqueo a nivel de red/IP detectado "
                           "(protección activa aunque no devuelve 429 explícito en el login)")
                    res["bloqueo_red"] = True
                else:
                    self.hallazgo("ALTO", "RATE-01", "Rate limiting",
                                  "%d+%d intentos de login fallidos seguidos sin bloqueo (ni 429 ni corte de red)"
                                  % (len(codigos), len(codigos2)),
                                  "Limitar intentos por IP/usuario (ej. 5/min) y bloquear con fail2ban")
        hp = self.config.get("honeypot")
        if hp:
            datos = dict(hp.get("datos", {}))
            datos[hp["campo"]] = "https://spam.ejemplo"
            try:
                r = self.sesion.post(self.api + hp["ruta"], json=datos, timeout=self.timeout)
                res["honeypot"] = r.status_code
                if r.status_code in (400, 422, 429):
                    self.ok("Honeypot activo → HTTP %d" % r.status_code)
                else:
                    self.hallazgo("MEDIO", "RATE-02", "Anti-bots",
                                  "El honeypot '%s' no bloquea el registro (HTTP %d)" % (hp["campo"], r.status_code),
                                  "Rechazar registros con el campo trampa lleno")
            except requests.RequestException as e:
                self.info("Honeypot: %s" % type(e).__name__)
        return res

    def revisar_sqli(self):
        self.seccion("5. Inyección SQL en el login")
        # Línea base: login inválido "normal" (sin payload) para comparar status/latencia y evitar
        # marcar como vulnerabilidad lo que ya es el comportamiento habitual de la app.
        marca = int(time.time())
        try:
            t0 = time.time()
            base = self._login("baseline-%d@%s" % (marca, DOMINIO_PRUEBA_VALIDO), "incorrecta-base-%d" % marca)
            base_status, base_ms = base.status_code, round((time.time() - t0) * 1000)
        except requests.RequestException:
            base_status, base_ms = None, 0

        res = []
        for p in PAYLOADS_SQLI:
            try:
                t0 = time.time()
                r = self._login(p, p, timeout=10)
                ms = round((time.time() - t0) * 1000)
                res.append({"payload": p, "status": r.status_code, "ms": ms})
                ev = self._evidencia("POST", self.api + self.config["login"]["ruta"], r, payload=p,
                                     json_body={self.config["login"]["campo_usuario"]: p,
                                               self.config["login"]["campo_clave"]: p},
                                     tiempo_ms=ms)
                motor = self._firma_error_sql(r.text)
                if motor:
                    self.hallazgo("CRITICO", "SQLI-04", "Inyección SQL",
                                  "El payload %s provoca un error de %s visible en la respuesta "
                                  "(fuga de información del motor de base de datos)" % (p, motor),
                                  "No exponer errores de BD al cliente; usar consultas parametrizadas/ORM",
                                  evidencia=ev)
                elif r.status_code == 200 and (base_status is None or r.status_code != base_status):
                    self.hallazgo("CRITICO", "SQLI-03", "Inyección SQL",
                                  "Login aceptado con payload de inyección: %s (línea base devolvía HTTP %s)" % (
                                      p, base_status),
                                  "Usar consultas parametrizadas y validar la entrada", evidencia=ev)
                elif r.status_code >= 500:
                    self.hallazgo("ALTO", "SQLI-02", "Inyección SQL",
                                  "El payload %s provoca un error del servidor (HTTP %d)" % (p, r.status_code),
                                  "Validar la entrada y no exponer errores internos", evidencia=ev)
                else:
                    self.ok("[%s] → HTTP %d (%d ms)" % (p[:28], r.status_code, ms))
            except requests.RequestException as e:
                res.append({"payload": p, "status": "bloqueado"})
                self.info("[%s] → %s (posiblemente bloqueado)" % (p[:28], type(e).__name__))
        return res

    def revisar_sqli_tiempo(self, segundos=3):
        """Inyección SQL por tiempo, una plantilla por motor de BD. Cada motor se prueba con un
        payload de CONTROL (delay=0, debe responder rápido) y uno de PRUEBA (delay=N segundos); si
        el de prueba tarda de verdad ~N segundos más, se confirma con un SEGUNDO delay distinto
        (1 segundo) y se exige que el tiempo total escale con el delay inyectado antes de reportar.
        Esta correlación de dos delays es lo que separa una inyección real de un pico de latencia
        de red (el mismo criterio que usan sqlmap y otras herramientas de pentest)."""
        self.seccion("5b. Inyección SQL por tiempo (multi-motor, con confirmación por correlación)")
        ruta = self.api + self.config["login"]["ruta"]
        campo_u, campo_c = self.config["login"]["campo_usuario"], self.config["login"]["campo_clave"]
        resultados = []
        for motor, plantilla in PAYLOADS_SQLI_TIEMPO.items():
            control, prueba = plantilla.format(d=0), plantilla.format(d=segundos)
            try:
                t0 = time.time()
                self._login(control, control, timeout=10)
                ms_control = round((time.time() - t0) * 1000)
                t0 = time.time()
                r = self._login(prueba, prueba, timeout=segundos + 8)
                ms_prueba = round((time.time() - t0) * 1000)
            except requests.RequestException as e:
                self.info("%s: %s (posiblemente bloqueado)" % (motor, type(e).__name__))
                continue
            resultados.append({"motor": motor, "control_ms": ms_control, "prueba_ms": ms_prueba})
            retraso = ms_prueba - ms_control
            if retraso > segundos * 800:  # al menos ~80% del delay inyectado se reflejó en el tiempo
                prueba2 = plantilla.format(d=1)
                try:
                    t0 = time.time()
                    self._login(prueba2, prueba2, timeout=9)
                    ms_prueba2 = round((time.time() - t0) * 1000)
                except requests.RequestException:
                    ms_prueba2 = 0
                # El delay de 1s debe ser claramente menor que el de `segundos`s: si escala con el
                # parámetro inyectado, es una inyección real, no una app que siempre responde lento.
                if 0 < ms_prueba2 < ms_prueba - (segundos - 1) * 600:
                    self.hallazgo("CRITICO", "SQLI-05", "Inyección SQL (tiempo)",
                                  "Confirmado por tiempo en %s: control %dms, delay de %ds → %dms, delay de "
                                  "1s → %dms (el tiempo de respuesta escala con el delay inyectado)" % (
                                      motor, ms_control, segundos, ms_prueba, ms_prueba2),
                                  "Usar consultas parametrizadas/ORM; nunca concatenar entrada del usuario en SQL",
                                  evidencia=self._evidencia("POST", ruta, r, payload=prueba,
                                                            json_body={campo_u: prueba, campo_c: prueba},
                                                            tiempo_ms=ms_prueba))
                else:
                    self.aviso("%s: retraso de %dms con el payload, pero no se confirmó que escale con el "
                              "delay inyectado (probable latencia de red, no inyección)" % (motor, retraso))
            else:
                self.ok("%s: sin retraso significativo (control %dms, prueba %dms)" % (motor, ms_control, ms_prueba))
        return resultados

    def revisar_cors(self):
        self.seccion("6. CORS")
        origen_atacante = "https://atacante.ejemplo"
        cabeceras = {"Origin": origen_atacante, "Access-Control-Request-Method": "POST"}
        try:
            r = self.sesion.options(self.api + self.config["login"]["ruta"], timeout=self.timeout,
                                    headers=cabeceras)
        except requests.RequestException as e:
            self.info("CORS: %s" % type(e).__name__)
            return {}
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
        res = {"allow_origin": acao, "allow_credentials": acac}
        ev = self._evidencia("OPTIONS", self.api + self.config["login"]["ruta"], r, headers=cabeceras)
        if "atacante" in acao:
            self.hallazgo("CRITICO" if acac == "true" else "ALTO", "CORS-02", "CORS",
                          "CORS refleja cualquier origen (%s)%s" % (acao, " con credenciales" if acac == "true" else ""),
                          "Usar una lista blanca explícita de orígenes", evidencia=ev)
        elif acao == "*":
            self.hallazgo("ALTO" if acac == "true" else "MEDIO", "CORS-01", "CORS",
                          "Access-Control-Allow-Origin: * en la API",
                          "Restringir los orígenes permitidos", evidencia=ev)
        else:
            self.ok("CORS no acepta orígenes arbitrarios (Allow-Origin: %s)" % (acao or "ninguno"))
        return res

    def revisar_path_traversal(self):
        self.seccion("7. Path traversal")
        res = []
        patron_passwd = re.compile(r"root:.*:0:0:")
        for ruta in RUTAS_TRAVERSAL:
            try:
                r = self.sesion.get(self.target + ruta, timeout=8, allow_redirects=False)
                res.append({"ruta": ruta, "status": r.status_code})
                if r.status_code == 200 and patron_passwd.search(r.text or "") and not self._es_respuesta_generica(r):
                    self.hallazgo("CRITICO", "PATH-01", "Path traversal",
                                  "Se leyó /etc/passwd con %s" % ruta,
                                  "Normalizar rutas y actualizar el servidor web",
                                  evidencia=self._evidencia("GET", self.target + ruta, r))
                else:
                    self.ok("%s → HTTP %d" % (ruta, r.status_code))
            except requests.RequestException as e:
                res.append({"ruta": ruta, "status": "error"})
                self.info("%s → %s" % (ruta, type(e).__name__))
        return res

    def revisar_archivos_sensibles(self):
        self.seccion("8. Archivos sensibles expuestos")
        res = {}
        for ruta, firmas in ARCHIVOS_SENSIBLES.items():
            try:
                r = self.sesion.get(self.target + ruta, timeout=8, allow_redirects=False)
                res[ruta] = r.status_code
                if r.status_code == 200 and self._es_respuesta_generica(r):
                    self.info("%s → HTTP 200 pero igual a la respuesta genérica del sitio (SPA/catch-all); "
                              "se descarta como falso positivo" % ruta)
                    continue
                if r.status_code == 200 and any(re.search(f, r.text or "", re.I) for f in firmas):
                    self.hallazgo("CRITICO", "FILE-01", "Información expuesta",
                                  "Archivo sensible accesible públicamente: %s" % ruta,
                                  "Bloquear el acceso en el servidor web y rotar cualquier secreto expuesto",
                                  evidencia=self._evidencia("GET", self.target + ruta, r))
                else:
                    self.ok("%s → HTTP %d" % (ruta, r.status_code))
            except requests.RequestException:
                res[ruta] = "error"
        return res

    def revisar_docs_api(self):
        self.seccion("9. Documentación de API pública")
        res = {}
        for ruta in RUTAS_DOCS:
            try:
                r = self.sesion.get(self.target + ruta, timeout=8)
                res[ruta] = r.status_code
                if r.status_code == 200 and self._es_respuesta_generica(r):
                    self.info("%s → HTTP 200 pero igual a la respuesta genérica del sitio; se descarta" % ruta)
                    continue
                if r.status_code == 200 and any(k in (r.text or "").lower() for k in ("swagger", "openapi", "redoc")):
                    self.hallazgo("MEDIO", "DOCS-01", "Información expuesta",
                                  "Documentación de la API accesible: %s" % ruta,
                                  "Deshabilitarla en producción (FastAPI: docs_url=None, redoc_url=None)",
                                  evidencia=self._evidencia("GET", self.target + ruta, r))
                else:
                    self.ok("%s → HTTP %d" % (ruta, r.status_code))
            except requests.RequestException:
                res[ruta] = "error"
        return res

    def revisar_enumeracion(self):
        self.seccion("10. Enumeración de usuarios")
        if not self.correo_existente:
            self.info("Omitido: usa --correo-existente con una cuenta de prueba tuya")
            return {"omitido": True}
        try:
            r1 = self._login("no-existe-%d@%s" % (int(time.time()), DOMINIO_PRUEBA_VALIDO), "incorrecta")
            r2 = self._login(self.correo_existente, "incorrecta-%d" % int(time.time()))
        except requests.RequestException as e:
            self.info("Enumeración: %s" % type(e).__name__)
            return {}
        igual = r1.status_code == r2.status_code and r1.text.strip() == r2.text.strip()
        dif = ("códigos HTTP %d y %d" % (r2.status_code, r1.status_code)
               if r1.status_code != r2.status_code else "mensajes de error distintos")
        res = {"misma_respuesta": igual, "inexistente": r1.status_code, "existente": r2.status_code}
        rechazo_formato = any(k in (r1.text or "").lower()
                              for k in ("valid email", "email address", "formato de correo", "value_error"))
        if igual:
            self.ok("Misma respuesta para usuario real e inexistente")
        elif rechazo_formato:
            self.aviso("No concluyente: el correo de prueba '%s' fue rechazado por formato (HTTP %d), no "
                      "se comparó contra un intento de login real" % (DOMINIO_PRUEBA_VALIDO, r1.status_code))
            res["no_concluyente"] = True
        else:
            self.hallazgo("MEDIO", "AUTH-02", "Autenticación",
                          "El login distingue usuarios reales de inexistentes (%s)" % dif,
                          "Devolver siempre el mismo mensaje y tiempo de respuesta",
                          evidencia=self._evidencia("POST", self.api + self.config["login"]["ruta"], r1,
                                                     json_body={self.config["login"]["campo_usuario"]:
                                                                "no-existe@%s" % DOMINIO_PRUEBA_VALIDO,
                                                                self.config["login"]["campo_clave"]: "incorrecta"}))
        return res

    def revisar_xss_reflejado(self):
        self.seccion("11. XSS reflejado en parámetros")
        marcador = "sec" + uuid.uuid4().hex[:10]
        payload = "<%s>" % marcador
        res = []
        algo_encontrado = False
        for param in PARAMETROS_XSS:
            try:
                r = self.sesion.get(self.target, params={param: payload}, timeout=self.timeout)
            except requests.RequestException:
                continue
            crudo = payload in (r.text or "")
            res.append({"param": param, "reflejado_sin_escapar": crudo, "status": r.status_code})
            if crudo and not self._es_respuesta_generica(r):
                algo_encontrado = True
                self.hallazgo("ALTO", "XSS-01", "XSS",
                              "El parámetro '%s' refleja la entrada en el HTML sin escapar: %s" % (param, payload),
                              "Codificar la salida (HTML-encode) y aplicar una Content-Security-Policy estricta",
                              evidencia=self._evidencia("GET", r.url, r, payload=payload))
        if not algo_encontrado:
            self.ok("Ningún parámetro probado refleja HTML sin escapar")
        return res

    def revisar_dom_estatico(self):
        """Busca patrones de sumidero DOM peligroso (innerHTML, eval, document.write...) en el HTML
        y en los scripts del MISMO origen (nunca descarga JS de terceros/CDN). No ejecuta nada ni
        prueba que sea explotable -- es una lectura estática para saber dónde mirar a mano; la
        confirmación real de ejecución está en revisar_dom_xss (--dom-xss, con navegador)."""
        self.seccion("12. DOM: fuentes y sumideros peligrosos (análisis estático)")
        try:
            r = self.sesion.get(self.target, timeout=self.timeout)
        except requests.RequestException as e:
            self.info("No se pudo leer el HTML para el análisis de DOM: %s" % type(e).__name__)
            return {}
        origen = urlparse(self.target).hostname
        fuentes = [("HTML principal", r.text or "")]
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', r.text or "", re.I):
            src = m.group(1)
            if src.startswith("http"):
                url_js = src
            elif src.startswith("/"):
                url_js = urlparse(self.target)._replace(path=src, query="", fragment="").geturl()
            else:
                url_js = self.target + "/" + src
            if urlparse(url_js).hostname != origen:
                continue  # script de terceros/CDN: no se descarga para no generarle tráfico
            try:
                rjs = self.sesion.get(url_js, timeout=8)
                if rjs.status_code == 200 and rjs.text:
                    fuentes.append((src, rjs.text))
            except requests.RequestException:
                pass
        hallados = {}
        texto_completo = ""
        for nombre_archivo, texto in fuentes:
            texto_completo += texto.lower()
            for patron, nombre in PATRONES_DOM_PELIGROSOS:
                n = len(patron.findall(texto))
                if n:
                    hallados.setdefault(nombre, []).append((nombre_archivo, n))
        if hallados:
            # Si hay sumideros peligrosos pero NINGUNA librería de sanitización en todo lo
            # analizado, la confianza del hallazgo sube: no solo hay un sumidero, sino que no hay
            # ninguna herramienta disponible en el código servido para protegerlo si recibe
            # entrada controlable por el atacante.
            sin_sanitizador = not any(f in texto_completo for f in FIRMAS_SANITIZACION)
            nivel = "MEDIO" if sin_sanitizador else "BAJO"
            nota_sanitizador = (" No se detectó ninguna librería de sanitización HTML (DOMPurify, "
                               "sanitize-html, etc.) en todo el código analizado." if sin_sanitizador else "")
            for nombre, ubicaciones in hallados.items():
                detalle = ", ".join("%s (×%d)" % (f, n) for f, n in ubicaciones)
                self.hallazgo(nivel, "DOM-01", "XSS (DOM, estático)",
                              "Posible sumidero DOM peligroso — %s — en: %s. Revisar a mano si el dato "
                              "insertado proviene de una fuente controlable por el atacante (URL, "
                              "postMessage, almacenamiento local, un campo de un formulario).%s" % (
                                  nombre, detalle, nota_sanitizador),
                              "Si la fuente es entrada del usuario, usar textContent/DOMPurify en vez de "
                              "innerHTML/eval/document.write, o confirmar con --dom-xss")
        else:
            self.ok("Sin patrones de sumidero DOM peligroso evidentes en el HTML/JS del mismo origen "
                    "(análisis estático; no reemplaza la confirmación real con --dom-xss)")
        return {n: len(u) for n, u in hallados.items()}

    def revisar_dom_xss(self):
        """XSS confirmado ejecutando la página en un navegador real (Chrome real, headless, vía
        SeleniumBase). Se eligió SeleniumBase sobre Playwright porque maneja el Chrome que la persona
        YA tiene instalado (solo descarga el chromedriver, ~10 MB) en vez de bajar un Chromium propio
        (~300 MB con 'playwright install'): mucha menos fricción para quien instala esto con pip y lo
        corre una sola vez. No destructivo: usa un <img onerror> que solo fija una variable en
        `window`, sin diálogos, redirecciones ni envío de datos a terceros."""
        self.seccion("12. XSS en el DOM (ejecución real en navegador)")
        try:
            from seleniumbase import SB
        except ImportError:
            self.info("SeleniumBase no está instalado; se omite la verificación DOM real. "
                      "Instalar con: pip install seleniumbase (usa el Chrome ya instalado en el sistema)")
            return {"omitido": "seleniumbase no instalado"}
        marcador = "domsec" + uuid.uuid4().hex[:8]
        poc = "<img src=x onerror=\"window.__secaudit='%s'\">" % marcador
        resultados = []
        try:
            with SB(headless=True, uc=False) as sb:
                for param in PARAMETROS_XSS:
                    url = self.target + "/?" + param + "=" + requests.utils.quote(poc, safe="")
                    ejecutado = False
                    try:
                        sb.open(url)
                        try:  # por si el sitio dispara un alert()/confirm() propio al cargar
                            sb.driver.switch_to.alert.dismiss()
                        except Exception:
                            pass
                        ejecutado = bool(sb.execute_script("return window.__secaudit === '%s'" % marcador))
                    except Exception:
                        pass
                    resultados.append({"param": param, "ejecutado_en_dom": ejecutado})
                    if ejecutado:
                        self.hallazgo("CRITICO", "XSS-02", "XSS (DOM)",
                                      "JavaScript inyectado por el parámetro '%s' se ejecutó en un navegador "
                                      "real (DOM XSS confirmado, no solo reflejo de texto)" % param,
                                      "Sanear la entrada antes de insertarla en el DOM; CSP sin 'unsafe-inline'",
                                      evidencia={"url": url, "nota": "Confirmado ejecutando la página completa "
                                                "en Chrome real headless con SeleniumBase (prueba no destructiva)"})
        except Exception as e:
            self.info("Motor DOM (SeleniumBase): %s" % e)
            return {"error": str(e)}
        if not any(r["ejecutado_en_dom"] for r in resultados):
            self.ok("Ningún parámetro probado ejecuta JavaScript inyectado en el DOM")
        return resultados

    def revisar_puertos_bd(self):
        """Connect-scan pasivo (sin autenticación ni consultas) a puertos de BD comunes.
        Requiere --puertos-bd porque sigue siendo un escaneo de puertos."""
        self.seccion("15. Puertos de bases de datos expuestos a internet")
        host = urlparse(self.target).hostname
        res = {}
        if not host:
            return res
        for puerto, nombre in PUERTOS_BD.items():
            try:
                with socket.create_connection((host, puerto), timeout=3) as s:
                    s.settimeout(2)
                    try:
                        banner = s.recv(256).decode(errors="replace").strip()
                    except (socket.timeout, OSError):
                        banner = ""
                res[puerto] = {"servicio": nombre, "banner": banner}
                self.hallazgo("CRITICO", "DB-01", "Exposición de infraestructura",
                              "Puerto %d (%s) accesible desde internet%s" % (
                                  puerto, nombre, (" — banner: %s" % banner[:140]) if banner else ""),
                              "Cerrar el puerto a internet; la base de datos solo debe ser alcanzable "
                              "desde la red interna/VPC, nunca expuesta públicamente")
            except (OSError, socket.timeout):
                self.ok("Puerto %d (%s): cerrado o filtrado" % (puerto, nombre))
        return res

    def prueba_carga(self, concurrencia, total=None):
        self.seccion("16. Carga concurrente (%d simultáneas)" % concurrencia)
        total = total or concurrencia * 4

        def golpe(_):
            t0 = time.time()
            try:
                codigo = requests.get(self.target, timeout=10).status_code
            except requests.RequestException:
                codigo = 0
            return codigo, round((time.time() - t0) * 1000)

        with ThreadPoolExecutor(max_workers=concurrencia) as ex:
            datos = list(ex.map(golpe, range(total)))
        tiempos = sorted(ms for _, ms in datos)
        errores = sum(1 for c, _ in datos if c == 0 or c >= 500)
        limitados = sum(1 for c, _ in datos if c == 429)
        res = {"total": total, "concurrencia": concurrencia, "errores": errores, "limitados_429": limitados,
               "promedio_ms": sum(tiempos) // len(tiempos), "p95_ms": tiempos[int(len(tiempos) * 0.95) - 1]}
        if errores:
            self.hallazgo("ALTO", "CARGA-01", "Disponibilidad",
                          "%d/%d peticiones fallaron (5xx o conexión) bajo carga" % (errores, total),
                          "Revisar workers, timeouts y límites de conexión")
        elif res["p95_ms"] > 2000:
            self.hallazgo("MEDIO", "CARGA-02", "Rendimiento", "Latencia P95 alta bajo carga: %d ms" % res["p95_ms"],
                          "Agregar caché o escalar el servicio")
        else:
            self.ok("Promedio %d ms · P95 %d ms · 429: %d" % (res["promedio_ms"], res["p95_ms"], limitados))
        return res

    # ── orquestación ──────────────────────────────────────────────────────────
    def ejecutar(self, carga=0, subdominios=False, cves=False, dom_xss=False, puertos_bd=False,
                 subdominios_completo=False, sqli_tiempo=True):
        """Los chequeos nuevos que hacen peticiones a servicios externos (crt.sh, NVD) o requieren
        un navegador (SeleniumBase) están desactivados por omisión para no romper usos programáticos
        ni pruebas offline; la CLI los activa por defecto (ver --sin-subdominios/--sin-cves/--dom-xss)."""
        r = self.resultados
        if subdominios:
            r["subdominios"] = self.enumerar_subdominios()
            r["subdominios_auditoria"] = self.auditar_subdominios(
                r["subdominios"].get("subdominios", []), completo=subdominios_completo)
        r["tls"] = self.revisar_tls()
        r["headers"] = self.revisar_headers()
        r["control_acceso"] = self.revisar_control_acceso()
        r["rate_limit"] = self.revisar_rate_limit()
        r["sqli"] = self.revisar_sqli()
        if sqli_tiempo:
            r["sqli_tiempo"] = self.revisar_sqli_tiempo()
        r["cors"] = self.revisar_cors()
        r["path_traversal"] = self.revisar_path_traversal()
        r["archivos_sensibles"] = self.revisar_archivos_sensibles()
        r["docs_api"] = self.revisar_docs_api()
        r["enumeracion"] = self.revisar_enumeracion()
        r["xss_reflejado"] = self.revisar_xss_reflejado()
        r["dom_estatico"] = self.revisar_dom_estatico()
        tecnologias = self.identificar_tecnologias()
        r["tecnologias"] = tecnologias
        r["werkzeug_debug"] = self.verificar_werkzeug_debug()
        if cves:
            r["cves"] = self.buscar_cves(tecnologias)
            r["cves_criticos"] = self.analizar_cves_criticos(r["cves"])
        if dom_xss:
            r["dom_xss"] = self.revisar_dom_xss()
        if puertos_bd:
            r["puertos_bd"] = self.revisar_puertos_bd()
        if carga:
            r["carga"] = self.prueba_carga(carga)
        return self.hallazgos

    def conteo(self):
        return {s: sum(1 for h in self.hallazgos if h["severidad"] == s) for s in SEVERIDADES}

    def estado(self):
        c = self.conteo()
        if c["CRITICO"]:
            return "🔴 CRÍTICO"
        if c["ALTO"]:
            return "🟠 ALTO"
        if c["MEDIO"]:
            return "🟡 MEDIO"
        return "🟢 SIN HALLAZGOS RELEVANTES"

    def codigo_salida(self):
        c = self.conteo()
        return 2 if c["CRITICO"] else 1 if c["ALTO"] else 0

    def reporte_markdown(self, fecha=None):
        fecha = fecha or datetime.datetime.now()
        orden = sorted(self.hallazgos, key=lambda h: SEVERIDADES.index(h["severidad"]))
        c = self.conteo()
        L = [
            "# Reporte de auditoría de seguridad",
            "",
            "| | |", "|---|---|",
            "| **Objetivo** | %s |" % self.target,
            "| **Fecha** | %s |" % fecha.strftime("%Y-%m-%d %H:%M"),
            "| **Estado general** | %s |" % self.estado(),
            "| **Hallazgos** | %d (%s) |" % (len(self.hallazgos), ", ".join(
                "%d %s" % (c[s], s.lower()) for s in SEVERIDADES if c[s]) or "ninguno"),
            "", "## Hallazgos", "",
        ]
        if orden:
            L += ["| Severidad | Código | Categoría | Descripción |", "|---|---|---|---|"]
            L += ["| %s %s | %s | %s | %s |" % (ICONOS[h["severidad"]], h["severidad"], h["codigo"],
                                               h["categoria"], h["descripcion"].replace("|", "\\|"))
                  for h in orden]
        else:
            L.append("✅ No se encontraron hallazgos.")

        subs = self.resultados.get("subdominios", {}).get("subdominios")
        if subs:
            L += ["", "## Subdominios detectados (%d)" % len(subs), "",
                  "> Fuente: logs de Certificate Transparency (crt.sh), consulta pasiva. "
                  "'no resuelve' puede ser un certificado histórico o un subdominio dado de baja.",
                  "", "| Subdominio | IP |", "|---|---|"]
            L += ["| %s | %s |" % (s["host"], s["ip"] or "_no resuelve_") for s in subs]

        tecnologias = self.resultados.get("tecnologias")
        if tecnologias:
            L += ["", "## Tecnologías detectadas", "", "| Tecnología | Versión |", "|---|---|"]
            L += ["| %s | %s |" % (n, v or "_no visible_") for n, v in tecnologias.items()]

        cves = self.resultados.get("cves")
        if cves and any(cves.values()):
            L += ["", "## CVE públicos relacionados", "",
                  "> Búsqueda por palabra clave en NVD; **confirmar la versión exacta desplegada** "
                  "antes de reportar como vulnerabilidad confirmada.", ""]
            for termino, lista in cves.items():
                if not lista:
                    continue
                L += ["**%s**" % termino, ""]
                L += ["- `%s` (CVSS %s) — %s" % (x["id"], x["score"] if x["score"] is not None else "N/D",
                                                 x["resumen"]) for x in lista]
                L.append("")

        criticos = self.resultados.get("cves_criticos")
        if criticos:
            L += ["", "## 🚨 CVE críticos — remediación inmediata", "",
                  "> Ordenados por CVSS, de mayor a menor. Esto es priorización por palabra clave, "
                  "**no** confirmación de explotabilidad (salvo que el hallazgo diga lo contrario); "
                  "confirma la versión exacta antes de dar un hallazgo por cerrado.", ""]
            for c in criticos:
                producto = c["termino"].rsplit(" ", 1)[0]
                remediacion = REMEDIACION_POR_TECNOLOGIA.get(producto, "Actualizar a la última versión estable.")
                L += ["### %s — CVSS %.1f (%s)" % (c["id"] or "CVE sin id", c["score"],
                                                   c["termino"]), "",
                      c["resumen"], "", "**Corrígelo así, ahora:** %s" % remediacion, ""]
        if self.resultados.get("werkzeug_debug", {}).get("vulnerable"):
            L += ["", "## 🚨 Consola de depuración Werkzeug/Flask ACTIVA (confirmado)", "",
                  "Confirmado en vivo, no por palabra clave: la consola interactiva de depuración "
                  "responde en producción. Esto es ejecución remota de código sin autenticación.",
                  "", "**Corrígelo así, ahora:** %s" % REMEDIACION_POR_TECNOLOGIA["Werkzeug"], ""]

        evidencias = [h for h in orden if h.get("evidencia")]
        if evidencias:
            L += ["", "## Evidencias / Prueba de concepto (reproducir manualmente)", "",
                  "> Cada hallazgo con evidencia trae el comando exacto para reproducirlo. Ejecútalo "
                  "para confirmar el hallazgo antes de darlo por válido — ninguno modifica ni borra datos.",
                  ""]
            for h in evidencias:
                ev = h["evidencia"]
                L += ["### [%s] %s" % (h["codigo"], h["descripcion"]), "", "```bash", ev.get("curl", "(sin comando, ver 'nota')"), "```"]
                if ev.get("nota"):
                    L += ["", "_%s_" % ev["nota"]]
                if ev.get("fragmento_respuesta"):
                    L += ["", "Fragmento de la respuesta (HTTP %s):" % ev.get("status", "?"), "",
                          "```", ev["fragmento_respuesta"].replace("```", "'''") or "(vacío)", "```"]
                L.append("")

        recs = {}
        for h in orden:
            if h["recomendacion"]:
                recs.setdefault((h["codigo"], h["recomendacion"]), 0)
                recs[(h["codigo"], h["recomendacion"])] += 1
        if recs:
            L += ["", "## Recomendaciones", ""]
            L += ["%d. **[%s]** %s%s" % (i, cod, rec, " *(×%d)*" % n if n > 1 else "")
                  for i, ((cod, rec), n) in enumerate(recs.items(), 1)]
        L += ["", "## Datos técnicos", "", "```json", json.dumps(self.resultados, indent=2, ensure_ascii=False,
                                                                     default=str), "```", "",
              "*Generado por [auditoria_web.py](https://github.com/Edwinbm/auditoria-seguridad-web) v%s*"
              % __version__]
        return "\n".join(L) + "\n"


def _consola_utf8():
    """La consola de Windows usa cp1252 por defecto y no puede imprimir emojis."""
    for flujo in (sys.stdout, sys.stderr):
        try:
            flujo.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    _consola_utf8()
    ap = argparse.ArgumentParser(description="Auditoría de seguridad para aplicaciones web y APIs REST.")
    ap.add_argument("--target", required=True, help="URL base del sitio, ej. https://mi-app.com")
    ap.add_argument("--config", help="Archivo JSON con rutas de la API (ver config.ejemplo.json)")
    ap.add_argument("--output", default="reporte_auditoria_%s.md" % datetime.date.today(),
                    help="Archivo Markdown del reporte")
    ap.add_argument("--correo-existente", help="Cuenta de prueba propia para revisar enumeración de usuarios")
    ap.add_argument("--carga", type=int, default=0, metavar="N",
                    help="Prueba de carga con N peticiones simultáneas (desactivada por defecto)")
    ap.add_argument("--sin-subdominios", action="store_true",
                    help="No enumerar subdominios vía Certificate Transparency (crt.sh), ni revisarlos")
    ap.add_argument("--subdominios-completo", action="store_true",
                    help="Correr la batería completa de chequeos (no solo headers/TLS) contra cada "
                         "subdominio encontrado que resuelva a la MISMA IP que el target principal")
    ap.add_argument("--sin-cves", action="store_true",
                    help="No buscar CVE públicos (NVD) de las tecnologías detectadas")
    ap.add_argument("--dom-xss", action="store_true",
                    help="Confirmar XSS ejecutando el Chrome real del sistema (requiere "
                         "'pip install seleniumbase'); desactivado por omisión por ser más lento")
    ap.add_argument("--puertos-bd", action="store_true",
                    help="Verificar si puertos comunes de bases de datos (5432, 3306, 27017, 6379...) "
                         "están expuestos a internet (solo connect() + banner, sin autenticación)")
    ap.add_argument("--sin-color", action="store_true", help="Salida sin colores ANSI")
    ap.add_argument("--autorizado", action="store_true",
                    help="Confirmo que el sistema es mío o tengo autorización por escrito para auditarlo")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    args = ap.parse_args(argv)

    if not urlparse(args.target).scheme in ("http", "https"):
        ap.error("--target debe empezar con http:// o https://")
    if not args.autorizado:
        print("⚠️  Esta herramienta envía pruebas de intrusión (SQLi, XSS, path traversal, fuerza bruta, "
              "escaneo pasivo de subdominios y, opcionalmente, de puertos).\n"
              "   Úsala solo en sistemas propios o con autorización por escrito.\n"
              "   Si es tu caso, vuelve a ejecutar con --autorizado.")
        return 3
    config = None
    if args.config:
        with open(args.config, encoding="utf-8") as f:
            config = json.load(f)

    a = Auditoria(args.target, config, args.correo_existente, colores=not args.sin_color and sys.stdout.isatty())
    a._p("\n%s%s\n  AUDITORÍA DE SEGURIDAD · %s\n  %s\n%s%s" % (
        a.c.negrita, "=" * 60, args.target, datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "=" * 60, a.c.fin))
    a.ejecutar(carga=args.carga, subdominios=not args.sin_subdominios, cves=not args.sin_cves,
               dom_xss=args.dom_xss, puertos_bd=args.puertos_bd,
               subdominios_completo=args.subdominios_completo)

    a._p("\n%sRESUMEN: %s%s" % (a.c.negrita, a.estado(), a.c.fin))
    for s, n in a.conteo().items():
        if n:
            a._p("  %s %s: %d" % (ICONOS[s], s, n))
    try:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(a.reporte_markdown())
        a._p("\nReporte guardado en: %s" % args.output)
    except OSError as e:
        # No perder el código de salida (crítico para CI/CD) aunque no se pueda escribir el reporte:
        # los resultados ya se imprimieron arriba en la consola.
        sys.stderr.write("⚠️  No se pudo guardar el reporte en '%s': %s\n" % (args.output, e))
    return a.codigo_salida()


if __name__ == "__main__":
    sys.exit(main())

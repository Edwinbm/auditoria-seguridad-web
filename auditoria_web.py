#!/usr/bin/env python3
"""
auditoria_web.py: auditoría automática de seguridad para aplicaciones web y APIs REST.

Revisa TLS, headers de seguridad, control de acceso, rate limiting, inyección SQL,
CORS, path traversal, archivos sensibles expuestos, documentación de API pública,
enumeración de usuarios y (opcional) carga concurrente. Genera un reporte Markdown
y devuelve un código de salida apto para CI/CD.

⚠️  Úsalo SOLO en sistemas propios o con autorización por escrito del dueño.

Uso:
    python3 auditoria_web.py --target https://mi-app.com --autorizado
    python3 auditoria_web.py --target https://mi-app.com --config config.json \\
        --correo-existente yo@mi-app.com --carga 50 --autorizado

Códigos de salida:  0 = sin hallazgos críticos/altos · 1 = altos · 2 = críticos · 3 = uso incorrecto
"""

import argparse
import datetime
import json
import socket
import ssl
import sys
import time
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

__version__ = "1.1.0"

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
    "1' AND SLEEP(2)--",
]

RUTAS_TRAVERSAL = [
    "/../../../etc/passwd",
    "/..%2F..%2Fetc%2Fpasswd",
    "/%2e%2e/%2e%2e/etc/passwd",
    "/static/../../../etc/passwd",
]

RUTAS_DOCS = ["/docs", "/redoc", "/openapi.json", "/api/docs", "/api/v1/docs",
              "/swagger", "/swagger-ui", "/swagger.json"]

ARCHIVOS_SENSIBLES = {
    "/.env": ["=", "SECRET", "PASSWORD", "KEY"],
    "/.git/config": ["[core]", "repositoryformatversion"],
    "/config.json": ["password", "secret", "api_key"],
    "/.DS_Store": ["Bud1"],
    "/backup.sql": ["CREATE TABLE", "INSERT INTO"],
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

    def hallazgo(self, severidad, codigo, categoria, descripcion, recomendacion=""):
        self.hallazgos.append({
            "severidad": severidad, "codigo": codigo, "categoria": categoria,
            "descripcion": descripcion, "recomendacion": recomendacion,
        })
        self._p("  %s [%s] %s: %s" % (ICONOS[severidad], severidad, codigo, descripcion))

    def codigos(self):
        return {h["codigo"] for h in self.hallazgos}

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
                                  "Exigir autenticación en el endpoint")
            except requests.RequestException as e:
                res[ruta] = "error"
                self.info("GET %s → %s" % (ruta, type(e).__name__))
        return res

    def _login(self, usuario, clave, timeout=None):
        l = self.config["login"]
        return self.sesion.post(self.api + l["ruta"], timeout=timeout or self.timeout,
                                json={l["campo_usuario"]: usuario, l["campo_clave"]: clave})

    def revisar_rate_limit(self):
        self.seccion("4. Rate limiting en el login")
        codigos = []
        for i in range(self.config["intentos_rate_limit"]):
            try:
                codigos.append(self._login("ratetest%d@ejemplo.invalid" % i, "incorrecta").status_code)
            except requests.RequestException:
                codigos.append(0)  # conexión cortada: suele ser un bloqueo
            time.sleep(0.1)
        res = {"codigos": codigos}
        if all(c in (404, 405) for c in codigos):
            self.info("No existe la ruta de login configurada; se omite")
        elif any(c in (429, 0) for c in codigos):
            self.ok("Rate limiting activo (códigos: %s)" % codigos)
        else:
            self.hallazgo("ALTO", "RATE-01", "Rate limiting",
                          "%d intentos de login fallidos seguidos sin bloqueo" % len(codigos),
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
        res = []
        for p in PAYLOADS_SQLI:
            try:
                t0 = time.time()
                r = self._login(p, p, timeout=10)
                ms = round((time.time() - t0) * 1000)
                res.append({"payload": p, "status": r.status_code, "ms": ms})
                if "SLEEP" in p and ms > 1800:
                    self.hallazgo("CRITICO", "SQLI-01", "Inyección SQL",
                                  "Posible inyección SQL por tiempo: %s (%d ms)" % (p, ms),
                                  "Usar consultas parametrizadas / ORM")
                elif r.status_code == 200:
                    self.hallazgo("CRITICO", "SQLI-03", "Inyección SQL",
                                  "Login aceptado con payload de inyección: %s" % p,
                                  "Usar consultas parametrizadas y validar la entrada")
                elif r.status_code >= 500:
                    self.hallazgo("ALTO", "SQLI-02", "Inyección SQL",
                                  "El payload %s provoca un error del servidor (HTTP %d)" % (p, r.status_code),
                                  "Validar la entrada y no exponer errores internos")
                else:
                    self.ok("[%s] → HTTP %d (%d ms)" % (p[:28], r.status_code, ms))
            except requests.RequestException as e:
                res.append({"payload": p, "status": "bloqueado"})
                self.info("[%s] → %s (posiblemente bloqueado)" % (p[:28], type(e).__name__))
        return res

    def revisar_cors(self):
        self.seccion("6. CORS")
        try:
            r = self.sesion.options(self.api + self.config["login"]["ruta"], timeout=self.timeout,
                                    headers={"Origin": "https://atacante.ejemplo",
                                             "Access-Control-Request-Method": "POST"})
        except requests.RequestException as e:
            self.info("CORS: %s" % type(e).__name__)
            return {}
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
        res = {"allow_origin": acao, "allow_credentials": acac}
        if "atacante" in acao:
            self.hallazgo("CRITICO" if acac == "true" else "ALTO", "CORS-02", "CORS",
                          "CORS refleja cualquier origen (%s)%s" % (acao, " con credenciales" if acac == "true" else ""),
                          "Usar una lista blanca explícita de orígenes")
        elif acao == "*":
            self.hallazgo("ALTO" if acac == "true" else "MEDIO", "CORS-01", "CORS",
                          "Access-Control-Allow-Origin: * en la API",
                          "Restringir los orígenes permitidos")
        else:
            self.ok("CORS no acepta orígenes arbitrarios (Allow-Origin: %s)" % (acao or "ninguno"))
        return res

    def revisar_path_traversal(self):
        self.seccion("7. Path traversal")
        res = []
        for ruta in RUTAS_TRAVERSAL:
            try:
                r = self.sesion.get(self.target + ruta, timeout=8, allow_redirects=False)
                res.append({"ruta": ruta, "status": r.status_code})
                if r.status_code == 200 and "root:" in r.text:
                    self.hallazgo("CRITICO", "PATH-01", "Path traversal",
                                  "Se leyó /etc/passwd con %s" % ruta,
                                  "Normalizar rutas y actualizar el servidor web")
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
                if r.status_code == 200 and any(f.lower() in r.text.lower() for f in firmas):
                    self.hallazgo("CRITICO", "FILE-01", "Información expuesta",
                                  "Archivo sensible accesible públicamente: %s" % ruta,
                                  "Bloquear el acceso en el servidor web y rotar cualquier secreto expuesto")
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
                if r.status_code == 200 and any(k in r.text.lower() for k in ("swagger", "openapi", "redoc")):
                    self.hallazgo("MEDIO", "DOCS-01", "Información expuesta",
                                  "Documentación de la API accesible: %s" % ruta,
                                  "Deshabilitarla en producción (FastAPI: docs_url=None, redoc_url=None)")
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
            r1 = self._login("no-existe-%d@ejemplo.invalid" % int(time.time()), "incorrecta")
            r2 = self._login(self.correo_existente, "incorrecta-%d" % int(time.time()))
        except requests.RequestException as e:
            self.info("Enumeración: %s" % type(e).__name__)
            return {}
        igual = r1.status_code == r2.status_code and r1.text.strip() == r2.text.strip()
        dif = ("códigos HTTP %d y %d" % (r2.status_code, r1.status_code)
               if r1.status_code != r2.status_code else "mensajes de error distintos")
        res = {"misma_respuesta": igual, "inexistente": r1.status_code, "existente": r2.status_code}
        if igual:
            self.ok("Misma respuesta para usuario real e inexistente")
        else:
            self.hallazgo("MEDIO", "AUTH-02", "Autenticación",
                          "El login distingue usuarios reales de inexistentes (%s)" % dif,
                          "Devolver siempre el mismo mensaje y tiempo de respuesta")
        return res

    def prueba_carga(self, concurrencia, total=None):
        self.seccion("11. Carga concurrente (%d simultáneas)" % concurrencia)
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
    def ejecutar(self, carga=0):
        r = self.resultados
        r["tls"] = self.revisar_tls()
        r["headers"] = self.revisar_headers()
        r["control_acceso"] = self.revisar_control_acceso()
        r["rate_limit"] = self.revisar_rate_limit()
        r["sqli"] = self.revisar_sqli()
        r["cors"] = self.revisar_cors()
        r["path_traversal"] = self.revisar_path_traversal()
        r["archivos_sensibles"] = self.revisar_archivos_sensibles()
        r["docs_api"] = self.revisar_docs_api()
        r["enumeracion"] = self.revisar_enumeracion()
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
    ap.add_argument("--sin-color", action="store_true", help="Salida sin colores ANSI")
    ap.add_argument("--autorizado", action="store_true",
                    help="Confirmo que el sistema es mío o tengo autorización por escrito para auditarlo")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    args = ap.parse_args(argv)

    if not urlparse(args.target).scheme in ("http", "https"):
        ap.error("--target debe empezar con http:// o https://")
    if not args.autorizado:
        print("⚠️  Esta herramienta envía pruebas de intrusión (SQLi, path traversal, fuerza bruta).\n"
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
    a.ejecutar(carga=args.carga)

    a._p("\n%sRESUMEN: %s%s" % (a.c.negrita, a.estado(), a.c.fin))
    for s, n in a.conteo().items():
        if n:
            a._p("  %s %s: %d" % (ICONOS[s], s, n))
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(a.reporte_markdown())
    a._p("\nReporte guardado en: %s" % args.output)
    return a.codigo_salida()


if __name__ == "__main__":
    sys.exit(main())

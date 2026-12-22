"""Servidor web de laboratorio para probar auditoria_web.py sin tocar sistemas reales.

    python3 tests/servidor_demo.py inseguro 8765   # app con vulnerabilidades a propósito
    python3 tests/servidor_demo.py seguro   8766   # app bien configurada

Solo escucha en 127.0.0.1.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CUENTA_DEMO = "demo@ejemplo.com"
HEADERS_SEGUROS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
}


def crear_manejador(modo):
    seguro = modo in ("seguro", "valida_email")
    valida_email = modo == "valida_email"
    debug_expuesto = modo == "werkzeug_debug"
    estado = {"intentos": 0}
    candado = threading.Lock()

    class Manejador(BaseHTTPRequestHandler):
        server_version = "nginx" if seguro else "Werkzeug/2.0.1"
        sys_version = "" if seguro else "Python/3.9.1"

        def log_message(self, *a):
            pass

        def responder(self, codigo, cuerpo="", tipo="application/json", extra=None):
            datos = (cuerpo if isinstance(cuerpo, str) else json.dumps(cuerpo)).encode()
            self.send_response(codigo)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(datos)))
            if seguro:
                for k, v in HEADERS_SEGUROS.items():
                    self.send_header(k, v)
            else:
                self.send_header("X-Powered-By", "Express")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(datos)

        def do_GET(self):
            p = self.path
            if p.startswith("/"):
                ruta, _, qs = p.partition("?")
            else:
                ruta, qs = p, ""
            if ruta == "/" and not seguro and "sec" in qs and "%3C" in qs.upper():
                # Simula una app vulnerable a XSS reflejado: vuelca el query string sin escapar.
                import urllib.parse as _u
                params = _u.parse_qs(qs)
                reflejo = next(iter(params.values()), [""])[0]
                return self.responder(200, "<h1>App demo</h1><div>%s</div>" % reflejo, "text/html")
            if ruta == "/":
                return self.responder(200, "<h1>App demo</h1>", "text/html")
            if debug_expuesto:
                # Simula la consola de depuración de Werkzeug/Flask activa en producción (debug=True):
                # cualquier ruta inexistente dispara el traceback interactivo en vez de un 404 normal.
                return self.responder(500, "<html><body><div class=\"traceback\">"
                                      "Werkzeug Debugger</div><img src=\"?__debugger__=yes&cmd=resource"
                                      "&f=console.png\"></body></html>", "text/html")
            if seguro:
                if ruta.startswith("/api/v1/"):
                    return self.responder(401, {"detail": "No autenticado"})
                return self.responder(404, {"detail": "Not Found"})
            if "etc" in ruta and "passwd" in ruta:
                return self.responder(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            if ruta == "/.env":
                return self.responder(200, "SECRET_KEY=cambiame\nDB_PASSWORD=postgres\n", "text/plain")
            if ruta == "/docs":
                return self.responder(200, "<html>Swagger UI openapi</html>", "text/html")
            if ruta in ("/api/v1/auth/me", "/api/v1/users/"):
                return self.responder(200, [{"id": 1, "email": CUENTA_DEMO}])
            return self.responder(404, {"detail": "Not Found"})

        def do_OPTIONS(self):
            origen = self.headers.get("Origin", "")
            extra = {} if seguro else {"Access-Control-Allow-Origin": origen,
                                       "Access-Control-Allow-Credentials": "true"}
            self.responder(204, "", extra=extra)

        def do_POST(self):
            largo = int(self.headers.get("Content-Length", 0))
            datos = json.loads(self.rfile.read(largo) or b"{}")
            if self.path != "/api/v1/auth/login":
                return self.responder(404, {"detail": "Not Found"})
            if valida_email:
                # Simula una API (p. ej. Pydantic + email-validator con deliverability check) que
                # rechaza dominios sin MX real -- como el dominio reservado .invalid -- ANTES de
                # llegar a la lógica de autenticación/rate-limit. Reproduce exactamente el falso
                # positivo encontrado en producción: los dominios .invalid nunca pasan de aquí.
                correo = str(datos.get("email", ""))
                if not correo.lower().endswith("@gmail.com"):
                    return self.responder(422, {"detail": [{"msg": "value is not a valid email "
                                                             "address: domain does not accept mail"}]})
                with candado:
                    estado["intentos"] += 1
                return self.responder(401, {"detail": "Correo o contraseña incorrectos"})
            if seguro:
                with candado:
                    estado["intentos"] += 1
                    if estado["intentos"] > 3:
                        return self.responder(429, {"detail": "Demasiados intentos"})
                return self.responder(401, {"detail": "Credenciales inválidas"})
            correo = str(datos.get("email", ""))
            if "' OR '1'='1" in correo:  # simula una consulta SQL concatenada
                return self.responder(200, {"access_token": "falso"})
            if correo == CUENTA_DEMO:
                return self.responder(401, {"detail": "Contraseña incorrecta"})
            return self.responder(401, {"detail": "El usuario no existe"})

    return Manejador


def iniciar(modo, puerto=0):
    """Arranca el servidor en un hilo y devuelve (servidor, url)."""
    srv = ThreadingHTTPServer(("127.0.0.1", puerto), crear_manejador(modo))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


if __name__ == "__main__":
    modo = sys.argv[1] if len(sys.argv) > 1 else "inseguro"
    srv, url = iniciar(modo, int(sys.argv[2]) if len(sys.argv) > 2 else 8765)
    print("Servidor %s en %s (Ctrl+C para salir)" % (modo, url))
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()

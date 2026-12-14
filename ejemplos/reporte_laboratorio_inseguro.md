# Reporte de auditoría de seguridad

| | |
|---|---|
| **Objetivo** | http://127.0.0.1:8765 |
| **Fecha** | 2026-12-13 22:00 |
| **Estado general** | 🔴 CRÍTICO |
| **Hallazgos** | 21 (9 critico, 4 alto, 6 medio, 2 bajo) |

## Hallazgos

| Severidad | Código | Categoría | Descripción |
|---|---|---|---|
| 🔴 CRITICO | AUTH-01 | Control de acceso | Responde sin autenticación: GET /auth/me → HTTP 200 |
| 🔴 CRITICO | AUTH-01 | Control de acceso | Responde sin autenticación: GET /users/ → HTTP 200 |
| 🔴 CRITICO | SQLI-03 | Inyección SQL | Login aceptado con payload de inyección: ' OR '1'='1 |
| 🔴 CRITICO | CORS-02 | CORS | CORS refleja cualquier origen (https://atacante.ejemplo) con credenciales |
| 🔴 CRITICO | PATH-01 | Path traversal | Se leyó /etc/passwd con /../../../etc/passwd |
| 🔴 CRITICO | PATH-01 | Path traversal | Se leyó /etc/passwd con /..%2F..%2Fetc%2Fpasswd |
| 🔴 CRITICO | PATH-01 | Path traversal | Se leyó /etc/passwd con /%2e%2e/%2e%2e/etc/passwd |
| 🔴 CRITICO | PATH-01 | Path traversal | Se leyó /etc/passwd con /static/../../../etc/passwd |
| 🔴 CRITICO | FILE-01 | Información expuesta | Archivo sensible accesible públicamente: /.env |
| 🟠 ALTO | TLS-00 | TLS | El sitio no usa HTTPS |
| 🟠 ALTO | HDR-01 | Headers | Falta el header de seguridad Strict-Transport-Security |
| 🟠 ALTO | HDR-01 | Headers | Falta el header de seguridad Content-Security-Policy |
| 🟠 ALTO | RATE-01 | Rate limiting | 6 intentos de login fallidos seguidos sin bloqueo |
| 🟡 MEDIO | HDR-01 | Headers | Falta el header de seguridad X-Content-Type-Options |
| 🟡 MEDIO | HDR-01 | Headers | Falta el header de seguridad X-Frame-Options |
| 🟡 MEDIO | HDR-01 | Headers | Falta el header de seguridad Referrer-Policy |
| 🟡 MEDIO | HDR-01 | Headers | Falta el header de seguridad Permissions-Policy |
| 🟡 MEDIO | DOCS-01 | Información expuesta | Documentación de la API accesible: /docs |
| 🟡 MEDIO | AUTH-02 | Autenticación | El login distingue usuarios reales de inexistentes (mensajes de error distintos) |
| 🔵 BAJO | HDR-02 | Headers | El header Server revela tecnología/versión: Werkzeug/2.0.1 Python/3.9.1 |
| 🔵 BAJO | HDR-04 | Headers | X-Powered-By expone: Express |

## Recomendaciones

1. **[AUTH-01]** Exigir autenticación en el endpoint *(×2)*
2. **[SQLI-03]** Usar consultas parametrizadas y validar la entrada
3. **[CORS-02]** Usar una lista blanca explícita de orígenes
4. **[PATH-01]** Normalizar rutas y actualizar el servidor web *(×4)*
5. **[FILE-01]** Bloquear el acceso en el servidor web y rotar cualquier secreto expuesto
6. **[TLS-00]** Servir todo el tráfico por HTTPS y redirigir HTTP → HTTPS
7. **[HDR-01]** Agregar 'Strict-Transport-Security' en el servidor web o proxy inverso
8. **[HDR-01]** Agregar 'Content-Security-Policy' en el servidor web o proxy inverso
9. **[RATE-01]** Limitar intentos por IP/usuario (ej. 5/min) y bloquear con fail2ban
10. **[HDR-01]** Agregar 'X-Content-Type-Options' en el servidor web o proxy inverso
11. **[HDR-01]** Agregar 'X-Frame-Options' en el servidor web o proxy inverso
12. **[HDR-01]** Agregar 'Referrer-Policy' en el servidor web o proxy inverso
13. **[HDR-01]** Agregar 'Permissions-Policy' en el servidor web o proxy inverso
14. **[DOCS-01]** Deshabilitarla en producción (FastAPI: docs_url=None, redoc_url=None)
15. **[AUTH-02]** Devolver siempre el mismo mensaje y tiempo de respuesta
16. **[HDR-02]** Ocultar la versión (nginx: server_tokens off)
17. **[HDR-04]** Eliminar el header X-Powered-By

## Datos técnicos

```json
{
  "tls": {},
  "headers": {
    "Strict-Transport-Security": null,
    "X-Content-Type-Options": null,
    "X-Frame-Options": null,
    "Content-Security-Policy": null,
    "Referrer-Policy": null,
    "Permissions-Policy": null,
    "Server": "Werkzeug/2.0.1 Python/3.9.1"
  },
  "control_acceso": {
    "/auth/me": 200,
    "/users/": 200,
    "/admin/": 404,
    "/settings/": 404
  },
  "rate_limit": {
    "codigos": [
      401,
      401,
      401,
      401,
      401,
      401
    ]
  },
  "sqli": [
    {
      "payload": "' OR '1'='1",
      "status": 200,
      "ms": 3
    },
    {
      "payload": "admin'--",
      "status": 401,
      "ms": 2
    },
    {
      "payload": "' UNION SELECT 1,2,3--",
      "status": 401,
      "ms": 1
    },
    {
      "payload": "1; DROP TABLE users--",
      "status": 401,
      "ms": 1
    },
    {
      "payload": "' OR 1=1#",
      "status": 401,
      "ms": 1
    },
    {
      "payload": "1' AND SLEEP(2)--",
      "status": 401,
      "ms": 2
    }
  ],
  "cors": {
    "allow_origin": "https://atacante.ejemplo",
    "allow_credentials": "true"
  },
  "path_traversal": [
    {
      "ruta": "/../../../etc/passwd",
      "status": 200
    },
    {
      "ruta": "/..%2F..%2Fetc%2Fpasswd",
      "status": 200
    },
    {
      "ruta": "/%2e%2e/%2e%2e/etc/passwd",
      "status": 200
    },
    {
      "ruta": "/static/../../../etc/passwd",
      "status": 200
    }
  ],
  "archivos_sensibles": {
    "/.env": 200,
    "/.git/config": 404,
    "/config.json": 404,
    "/.DS_Store": 404,
    "/backup.sql": 404
  },
  "docs_api": {
    "/docs": 200,
    "/redoc": 404,
    "/openapi.json": 404,
    "/api/docs": 404,
    "/api/v1/docs": 404,
    "/swagger": 404,
    "/swagger-ui": 404,
    "/swagger.json": 404
  },
  "enumeracion": {
    "misma_respuesta": false,
    "inexistente": 401,
    "existente": 401
  },
  "carga": {
    "total": 40,
    "concurrencia": 10,
    "errores": 0,
    "limitados_429": 0,
    "promedio_ms": 103,
    "p95_ms": 1005
  }
}
```

*Generado por [auditoria_web.py](https://github.com/Edwinbm/auditoria-seguridad-web) v1.0.0*

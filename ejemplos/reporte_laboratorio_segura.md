# Reporte de auditoría de seguridad

| | |
|---|---|
| **Objetivo** | http://127.0.0.1:64350 |
| **Fecha** | 2026-12-22 10:19 |
| **Estado general** | 🟠 ALTO |
| **Hallazgos** | 1 (1 alto) |

## Hallazgos

| Severidad | Código | Categoría | Descripción |
|---|---|---|---|
| 🟠 ALTO | TLS-00 | TLS | El sitio no usa HTTPS |

## Tecnologías detectadas

| Tecnología | Versión |
|---|---|
| nginx | _no visible_ |

## Recomendaciones

1. **[TLS-00]** Servir todo el tráfico por HTTPS y redirigir HTTP → HTTPS

## Datos técnicos

```json
{
  "tls": {},
  "headers": {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
    "Server": "nginx"
  },
  "control_acceso": {
    "/auth/me": 401,
    "/users/": 401,
    "/admin/": 401,
    "/settings/": 401
  },
  "rate_limit": {
    "codigos": [
      401,
      401,
      401,
      429,
      429,
      429
    ]
  },
  "sqli": [
    {
      "payload": "' OR '1'='1",
      "status": 429,
      "ms": 2
    },
    {
      "payload": "admin'--",
      "status": 429,
      "ms": 2
    },
    {
      "payload": "' UNION SELECT 1,2,3--",
      "status": 429,
      "ms": 2
    },
    {
      "payload": "1; DROP TABLE users--",
      "status": 429,
      "ms": 2
    },
    {
      "payload": "' OR 1=1#",
      "status": 429,
      "ms": 1
    },
    {
      "payload": "1' AND SLEEP(2)--",
      "status": 429,
      "ms": 1
    }
  ],
  "cors": {
    "allow_origin": "",
    "allow_credentials": ""
  },
  "path_traversal": [
    {
      "ruta": "/../../../etc/passwd",
      "status": 404
    },
    {
      "ruta": "/..%2F..%2Fetc%2Fpasswd",
      "status": 404
    },
    {
      "ruta": "/%2e%2e/%2e%2e/etc/passwd",
      "status": 404
    },
    {
      "ruta": "/static/../../../etc/passwd",
      "status": 404
    }
  ],
  "archivos_sensibles": {
    "/.env": 404,
    "/.git/config": 404,
    "/config.json": 404,
    "/.DS_Store": 404,
    "/backup.sql": 404
  },
  "docs_api": {
    "/docs": 404,
    "/redoc": 404,
    "/openapi.json": 404,
    "/api/docs": 404,
    "/api/v1/docs": 401,
    "/swagger": 404,
    "/swagger-ui": 404,
    "/swagger.json": 404
  },
  "enumeracion": {
    "misma_respuesta": true,
    "inexistente": 429,
    "existente": 429
  },
  "xss_reflejado": [
    {
      "param": "q",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "search",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "query",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "s",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "redirect",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "next",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "url",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "callback",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "return",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "id",
      "reflejado_sin_escapar": false,
      "status": 200
    },
    {
      "param": "name",
      "reflejado_sin_escapar": false,
      "status": 200
    }
  ],
  "tecnologias": {
    "nginx": ""
  },
  "carga": {
    "total": 20,
    "concurrencia": 5,
    "errores": 0,
    "limitados_429": 0,
    "promedio_ms": 2,
    "p95_ms": 4
  }
}
```

*Generado por [auditoria_web.py](https://github.com/Edwinbm/auditoria-seguridad-web) v1.2.0*

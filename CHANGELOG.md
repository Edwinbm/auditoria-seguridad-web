# Historial de cambios

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) ·
[versionado semántico](https://semver.org/lang/es/).

## [1.1.0] - 2026-12-14

### Agregado
- Imagen Docker multiplataforma (amd64/arm64) publicada en GitHub Container Registry:
  `ghcr.io/edwinbm/auditoria-seguridad-web`. Corre sin root.
- Flujo de CI que construye la imagen, la prueba contra el laboratorio y la publica en cada versión.

## [1.0.0] - 2026-12-13

Primera versión pública.

### Agregado
- `auditoria_web.py`: 11 chequeos automáticos (TLS, headers, control de acceso, rate limiting,
  inyección SQL, CORS, path traversal, archivos sensibles, docs de API, enumeración de usuarios
  y carga concurrente), reporte Markdown y códigos de salida para CI/CD.
- Configuración por JSON para adaptarlo a cualquier API REST.
- Confirmación obligatoria `--autorizado` antes de enviar pruebas de intrusión.
- Metodología de auditoría en 9 capas (`docs/metodologia.md`).
- Servidor de laboratorio local (vulnerable y seguro) y pruebas automáticas en Linux, macOS y Windows.

[1.1.0]: https://github.com/Edwinbm/auditoria-seguridad-web/releases/tag/v1.1.0
[1.0.0]: https://github.com/Edwinbm/auditoria-seguridad-web/releases/tag/v1.0.0

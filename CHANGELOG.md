# Historial de cambios

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) ·
[versionado semántico](https://semver.org/lang/es/).

## [Unreleased]

### Cambiado
- `--dom-xss` ahora usa **SeleniumBase** (Chrome real headless) en vez de Playwright. Motivo:
  SeleniumBase maneja el Chrome que la persona ya tiene instalado — solo descarga el `chromedriver`
  (~10 MB) — en vez de bajar un Chromium propio aparte (~300 MB con `playwright install`). Menos
  fricción para instalar con `pip install seleniumbase` y correr una sola vez.

### Agregado
- **Rate limiting con escalado**: si una ráfaga corta (6 intentos) no detona bloqueo, se prueba una
  ráfaga mayor (20) y, si tampoco, se verifica si el sitio dejó de responder (bloqueo a nivel de
  red/IP, por ejemplo WAF/CDN por volumen) antes de reportar `RATE-01` con falsa confianza.
- **Auditoría automática de los subdominios encontrados**: cada subdominio que resuelve se revisa
  (TLS/headers de seguridad, `SUB-01`); con `--subdominios-completo` corre la batería completa de
  chequeos, pero solo contra los que resuelven a la misma IP que el target principal (para no
  auditar infraestructura de un tercero sin que la autorización lo cubra).
- **Análisis estático del DOM** (`DOM-01`, siempre activo): busca patrones de sumidero peligroso
  (`innerHTML`, `eval`, `document.write`, `dangerouslySetInnerHTML`...) en el HTML y los scripts del
  mismo origen, sin necesitar navegador. Complementa a `--dom-xss` (ejecución real con Playwright).
- **Inyección SQL por tiempo multi-motor** (`SQLI-05`): payloads de `SLEEP`/`pg_sleep`/`WAITFOR
  DELAY`/`DBMS_LOCK.SLEEP` por motor de BD, cada uno con un payload de control (delay=0) y
  confirmación por correlación con un segundo delay distinto, para no reportar jitter de red como
  inyección.
- **DOM estático más preciso**: si hay un sumidero peligroso (`innerHTML`, `dangerouslySetInnerHTML`...)
  y el código analizado no contiene NINGUNA librería de sanitización HTML conocida (DOMPurify,
  `sanitize-html`, etc.), la severidad sube de BAJO a MEDIO: más confianza en que la entrada no se
  limpia en ningún punto del flujo.
- **Priorización de CVE críticos con remediación inmediata**: de los CVE que encuentra `buscar_cves`
  (NVD), los que tienen CVSS ≥ 7.0 (HIGH/CRITICAL) se destacan en una sección propia del reporte con
  la corrección exacta por tecnología (qué actualizar, qué comando, qué reiniciar). Deliberadamente
  **no** ejecuta exploits genéricos contra CVEs arbitrarios (riesgo real de tumbar el servicio); en
  su lugar, agrega una verificación activa real y no destructiva del patrón de CVE crítico más común
  y seguro de confirmar sin exploit: la **consola de depuración de Werkzeug/Flask expuesta en
  producción** (`CVE-WERKZEUG-DEBUG`, RCE sin autenticación si queda activa).

### Corregido (falso positivo confirmado en auditoría real)
- `RATE-01` y `AUTH-02` usaban un correo de prueba con dominio `.invalid` (reservado por RFC 2606,
  nunca resuelve por DNS). Contra una API que valida el dominio del email (deliverability/MX check,
  común en FastAPI + Pydantic + `email-validator`), esos intentos eran rechazados por formato
  (HTTP 422) **antes de llegar a la lógica de autenticación o rate limiting**, dando un falso
  positivo: parecía que no había rate limiting o que había enumeración de usuarios, cuando en
  realidad el login real nunca se probó. Encontrado auditando un sistema real en producción.
- Ahora se usa un dominio con MX real (`DOMINIO_PRUEBA_VALIDO`) para los correos de prueba, y si de
  todas formas la API rechaza por formato, el resultado se marca explícitamente como **no
  concluyente** en vez de reportarse como hallazgo con severidad ALTO/MEDIO.
- Nuevos tests que reproducen el escenario exacto (API que valida el dominio del email) y evitan
  que esta clase de falso positivo vuelva a colarse sin que un test lo detecte.

## [1.2.0] - 2026-12-22

### Agregado
- **Evidencia/PoC no destructiva en cada hallazgo**: comando `curl` reproducible y fragmento de la
  respuesta, para confirmar manualmente cualquier hallazgo antes de darlo por válido.
- **Enumeración de subdominios** (`SUB-*`) vía Certificate Transparency (crt.sh), pasiva, con
  resolución de IP y listado completo en el reporte (antes no aparecía ningún subdominio).
- **XSS reflejado** (`XSS-01`) en parámetros de query comunes, y **XSS en el DOM** (`XSS-02`,
  `--dom-xss`) confirmado ejecutando la página en un navegador real (Playwright/Chromium headless),
  no solo verificando que el texto se refleja.
- **Identificación de tecnologías y versiones** (headers, cookies, meta generator) y **búsqueda de
  CVE públicos** en el NVD para cada una, con el CVSS cuando está disponible.
- **Identificación del motor de base de datos** (`SQLI-04`) a partir de mensajes de error filtrados
  (MySQL/MariaDB, PostgreSQL, SQLite, SQL Server, Oracle).
- **Escaneo opcional de puertos de bases de datos** (`--puertos-bd`, `DB-01`): PostgreSQL, MySQL,
  MongoDB, Redis, SQL Server, Elasticsearch, Memcached.

### Corregido (reducción de falsos positivos)
- Todos los chequeos que comparan contenido (archivos sensibles, docs de API, path traversal) ahora
  se comparan primero contra la respuesta a una ruta inexistente; si el sitio responde igual a todo
  (patrón SPA/catch-all), el hallazgo se descarta en vez de reportarse como falso positivo.
- La inyección SQL ahora compara cada payload contra una petición de login "línea base" (sin payload)
  en vez de usar umbrales absolutos, y confirma los casos *time-based* exigiendo una diferencia real
  contra esa línea base.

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

[1.2.0]: https://github.com/Edwinbm/auditoria-seguridad-web/releases/tag/v1.2.0
[1.1.0]: https://github.com/Edwinbm/auditoria-seguridad-web/releases/tag/v1.1.0
[1.0.0]: https://github.com/Edwinbm/auditoria-seguridad-web/releases/tag/v1.0.0

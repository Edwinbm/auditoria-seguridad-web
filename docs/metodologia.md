# Metodología de Auditoría de Seguridad
> Documento vivo: se agregan nuevas técnicas a medida que se descubren.
> Nació de auditar productos SaaS reales en producción (salud y movilidad urbana) y se usa como
> requisito antes de certificar cualquier despliegue.
>
> ⚠️ Aplica estas técnicas **solo en sistemas propios o con autorización por escrito**.
> Las capas 2 y 4 se automatizan con [`auditoria_web.py`](../auditoria_web.py) (ver el final).

---

## Cómo usar este documento

1. Ejecutar las capas **en orden** — de reconocimiento pasivo a pentesting agresivo.
2. Cada hallazgo se clasifica con CVSS v3.1 y se registra en `Seguridad/Auditoria_[YYYY-MM].md`.
3. Al terminar, actualizar este documento con cualquier nueva técnica descubierta.
4. **Limpiar datos de prueba** antes de cerrar.

---

## Capa 1 — Reconocimiento pasivo

### 1.1 Tecnologías expuestas en headers HTTP

```bash
curl -sI https://dominio.com | grep -iE "server|x-powered-by|x-aspnet|via|x-generator"
```

Buscar: versiones de servidor, framework, lenguaje. Cualquier versión específica expuesta es información para un atacante.

### 1.2 Certificado TLS y dominio

```bash
# Versión TLS, cipher suites, expiración
testssl.sh https://dominio.com

# O con nmap:
nmap --script ssl-enum-ciphers -p 443 dominio.com

# Expiración rápida:
echo | openssl s_client -connect dominio.com:443 2>/dev/null | openssl x509 -noout -dates
```

### 1.3 Subdominios expuestos

```bash
subfinder -d dominio.com -silent
amass enum -passive -d dominio.com
```

### 1.4 DNS y registros de correo

```bash
dig TXT dominio.com       # SPF, DMARC
dig MX dominio.com        # servidores de correo
dig A,AAAA dominio.com    # IPs
```

### 1.5 Metadatos y archivos públicos

```bash
# robots.txt, sitemap
curl -s https://dominio.com/robots.txt
curl -s https://dominio.com/sitemap.xml

# Archivos de configuración accidentalmente expuestos
curl -s https://dominio.com/.env
curl -s https://dominio.com/config.json
curl -s https://dominio.com/.git/config
```

---

## Capa 2 — Escaneo de configuración y headers de seguridad

### 2.1 Headers de seguridad obligatorios

```bash
curl -sI https://dominio.com | grep -iE \
  "strict-transport|content-security|x-frame|x-content-type|referrer-policy|permissions-policy"
```

| Header | Valor esperado |
|--------|----------------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `Content-Security-Policy` | Definido y restrictivo |
| `X-Frame-Options` | `DENY` o `SAMEORIGIN` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |

### 2.2 Puertos abiertos

```bash
nmap -sV -p 22,80,443,5432,3306,6379,8000,8080,8443,27017 dominio.com

# Verificar puertos específicos (rápido, sin nmap):
timeout 3 bash -c "echo > /dev/tcp/IP/5432" 2>&1 && echo "ABIERTO" || echo "CERRADO"
```

**Puertos que NO deben ser accesibles desde internet:**
- `5432` — PostgreSQL
- `3306` — MySQL
- `6379` — Redis
- `27017` — MongoDB
- `8000` — uvicorn/gunicorn directo (debe estar detrás de Nginx)
- `8080` — Adminer / panel admin

### 2.3 Documentación de API expuesta

```bash
# FastAPI / Swagger
curl -s -o /dev/null -w "%{http_code}" https://dominio.com/docs
curl -s -o /dev/null -w "%{http_code}" https://dominio.com/redoc
curl -s -o /dev/null -w "%{http_code}" https://dominio.com/openapi.json

# Debe dar 404 en producción
```

---

## Capa 3 — Análisis de dependencias y CVEs

### 3.1 Python (backend)

```bash
# Instalar herramienta
pip install safety pip-audit

# Auditar requirements
pip-audit -r requirements.txt
safety check -r requirements.txt

# Buscar versiones pinadas desactualizadas
grep "==" requirements.txt | while read pkg; do
  name=$(echo $pkg | cut -d= -f1)
  pip index versions "$name" 2>/dev/null | head -1
done
```

**CVEs conocidos encontrados en proyectos anteriores:**
- `python-jose<=3.5.0` → CVE-2024-33664, CVE-2024-33663 → **migrar a `joserfc`**
- `passlib==1.7.4` + `bcrypt>=4.0` → incompatibilidad `detect_wrap_bug` → **usar bcrypt directo**

### 3.2 Node.js (frontend)

```bash
cd frontend
npm audit
npm audit --json | python3 -m json.tool | grep -E '"severity"|"title"'
```

### 3.3 Contenedores / imágenes Docker

```bash
# Escaneo con trivy
trivy image nombre-imagen:tag

# O grype
grype nombre-imagen:tag
```

### 3.4 Grep de secretos en código fuente

```bash
# Claves hardcodeadas
grep -rn "sk-\|api_key\s*=\s*['\"][^'\"]\|password\s*=\s*['\"][^'\"]" \
  backend/app/ --include="*.py" | grep -v "config.py\|test\|#"

# Tokens en frontend
grep -rn "sk-\|api_key\|secret\|token" frontend/src/ --include="*.js" --include="*.jsx" \
  | grep -v "//\|/\*\|process.env"

# Secretos en .env commiteados accidentalmente
git log --all --full-history -- .env .env.local .env.production
git grep -i "password\|secret\|api_key" $(git log --all --pretty=format:"%H") -- "*.env" 2>/dev/null
```

**Hallazgos críticos típicos en .env:**
- `SECRET_KEY` con valor placeholder → rotar con `python3 -c "import secrets; print(secrets.token_hex(32))"`
- `OPENAI_API_KEY` / `AWS_SECRET_*` activos → **rotar inmediatamente** en el proveedor
- Contraseñas SMTP en texto plano → rotar en panel del proveedor de email
- Claves de cifrado PHI vacías → generar con `python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

---

## Capa 4 — Pruebas OWASP Top 10

### 4.1 Inyección SQL

```bash
# Prueba manual básica
curl -s -X GET "https://dominio.com/api/v1/patients?search='" \
  -H "Authorization: Bearer TOKEN"
# Respuesta esperada: 422 (validación Pydantic) o 400, nunca 500 con stacktrace

# Automatizado con sqlmap (solo staging/autorizado)
sqlmap -u "https://dominio.com/api/v1/patients?search=test" \
  --headers="Authorization: Bearer TOKEN" --level=2 --risk=1
```

### 4.2 Autenticación rota

```bash
# Brute force rate limiting (debe cortar en 3-5 intentos)
for i in {1..6}; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST https://dominio.com/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"test@test.com","password":"wrong'$i'"}')
  echo "Intento $i: HTTP $CODE"
  sleep 0.5
done
# A partir del 4to intento debe responder 429 (Too Many Requests)

# JWT con algoritmo "none" (debe rechazarse)
# Header: {"alg":"none"} — si el servidor acepta tokens sin firma, CRÍTICO
```

### 4.3 Control de acceso roto (IDOR)

```bash
# Intentar acceder a recursos de otro usuario con token propio
curl -s https://dominio.com/api/v1/patients/UUID-DE-OTRO-USUARIO \
  -H "Authorization: Bearer MI_TOKEN"
# Debe dar 403 o 404, nunca los datos del otro usuario

# Intentar escalar privilegios: endpoint de admin con token de usuario normal
curl -s https://dominio.com/api/v1/admin/users \
  -H "Authorization: Bearer TOKEN_USUARIO_NORMAL"
# Debe dar 403
```

### 4.4 Exposición de datos sensibles

```bash
# Respuesta de error con stacktrace
curl -s https://dominio.com/api/v1/ruta-que-no-existe
# Debe dar {"detail": "Not Found"}, nunca stacktrace Python

# Endpoint raíz / health no debe revelar versiones ni stack
curl -s https://dominio.com/api/
# Debe dar {"status": "ok"}, no {"status": "ok", "app": "NombreApp v1.2.3"}
```

### 4.5 CORS mal configurado

```bash
# Origen arbitrario
curl -sI -H "Origin: https://evil.com" https://dominio.com/api/v1/auth/login \
  | grep -i "access-control"
# No debe aparecer "Access-Control-Allow-Origin: https://evil.com"
# Ni "Access-Control-Allow-Origin: *" en endpoints autenticados
```

### 4.6 Path traversal

```bash
curl -s "https://dominio.com/api/v1/files/../../../etc/passwd"
curl -s "https://dominio.com/%2e%2e%2f%2e%2e%2fetc%2fpasswd"
# Debe dar 404 o 400, nunca contenido del sistema de archivos
```

---

## Capa 5 — Pruebas de autenticación y sesiones

### 5.1 JWT — estructura y expiración

```bash
# Obtener un token válido
TOKEN=$(curl -s -X POST https://dominio.com/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"usuario@test.com","password":"contraseña"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Decodificar payload (sin verificar firma)
echo $TOKEN | cut -d. -f2 | python3 -c "
import sys, base64, json
p = sys.stdin.read().strip()
p += '=' * (4 - len(p) % 4)
print(json.dumps(json.loads(base64.urlsafe_b64decode(p)), indent=2))
"
# Verificar: exp - iat = expiración (debe ser ≤ 28800 seg = 8 horas para apps médicas)
# Verificar: alg debe ser "HS256" o "RS256", nunca "none"
```

### 5.2 Revocación de sesión (logout)

```bash
# 1. Login → obtener token
# 2. Logout (revocar token)
curl -s -X POST https://dominio.com/api/v1/auth/logout \
  -H "Authorization: Bearer $TOKEN"

# 3. Intentar usar el token revocado
curl -s -o /dev/null -w "%{http_code}" https://dominio.com/api/v1/auth/me \
  -H "Authorization: Bearer $TOKEN"
# Debe dar 401, no 200
```

### 5.3 Endpoint de cron / tareas programadas sin autenticación

```bash
# Sin header de autenticación → debe dar 401
curl -s -o /dev/null -w "%{http_code}" -X POST https://dominio.com/api/v1/campaigns/run-scheduled

# Con secret incorrecto → debe dar 401
curl -s -o /dev/null -w "%{http_code}" -X POST https://dominio.com/api/v1/campaigns/run-scheduled \
  -H "X-Cron-Secret: secreto-falso"

# CRÍTICO si responde 200 sin autenticación
```

### 5.4 Enumeración de usuarios

```bash
# Login con usuario que existe vs. uno que no existe
# Ambas respuestas deben ser idénticas en tiempo y mensaje para evitar user enumeration
time curl -s -X POST https://dominio.com/api/v1/auth/login \
  -d '{"email":"real@existe.com","password":"wrong"}' -H "Content-Type: application/json"

time curl -s -X POST https://dominio.com/api/v1/auth/login \
  -d '{"email":"noexiste@inventado.com","password":"wrong"}' -H "Content-Type: application/json"
```

---

## Capa 6 — Infraestructura y configuración del servidor

### 6.1 Revisión de docker-compose.yml

Buscar:

```yaml
# MALO — expone DB a internet
ports:
  - "5432:5432"

# BUENO — solo interno
# ports:  # comentado o eliminado
```

Verificar:
- `DB_PASSWORD` no usa valor por defecto (`changeme`, `postgres`, `admin`)
- `SECRET_KEY` leído de variable de entorno, no hardcodeado
- `adminer` / `phpmyadmin` solo en perfil `dev`

### 6.2 Revisión de variables de entorno en producción

```bash
# Verificar que el .env en producción tiene valores reales
ssh -i ~/.ssh/mi_llave usuario@servidor "grep -E 'SECRET_KEY|PASSWORD|KEY' /ruta/.env"

# Lista de checks:
# ✓ SECRET_KEY ≠ placeholder
# ✓ ACCESS_TOKEN_EXPIRE_MINUTES ≤ 480
# ✓ PHI_ENCRYPTION_KEY configurado (si aplica HIPAA)
# ✓ CRON_SECRET configurado
# ✓ DATABASE_URL apunta a PostgreSQL (no SQLite en producción)
# ✓ La pasarela de pagos apunta a producción (no al sandbox)
# ✓ FRONTEND_URL = https://dominio.com (no localhost)
```

### 6.3 Configuración de Nginx

```bash
# Headers de seguridad en Nginx
curl -sI https://dominio.com | grep -iE \
  "strict-transport|x-frame|x-content-type|content-security"

# Nginx no debe exponer versión
curl -sI https://dominio.com | grep -i "server:"
# Debe ser "server: nginx", nunca "server: nginx/1.18.0"
```

---

## Capa 7 — Revisión de código fuente (Code Review de seguridad)

### 7.1 Imports peligrosos o legacy

```bash
# Librerías con CVEs conocidos
grep -rn "from jose\|import jose" backend/app/ --include="*.py"
grep -rn "import pickle\|import marshal" backend/app/ --include="*.py"
grep -rn "eval(\|exec(" backend/app/ --include="*.py" | grep -v "#\|test"
grep -rn "subprocess\|os\.system\|os\.popen" backend/app/ --include="*.py"
```

### 7.2 SQL crudo (riesgo de inyección)

```bash
# Queries con interpolación directa (no parametrizadas)
grep -rn "f\"SELECT\|f'SELECT\|f\"UPDATE\|f\"DELETE\|f\"INSERT" \
  backend/app/ --include="*.py"

# text() de SQLAlchemy con variables sin bindparam
grep -rn "text(" backend/app/ --include="*.py"
```

### 7.3 Lógica de seguridad que falla abierto (fail-open)

Patrón peligroso encontrado en auditorías reales:

```python
# MALO — si la variable está vacía, nunca verifica:
if secret and provided != secret:
    raise HTTPException(401, ...)

# CORRECTO — fail-closed:
if not secret or provided != secret:
    raise HTTPException(401, ...)
```

Buscar en código:
```bash
grep -rn "if.*secret.*and\|if.*key.*and\|if.*token.*and" backend/app/ --include="*.py"
```

### 7.4 Archivos legacy con imports rotos

```bash
# Buscar archivos que importan de rutas que ya no existen
grep -rn "from \.config\|from \.database\|from \.models" \
  backend/app/core/ --include="*.py" 2>/dev/null
```

### 7.5 PHI / datos sensibles en logs

```bash
# Verificar que no se loguea información médica
grep -rn "logger\.\|logging\.\|print(" backend/app/routers/patients.py \
  backend/app/routers/prescriptions.py 2>/dev/null | grep -v "#"
# No debe aparecer: historial, alergias, cedula, hashed_pass
```

---

## Capa 8 — Pruebas de estrés y disponibilidad

```bash
# Test de rate limiting — debe cortar en el límite configurado
for i in {1..10}; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST https://dominio.com/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"test@test.com","password":"wrong"}')
  echo "Req $i: HTTP $CODE"
done

# Test de concurrencia básico (sin herramientas externas)
seq 1 20 | xargs -P 10 -I{} curl -s -o /dev/null -w "%{http_code}\n" \
  https://dominio.com/api/v1/auth/me -H "Authorization: Bearer TOKEN_INVALIDO"
# Todos deben dar 401, ninguno 500

# Con Apache Bench (si disponible):
ab -n 100 -c 10 https://dominio.com/api/
```

---

## Checklist de cierre de auditoría

Antes de emitir el certificado:

- [ ] Todas las capas ejecutadas
- [ ] Ningún hallazgo Crítico o Alto sin remediar
- [ ] Hallazgos Medios con plan de remediación y fecha
- [ ] **Datos de prueba eliminados de producción**
  ```sql
  SELECT COUNT(*) FROM users WHERE email ILIKE '%test%' OR email ILIKE '%demo%';
  -- Debe ser 0
  ```
- [ ] Reporte generado en `Seguridad/Auditoria_[YYYY-MM].md`
- [ ] Bitácora actualizada
- [ ] Documentación del proyecto actualizada con cambios de dependencias o arquitectura

---

## Capa 9 — Bloqueo de IP a nivel OS (fail2ban)

> Complementa el rate limiting de nginx/app — impide que IPs atacantes sigan consumiendo
> recursos del servidor incluso después de ser limitadas a nivel aplicación.

### 9.1 Requisitos previos con Cloudflare

Cuando el tráfico pasa por Cloudflare, nginx recibe la IP de Cloudflare como `$remote_addr`.
Para que fail2ban vea la IP real del cliente, nginx debe desenmascarar la IP real:

```nginx
# En el bloque http{} de nginx.conf — ANTES del bloque server{}
# Rangos IPv4 y IPv6 de Cloudflare (actualizar en https://www.cloudflare.com/ips/)
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
set_real_ip_from 103.31.4.0/22;
set_real_ip_from 141.101.64.0/18;
set_real_ip_from 108.162.192.0/18;
set_real_ip_from 190.93.240.0/20;
set_real_ip_from 188.114.96.0/20;
set_real_ip_from 197.234.240.0/22;
set_real_ip_from 198.41.128.0/17;
set_real_ip_from 162.158.0.0/15;
set_real_ip_from 104.16.0.0/13;
set_real_ip_from 104.24.0.0/14;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 131.0.72.0/22;
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2606:4700::/32;
set_real_ip_from 2803:f800::/32;
set_real_ip_from 2405:b500::/32;
set_real_ip_from 2405:8100::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2c0f:f248::/32;
real_ip_header CF-Connecting-IP;
```

### 9.2 Exponer logs de nginx al host (Docker)

Si nginx corre en Docker, sus logs viven dentro del container y fail2ban (que corre en el host) no puede leerlos. Montar un volumen:

```yaml
# docker-compose.yml — servicio nginx
volumes:
  - /var/log/nombre-nginx:/var/log/nginx   # host:container
```

Crear el directorio en el host antes de levantar Docker:
```bash
sudo mkdir -p /var/log/nombre-nginx
sudo chown root:root /var/log/nombre-nginx
```

### 9.3 Filtro fail2ban para endpoints de auth

```ini
# /etc/fail2ban/filter.d/nombre-auth.conf
[Definition]
failregex = ^<HOST> - - \[.*\] "POST /api/v1/auth/login HTTP/[0-9.]+" (401|429) .*$
            ^<HOST> - - \[.*\] "POST /api/v1/auth/register HTTP/[0-9.]+" 429 .*$
ignoreregex =
```

Probar el filtro contra logs existentes:
```bash
sudo fail2ban-regex /var/log/nombre-nginx/access.log /etc/fail2ban/filter.d/nombre-auth.conf
```

### 9.4 Jail con backoff exponencial

```ini
# /etc/fail2ban/jail.local
[DEFAULT]
bantime          = 3600
bantime.increment = true
bantime.factor   = 2
bantime.maxtime  = 86400
findtime         = 600
maxretry         = 5
backend          = auto

[sshd]
enabled  = true
port     = ssh
logpath  = %(sshd_log)s
maxretry = 3
bantime  = 86400

[nombre-auth]
enabled           = true
port              = http,https
filter            = nombre-auth
logpath           = /var/log/nombre-nginx/access.log
backend           = polling      # polling: relee el archivo; auto falla con Docker volumes
maxretry          = 3
findtime          = 300          # ventana de 5 minutos
bantime           = 600          # 10 min primer ban
bantime.increment = true
bantime.factor    = 6            # 10 min → 1 h → 6 h → 24 h
bantime.maxtime   = 86400
```

**Importante: usar `backend = polling`** cuando los logs vienen de un volumen Docker — el backend `auto` usa inotify que no detecta cambios en archivos montados.

### 9.5 Activar y verificar

```bash
# Activar e iniciar fail2ban
sudo systemctl enable fail2ban
sudo systemctl restart fail2ban

# Verificar estado del jail
sudo fail2ban-client status nombre-auth

# Ver IPs baneadas actualmente
sudo fail2ban-client status nombre-auth | grep "Banned IP"

# Desbloquear una IP (ej: la propia bloqueada durante pruebas)
sudo fail2ban-client set nombre-auth unbanip <IP>

# Ver logs de fail2ban en tiempo real
sudo tail -f /var/log/fail2ban.log
```

### 9.6 Verificación end-to-end

Probar desde un servidor externo (no el mismo — Cloudflare puede bloquearlo):

```bash
# Desde un servidor externo propio (otro VPS)
for i in {1..4}; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST https://api.dominio.com/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"test@test.com","password":"wrong'$i'"}')
  echo "Intento $i: $CODE"
done
# Intentos 1-3: 401 (credenciales incorrectas)
# Intento 4: conexión rechazada o timeout (IP baneada por iptables)

# Confirmar ban
sudo fail2ban-client status nombre-auth
```

---

## Registro de técnicas por versión

| Fecha | Técnica agregada | Motivo |
|-------|-----------------|--------|
| 2026-06 | Verificación *fail-closed* en endpoints de cron (Capa 5.3) | Un secreto vacío desactivaba la verificación |
| 2026-06 | Grep de `from jose` para detectar python-jose heredado (Capa 7.1) | Imports no migrados tras cambiar de librería JWT |
| 2026-06 | Incompatibilidad bcrypt 4.x + passlib 1.7.4 (Capa 3.1) | Error en despliegue; solución: usar bcrypt directo |
| 2026-06 | Verificar que `.env` no esté en el historial de git (Capa 3.4) | Práctica estándar formalizada |
| 2026-06 | Revisión de expiración del JWT decodificando el payload (Capa 5.1) | Tokens con vigencia excesiva |
| 2026-06 | fail2ban + IP real detrás de Cloudflare + logs en volumen Docker (Capa 9) | Bloqueo a nivel OS tras 3 intentos fallidos |
| 2026-06 | joserfc: `.claims` es un dict plano, sin `.validate()` (Capa 3.1) | Bug post-despliegue: todas las peticiones daban 401 |
| 2026-12 | Automatización de capas 2 y 4 con `auditoria_web.py` | Repetir la auditoría tras cada despliegue y en CI/CD |
| 2026-12 | Línea base contra ruta inexistente antes de marcar archivos sensibles/docs/path traversal (Capas 1.5, 2.3, 4.6) | Las SPA con catch-all que devuelven 200 a todo generaban falsos positivos |
| 2026-12 | Evidencia/PoC no destructiva (comando `curl` + fragmento de respuesta) en cada hallazgo automático | Los hallazgos no se podían reproducir a mano para confirmarlos |
| 2026-12 | XSS reflejado automático (Capa 4) y confirmación en el DOM con navegador real vía Playwright | El script no probaba XSS ni ejecutaba JavaScript para confirmarlo |
| 2026-12 | Enumeración de subdominios vía crt.sh con resolución de IP (Capa 1.3) | El resumen no listaba los subdominios encontrados |
| 2026-12 | Identificación de tecnologías/versiones y búsqueda de CVE en el NVD (Capa 3) | Faltaba vincular la tecnología detectada con CVE públicos para el reporte |
| 2026-12 | Identificación del motor de BD por firmas de error SQL (Capa 4.1) | El tipo de base de datos no se reportaba, solo que había un posible error |
| 2026-12 | Dominio de prueba con MX real en vez de `.invalid` para rate limiting/enumeración (Capas 4.2, 5.4) | `.invalid` es rechazado por validadores de email con deliverability check, dando falso positivo de RATE-01/AUTH-02 antes de probar el login real (hallado auditando producción) |

---

## Automatización con `auditoria_web.py`

| Capa | Chequeo automático | Códigos |
|------|--------------------|---------|
| 1.2 | Versión TLS y vencimiento del certificado | `TLS-*` |
| 1.3 | Subdominios vía Certificate Transparency (crt.sh) + resolución de IP | `SUB-*` (listado, no hallazgo) |
| 1.5 | Archivos sensibles expuestos (`.env`, `.git/config`, respaldos), con línea base anti-SPA | `FILE-01` |
| 2.1 / 6.3 | Headers de seguridad, `Server` y `X-Powered-By` | `HDR-*` |
| 2.2 | Puertos de BD expuestos a internet (opcional, `--puertos-bd`) | `DB-01` |
| 2.3 | Documentación de API pública, con línea base anti-SPA | `DOCS-01` |
| 3.1 | Identificación de tecnologías/versiones y búsqueda de CVE en el NVD (opcional, `--sin-cves` desactiva) | `CVE-01` |
| 4.1 | Inyección SQL en el login: booleana vs. línea base, errores con identificación del motor, y *time-based* confirmado | `SQLI-*` |
| 4.2 / 8 | Rate limiting del login y honeypot anti-bots | `RATE-*` |
| 4.3 | Endpoints protegidos que responden sin token | `AUTH-01` |
| 4.5 | CORS que refleja orígenes o usa `*` | `CORS-*` |
| 4.6 | Path traversal, con línea base anti-SPA | `PATH-01` |
| 4.7 (XSS) | XSS reflejado en parámetros de query, y confirmación de ejecución real en el DOM (opcional, `--dom-xss`, requiere Playwright) | `XSS-01`, `XSS-02` |
| 5.4 | Enumeración de usuarios | `AUTH-02` |
| 8 | Carga concurrente (opcional, `--carga N`) | `CARGA-*` |

Cada hallazgo automático trae, cuando aplica, un comando `curl` reproducible y un fragmento de la
respuesta como evidencia — para confirmarlo a mano antes de incluirlo en el reporte final.

Las capas 5.1–5.3, 6 y 7 (revisión de código, JWT, infraestructura) y 9 (fail2ban) requieren acceso
al código o al servidor y se hacen manualmente.

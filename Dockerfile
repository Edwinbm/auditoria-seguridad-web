# Auditoría de Seguridad Web: imagen ligera y sin privilegios
FROM python:3.13-slim

LABEL org.opencontainers.image.title="auditoria-seguridad-web" \
      org.opencontainers.image.description="Auditoría de seguridad para aplicaciones web y APIs REST (OWASP Top 10, TLS, CORS, SQLi, rate limiting) con reportes Markdown y salida para CI/CD" \
      org.opencontainers.image.source="https://github.com/Edwinbm/auditoria-seguridad-web" \
      org.opencontainers.image.authors="Edwin Bautista Martinez" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
 && useradd --create-home --uid 10001 auditor \
 && mkdir -p /reportes && chown auditor /reportes

COPY auditoria_web.py config.ejemplo.json /app/

# Sin root: la herramienta no necesita privilegios
USER auditor
WORKDIR /reportes
ENTRYPOINT ["python", "/app/auditoria_web.py"]
CMD ["--help"]

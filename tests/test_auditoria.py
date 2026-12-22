"""Pruebas de auditoria_web.py contra servidores de laboratorio locales."""
import os
import subprocess
import sys

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auditoria_web  # noqa: E402
import servidor_demo  # noqa: E402


@pytest.fixture
def inseguro():
    srv, url = servidor_demo.iniciar("inseguro")
    yield url
    srv.shutdown()


@pytest.fixture
def seguro():
    srv, url = servidor_demo.iniciar("seguro")
    yield url
    srv.shutdown()


def auditar(url, **kw):
    a = auditoria_web.Auditoria(url, correo_existente=servidor_demo.CUENTA_DEMO, silencioso=True, **kw)
    a.ejecutar(carga=5)
    return a


def test_detecta_todas_las_vulnerabilidades_del_laboratorio(inseguro):
    a = auditar(inseguro)
    esperados = {"TLS-00", "HDR-01", "HDR-02", "HDR-04", "AUTH-01", "AUTH-02", "RATE-01",
                 "SQLI-03", "CORS-02", "PATH-01", "FILE-01", "DOCS-01"}
    faltan = esperados - a.codigos()
    assert not faltan, "no detectó: %s" % faltan
    assert a.codigo_salida() == 2
    assert a.estado().endswith("CRÍTICO")


def test_cors_con_credenciales_es_critico(inseguro):
    a = auditar(inseguro)
    cors = [h for h in a.hallazgos if h["codigo"] == "CORS-02"]
    assert cors and cors[0]["severidad"] == "CRITICO"


def test_servidor_seguro_solo_reporta_falta_de_https(seguro):
    a = auditar(seguro)
    # Por ser http local, lo único que debe quedar es TLS-00
    assert a.codigos() == {"TLS-00"}, a.hallazgos
    assert a.resultados["rate_limit"]["codigos"][-1] == 429
    assert a.resultados["enumeracion"]["misma_respuesta"] is True


def test_enumeracion_se_omite_sin_cuenta_de_prueba(seguro):
    a = auditoria_web.Auditoria(seguro, silencioso=True)
    assert a.revisar_enumeracion() == {"omitido": True}


def test_config_personalizada(seguro):
    a = auditoria_web.Auditoria(seguro, {"api": "/api/v1", "endpoints_protegidos": ["/pacientes/"]},
                                silencioso=True)
    assert a.revisar_control_acceso() == {"/pacientes/": 401}


def test_reporte_markdown(inseguro):
    a = auditar(inseguro)
    md = a.reporte_markdown()
    assert md.startswith("# Reporte de auditoría de seguridad")
    assert "SQLI-03" in md and "## Recomendaciones" in md and "```json" in md


def test_exige_autorizacion_explicita():
    r = subprocess.run([sys.executable, "auditoria_web.py", "--target", "http://127.0.0.1:9"],
                       cwd=RAIZ, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 3 and "--autorizado" in r.stdout


def test_hallazgos_incluyen_evidencia_poc_reproducible(inseguro):
    a = auditar(inseguro)
    con_evidencia = [h for h in a.hallazgos if h["codigo"] in ("SQLI-03", "PATH-01", "FILE-01", "DOCS-01", "AUTH-01")]
    assert con_evidencia, "deberían existir hallazgos de esos códigos"
    for h in con_evidencia:
        ev = h["evidencia"]
        assert ev and ev.get("curl", "").startswith("curl "), h["codigo"]
        assert "fragmento_respuesta" in ev


def test_filtra_falsos_positivos_de_respuesta_generica(seguro):
    """Si el sitio respondiera 200 a todo (patrón SPA/catch-all), no debe marcar FILE-01/DOCS-01."""
    a = auditoria_web.Auditoria(seguro, silencioso=True)
    assert a.revisar_archivos_sensibles() is not None
    assert "FILE-01" not in a.codigos()
    assert "DOCS-01" not in a.codigos()


def test_detecta_xss_reflejado_en_laboratorio_inseguro(inseguro):
    a = auditoria_web.Auditoria(inseguro, silencioso=True)
    a.revisar_xss_reflejado()
    assert "XSS-01" in a.codigos()
    hallazgo = next(h for h in a.hallazgos if h["codigo"] == "XSS-01")
    assert "<sec" in hallazgo["evidencia"]["payload"]


def test_sqli_distingue_motor_de_base_de_datos():
    a = auditoria_web.Auditoria("http://127.0.0.1", silencioso=True)
    assert a._firma_error_sql("You have an error in your SQL syntax near '1'") == "MySQL / MariaDB"
    assert a._firma_error_sql("org.postgresql.util.PSQLException: syntax error at or near") == "PostgreSQL"
    assert a._firma_error_sql("todo normal, sin errores") is None


def test_dominio_de_prueba_valido_evita_falso_positivo_de_enumeracion():
    """Reproduce el caso real encontrado en producción: una API que rechaza por formato (422) los
    correos con dominio reservado .invalid, antes de llegar a la autenticación/rate-limit. Con
    DOMINIO_PRUEBA_VALIDO (un dominio con MX real) el correo de prueba SÍ pasa la validación de
    formato, así que:
    - AUTH-02 (enumeración) NO debe dispararse: la API da la misma respuesta genérica a la cuenta
      real y a la inexistente, ambas con dominio válido (antes, con '.invalid', habría comparado
      un 422 de formato contra un 401 real y lo habría marcado como enumeración por error).
    - RATE-01 SÍ debe dispararse: este servidor de prueba no tiene lockout real, así que es un
      hallazgo legítimo, no un artefacto del dominio de prueba.
    """
    srv, url = servidor_demo.iniciar("valida_email")
    try:
        a = auditoria_web.Auditoria(url, correo_existente="cuenta.real@gmail.com", silencioso=True)
        a.revisar_rate_limit()
        a.revisar_enumeracion()
        assert "AUTH-02" not in a.codigos(), a.hallazgos
        assert a.resultados.get("no_concluyente") is None
        assert "RATE-01" in a.codigos(), "con dominio válido sí debe detectar la falta real de rate limiting"
    finally:
        srv.shutdown()


def test_dominio_reservado_se_detecta_como_no_concluyente_si_se_usara(monkeypatch):
    """Si el dominio de prueba fuera reservado/no entregable (el bug original con .invalid), el
    script debe marcarlo como no concluyente en vez de un falso positivo con confianza."""
    monkeypatch.setattr(auditoria_web, "DOMINIO_PRUEBA_VALIDO", "ejemplo.invalid")
    srv, url = servidor_demo.iniciar("valida_email")
    try:
        a = auditoria_web.Auditoria(url, silencioso=True)
        res = a.revisar_rate_limit()
        assert "RATE-01" not in a.codigos()
        assert res.get("no_concluyente") is True
    finally:
        srv.shutdown()


def test_dom_xss_confirmado_con_navegador_real():
    """revisar_dom_xss() usa SeleniumBase (Chrome real, headless) para confirmar ejecución, no solo
    reflejo de texto. Se omite si no hay Chrome/SeleniumBase disponibles (ej. en CI sin navegador)."""
    pytest.importorskip("seleniumbase")
    srv, url = servidor_demo.iniciar("inseguro")
    try:
        a = auditoria_web.Auditoria(url, silencioso=True)
        res = a.revisar_dom_xss()
        if isinstance(res, dict) and res.get("omitido"):
            pytest.skip("SeleniumBase instalado pero sin navegador utilizable en este entorno")
        assert "XSS-02" in a.codigos()
        assert any(r["ejecutado_en_dom"] for r in res)
    finally:
        srv.shutdown()


def test_dom_xss_sin_falso_positivo_en_app_segura():
    pytest.importorskip("seleniumbase")
    srv, url = servidor_demo.iniciar("seguro")
    try:
        a = auditoria_web.Auditoria(url, silencioso=True)
        res = a.revisar_dom_xss()
        if isinstance(res, dict) and res.get("omitido"):
            pytest.skip("SeleniumBase instalado pero sin navegador utilizable en este entorno")
        assert "XSS-02" not in a.codigos()
    finally:
        srv.shutdown()


def test_detecta_consola_werkzeug_expuesta():
    srv, url = servidor_demo.iniciar("werkzeug_debug")
    try:
        a = auditoria_web.Auditoria(url, silencioso=True)
        res = a.verificar_werkzeug_debug()
        assert res["vulnerable"] is True
        assert "CVE-WERKZEUG-DEBUG" in a.codigos()
        h = next(x for x in a.hallazgos if x["codigo"] == "CVE-WERKZEUG-DEBUG")
        assert h["severidad"] == "CRITICO"
        assert h["evidencia"]["curl"].startswith("curl ")
    finally:
        srv.shutdown()


def test_no_falso_positivo_consola_werkzeug_en_app_normal(seguro):
    a = auditoria_web.Auditoria(seguro, silencioso=True)
    res = a.verificar_werkzeug_debug()
    assert res["vulnerable"] is False
    assert "CVE-WERKZEUG-DEBUG" not in a.codigos()


def test_prioriza_cves_criticos_por_cvss():
    a = auditoria_web.Auditoria("http://127.0.0.1", silencioso=True)
    cves = {
        "nginx 1.18.0": [
            {"id": "CVE-2021-TEST-ALTO", "score": 9.8, "resumen": "RCE grave"},
            {"id": "CVE-2021-TEST-BAJO", "score": 3.1, "resumen": "Info leak menor"},
        ],
        "PHP 7.2": [{"id": "CVE-2020-TEST-ALTO", "score": 7.5, "resumen": "Otra cosa"}],
    }
    criticos = a.analizar_cves_criticos(cves)
    assert [c["id"] for c in criticos] == ["CVE-2021-TEST-ALTO", "CVE-2020-TEST-ALTO"]
    assert "CVE-CRIT-CVE-2021-TEST-ALTO" in a.codigos()
    assert "CVE-CRIT-CVE-2021-TEST-BAJO" not in a.codigos()  # por debajo del umbral CVSS 7.0
    h = next(x for x in a.hallazgos if x["codigo"] == "CVE-CRIT-CVE-2021-TEST-ALTO")
    assert h["severidad"] == "CRITICO"  # CVSS >= 9.0
    assert "nginx" in h["recomendacion"].lower()


def test_dom_estatico_sube_severidad_sin_sanitizador():
    """Si hay un sumidero DOM peligroso y NINGUNA librería de sanitización en el bundle, la
    severidad debe subir de BAJO a MEDIO (más confianza: no hay nada que lo proteja)."""
    import types
    a = auditoria_web.Auditoria("http://127.0.0.1", silencioso=True)
    a.sesion.get = lambda *a_, **kw: types.SimpleNamespace(text="x.innerHTML = y;", status_code=200)
    a.revisar_dom_estatico()
    h = next(x for x in a.hallazgos if x["codigo"] == "DOM-01")
    assert h["severidad"] == "MEDIO"
    assert "ninguna librería de sanitización" in h["descripcion"]


def test_dom_estatico_no_sube_severidad_con_dompurify():
    import types
    a = auditoria_web.Auditoria("http://127.0.0.1", silencioso=True)
    a.sesion.get = lambda *a_, **kw: types.SimpleNamespace(
        text="x.innerHTML = DOMPurify.sanitize(y);", status_code=200)
    a.revisar_dom_estatico()
    h = next(x for x in a.hallazgos if x["codigo"] == "DOM-01")
    assert h["severidad"] == "BAJO"


def test_enumerar_subdominios_omite_ips(seguro):
    a = auditoria_web.Auditoria(seguro, silencioso=True)  # seguro es http://127.0.0.1:PUERTO
    res = a.enumerar_subdominios()
    assert res["subdominios"] == []
    assert res["error"] is None


def test_cli_completo(inseguro, tmp_path):
    salida = tmp_path / "reporte.md"
    r = subprocess.run([sys.executable, "auditoria_web.py", "--target", inseguro, "--autorizado",
                        "--sin-color", "--output", str(salida)], cwd=RAIZ, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 2, r.stdout + r.stderr
    assert salida.read_text(encoding="utf-8").count("CRITICO") >= 3

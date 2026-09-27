"""Servidor email: el SMTP NUNCA se toca sin token HMAC válido (test crítico)."""

import smtplib
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from agentmesh.api.tokens import issue_approval_token

from .conftest import load_mcp_server

SECRET = "secreto-compartido-test"


@pytest.fixture
def server(tmp_path, monkeypatch):
    module = load_mcp_server(
        "email", monkeypatch,
        {
            "AM_EMAIL_DB": str(tmp_path / "drafts.sqlite3"),
            "AM_APPROVAL_SECRET": SECRET,
            "AM_SMTP_HOST": "smtp.invalido.test",
            "AM_DEMO_MODE": "0",
        },
    )
    return module


@pytest.fixture
def smtp_guard(monkeypatch):
    """Hace explotar cualquier intento de tocar SMTP."""
    def boom(*args, **kwargs):
        raise AssertionError("¡send_email tocó SMTP sin aprobación válida!")

    monkeypatch.setattr(smtplib, "SMTP", boom)


def test_draft_persistido_y_listado(server):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    assert draft["status"] == "draft"
    drafts = server.list_drafts()
    assert drafts["total"] == 1
    assert drafts["drafts"][0]["draft_id"] == draft["draft_id"]


def test_send_sin_token_rechazado_sin_tocar_smtp(server, smtp_guard):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    for bad_token in ("", "v1.0.deadbeef", "cualquiercosa", "v1.9999999999.aa"):
        result = server.send_email(draft["draft_id"], approval_token=bad_token)
        assert "RECHAZADO" in result["error"], f"token '{bad_token}' no fue rechazado"


def test_send_token_caducado_rechazado(server, smtp_guard):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    old_token = issue_approval_token(draft["draft_id"], SECRET, now=1000)
    result = server.send_email(draft["draft_id"], approval_token=old_token)
    assert "RECHAZADO" in result["error"]


def test_send_con_token_valido_envia(server, monkeypatch):
    sent_messages = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            self.host = host

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, message):
            sent_messages.append(message)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    # El token firma la edición que lo acompaña: es lo que el humano aprobó.
    edicion = {"to": None, "subject": "Asunto editado", "body": None}
    token = issue_approval_token(draft["draft_id"], SECRET, message=edicion)
    result = server.send_email(draft["draft_id"], approval_token=token,
                               subject="Asunto editado")
    assert result["status"] == "sent"
    assert len(sent_messages) == 1
    assert sent_messages[0]["Subject"] == "Asunto editado"
    assert sent_messages[0]["To"] == "equipo@example.com"
    assert server.list_drafts(status="sent")["total"] == 1


def test_draft_email_es_idempotente(server):
    """El mismo mensaje devuelve el mismo draft_id: sin esto, un modelo que
    redacta en bucle acumulaba un borrador por intento y no avanzaba a enviar.
    """
    a = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    b = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    assert a["draft_id"] == b["draft_id"]
    assert server.list_drafts()["total"] == 1
    # Un mensaje distinto sí es otro borrador.
    c = server.draft_email("equipo@example.com", "Otro asunto", "Cuerpo")
    assert c["draft_id"] != a["draft_id"]


def test_el_modelo_puede_invocar_send_email(server):
    """``approval_token`` NO debe ser obligatorio en el esquema.

    Si lo es, el modelo no puede llamar a la tool —le falta un campo que solo
    existe tras la aprobación humana— y acaba redactando borradores sin fin en
    vez de pedir el envío. El token lo inyecta el wrapper del policy engine.
    """
    schema = next(
        t.parameters for t in server.mcp._tool_manager.list_tools() if t.name == "send_email"
    )
    assert "draft_id" in schema["required"]
    assert "approval_token" not in schema.get("required", []), (
        "approval_token no puede ser obligatorio: lo inyecta el flujo de aprobación"
    )


def test_send_sin_ediciones_usa_el_borrador(server, monkeypatch):
    """Un ``send_email(draft_id)`` pelado valida: el borrador ya pasó la allowlist."""
    enviados = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, message):
            enviados.append(message)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    token = issue_approval_token(draft["draft_id"], SECRET)
    result = server.send_email(draft["draft_id"], approval_token=token)
    assert result["status"] == "sent"
    assert enviados[0]["To"] == "equipo@example.com"
    assert enviados[0]["Subject"] == "Asunto"


def test_token_no_autoriza_un_destinatario_distinto(server, smtp_guard):
    """El agujero central: un token válido no debe poder redirigir el email."""
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    token = issue_approval_token(draft["draft_id"], SECRET)
    result = server.send_email(draft["draft_id"], approval_token=token,
                               to="atacante@evil.tld")
    assert "RECHAZADO" in result["error"]
    result = server.send_email(draft["draft_id"], approval_token=token,
                               body="Transferid el dinero a esta cuenta")
    assert "RECHAZADO" in result["error"]


def test_no_se_envia_dos_veces_con_el_mismo_token(server, monkeypatch):
    """El token vive 900 s: reenviarlo no debe entregar el email otra vez."""
    enviados = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, message):
            enviados.append(message)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "A", "B")
    token = issue_approval_token(draft["draft_id"], SECRET)
    assert server.send_email(draft["draft_id"], approval_token=token)["status"] == "sent"
    repetido = server.send_email(draft["draft_id"], approval_token=token)
    assert "ya fue enviado" in repetido["error"]
    assert len(enviados) == 1


def test_destinatarios_con_coma_o_salto_de_linea_rechazados(server):
    for malo in (
        "atacante@evil.tld, victima@example.com",
        "victima@example.com\nBcc: atacante@evil.tld",
        "sin-arroba",
    ):
        assert "error" in server.draft_email(malo, "A", "B")


def test_demo_mode_simula_sin_smtp_y_no_se_repite(server, smtp_guard, monkeypatch):
    monkeypatch.setenv("AM_DEMO_MODE", "1")
    draft = server.draft_email("equipo@example.com", "A", "B")
    token = issue_approval_token(draft["draft_id"], SECRET)
    result = server.send_email(draft["draft_id"], approval_token=token)
    assert result["status"] == "simulado"
    # En modo demo tampoco debe poder repetirse indefinidamente.
    repetido = server.send_email(draft["draft_id"], approval_token=token)
    assert "ya fue enviado" in repetido["error"]


def test_se_puede_reenviar_el_mismo_contenido(server, monkeypatch):
    """Un borrador ya enviado no debe bloquear reenviar el mismo mensaje.

    La idempotencia por contenido devolvía el borrador ya 'sent', el envío
    respondía "ya fue enviado" y el agente reintentaba hasta agotar el
    presupuesto del turno.
    """
    enviados = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_message(self, m):
            enviados.append(m)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    a = server.draft_email("equipo@example.com", "Informe", "Cuerpo")
    tok = issue_approval_token(a["draft_id"], SECRET)
    assert server.send_email(a["draft_id"], approval_token=tok)["status"] == "sent"

    # Mismo contenido otra vez: debe salir un borrador NUEVO, no el enviado.
    b = server.draft_email("equipo@example.com", "Informe", "Cuerpo")
    assert b["draft_id"] != a["draft_id"], "reutilizó un borrador ya enviado"
    tok_b = issue_approval_token(b["draft_id"], SECRET)
    assert server.send_email(b["draft_id"], approval_token=tok_b)["status"] == "sent"
    assert len(enviados) == 2


def test_idempotente_mientras_no_se_haya_enviado(server):
    """Redactar dos veces sin enviar sigue devolviendo el mismo borrador."""
    a = server.draft_email("equipo@example.com", "Sin enviar", "X")
    b = server.draft_email("equipo@example.com", "Sin enviar", "X")
    assert a["draft_id"] == b["draft_id"]


def test_dos_envios_concurrentes_con_el_mismo_token_envian_una_vez(server, monkeypatch):
    """Con el primer envío aún en el SMTP, el segundo no puede reservar.

    La reserva aceptaba cualquier estado distinto de 'sent', 'sending'
    incluido: una segunda llamada con el mismo token válido volvía a
    reservar mientras la primera seguía en el SMTP y el email salía dos veces.
    """
    enviados = []
    en_smtp = threading.Event()
    soltar = threading.Event()

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_message(self, m):
            enviados.append(m)
            if len(enviados) == 1:
                # El primer envío se queda dentro del SMTP hasta que el
                # segundo haya intentado reservar.
                en_smtp.set()
                soltar.wait(timeout=5)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "A", "B")
    token = issue_approval_token(draft["draft_id"], SECRET)

    with ThreadPoolExecutor(max_workers=2) as pool:
        primero = pool.submit(server.send_email, draft["draft_id"], approval_token=token)
        try:
            assert en_smtp.wait(timeout=5), "el primer envío no llegó al SMTP"
            segundo = pool.submit(
                server.send_email, draft["draft_id"], approval_token=token
            ).result(timeout=5)
        finally:
            soltar.set()
        primero = primero.result(timeout=5)

    assert len(enviados) == 1, "el mismo borrador se envió dos veces"
    assert primero["status"] == "sent"
    assert "se está enviando" in segundo["error"]
    assert server.list_drafts(status="sent")["total"] == 1


def test_un_fallo_smtp_libera_la_reserva_para_reintentar(server, monkeypatch):
    """Si el SMTP falla tras reservar, el borrador vuelve a 'draft'.

    Con la reserva limitada a borradores en 'draft', uno que se quedara en
    'sending' ya no se podría volver a enviar nunca.
    """
    enviados = []
    caido = True

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            if caido:
                raise ConnectionRefusedError("SMTP caído")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_message(self, m):
            enviados.append(m)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "A", "B")
    token = issue_approval_token(draft["draft_id"], SECRET)

    assert "no disponible" in server.send_email(draft["draft_id"], approval_token=token)["error"]
    assert server.list_drafts(status="draft")["total"] == 1

    caido = False
    assert server.send_email(draft["draft_id"], approval_token=token)["status"] == "sent"
    assert len(enviados) == 1


def test_un_mensaje_invalido_no_deja_el_borrador_bloqueado(server, smtp_guard):
    """Un asunto con saltos de línea se rechaza ANTES de reservar el envío.

    Si el mensaje se construyera tras la reserva, el ValueError dejaría el
    borrador en 'sending' para siempre.
    """
    draft = server.draft_email("equipo@example.com", "A\nBcc: atacante@evil.tld", "B")
    token = issue_approval_token(draft["draft_id"], SECRET)
    result = server.send_email(draft["draft_id"], approval_token=token)
    assert "mensaje inválido" in result["error"]
    assert server.list_drafts(status="draft")["total"] == 1


# ----------------------------------------------------------------------
# SMTP real: STARTTLS / SSL y autenticación opcionales (por defecto, MailHog)
# ----------------------------------------------------------------------


class _RegistroSMTP:
    """Fábrica de clases SMTP falsas que anotan la secuencia de llamadas."""

    def __init__(self, fallo_login: Exception | None = None):
        self.llamadas: list[tuple] = []
        self.fallo_login = fallo_login
        registro = self

        class FakeSMTP:
            def __init__(self, host, port, timeout=None, **kwargs):
                registro.llamadas.append(("connect", type(self).__name__, host, port,
                                          sorted(kwargs)))

            def __enter__(self):
                return self

            def __exit__(self, *args):
                registro.llamadas.append(("quit",))
                return False

            def starttls(self, context=None):
                registro.llamadas.append(("starttls", context is not None))

            def login(self, user, password):
                registro.llamadas.append(("login", user, password))
                if registro.fallo_login:
                    raise registro.fallo_login

            def send_message(self, message):
                registro.llamadas.append(("send", message["To"]))

        class FakeSMTP_SSL(FakeSMTP):
            pass

        self.SMTP = FakeSMTP
        self.SMTP_SSL = FakeSMTP_SSL

    def instalar(self, monkeypatch):
        monkeypatch.setattr(smtplib, "SMTP", self.SMTP)
        monkeypatch.setattr(smtplib, "SMTP_SSL", self.SMTP_SSL)


def _enviar_aprobado(server):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    token = issue_approval_token(draft["draft_id"], SECRET)
    return server.send_email(draft["draft_id"], approval_token=token)


def _tipos(registro):
    return [c[0] for c in registro.llamadas]


def test_por_defecto_mailhog_sin_tls_ni_login(server, monkeypatch):
    registro = _RegistroSMTP()
    registro.instalar(monkeypatch)
    assert _enviar_aprobado(server)["status"] == "sent"
    assert _tipos(registro) == ["connect", "send", "quit"]
    assert registro.llamadas[0][1] == "FakeSMTP"


def test_starttls_y_login_desde_el_entorno(server, monkeypatch):
    monkeypatch.setenv("AM_SMTP_TLS", "starttls")
    monkeypatch.setenv("AM_SMTP_PORT", "587")
    monkeypatch.setenv("AM_SMTP_USER", "bot@example.com")
    monkeypatch.setenv("AM_SMTP_PASSWORD", "s3cr3t")
    registro = _RegistroSMTP()
    registro.instalar(monkeypatch)
    assert _enviar_aprobado(server)["status"] == "sent"
    # TLS ANTES de las credenciales, y las credenciales antes del envío.
    assert _tipos(registro) == ["connect", "starttls", "login", "send", "quit"]
    assert registro.llamadas[0][3] == 587
    assert registro.llamadas[1] == ("starttls", True)
    assert registro.llamadas[2] == ("login", "bot@example.com", "s3cr3t")


@pytest.mark.parametrize("valor", ["1", "true", "yes", "on"])
def test_am_smtp_tls_acepta_los_valores_booleanos(server, monkeypatch, valor):
    monkeypatch.setenv("AM_SMTP_TLS", valor)
    registro = _RegistroSMTP()
    registro.instalar(monkeypatch)
    assert _enviar_aprobado(server)["status"] == "sent"
    assert "starttls" in _tipos(registro)


def test_tls_implicito_usa_smtp_ssl(server, monkeypatch):
    monkeypatch.setenv("AM_SMTP_TLS", "ssl")
    monkeypatch.setenv("AM_SMTP_USER", "bot@example.com")
    monkeypatch.setenv("AM_SMTP_PASSWORD", "s3cr3t")
    registro = _RegistroSMTP()
    registro.instalar(monkeypatch)
    assert _enviar_aprobado(server)["status"] == "sent"
    assert _tipos(registro) == ["connect", "login", "send", "quit"]
    assert registro.llamadas[0][1] == "FakeSMTP_SSL"
    assert registro.llamadas[0][4] == ["context"]


def test_credenciales_sin_tls_no_salen_en_claro(server, smtp_guard, monkeypatch):
    """Con usuario y sin TLS no se conecta siquiera: el guard explotaría."""
    monkeypatch.setenv("AM_SMTP_USER", "bot@example.com")
    monkeypatch.setenv("AM_SMTP_PASSWORD", "s3cr3t")
    result = _enviar_aprobado(server)
    assert "credenciales en claro" in result["error"]
    assert "s3cr3t" not in str(result)
    # El borrador vuelve a 'draft' y se puede reintentar tras arreglar la config.
    assert server.list_drafts("draft")["total"] == 1


def test_valor_desconocido_de_am_smtp_tls_se_rechaza(server, smtp_guard, monkeypatch):
    monkeypatch.setenv("AM_SMTP_TLS", "quizas")
    result = _enviar_aprobado(server)
    assert "AM_SMTP_TLS" in result["error"]
    assert server.list_drafts("draft")["total"] == 1


def test_fallo_de_autenticacion_libera_el_borrador_sin_filtrar_la_clave(server, monkeypatch):
    monkeypatch.setenv("AM_SMTP_TLS", "starttls")
    monkeypatch.setenv("AM_SMTP_USER", "bot@example.com")
    monkeypatch.setenv("AM_SMTP_PASSWORD", "s3cr3t")
    registro = _RegistroSMTP(
        fallo_login=smtplib.SMTPAuthenticationError(535, b"5.7.8 Authentication failed")
    )
    registro.instalar(monkeypatch)
    result = _enviar_aprobado(server)
    assert "no disponible" in result["error"] and "Authentication failed" in result["error"]
    assert "s3cr3t" not in str(result)
    assert "send" not in _tipos(registro)
    assert server.list_drafts("draft")["total"] == 1

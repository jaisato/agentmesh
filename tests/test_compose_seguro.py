"""``compose.yaml`` no publica nada fuera de loopback por defecto.

La UI no autentica a sus usuarios y reenvía ``AM_API_TOKEN`` en cada
llamada: publicada en todas las interfaces, quien alcanzara el puerto leía
sesiones y aprobaba envíos. MailHog y Ollama tampoco piden credenciales, y
el Postgres opcional traía una contraseña pública en el repo.
"""

import re

import pytest
import yaml

from .conftest import ROOT

#: Todo puerto publicado debe empezar así: loopback salvo que se pida otra IP.
LOOPBACK = "${AM_BIND_ADDRESS:-127.0.0.1}:"


@pytest.fixture(scope="module")
def servicios() -> dict:
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    return compose["services"]


def test_todo_puerto_publicado_escucha_en_loopback_por_defecto(servicios):
    publicados = [
        (nombre, puerto)
        for nombre, servicio in servicios.items()
        for puerto in servicio.get("ports", [])
    ]
    assert publicados, "compose.yaml ya no publica ningún puerto: revisa este test"
    expuestos = [(n, p) for n, p in publicados if not str(p).startswith(LOOPBACK)]
    assert not expuestos, f"puertos publicados en todas las interfaces: {expuestos}"


def test_postgres_no_trae_contrasena_por_defecto(servicios):
    valor = str(servicios["postgres"]["environment"]["POSTGRES_PASSWORD"])
    assert re.fullmatch(r"\$\{POSTGRES_PASSWORD(:-|:\?[^}]*)?\}", valor), (
        f"POSTGRES_PASSWORD no debe tener un valor por defecto: {valor!r}"
    )

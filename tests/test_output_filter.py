"""Filtro de salida: redacción de PII española por regex."""

from agentmesh.guardrails.output_filter import moderate, redact


def test_redacta_email_y_telefono():
    result = redact("Escribe a ana.perez@example.com o llama al 612 345 678.")
    assert "[EMAIL-REDACTADO]" in result.text
    assert "[TELEFONO-REDACTADO]" in result.text
    assert result.found["email"] == 1
    assert result.found["telefono"] == 1


def test_redacta_dni_nie_iban():
    result = redact("DNI 12345678Z, NIE X1234567L, cuenta ES9121000418450200051332.")
    assert "[DNI-REDACTADO]" in result.text
    assert "[NIE-REDACTADO]" in result.text
    assert "[IBAN-REDACTADO]" in result.text


def test_texto_normal_intacto():
    text = "Mañana lloverá en Valencia y el PVPC medio será de 85 EUR/MWh."
    result = redact(text)
    assert result.text == text
    assert result.found == {}


def test_moderacion_hook_permisivo():
    # TODO(jairo): cuando Llama-Guard esté integrado, este test cambiará.
    assert moderate("texto cualquiera")

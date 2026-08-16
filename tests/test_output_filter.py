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


def test_dni_en_minusculas_tambien_se_redacta():
    # `nie` llevaba IGNORECASE y `dni_nif` no: '12345678z' se colaba.
    result = redact("Mi documento es 12345678z, gracias.")
    assert "[DNI-REDACTADO]" in result.text


def test_movil_que_empieza_por_7_se_redacta():
    # Los móviles españoles empiezan por 6 o 7 desde 2019; el patrón solo
    # cubría [689].
    result = redact("Mi móvil es 712 345 678.")
    assert "[TELEFONO-REDACTADO]" in result.text


def test_redact_no_es_cuadratico():
    """El patrón de email era O(n²): 80 KB de texto adversarial = ~11 s.

    Es alcanzable porque el sintetizador concatena hasta 12 × 2000 caracteres
    de contenido externo antes de redactar.
    """
    import time

    adversarial = "a." * 40_000 + "@"
    inicio = time.perf_counter()
    redact(adversarial)
    transcurrido = time.perf_counter() - inicio
    assert transcurrido < 1.0, f"redact tardó {transcurrido:.2f}s con 80 KB"

"""Servidor publicdata: funciones llamadas directamente, APIs mockeadas con respx."""

import httpx
import respx

from .conftest import load_mcp_server


def test_area_de_aemet_validada(monkeypatch):
    """`area` se interpolaba en el PATH de la URL sin validar.

    Permitía salirse de la ruta prevista y colar query params por delante
    del api_key, que viaja a la ruta resultante.
    """
    server = _server(monkeypatch)
    monkeypatch.setenv("AEMET_API_KEY", "clave-de-prueba")
    import asyncio

    for malicioso in ("../../../../maestro/productos", "esp?leak=1&x", "esp/../otro", ""):
        result = asyncio.run(server.get_aemet_warnings(malicioso))
        assert "inválida" in result["error"], f"'{malicioso}' fue aceptada"


def _server(monkeypatch):
    return load_mcp_server("publicdata", monkeypatch, {})


@respx.mock
async def test_geocode_city(monkeypatch):
    server = _server(monkeypatch)
    respx.get(server.OPEN_METEO_GEO).mock(
        return_value=httpx.Response(200, json={"results": [
            {"name": "Valencia", "latitude": 39.47, "longitude": -0.38,
             "country": "España", "admin1": "Comunidad Valenciana"},
        ]})
    )
    result = await server.geocode_city("Valencia")
    assert result["results"][0]["latitude"] == 39.47


@respx.mock
async def test_forecast_ok(monkeypatch):
    server = _server(monkeypatch)
    respx.get(server.OPEN_METEO_FORECAST).mock(
        return_value=httpx.Response(200, json={
            "latitude": 39.5, "longitude": -0.4, "timezone": "Europe/Madrid",
            "daily": {
                "time": ["2026-08-02", "2026-08-03"],
                "temperature_2m_max": [31.2, 30.1],
                "temperature_2m_min": [21.0, 20.5],
                "precipitation_probability_max": [10, 40],
                "precipitation_sum": [0.0, 1.2],
                "wind_speed_10m_max": [18.0, 22.5],
                "weather_code": [1, 61],
            },
        })
    )
    result = await server.get_weather_forecast(39.5, -0.4, days=2)
    assert len(result["forecast"]) == 2
    assert result["forecast"][0]["t_max_c"] == 31.2
    assert result["fuente"] == "open-meteo.com"


@respx.mock
async def test_forecast_error_http(monkeypatch):
    server = _server(monkeypatch)
    respx.get(server.OPEN_METEO_FORECAST).mock(return_value=httpx.Response(503))
    result = await server.get_weather_forecast(39.5, -0.4)
    assert "Open-Meteo" in result["error"]


@respx.mock
async def test_precios_luz_pvpc(monkeypatch):
    server = _server(monkeypatch)
    respx.get(server.REE_PRICES).mock(
        return_value=httpx.Response(200, json={"included": [
            {"attributes": {"title": "PVPC (€/MWh)", "values": [
                {"datetime": "2026-08-01T00:00:00+02:00", "value": 95.1},
                {"datetime": "2026-08-01T04:00:00+02:00", "value": 41.2},
                {"datetime": "2026-08-01T20:00:00+02:00", "value": 180.9},
            ]}},
        ]})
    )
    result = await server.get_electricity_prices("2026-08-01")
    assert result["hora_mas_barata"]["hora"] == "04:00"
    assert result["hora_mas_cara"]["eur_mwh"] == 180.9


@respx.mock
async def test_precios_luz_sin_serie_no_invita_a_reintentar(monkeypatch):
    server = _server(monkeypatch)
    respx.get(server.REE_PRICES).mock(
        return_value=httpx.Response(200, json={"included": []})
    )
    result = await server.get_electricity_prices("2026-08-01")
    assert "no tiene serie de precios" in result["error"]
    # El agente debe saber que insistir no sirve: reintentarlo agotaba el
    # presupuesto del turno y el flujo no llegaba al agente de comunicaciones.
    assert result["reintentar"] is False
    assert "NO repitas" in result["sugerencia"]


async def test_precios_luz_de_manana_explica_que_aun_no_estan(monkeypatch):
    """REE publica el PVPC del día siguiente sobre las 20:15 CET.

    Pedir "mañana" devolvía un críptico "formato inesperado" y el agente se
    quedaba reintentando en bucle. Ahora se corta antes de salir a la red.
    """
    server = _server(monkeypatch)
    # Por la mañana (Madrid): los de mañana todavía no existen.
    _congelar_reloj(monkeypatch, server, "2026-08-01T10:00:00+02:00")
    result = await server.get_electricity_prices("2026-08-02")
    assert "aún no están publicados" in result["error"]
    assert result["reintentar"] is False
    assert "2026-08-01" in result["sugerencia"]


def _congelar_reloj(monkeypatch, server, iso: str) -> None:
    from datetime import datetime

    ahora = datetime.fromisoformat(iso).astimezone(server.ZONA_PVPC)
    monkeypatch.setattr(server, "_ahora_pvpc", lambda: ahora)


def _serie_pvpc(dia: str) -> dict:
    return {"included": [
        {"attributes": {"title": "PVPC (€/MWh)", "values": [
            {"datetime": f"{dia}T08:00:00+02:00", "value": 61.5},
            {"datetime": f"{dia}T14:00:00+02:00", "value": 12.0},
        ]}},
    ]}


@respx.mock
async def test_precios_luz_de_manana_se_piden_tras_la_publicacion(monkeypatch):
    """REE publica los de mañana hacia las 20:15: por la tarde ya se pueden pedir.

    Cortar cualquier fecha futura negaba unos precios que ya existen, justo
    los que pide la demo («el precio de la luz de mañana por la mañana»).
    """
    server = _server(monkeypatch)
    _congelar_reloj(monkeypatch, server, "2026-08-01T21:00:00+02:00")
    ruta = respx.get(server.REE_PRICES).mock(
        return_value=httpx.Response(200, json=_serie_pvpc("2026-08-02"))
    )
    result = await server.get_electricity_prices("2026-08-02")
    assert ruta.called
    assert result["date"] == "2026-08-02"
    assert result["hora_mas_barata"]["hora"] == "14:00"
    # Pasado mañana sigue sin existir, por tarde que sea.
    result = await server.get_electricity_prices("2026-08-03")
    assert "aún no están publicados" in result["error"]


@respx.mock
async def test_precios_luz_de_manana_si_ree_se_retrasa_siguen_sin_publicar(monkeypatch):
    """Pasadas las 20:30, si REE aún no ha publicado responde 502 al día pedido.

    Eso no es «API no disponible»: es el mismo «aún no están publicados» de
    antes, con la sugerencia de usar los precios de hoy.
    """
    server = _server(monkeypatch)
    _congelar_reloj(monkeypatch, server, "2026-08-01T21:00:00+02:00")
    respx.get(server.REE_PRICES).mock(return_value=httpx.Response(502, json={
        "errors": [{"status": "502", "description": "No hay datos para los filtros."}],
    }))
    result = await server.get_electricity_prices("2026-08-02")
    assert "aún no están publicados" in result["error"]
    assert result["reintentar"] is False
    assert "2026-08-01" in result["sugerencia"]
    # El mismo 502 para hoy sí es un fallo de la API.
    result = await server.get_electricity_prices("2026-08-01")
    assert "no disponible" in result["error"]


@respx.mock
async def test_precios_luz_hoy_es_el_dia_de_madrid_no_el_de_utc(monkeypatch):
    """A las 00:30 en Madrid aún es el día anterior en UTC (reloj del contenedor).

    Con ``date.today()`` en UTC, pedir los precios del día en curso se
    rechazaba como fecha futura durante la primera o las dos primeras horas.
    """
    server = _server(monkeypatch)
    _congelar_reloj(monkeypatch, server, "2026-07-31T22:30:00+00:00")  # 00:30 en Madrid
    respx.get(server.REE_PRICES).mock(
        return_value=httpx.Response(200, json=_serie_pvpc("2026-08-01"))
    )
    result = await server.get_electricity_prices("2026-08-01")
    assert result["date"] == "2026-08-01"
    # Sin fecha, «hoy» también es el de Madrid.
    result = await server.get_electricity_prices()
    assert result["date"] == "2026-08-01"


async def test_precios_luz_fecha_invalida(monkeypatch):
    server = _server(monkeypatch)
    result = await server.get_electricity_prices("01/08/2026")
    assert "fecha inválida" in result["error"]


async def test_aemet_sin_clave(monkeypatch):
    monkeypatch.delenv("AEMET_API_KEY", raising=False)
    server = _server(monkeypatch)
    result = await server.get_aemet_warnings()
    assert "AEMET_API_KEY" in result["error"]
    assert "opendata.aemet.es" in result["error"]


@respx.mock
async def test_aemet_error_no_filtra_la_api_key(monkeypatch):
    """El mensaje de `raise_for_status` incluye la URL con `?api_key=...`."""
    server = _server(monkeypatch)
    monkeypatch.setenv("AEMET_API_KEY", "clave-super-secreta")
    respx.get(server.AEMET_WARNINGS.format(area="esp")).mock(
        return_value=httpx.Response(401, json={"estado": 401})
    )
    result = await server.get_aemet_warnings("esp")
    assert "401" in result["error"]
    assert "clave-super-secreta" not in str(result)

    respx.get(server.AEMET_WARNINGS.format(area="61")).mock(
        side_effect=httpx.ConnectError("fallo")
    )
    result = await server.get_aemet_warnings("61")
    assert "clave-super-secreta" not in str(result)


class _CuerpoSinFin(httpx.AsyncByteStream):
    """Cuerpo ``chunked`` (sin Content-Length) que no deja de enviar datos."""

    def __init__(self) -> None:
        self.enviados = 0

    async def __aiter__(self):
        while True:
            self.enviados += 64 * 1024
            yield b" " * (64 * 1024)


@respx.mock
async def test_respuesta_gigante_se_corta_mientras_se_lee(monkeypatch):
    """El tope se comprobaba con el cuerpo ya cargado entero en memoria."""
    server = _server(monkeypatch)
    monkeypatch.setattr(server, "MAX_RESPONSE_BYTES", 256 * 1024)

    cuerpo = _CuerpoSinFin()
    respx.get(server.OPEN_METEO_GEO).mock(return_value=httpx.Response(200, stream=cuerpo))
    result = await server.geocode_city("Madrid")
    assert "error" in result
    assert cuerpo.enviados <= 256 * 1024 + 64 * 1024  # dejó de leer al pasar el tope

    # Con Content-Length excesivo ni siquiera se lee el cuerpo.
    respx.get(server.OPEN_METEO_FORECAST).mock(
        return_value=httpx.Response(200, content=b"{}" * (200 * 1024))
    )
    result = await server.get_weather_forecast(40.4, -3.7)
    assert "error" in result

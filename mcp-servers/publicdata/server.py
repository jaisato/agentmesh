"""Servidor MCP «publicdata»: datos públicos (meteo, luz, avisos).

Mini-proyecto autocontenido (FastMCP, transporte streamable-http, puerto
8101). Tools:

- ``geocode_city``: geocodificación de Open-Meteo (sin clave).
- ``get_weather_forecast``: previsión diaria de Open-Meteo (sin clave).
- ``get_electricity_prices``: precio horario PVPC vía la API pública de
  REE (apidatos.ree.es, sin token).
- ``get_aemet_warnings``: stub de avisos AEMET; requiere ``AEMET_API_KEY``
  (gratuita) y sin ella devuelve un mensaje claro.

Los tests importan estas funciones directamente (no levantan servidor).
"""

from __future__ import annotations

import json
import os
import re
from datetime import date as date_cls
from datetime import datetime, timedelta, timezone
from datetime import time as time_cls
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from mcp.server.fastmcp import FastMCP

OPEN_METEO_GEO = "https://geocoding-api.open-meteo.com/v1/search"
OPEN_METEO_FORECAST = "https://api.open-meteo.com/v1/forecast"
REE_PRICES = "https://apidatos.ree.es/es/datos/mercados/precios-mercados-tiempo-real"
AEMET_WARNINGS = "https://opendata.aemet.es/opendata/api/avisos_cap/ultimoelaborado/area/{area}"

TIMEOUT = httpx.Timeout(15.0)
# Tope de respuesta: `response.json()` sin límite deja que un upstream
# hostil o comprometido reviente la memoria del contenedor.
MAX_RESPONSE_BYTES = 5 * 1024 * 1024

_client: httpx.AsyncClient | None = None


def _http() -> httpx.AsyncClient:
    """Cliente compartido: abrir uno por llamada rehace el TLS cada vez."""
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            timeout=TIMEOUT,
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
            headers={"User-Agent": "agentmesh-mcp-publicdata/0.1"},
        )
    return _client


async def _get_json(url: str, params: dict[str, Any]) -> Any:
    """GET + JSON con el cuerpo acotado a ``MAX_RESPONSE_BYTES`` MIENTRAS se lee.

    Comprobar ``len(response.content)`` tras un ``get()`` normal no acota
    nada: para entonces httpx ya ha cargado el cuerpo entero en memoria. Aquí
    se corta por ``Content-Length`` antes de leer y, si no viene (``chunked``)
    o miente, en cuanto lo recibido pasa del tope.
    """
    async with _http().stream("GET", url, params=params) as response:
        response.raise_for_status()
        anunciado = response.headers.get("content-length", "")
        if anunciado.isdecimal() and int(anunciado) > MAX_RESPONSE_BYTES:
            raise httpx.HTTPError(f"respuesta demasiado grande ({anunciado} bytes)")
        cuerpo = bytearray()
        async for trozo in response.aiter_bytes():
            cuerpo += trozo
            if len(cuerpo) > MAX_RESPONSE_BYTES:
                raise httpx.HTTPError(
                    f"respuesta demasiado grande (más de {MAX_RESPONSE_BYTES} bytes)"
                )
    return json.loads(cuerpo)

# Códigos de área de AEMET: 'esp' o el código numérico de la provincia.
AEMET_AREA = re.compile(r"[A-Za-z]{2,4}|\d{2}")

try:
    #: El PVPC es un precio de la península: «hoy» y «mañana» son los de Madrid,
    #: no los del reloj del contenedor (UTC).
    ZONA_PVPC: Any = ZoneInfo("Europe/Madrid")
except ZoneInfoNotFoundError:  # pragma: no cover — imagen sin base de zonas
    ZONA_PVPC = timezone(timedelta(hours=1))

#: Hora (de Madrid) desde la que se piden ya los precios de mañana. REE los
#: publica hacia las 20:15; el margen evita pedirlos justo antes.
PVPC_MANANA_DESDE = time_cls(20, 30)


def _ahora_pvpc() -> datetime:
    """Fecha y hora actuales en la zona del PVPC (punto de inyección de los tests)."""
    return datetime.now(ZONA_PVPC)

mcp = FastMCP(
    "publicdata",
    instructions="Datos públicos: meteorología, precio de la luz y avisos AEMET.",
    host=os.getenv("MCP_HOST", "0.0.0.0"),
    port=int(os.getenv("MCP_PORT", "8101")),
)


async def geocode_city(name: str) -> dict[str, Any]:
    """Geocodifica una ciudad (Open-Meteo). Devuelve candidatos con lat/lon."""
    params = {"name": name, "count": 5, "language": "es", "format": "json"}
    try:
        data = await _get_json(OPEN_METEO_GEO, params)
    except httpx.HTTPError as exc:
        return {"error": f"geocoding no disponible: {exc}"}
    results = [
        {
            "name": item.get("name"),
            "latitude": item.get("latitude"),
            "longitude": item.get("longitude"),
            "country": item.get("country"),
            "admin1": item.get("admin1"),
        }
        for item in data.get("results", []) or []
    ]
    if not results:
        return {"error": f"sin resultados de geocodificación para '{name}'"}
    return {"results": results}


async def get_weather_forecast(lat: float, lon: float, days: int = 3) -> dict[str, Any]:
    """Previsión diaria (Open-Meteo): temperaturas, precipitación y viento."""
    days = max(1, min(int(days), 16))
    params = {
        "latitude": lat,
        "longitude": lon,
        "forecast_days": days,
        "daily": ",".join(
            [
                "temperature_2m_max",
                "temperature_2m_min",
                "precipitation_probability_max",
                "precipitation_sum",
                "wind_speed_10m_max",
                "weather_code",
            ]
        ),
        "timezone": "auto",
    }
    try:
        data = await _get_json(OPEN_METEO_FORECAST, params)
    except httpx.HTTPError as exc:
        return {"error": f"Open-Meteo no disponible: {exc}"}
    daily = data.get("daily") or {}
    if not daily.get("time"):
        return {"error": "respuesta de Open-Meteo sin datos diarios"}

    def serie(clave: str, i: int) -> Any:
        """Indexa con seguridad: una serie ausente o corta no debe reventar."""
        valores = daily.get(clave) or []
        return valores[i] if i < len(valores) else None

    forecast = [
        {
            "date": daily["time"][i],
            "t_max_c": serie("temperature_2m_max", i),
            "t_min_c": serie("temperature_2m_min", i),
            "prob_precipitacion_pct": serie("precipitation_probability_max", i),
            "precipitacion_mm": serie("precipitation_sum", i),
            "viento_max_kmh": serie("wind_speed_10m_max", i),
            "weather_code": serie("weather_code", i),
        }
        for i in range(len(daily["time"]))
    ]
    return {
        "latitude": data.get("latitude"),
        "longitude": data.get("longitude"),
        "timezone": data.get("timezone"),
        "forecast": forecast,
        "fuente": "open-meteo.com",
    }


async def get_electricity_prices(date: str = "") -> dict[str, Any]:
    """Precio horario de la electricidad (PVPC) vía apidatos.ree.es.

    ``date`` en formato ISO (YYYY-MM-DD); vacío = hoy. API pública de
    Red Eléctrica, sin token.
    """
    # «Hoy» es el de Madrid: con el reloj UTC del contenedor, entre la
    # medianoche peninsular y la de UTC el día en curso pasaba por futuro.
    ahora = _ahora_pvpc()
    hoy = ahora.date()
    try:
        day = date_cls.fromisoformat(date) if date else hoy
    except ValueError:
        return {"error": f"fecha inválida: '{date}' (usa YYYY-MM-DD)", "reintentar": False}

    # REE publica el PVPC del día siguiente sobre las 20:15 CET. Pedir una
    # fecha sin publicar devolvía un críptico "formato inesperado" y el agente
    # se quedaba reintentando hasta agotar el presupuesto del turno, sin llegar
    # nunca a redactar el email. Se corta aquí, con una alternativa concreta.
    # Mañana sí se pide a partir de la publicación: cortar cualquier fecha
    # futura negaba por la tarde unos precios que REE ya tiene (justo los que
    # pide la demo: «el precio de la luz de mañana por la mañana»).
    manana_publicado = ahora.time() >= PVPC_MANANA_DESDE
    sin_publicar = {
        "error": (
            f"Los precios de {day.isoformat()} aún no están publicados: REE publica "
            "los del día siguiente a partir de las ~20:15 CET."
        ),
        "reintentar": False,
        "sugerencia": (
            f"NO repitas esta llamada. Usa get_electricity_prices('{hoy.isoformat()}') "
            "para los precios de hoy como referencia y dilo explícitamente al usuario."
        ),
    }
    if day > hoy + timedelta(days=1) or (day > hoy and not manana_publicado):
        return sin_publicar

    params = {
        "start_date": f"{day.isoformat()}T00:00",
        "end_date": f"{day.isoformat()}T23:59",
        "time_trunc": "hour",
    }
    try:
        data = await _get_json(REE_PRICES, params)
    except httpx.HTTPError as exc:
        # REE responde 502 a un día que aún no tiene: si se retrasa más allá de
        # PVPC_MANANA_DESDE, mañana sigue sin publicar (no es una caída de la API).
        if day > hoy and isinstance(exc, httpx.HTTPStatusError):
            return sin_publicar
        return {"error": f"API de REE no disponible: {exc}", "reintentar": False}

    try:
        pvpc = next(
            serie
            for serie in data.get("included", [])
            if "PVPC" in (serie.get("attributes", {}).get("title") or "").upper()
        )
        values = pvpc["attributes"]["values"]
    except (StopIteration, KeyError):
        return {
            "error": f"REE no tiene serie de precios para {day.isoformat()}",
            "reintentar": False,
            "sugerencia": "NO repitas esta llamada. Continúa sin ese dato y dilo al usuario.",
        }

    prices = [
        {"hora": item.get("datetime", "")[11:16], "eur_mwh": item.get("value")}
        for item in values
    ]
    if not prices:
        return {"error": "REE devolvió la serie PVPC vacía para esa fecha"}
    # Ojo con `valor or inf`: un precio de 0.0 EUR/MWh es falsy y salía como
    # la hora MÁS CARA. En España los precios cero y negativos son reales.
    con_valor = [p for p in prices if p["eur_mwh"] is not None]
    if not con_valor:
        return {"error": "REE devolvió la serie PVPC sin valores numéricos"}
    cheapest = min(con_valor, key=lambda p: p["eur_mwh"])
    priciest = max(con_valor, key=lambda p: p["eur_mwh"])
    return {
        "date": day.isoformat(),
        "unidad": "EUR/MWh",
        "precios": prices,
        "hora_mas_barata": cheapest,
        "hora_mas_cara": priciest,
        "fuente": "apidatos.ree.es (PVPC)",
    }


async def get_aemet_warnings(area: str = "esp") -> dict[str, Any]:
    """Avisos meteorológicos AEMET (stub). Requiere ``AEMET_API_KEY``.

    Sin clave devuelve un mensaje claro con instrucciones. Con clave hace
    la primera llamada del flujo OpenData (que devuelve la URL de datos).
    """
    # `area` se interpola en el PATH de la URL: sin validar permitía salirse
    # de la ruta prevista y colar query params por delante del api_key, que
    # viaja a la ruta resultante.
    if not AEMET_AREA.fullmatch(area or ""):
        return {"error": f"área inválida: '{area}' (usa un código como 'esp' o '61')"}
    api_key = os.getenv("AEMET_API_KEY", "").strip()
    if not api_key:
        return {
            "error": (
                "AEMET_API_KEY no configurada. Solicita una clave gratuita en "
                "https://opendata.aemet.es/centrodedescargas/altaUsuario y "
                "expórtala como variable de entorno AEMET_API_KEY."
            )
        }
    url = AEMET_WARNINGS.format(area=area)
    try:
        meta = await _get_json(url, {"api_key": api_key})
    except httpx.HTTPStatusError as exc:
        # NO interpolar `exc`: el mensaje de httpx incluye la URL completa
        # de la petición, con `?api_key=...`, y el resultado de la tool llega
        # al LLM, al chat y al log de auditoría.
        return {"error": f"AEMET OpenData no disponible: HTTP {exc.response.status_code}"}
    except httpx.HTTPError as exc:
        return {"error": f"AEMET OpenData no disponible: {type(exc).__name__}"}
    return {
        "area": area,
        "estado": meta.get("estado"),
        "datos_url": meta.get("datos"),
        "nota": "stub: descarga y parsing CAP pendientes",  # TODO(jairo)
    }


# Registro de tools MCP (el decorador conserva la función original,
# por eso los tests pueden llamarlas directamente).
mcp.tool()(geocode_city)
mcp.tool()(get_weather_forecast)
mcp.tool()(get_electricity_prices)
mcp.tool()(get_aemet_warnings)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")

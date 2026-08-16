"""Smoke tests del servidor publicdata (sin red: solo estructura)."""

import importlib.util
import sys
from pathlib import Path


def _load_server():
    path = Path(__file__).parent.parent / "server.py"
    spec = importlib.util.spec_from_file_location("publicdata_server_smoke", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_tools_registradas():
    server = _load_server()
    for tool in ("geocode_city", "get_weather_forecast",
                 "get_electricity_prices", "get_aemet_warnings"):
        assert callable(getattr(server, tool))


async def test_aemet_sin_clave_mensaje_claro(monkeypatch):
    monkeypatch.delenv("AEMET_API_KEY", raising=False)
    server = _load_server()
    result = await server.get_aemet_warnings()
    assert "AEMET_API_KEY" in result["error"]

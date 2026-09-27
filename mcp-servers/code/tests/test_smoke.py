"""Smoke tests del servidor code (sin red, sin git)."""

import importlib.util
import sys
from pathlib import Path


def _load_server(tmp_path, monkeypatch):
    monkeypatch.setenv("AM_CODE_WORKDIR", str(tmp_path))
    path = Path(__file__).parent.parent / "server.py"
    spec = importlib.util.spec_from_file_location("code_server_smoke", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_clone_host_denegado(tmp_path, monkeypatch):
    server = _load_server(tmp_path, monkeypatch)
    result = server.clone_repo("https://evil.example.com/x/y.git")
    assert "allowlist" in result["error"]


def test_analisis_basico_detecta_todo_y_secreto(tmp_path, monkeypatch):
    server = _load_server(tmp_path, monkeypatch)
    repo = tmp_path / "repo-demo"
    repo.mkdir()
    (repo / "main.py").write_text(
        '# TODO: arreglar\napi_key = "supersecreta12345"\n', encoding="utf-8"
    )
    result = server.run_static_analysis(str(repo))
    rules = {f["rule"] for f in result["findings"]}
    assert "todo-pendiente" in rules
    assert any(r.startswith("posible-secreto") for r in rules)


def test_delete_repo_solo_clones_repo_bajo_el_workdir(tmp_path, monkeypatch):
    """`delete_repo(workdir)` no debe borrar todos los clones de golpe."""
    server = _load_server(tmp_path, monkeypatch)
    clon = tmp_path / "repo-ok"
    clon.mkdir()
    assert "error" in server.delete_repo(str(tmp_path))
    assert "error" in server.delete_repo(str(tmp_path / "otra-cosa"))
    assert clon.is_dir()
    assert "borrado" in server.delete_repo(str(clon))
    assert not clon.exists()

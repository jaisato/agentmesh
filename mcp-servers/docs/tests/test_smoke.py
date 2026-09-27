"""Smoke tests del servidor docs (sin pandoc real)."""

import importlib.util
import sys
from pathlib import Path


def _load_server():
    path = Path(__file__).parent.parent / "server.py"
    spec = importlib.util.spec_from_file_location("docs_server_smoke", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_extract_text_txt(tmp_path, monkeypatch):
    monkeypatch.setenv("AM_DOCS_WORKDIR", str(tmp_path))
    server = _load_server()
    (tmp_path / "nota.txt").write_text("hola mundo", encoding="utf-8")
    result = server.extract_text("nota.txt")
    assert result["text"] == "hola mundo"


def test_path_traversal_denegado(tmp_path, monkeypatch):
    monkeypatch.setenv("AM_DOCS_WORKDIR", str(tmp_path / "safe"))
    (tmp_path / "safe").mkdir()
    server = _load_server()
    result = server.extract_text("../fuera.txt")
    assert "error" in result


def test_convert_document_invoca_pandoc_con_sandbox(tmp_path, monkeypatch):
    """Pandoc corre siempre con `--sandbox`: el documento es contenido hostil."""
    import subprocess

    monkeypatch.setenv("AM_DOCS_WORKDIR", str(tmp_path))
    server = _load_server()
    (tmp_path / "informe.md").write_text("![](/etc/passwd)", encoding="utf-8")
    comandos = []

    def fake_run(cmd, **kwargs):
        comandos.append(cmd)
        out = cmd[cmd.index("-o") + 1]
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("convertido")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(server.shutil, "which", lambda name: "/usr/bin/pandoc")
    monkeypatch.setattr(server.subprocess, "run", fake_run)
    assert "error" not in server.convert_document("informe.md", "docx")
    assert comandos and "--sandbox" in comandos[0]

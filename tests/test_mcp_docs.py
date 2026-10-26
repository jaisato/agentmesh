"""Servidor docs: extracción, conversión mockeada y anti path-traversal."""

import subprocess

from .conftest import load_mcp_server


def _server(tmp_path, monkeypatch):
    return load_mcp_server("docs", monkeypatch, {"AM_DOCS_WORKDIR": str(tmp_path)})


def test_extract_text_markdown(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    (tmp_path / "doc.md").write_text("# Título\n\nCuerpo del documento.", encoding="utf-8")
    result = server.extract_text("doc.md")
    assert "Cuerpo del documento" in result["text"]
    assert result["chars"] > 0


def test_extract_text_html_sin_scripts(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    (tmp_path / "p.html").write_text(
        "<html><head><style>x{}</style></head><body><h1>Hola</h1>"
        "<script>alert(1)</script><p>Contenido</p></body></html>",
        encoding="utf-8",
    )
    result = server.extract_text("p.html")
    assert "Hola" in result["text"]
    assert "Contenido" in result["text"]
    assert "alert" not in result["text"]


def test_path_traversal_denegado(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    result = server.extract_text("../../etc/passwd")
    assert "fuera del directorio permitido" in result["error"]


def test_convert_document_via_pandoc_mockeado(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    source = tmp_path / "informe.md"
    source.write_text("# Informe", encoding="utf-8")

    def fake_run(cmd, **kwargs):
        out = cmd[cmd.index("-o") + 1]
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("convertido")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(server.shutil, "which", lambda name: "/usr/bin/pandoc")
    monkeypatch.setattr(server.subprocess, "run", fake_run)
    result = server.convert_document("informe.md", "html")
    assert result["path_out"].endswith("informe.html")


def test_convert_document_sin_pandoc(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    (tmp_path / "x.md").write_text("hola", encoding="utf-8")
    monkeypatch.setattr(server.shutil, "which", lambda name: None)
    result = server.convert_document("x.md", "pdf")
    assert "pandoc" in result["error"]


def test_summarize_stub_estructura(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    (tmp_path / "acta.md").write_text("Reunión del equipo. " * 20, encoding="utf-8")
    result = server.summarize_stub("acta.md")
    assert result["tarea"] == "resumir"
    assert result["estructura_sugerida"]
    assert "LLM del agente" in result["nota"]
    assert not result["truncado"]


def test_convert_document_invoca_pandoc_con_sandbox(tmp_path, monkeypatch):
    """Sin `--sandbox`, un documento hostil hace que pandoc lea ficheros
    locales o descargue URLs al generar docx/odt/pdf."""
    server = _server(tmp_path, monkeypatch)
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
    for formato in ("docx", "odt", "pdf", "html"):
        result = server.convert_document("informe.md", formato)
        assert "error" not in result, result
    assert comandos and all("--sandbox" in cmd for cmd in comandos)


def test_convert_document_pasa_sandbox_a_pypandoc(tmp_path, monkeypatch):
    """La ruta pypandoc recibe el flag por `extra_args`."""
    import sys
    import types

    server = _server(tmp_path, monkeypatch)
    (tmp_path / "informe.md").write_text("# Informe", encoding="utf-8")
    llamadas = []

    def convert_file(source, to, outputfile=None, extra_args=None, **kwargs):
        llamadas.append({"to": to, "extra_args": list(extra_args or [])})
        with open(outputfile, "w", encoding="utf-8") as fh:
            fh.write("convertido")

    falso = types.ModuleType("pypandoc")
    falso.convert_file = convert_file
    monkeypatch.setitem(sys.modules, "pypandoc", falso)
    result = server.convert_document("informe.md", "docx")
    assert result["path_out"].endswith("informe.docx")
    assert llamadas == [{"to": "docx", "extra_args": ["--sandbox"]}]


def test_convert_document_nunca_pisa_conversiones_previas_ni_symlinks(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    (tmp_path / "informe.md").write_text("# Informe", encoding="utf-8")
    (tmp_path / "informe.html").write_text("original", encoding="utf-8")
    (tmp_path / "informe-convertido.html").write_text("segunda", encoding="utf-8")
    fuera = tmp_path.parent / f"{tmp_path.name}-fuera.html"
    (tmp_path / "informe-convertido-2.html").symlink_to(fuera)  # roto: exists() es False

    def fake_run(cmd, **kwargs):
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as fh:
            fh.write("nueva")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(server.shutil, "which", lambda name: "/usr/bin/pandoc")
    monkeypatch.setattr(server.subprocess, "run", fake_run)
    result = server.convert_document("informe.md", "html")
    assert result["path_out"].endswith("informe-convertido-3.html")
    assert (tmp_path / "informe.html").read_text(encoding="utf-8") == "original"
    assert (tmp_path / "informe-convertido.html").read_text(encoding="utf-8") == "segunda"
    assert not fuera.exists()

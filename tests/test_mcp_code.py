"""Servidor code: allowlist de hosts, análisis básico y priorización."""

from .conftest import load_mcp_server


def _server(tmp_path, monkeypatch):
    return load_mcp_server("code", monkeypatch, {
        "AM_CODE_WORKDIR": str(tmp_path),
        "AM_CODE_ALLOWED_HOSTS": "github.com,gitlab.com",
    })


def test_clone_host_fuera_de_allowlist(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    result = server.clone_repo("https://evil.example.com/malware.git")
    assert "allowlist" in result["error"]


def test_clone_esquema_no_https(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    result = server.clone_repo("git://github.com/x/y.git")
    assert "https" in result["error"]


def test_analisis_basico_detecta_hallazgos(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    repo = tmp_path / "repo-x"
    repo.mkdir()
    lines = ["def funcion_larga():"] + [f"    x{i} = {i}" for i in range(55)]
    (repo / "app.py").write_text(
        "# TODO: pendiente de revisar\n"
        "password = \"hunter2hunter2\"\n" + "\n".join(lines) + "\n",
        encoding="utf-8",
    )
    result = server.run_static_analysis(str(repo))
    rules = {f["rule"] for f in result["findings"]}
    assert "todo-pendiente" in rules
    assert any(r.startswith("posible-secreto") for r in rules)
    assert "funcion-larga" in rules
    assert result["summary"]["ficheros_python"] == 1


def test_propose_fixes_prioriza_criticos(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    repo = tmp_path / "repo-y"
    repo.mkdir()
    (repo / "s.py").write_text(
        "# TODO: algo\napi_key = 'clave-super-secreta-123'\n", encoding="utf-8"
    )
    result = server.propose_fixes(str(repo))
    assert result["priorizados"][0]["severity"] == "critical"
    assert "instruccion" in result


def test_analisis_fuera_del_workdir_denegado(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    result = server.run_static_analysis("/etc")
    assert "fuera del workdir" in result["error"]

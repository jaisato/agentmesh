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


def test_symlink_del_repo_no_filtra_ficheros_de_fuera(tmp_path, monkeypatch):
    """Un repo hostil apuntaba fuera del workdir con un symlink.

    ``rglob`` + ``read_text`` lo seguían, y las líneas que casaban el patrón
    de TODO acababan citadas literalmente en los hallazgos.
    """
    server = _server(tmp_path, monkeypatch)
    secreto = tmp_path / "fuera.txt"
    secreto.write_text("# TODO: password = 'SuperSecreto123'\n", encoding="utf-8")

    repo = tmp_path / "repo-symlink"
    repo.mkdir()
    (repo / "legitimo.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "robo.py").symlink_to(secreto)

    result = server.run_static_analysis(str(repo))
    volcado = str(result["findings"])
    assert "SuperSecreto123" not in volcado
    assert "robo.py" not in volcado
    assert result["summary"]["ficheros_python"] == 1


def test_los_clones_viejos_se_desalojan(tmp_path, monkeypatch):
    """Sin recolección, unos pocos clones llenaban el tmpfs de 256 MB."""
    server = _server(tmp_path, monkeypatch)
    monkeypatch.setenv("AM_CODE_WORKDIR_QUOTA_MB", "0.05")

    viejo = tmp_path / "repo-viejo"
    viejo.mkdir()
    (viejo / "grande.py").write_text("x" * 80_000, encoding="utf-8")

    server._evict_old_clones(0.01)
    assert not viejo.exists(), "el clon antiguo debería haberse desalojado"


def test_delete_repo_solo_dentro_del_workdir(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    repo = tmp_path / "repo-borrable"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

    assert "borrado" in server.delete_repo(str(repo))
    assert not repo.exists()
    assert "fuera del workdir" in server.delete_repo("/etc")["error"]


def test_timeout_de_un_analizador_no_se_confunde_con_escaneo_limpio(tmp_path, monkeypatch):
    """`SubprocessError` incluye `TimeoutExpired`: se tragaba en silencio."""
    import subprocess

    server = _server(tmp_path, monkeypatch)
    repo = tmp_path / "repo-timeout"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

    monkeypatch.setattr(server.shutil, "which", lambda name: f"/usr/bin/{name}")

    def expira(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="ruff", timeout=120)

    monkeypatch.setattr(server.subprocess, "run", expira)
    result = server.run_static_analysis(str(repo))
    assert result["analisis_completo"] is False
    assert any("tiempo" in f["motivo"] for f in result["tools_fallidas"])


def test_delete_repo_no_borra_el_workdir_ni_nada_que_no_sea_un_clon(tmp_path, monkeypatch):
    """`is_relative_to` acepta la propia raíz: `delete_repo(workdir)` borraba
    todos los clones de golpe."""
    server = _server(tmp_path, monkeypatch)
    clon = tmp_path / "repo-vivo"
    (clon / "sub").mkdir(parents=True)
    (clon / "sub" / "a.py").write_text("x = 1\n", encoding="utf-8")
    otro = tmp_path / "datos-ajenos"
    otro.mkdir()

    for objetivo in (tmp_path, tmp_path / ".", clon / "sub", otro, tmp_path / "repo-vivo" / ".."):
        result = server.delete_repo(str(objetivo))
        assert "error" in result, objetivo
        assert "repo-" in result["error"], result
    assert tmp_path.is_dir() and clon.is_dir() and otro.is_dir()
    assert (clon / "sub" / "a.py").exists()

    # Un clon legítimo sigue pudiéndose borrar, también por ruta relativa
    # con un `..` que resuelva a él.
    assert "borrado" in server.delete_repo(str(otro / ".." / "repo-vivo"))
    assert not clon.exists()
    # Y uno inexistente con el nombre correcto se informa, no se inventa.
    assert "no existe" in server.delete_repo(str(tmp_path / "repo-fantasma"))["error"]


def test_la_cache_de_analisis_no_crece_sin_limite(tmp_path, monkeypatch):
    """Cada clon tiene ruta única y la caché de `propose_fixes` no purgaba nada.

    Los clones se desalojan o se borran, pero su análisis seguía en memoria:
    el proceso crecía con cada repo analizado hasta el `mem_limit`.
    """
    server = _server(tmp_path, monkeypatch)
    rutas = []
    for i in range(server.MAX_CACHED_ANALYSES + 4):
        repo = tmp_path / f"repo-{i:02d}"
        repo.mkdir()
        (repo / "a.py").write_text("# TODO: algo\n", encoding="utf-8")
        server.propose_fixes(str(repo))
        rutas.append(str(repo.resolve()))
    assert len(server._ANALYSIS_CACHE) == server.MAX_CACHED_ANALYSES
    # Se conservan los más recientes.
    assert list(server._ANALYSIS_CACHE) == rutas[-server.MAX_CACHED_ANALYSES:]

    # Un clon borrado sale de la caché al momento...
    assert "borrado" in server.delete_repo(rutas[-1])
    assert rutas[-1] not in server._ANALYSIS_CACHE
    # ...y uno desaparecido por otra vía (desalojo), en el siguiente análisis.
    import shutil

    shutil.rmtree(rutas[-2])
    nuevo = tmp_path / "repo-nuevo"
    nuevo.mkdir()
    (nuevo / "b.py").write_text("x = 1\n", encoding="utf-8")
    server.propose_fixes(str(nuevo))
    assert rutas[-2] not in server._ANALYSIS_CACHE
    assert str(nuevo.resolve()) in server._ANALYSIS_CACHE


def test_la_cache_de_analisis_sigue_reutilizando_un_repo_sin_cambios(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    repo = tmp_path / "repo-z"
    repo.mkdir()
    (repo / "s.py").write_text("# TODO: algo\n", encoding="utf-8")
    llamadas = []
    original = server.run_static_analysis

    def contar(path):
        llamadas.append(path)
        return original(path)

    monkeypatch.setattr(server, "run_static_analysis", contar)
    server.propose_fixes(str(repo))
    server.propose_fixes(str(repo))
    assert len(llamadas) == 1

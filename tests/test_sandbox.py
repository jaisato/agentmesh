"""Sandbox de ejecución de código: política, validación previa y runners.

Sin Docker: el backend ``subprocess`` se ejecuta de verdad (es un
intérprete hijo con ``resource`` limits) y el backend ``docker`` se prueba
con el lanzador de procesos simulado, comprobando la línea de ``docker
run`` que impone la política. La integración real con Docker está en
``test_run_python_tool.py`` y se omite sin un daemon usable.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys

import pytest

from agentmesh.config import Settings
from agentmesh.tools import sandbox
from agentmesh.tools.sandbox import (
    BLOCKED_IMPORTS,
    DEFAULT_ALLOWED_IMPORTS,
    EXIT_TIMEOUT,
    MAX_CODE_CHARS,
    CommandOutput,
    SandboxConfigError,
    SandboxPolicy,
    SandboxResult,
    SandboxRunner,
    SandboxViolation,
    docker_available,
    parse_allowed_imports,
    validate_code,
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="el sandbox usa grupos de procesos y señales POSIX"
)


def _subprocess_runner(**overrides) -> SandboxRunner:
    params = {"backend": "subprocess", "timeout_s": 2.0, "memory_mb": 256}
    params.update(overrides)
    return SandboxRunner(SandboxPolicy(**params))


# ----------------------------------------------------------------------
# Política
# ----------------------------------------------------------------------
def test_la_politica_por_defecto_es_valida_y_cerrada():
    policy = SandboxPolicy()
    policy.validate()
    vista = policy.describe()
    assert vista["network"] == "none"
    assert vista["read_only_fs"] is True
    assert vista["user"] == "65534:65534"
    assert "json" in vista["allowed_imports"] and "os" not in vista["allowed_imports"]


@pytest.mark.parametrize(
    "cambio,motivo",
    [
        ({"backend": "firecracker"}, "AM_SANDBOX_BACKEND"),
        ({"network_disabled": False}, "red"),
        ({"read_only_fs": False}, "solo lectura"),
        ({"timeout_s": 0}, "AM_SANDBOX_TIMEOUT_S"),
        ({"timeout_s": float("inf")}, "AM_SANDBOX_TIMEOUT_S"),
        ({"timeout_s": 10_000}, "AM_SANDBOX_TIMEOUT_S"),
        ({"cpus": 0}, "AM_SANDBOX_CPUS"),
        ({"cpus": 64}, "AM_SANDBOX_CPUS"),
        ({"memory_mb": 8}, "AM_SANDBOX_MEMORY_MB"),
        ({"memory_mb": 1 << 20}, "AM_SANDBOX_MEMORY_MB"),
        ({"pids": 0}, "AM_SANDBOX_PIDS"),
        ({"pids": 1 << 16}, "AM_SANDBOX_PIDS"),
        ({"max_output_chars": 10}, "AM_SANDBOX_MAX_OUTPUT_CHARS"),
        ({"tmpfs_mb": 0}, "tmpfs"),
        ({"tmpfs_mb": 100_000}, "tmpfs"),
        ({"max_capture_bytes": 10}, "captura"),
        ({"image": "-rm"}, "AM_SANDBOX_IMAGE"),
        ({"image": "python:3.12 slim"}, "AM_SANDBOX_IMAGE"),
        ({"image": ""}, "AM_SANDBOX_IMAGE"),
        ({"user": "root"}, "root"),
        ({"user": "0:0"}, "root"),
        ({"user": "1000:0"}, "root"),
        ({"allowed_imports": frozenset({"json", "os"})}, "bloqueados"),
        ({"allowed_imports": frozenset({"urllib.request"})}, "bloqueados"),
    ],
)
def test_una_politica_relajada_o_absurda_no_arranca(cambio, motivo):
    with pytest.raises(SandboxConfigError, match=motivo):
        SandboxPolicy(**cambio).validate()


def test_el_runner_valida_la_politica_al_construirse():
    with pytest.raises(SandboxConfigError):
        SandboxRunner(SandboxPolicy(network_disabled=False))


def test_la_politica_se_lee_de_settings_normalizando():
    settings = Settings(
        sandbox_backend=" Docker ",
        sandbox_image=" python:3.12-slim ",
        sandbox_timeout_s=5,
        sandbox_memory_mb=128,
        sandbox_cpus=0.5,
        sandbox_pids=16,
        sandbox_max_output_chars=500,
        sandbox_allowed_imports="json, math,,statistics ",
    )
    policy = SandboxPolicy.from_settings(settings)
    assert policy.backend == "docker"
    assert policy.image == "python:3.12-slim"
    assert policy.timeout_s == 5.0 and policy.memory_mb == 128 and policy.cpus == 0.5
    assert policy.pids == 16 and policy.max_output_chars == 500
    assert policy.allowed_imports == frozenset({"json", "math", "statistics"})


def test_settings_invalidos_fallan_cerrado():
    with pytest.raises(SandboxConfigError):
        SandboxPolicy.from_settings(Settings(sandbox_allowed_imports="json,subprocess"))
    with pytest.raises(SandboxConfigError):
        SandboxPolicy.from_settings(Settings(sandbox_backend="vm"))


def test_parse_allowed_imports():
    assert parse_allowed_imports("") is DEFAULT_ALLOWED_IMPORTS
    assert parse_allowed_imports("   ") is DEFAULT_ALLOWED_IMPORTS
    assert parse_allowed_imports("*") is None
    assert parse_allowed_imports("a, b.c ,") == frozenset({"a", "b.c"})
    # Los bloqueados nunca forman parte de la lista por defecto.
    assert not DEFAULT_ALLOWED_IMPORTS & BLOCKED_IMPORTS


# ----------------------------------------------------------------------
# Validación estática
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    "codigo",
    [
        "import json\nprint(json.dumps({'a': 1}))",
        "from collections import Counter\nprint(Counter('abc'))",
        "import urllib.parse\nprint(urllib.parse.quote('a b'))",
        "from urllib import parse\nprint(parse.quote('a'))",
        "from __future__ import annotations\nprint(1)",
        "d = {'clave': 1, 'otra': 2}\nprint(sum(d.values()))",
        "class A:\n    def m(self):\n        return 'A'\nprint(A().m())",
        "print(f'{2 + 2} y {len(\"abc\")}')",  # f-strings (no .format)
        "print('hola'.upper())",
    ],
)
def test_codigo_legitimo_pasa(codigo):
    validate_code(codigo)


@pytest.mark.parametrize(
    "codigo,motivo",
    [
        ("", "no hay código"),
        ("   \n", "no hay código"),
        ("x" * (MAX_CODE_CHARS + 1), "supera"),
        ("print('a\x00b')", "nulos"),
        ("def (:", "sintaxis"),
        ("import os", "bloqueado: 'os'"),
        ("import os.path", "bloqueado: 'os.path'"),
        ("from os import path", "bloqueado: 'os.path'"),
        ("import subprocess as sp", "bloqueado: 'subprocess'"),
        ("import socket", "bloqueado: 'socket'"),
        ("import urllib.request", "bloqueado"),
        ("from urllib import request", "bloqueado: 'urllib.request'"),
        ("from urllib import *", "no permitido: 'urllib'"),
        ("import urllib", "no permitido: 'urllib'"),
        ("import importlib", "bloqueado"),
        ("import ctypes", "bloqueado"),
        ("import pathlib", "bloqueado"),
        ("import sys", "bloqueado"),
        ("import threading", "no permitido: 'threading'"),
        ("from . import x", "relativo"),
        ("from .. import x", "relativo"),
        ("__import__('os')", "'__import__'"),
        ("eval('1')", "'eval'"),
        ("exec('1')", "'exec'"),
        ("open('/etc/passwd')", "'open'"),
        ("getattr(1, 'real')", "'getattr'"),
        ("print(__builtins__)", "'__builtins__'"),
        ("().__class__.__bases__[0].__subclasses__()", "'__(class|bases|subclasses)__'"),
        ("print((lambda: 1).__globals__)", "'__globals__'"),
        ("import random\nrandom._os.system('id')", "'_os'"),
        ("import io\nio.open('x')", "'open'"),
        ("def f():\n    pass\nprint(f.__code__)", "'__code__'"),
        ("import operator\noperator.attrgetter('__class__')(1)", "'__class__'"),
        ("x = ' __subclasses__ '", "'__subclasses__'"),
        ("x = 'f_globals'", "'f_globals'"),
        # Builtins de reflexión y de site (BLOCKED_NAMES nuevos).
        ("type('X', (object,), {})", "'type'"),
        ("setattr(o, 'a', 1)", "'setattr'"),
        ("delattr(o, 'a')", "'delattr'"),
        ("locals()", "'locals'"),
        ("credits", "'credits'"),
        ("license()", "'license'"),
        ("copyright", "'copyright'"),
        ("help(str)", "'help'"),
        ("exit()", "'exit'"),
        ("quit()", "'quit'"),
        # Atributos nuevos de las fugas por tipos/métodos.
        ("int.__base__", "'__base__'"),
        ("list.__class_getitem__", "'__class_getitem__'"),
        ("f.__func__", "'__func__'"),
        ("m.__self__", "'__self__'"),
        # .format / .format_map: '{0.__class__}'.format(()) alcanza un atributo.
        ("'{0.__class__}'.format(())", "'format'"),
        ("'{}'.format_map({})", "'format_map'"),
        # Name-mangling: credits._Printer__filenames (lee un fichero del host).
        ("credits._Printer__filenames", "name-mangling"),
        ("obj._Clase__secreto", "name-mangling"),
        # Dunders dentro de cadenas que no estaban en la lista exacta.
        ("x = '__sizeof__'", "dunder"),
        ("x = '{0.__class__}'", "dunder"),
        ("x = 'fuga __mro__ fuga'", "dunder"),
    ],
)
def test_codigo_peligroso_se_rechaza_antes_de_ejecutar(codigo, motivo):
    with pytest.raises(SandboxViolation, match=motivo):
        validate_code(codigo)


def test_la_lista_de_imports_de_la_politica_manda():
    numpy_ok = SandboxPolicy(allowed_imports=frozenset({"numpy", "json"}))
    validate_code("import numpy.linalg\nimport json", numpy_ok)
    with pytest.raises(SandboxViolation, match="no permitido: 'math'"):
        validate_code("import math", numpy_ok)


def test_con_asterisco_todo_salvo_lo_bloqueado():
    todo = SandboxPolicy(allowed_imports=None)
    validate_code("import threading\nimport xml.etree.ElementTree", todo)
    with pytest.raises(SandboxViolation, match="bloqueado"):
        validate_code("import socket", todo)
    with pytest.raises(SandboxViolation, match="bloqueado"):
        validate_code("import os", todo)


def test_el_error_de_sintaxis_indica_la_linea():
    with pytest.raises(SandboxViolation, match="línea 2"):
        validate_code("x = 1\nif x\n    pass")


# ----------------------------------------------------------------------
# Resultado
# ----------------------------------------------------------------------
def test_el_resultado_para_el_llm_solo_lleva_lo_que_hay():
    ok = SandboxResult(ok=True, exit_code=0, stdout="4\n", stderr="", backend="x", duration_s=0.1)
    assert ok.to_dict() == {
        "ok": True, "exit_code": 0, "stdout": "4\n", "stderr": "", "backend": "x",
        "duration_s": 0.1,
    }
    assert ok.summary().startswith("[OK] exit=0 backend=x")
    fallo = SandboxResult.failure("sin docker", backend="docker")
    assert fallo.to_dict()["error"] == "sin docker" and fallo.ok is False
    assert fallo.summary() == "[ERROR] sin docker"
    expirado = SandboxResult(
        ok=False, exit_code=EXIT_TIMEOUT, stdout="", stderr="", backend="x",
        duration_s=1, timed_out=True, truncated=True, error="tiempo",
    )
    assert expirado.to_dict()["timed_out"] is True and expirado.to_dict()["truncated"] is True


def test_truncado_conserva_la_cabeza_de_stdout_y_la_cola_de_stderr():
    texto, cortado = sandbox._truncate("a" * 10, 20, keep_tail=False)
    assert (texto, cortado) == ("a" * 10, False)
    cabeza, cortado = sandbox._truncate("0123456789", 4, keep_tail=False)
    assert cortado and cabeza.startswith("0123") and "truncado: 10" in cabeza
    cola, cortado = sandbox._truncate("0123456789", 4, keep_tail=True)
    assert cortado and cola.endswith("6789") and "truncado: 10" in cola


# ----------------------------------------------------------------------
# Backend subprocess (real)
# ----------------------------------------------------------------------
def test_subprocess_ejecuta_y_captura_stdout():
    result = _subprocess_runner().run("import math\nprint(round(math.pi, 2))")
    assert result.ok and result.exit_code == 0
    assert result.stdout == "3.14\n" and result.stderr == ""
    assert result.backend == "subprocess" and result.error is None
    assert result.duration_s > 0


def test_subprocess_el_codigo_corre_sin_las_variables_de_la_app(monkeypatch):
    """Lo que ve el hijo es el entorno mínimo y un cwd temporal, no los de la app."""
    monkeypatch.setenv("AM_APPROVAL_SECRET", "secreto-que-no-debe-verse")
    monkeypatch.setenv("AM_LLM_API_KEY", "clave-que-no-debe-verse")
    capturado: dict = {}
    original = sandbox._run_command

    def espia(argv, **kwargs):
        capturado.update(kwargs, argv=argv)
        return original(argv, **kwargs)

    monkeypatch.setattr(sandbox, "_run_command", espia)
    result = _subprocess_runner().run("print('ok')")
    assert result.ok
    entorno = capturado["env"]
    assert "AM_APPROVAL_SECRET" not in entorno and "AM_LLM_API_KEY" not in entorno
    assert set(entorno) == {"PATH", "LANG", "LC_ALL", "HOME", "TMPDIR"}
    assert entorno["HOME"] == entorno["TMPDIR"] == capturado["cwd"]
    assert not os.path.exists(capturado["cwd"]), "el cwd temporal se borra al terminar"
    assert capturado["argv"][:2] == [sys.executable, "-I"], "intérprete aislado"
    assert capturado["stdin"] == b"print('ok')"


def test_run_command_pasa_exactamente_el_entorno_indicado(monkeypatch):
    monkeypatch.setenv("AM_APPROVAL_SECRET", "secreto-que-no-debe-verse")
    salida = sandbox._run_command(
        [sys.executable, "-I", "-c", "import os, json; print(json.dumps(dict(os.environ)))"],
        stdin=b"", timeout_s=10, cwd=None, max_capture=1 << 16,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
    )
    assert salida.exit_code == 0 and not salida.timed_out
    entorno = salida.stdout.decode()
    assert "AM_APPROVAL_SECRET" not in entorno and '"LANG": "C.UTF-8"' in entorno


def test_subprocess_error_del_codigo_vuelve_como_traceback_limpio():
    result = _subprocess_runner().run("x = 1\nraise ValueError('boom')")
    assert not result.ok and result.exit_code == 1 and result.error is None
    assert "ValueError: boom" in result.stderr
    assert '"<sandbox>", line 2' in result.stderr
    assert "<string>" not in result.stderr, "los frames del arranque no se enseñan"


def test_subprocess_exit_code_del_codigo_se_respeta():
    result = _subprocess_runner().run("raise SystemExit(3)")
    assert result.exit_code == 3 and not result.ok and result.error is None


def test_subprocess_timeout_mata_el_proceso_y_conserva_lo_impreso():
    result = _subprocess_runner(timeout_s=1.0).run("import time\nprint('antes')\ntime.sleep(30)")
    assert result.timed_out and not result.ok
    assert result.exit_code == EXIT_TIMEOUT
    assert "tiempo máximo (1 s)" in result.error
    assert result.stdout == "antes\n"
    assert result.duration_s < 5


def test_subprocess_bucle_de_cpu_tambien_expira():
    result = _subprocess_runner(timeout_s=1.0).run("while True:\n    pass")
    assert result.timed_out and result.exit_code == EXIT_TIMEOUT
    assert result.duration_s < 5


def test_subprocess_limite_de_memoria():
    result = _subprocess_runner(memory_mb=128).run("x = bytearray(600 * 1024 * 1024)\nprint(1)")
    assert not result.ok
    assert "MemoryError" in result.stderr or result.error


def test_subprocess_salida_desbordada_mata_y_trunca():
    runner = _subprocess_runner(max_capture_bytes=4096, max_output_chars=200)
    result = runner.run("print('x' * 100_000)")
    assert not result.ok and result.truncated
    assert "más de 4096 bytes" in result.error
    assert len(result.stdout) < 300


def test_subprocess_trunca_la_salida_larga_para_el_llm():
    runner = _subprocess_runner(max_output_chars=200)
    result = runner.run("print('y' * 1000)")
    assert result.ok and result.truncated
    assert "truncado: 1001" in result.stdout and len(result.stdout) < 300


def test_subprocess_el_codigo_rechazado_no_se_ejecuta(monkeypatch):
    def no_debe_llamarse(*args, **kwargs):
        raise AssertionError("se intentó lanzar un proceso con código rechazado")

    monkeypatch.setattr(sandbox, "_run_command", no_debe_llamarse)
    result = _subprocess_runner().run("import os\nos.system('id')")
    assert not result.ok and result.backend == "-"
    assert "rechazado por la política" in result.error and "'os'" in result.error


def test_subprocess_fallo_al_lanzar_vuelve_como_resultado(monkeypatch):
    monkeypatch.setattr(sandbox, "_run_command", lambda *a, **k: (_ for _ in ()).throw(
        OSError("no hay intérprete")
    ))
    result = _subprocess_runner().run("print(1)")
    assert not result.ok and "fallo al lanzar el sandbox" in result.error
    assert "OSError" in result.error


def test_subprocess_el_backend_se_resuelve_una_vez_y_avisa(caplog):
    runner = _subprocess_runner()
    with caplog.at_level("WARNING"):
        assert runner.resolve_backend() == "subprocess"
        assert runner.resolve_backend() == "subprocess"
    assert sum("aislamiento reducido" in r.message for r in caplog.records) == 1


async def test_arun_no_bloquea_el_event_loop():
    result = await _subprocess_runner().arun("print(2 + 2)")
    assert result.ok and result.stdout == "4\n"


# ----------------------------------------------------------------------
# Defensa en profundidad del arranque: __builtins__ mínimo curado
#
# Se ejecuta SALTÁNDOSE validate_code a propósito (igual que el test de
# integración docker usa ``_run_docker`` directo): demuestra que, aunque un
# vector burlara la validación estática, el arranque no da acceso. El fichero
# marcador es benigno y su contenido NUNCA se imprime: se compara con assert.
# ----------------------------------------------------------------------
_TOKEN = "MARCADOR-BENIGNO-no-debe-filtrarse"


def _ejecuta_sin_validar(code: str, **overrides) -> SandboxResult:
    runner = _subprocess_runner(**overrides)
    return runner._to_result(runner._run_subprocess(code), "subprocess", 0.0)


def _marcador(tmp_path) -> str:
    ruta = tmp_path / "marcador.txt"
    ruta.write_text(_TOKEN, encoding="utf-8")
    return str(ruta)


def test_el_arranque_ejecuta_codigo_legitimo_con_builtins_curados():
    res = _ejecuta_sin_validar(
        "import json\nclass A:\n    def m(self):\n        return 7\n"
        "print(json.dumps([len('abc'), sum([1, 2]), A().m()]))\n"
    )
    assert res.ok and res.stdout.strip() == "[3, 3, 7]", (res.stdout, res.stderr)


def test_el_arranque_sigue_permitiendo_los_imports_de_la_allowlist():
    res = _ejecuta_sin_validar("import math\nprint(round(math.pi, 2))")
    assert res.ok and res.stdout.strip() == "3.14", (res.stdout, res.stderr)


@pytest.mark.parametrize("nombre", [
    "open", "getattr", "setattr", "delattr", "type", "vars", "globals", "locals",
    "eval", "exec", "compile", "input", "breakpoint", "memoryview",
    "help", "exit", "quit", "credits", "license", "copyright",
])
def test_builtin_peligroso_ausente_del_arranque(nombre):
    res = _ejecuta_sin_validar(
        f"try:\n    {nombre}\n    print('PRESENTE')\nexcept NameError:\n    print('AUSENTE')\n"
    )
    assert res.stdout.strip() == "AUSENTE", (nombre, res.stdout, res.stderr)


def test_el_arranque_no_abre_ficheros_aunque_se_salte_la_validacion(tmp_path):
    ruta = _marcador(tmp_path)
    res = _ejecuta_sin_validar(
        f"try:\n    print('LEAK', open({ruta!r}).read())\nexcept Exception:\n    print('SAFE')\n"
    )
    assert res.stdout.strip() == "SAFE"
    assert _TOKEN not in res.stdout and "LEAK" not in res.stdout


@pytest.mark.parametrize("printer", ["credits", "license", "copyright"])
def test_el_printer_de_site_no_lee_ficheros_del_host(printer, tmp_path):
    """Vector ``_Printer__filenames``: sin ``credits``/``license``/``copyright``
    en los builtins curados, reasignar sus ficheros y llamarlos no filtra nada.
    """
    ruta = _marcador(tmp_path)
    res = _ejecuta_sin_validar(
        f"try:\n    {printer}._Printer__filenames=[{ruta!r}]\n"
        f"    {printer}._Printer__data=None\n    {printer}()\n    print('LEAK')\n"
        f"except Exception:\n    print('SAFE')\n"
    )
    assert res.stdout.strip() == "SAFE"
    assert _TOKEN not in res.stdout and "LEAK" not in res.stdout


@pytest.mark.parametrize("vector", ["import os", "import socket", "__import__('os')"])
def test_el_arranque_bloquea_los_imports_peligrosos(vector):
    res = _ejecuta_sin_validar(
        f"try:\n    {vector}\n    print('LEAK')\nexcept ImportError:\n    print('SAFE')\n"
    )
    assert res.stdout.strip() == "SAFE", (vector, res.stdout, res.stderr)


# ----------------------------------------------------------------------
# Backend docker (lanzador simulado)
# ----------------------------------------------------------------------
class _DockerFalso:
    """Sustituye ``_run_command``: registra las llamadas y responde lo pedido."""

    def __init__(self, *respuestas: CommandOutput):
        self.respuestas = list(respuestas)
        self.llamadas: list[dict] = []

    def __call__(self, argv, **kwargs):
        self.llamadas.append({"argv": argv, **kwargs})
        if not self.respuestas:
            return CommandOutput(exit_code=0, stdout=b"", stderr=b"")
        return self.respuestas.pop(0)


def _docker_runner(monkeypatch, *respuestas, backend="docker", probe=True, **overrides):
    falso = _DockerFalso(*respuestas)
    monkeypatch.setattr(sandbox, "_run_command", falso)
    params = {"backend": backend, "timeout_s": 3.0}
    params.update(overrides)
    runner = SandboxRunner(SandboxPolicy(**params), docker_probe=lambda: probe)
    return runner, falso


def test_docker_run_aplica_toda_la_politica(monkeypatch):
    runner, falso = _docker_runner(
        monkeypatch, CommandOutput(exit_code=0, stdout=b"4\n", stderr=b""),
        memory_mb=256, cpus=0.5, pids=32, tmpfs_mb=16, image="python:3.12-slim",
    )
    result = runner.run("print(2 + 2)")
    assert result.ok and result.stdout == "4\n" and result.backend == "docker"
    [llamada] = falso.llamadas
    argv = llamada["argv"]
    assert argv[:4] == ["docker", "run", "--rm", "-i"]
    assert argv[argv.index("--name") + 1].startswith("agentmesh-sandbox-")
    for flag, valor in [
        ("--network", "none"), ("--tmpfs", "/tmp:rw,noexec,nosuid,size=16m"),
        ("--workdir", "/tmp"), ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"), ("--user", "65534:65534"),
        ("--pids-limit", "32"), ("--memory", "256m"), ("--cpus", "0.5"),
        ("--pull", "never"), ("--label", "agentmesh.sandbox=1"),
    ]:
        assert argv[argv.index(flag) + 1] == valor, flag
    assert "--read-only" in argv
    assert "-v" not in argv and "--volume" not in argv and "--mount" not in argv
    # Imagen, intérprete aislado y arranque al final; el código NO va en la
    # línea de comandos (ni en un volumen): entra por stdin.
    imagen = argv.index("python:3.12-slim")
    assert argv[imagen + 1:imagen + 4] == ["python3", "-I", "-c"]
    assert len(argv) == imagen + 5, "el arranque es el último argumento"
    assert "print(2 + 2)" not in " ".join(argv)
    assert llamada["stdin"] == b"print(2 + 2)"
    # El cliente espera el timeout del código más el margen de arranque.
    assert llamada["timeout_s"] == pytest.approx(3.0 + sandbox.DOCKER_STARTUP_GRACE_S)
    # El CLI necesita su entorno (contexto/socket): no se le recorta.
    assert llamada["env"] is None


def test_docker_el_arranque_arma_la_alarma_y_los_limites(monkeypatch):
    runner, falso = _docker_runner(monkeypatch, timeout_s=2.5, memory_mb=128, pids=8)
    runner.run("print(1)")
    arranque = falso.llamadas[0]["argv"][-1]
    # Los valores de la política viajan en la cabecera; el cuerpo los usa.
    assert f"_MEM = {128 * 1024 * 1024}\n" in arranque
    assert "_CPU = 4\n" in arranque and "_PIDS = 8\n" in arranque
    assert "_ALARM = 3\n" in arranque and f"_EXIT_TIMEOUT = {EXIT_TIMEOUT}\n" in arranque
    assert "signal.alarm(_ALARM)" in arranque
    assert "_limites(_MEM, _CPU, _PIDS, _FSIZE)" in arranque
    assert "os._exit(_EXIT_TIMEOUT)" in arranque


def test_docker_timeout_destruye_el_contenedor_aparte(monkeypatch):
    runner, falso = _docker_runner(
        monkeypatch, CommandOutput(exit_code=EXIT_TIMEOUT, stdout=b"", stderr=b"", timed_out=True),
    )
    result = runner.run("while True: pass")
    assert result.timed_out and result.exit_code == EXIT_TIMEOUT
    assert "tiempo máximo (3 s)" in result.error
    assert len(falso.llamadas) == 2
    nombre = falso.llamadas[0]["argv"][falso.llamadas[0]["argv"].index("--name") + 1]
    assert falso.llamadas[1]["argv"] == ["docker", "rm", "-f", nombre]


def test_docker_salida_desbordada_tambien_destruye_el_contenedor(monkeypatch):
    runner, falso = _docker_runner(
        monkeypatch, CommandOutput(exit_code=-9, stdout=b"x" * 100, stderr=b"", overflowed=True),
    )
    result = runner.run("print('x' * 10**9)")
    assert not result.ok and result.truncated and "bytes de salida" in result.error
    assert len(falso.llamadas) == 2 and falso.llamadas[1]["argv"][:3] == ["docker", "rm", "-f"]


def test_docker_expira_por_si_solo_con_la_alarma(monkeypatch):
    """El contenedor sale con 124 (alarma del arranque) sin que el cliente lo mate."""
    runner, falso = _docker_runner(
        monkeypatch, CommandOutput(exit_code=EXIT_TIMEOUT, stdout=b"antes\n", stderr=b""),
    )
    result = runner.run("print('antes')\nwhile True: pass")
    assert result.timed_out and result.stdout == "antes\n"
    assert len(falso.llamadas) == 1, "no hacía falta docker rm: el contenedor ya murió"


def test_docker_fallo_del_daemon_no_se_confunde_con_un_error_del_codigo(monkeypatch):
    runner, _ = _docker_runner(
        monkeypatch,
        CommandOutput(
            exit_code=125, stdout=b"",
            stderr=b"docker: Error response from daemon: No such image: python:3.12-slim.\n",
        ),
    )
    result = runner.run("print(1)")
    assert not result.ok and "fallo del sandbox docker (exit 125)" in result.error
    assert "No such image" in result.error


def test_docker_muerte_por_senal_se_explica(monkeypatch):
    runner, _ = _docker_runner(monkeypatch, CommandOutput(exit_code=137, stdout=b"", stderr=b""))
    result = runner.run("x = [0] * 10**12")
    assert not result.ok and result.exit_code == 137
    assert "SIGKILL" in result.error and "memoria" in result.error


def test_docker_sigalrm_sin_handler_cuenta_como_timeout(monkeypatch):
    runner, _ = _docker_runner(monkeypatch, CommandOutput(exit_code=142, stdout=b"", stderr=b""))
    result = runner.run("while True: pass")
    assert result.timed_out and result.exit_code == EXIT_TIMEOUT


def test_docker_exigido_sin_daemon_no_degrada(monkeypatch, caplog):
    runner, falso = _docker_runner(monkeypatch, probe=False)
    with caplog.at_level("ERROR"):
        result = runner.run("print(1)")
    assert not result.ok and "exige Docker" in result.error
    assert falso.llamadas == [], "sin aislamiento no se ejecuta nada"
    assert any("no responde" in r.message for r in caplog.records)


def test_auto_usa_docker_si_responde(monkeypatch):
    runner, falso = _docker_runner(
        monkeypatch, CommandOutput(exit_code=0, stdout=b"ok\n", stderr=b""), backend="auto",
    )
    assert runner.resolve_backend() == "docker"
    assert runner.run("print('ok')").backend == "docker"
    assert falso.llamadas[0]["argv"][:2] == ["docker", "run"]


def test_auto_sin_docker_falla_cerrado_no_degrada(monkeypatch, caplog):
    """``auto`` sin Docker NO cae a subprocess: falla cerrado (unavailable)."""
    runner, falso = _docker_runner(monkeypatch, backend="auto", probe=False)
    with caplog.at_level("ERROR"):
        assert runner.resolve_backend() == "unavailable"
        result = runner.run("print(1)")
    assert not result.ok and "aislamiento" in result.error
    assert falso.llamadas == [], "sin aislamiento no se ejecuta nada"
    assert any("no degrada a subprocess" in r.message for r in caplog.records)


def test_subprocess_explicito_avisa_de_que_no_aisla(monkeypatch, caplog):
    """El backend subprocess solo se usa si se pide a mano, y avisando."""
    runner = _subprocess_runner()
    with caplog.at_level("WARNING"):
        assert runner.resolve_backend() == "subprocess"
    assert any("NO aísla del host" in r.message for r in caplog.records)


def test_docker_available_sin_cli_ni_daemon(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda *_: None)
    assert docker_available() is False

    def _script(nombre: str, cuerpo: str) -> str:
        ruta = tmp_path / nombre
        ruta.write_text(f"#!/bin/sh\n{cuerpo}\n", encoding="utf-8")
        ruta.chmod(ruta.stat().st_mode | stat.S_IEXEC)
        return str(ruta)

    monkeypatch.setattr(shutil, "which", lambda *_: _script("docker-ok", "exit 0"))
    assert docker_available() is True
    monkeypatch.setattr(shutil, "which", lambda *_: _script("docker-ko", "exit 1"))
    assert docker_available() is False
    monkeypatch.setattr(shutil, "which", lambda *_: _script("docker-lento", "sleep 5"))
    assert docker_available(timeout_s=0.2) is False


def test_kill_tree_tolera_un_proceso_ya_muerto():
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
    proc.wait(timeout=30)
    sandbox._kill_tree(proc)  # el grupo ya no existe: no lanza

"""Sandbox de ejecución de código: la política que acota a ``run_python``.

Ejecutar código escrito por el LLM es la acción más peligrosa que puede
tener un agente. Aquí vive TODO lo que la acota, en tres piezas:

1. ``SandboxPolicy``: los límites (imagen, tiempo, memoria, CPU, procesos,
   imports) leídos de ``AM_SANDBOX_*`` y validados al construirse. Sin red
   y con el sistema de ficheros de solo lectura no son opciones: son
   invariantes y ``validate()`` rechaza una política que los relaje.
2. ``validate_code``: validación ESTÁTICA antes de ejecutar nada. Lista
   blanca de imports (y una negra que no se puede habilitar: red,
   procesos, ficheros, FFI y las vías para saltarse esta misma
   validación), sin ``exec``/``eval``/``open``/``__import__`` y sin los
   dunders de las fugas clásicas (tampoco como cadena para un ``getattr``
   indirecto). Es un filtro que sube el listón, no la barrera: la barrera
   es el contenedor.
3. ``SandboxRunner``: dos backends.
   - ``docker``: contenedor EFÍMERO sin red, rootfs de solo lectura con
     ``/tmp`` en tmpfs ``noexec``, usuario sin privilegios, ``cap_drop
     ALL`` y ``no-new-privileges``, límites de memoria, CPU, pids (fork
     bombs) y tiempo. El código entra por stdin (ni volúmenes ni rutas del
     host) y el contenedor se destruye siempre, también al expirar.
   - ``subprocess``: respaldo cuando no hay Docker. Intérprete aislado
     (``-I``), entorno mínimo (sin ``AM_*`` ni claves), cwd temporal que
     se borra, ``resource`` limits fijados DENTRO del hijo (memoria, CPU,
     procesos, tamaño de fichero) y grupo de procesos propio para matar a
     toda la descendencia al expirar. Es MENOS aislamiento: comparte
     usuario y sistema de ficheros con la app. ``auto`` lo usa avisando;
     ``docker`` explícito nunca degrada.

   En ambos, el timeout se arma DENTRO del hijo (``alarm``; en el
   contenedor el intérprete es PID 1 y sin handler no recibiría la señal)
   y desde fuera como red, la salida se captura con tope (un ``print``
   infinito no agota la memoria de la app) y se trunca para el LLM;
   cualquier fallo —del código o del propio sandbox— vuelve como
   resultado, nunca como excepción hacia el agente.

Portado de los proyectos «analista de datos multiagente» y «agente con
sandbox y observabilidad» del portfolio.
"""

from __future__ import annotations

import ast
import asyncio
import logging
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agentmesh.config import Settings

logger = logging.getLogger(__name__)

BACKENDS = ("auto", "docker", "subprocess")

#: Tope del código a ejecutar. ``policies.yaml`` ya acota los argumentos de
#: cada tool (``max_arg_chars``); este es el del propio sandbox para que
#: también valga usado a pelo.
MAX_CODE_CHARS = 20_000
#: Lo que se captura de stdout/stderr (bytes, cada uno) antes de matar al
#: proceso: el truncado para el LLM (``max_output_chars``) es otra cosa.
MAX_CAPTURE_BYTES = 1 << 20
#: Tamaño máximo de un fichero escrito por el código (RLIMIT_FSIZE).
MAX_FILE_MB = 16
#: Margen sobre el timeout del código para que arranque el contenedor.
DOCKER_STARTUP_GRACE_S = 10.0
#: Margen del subprocess: la alarma del arranque (resolución de 1 s) debe
#: ganar al kill del cliente para que el hijo vuelque lo ya impreso.
SUBPROCESS_GRACE_S = 1.0
#: Cotas de la política: una configuración fuera de ellas no arranca.
MAX_TIMEOUT_S = 300.0
MAX_CPUS = 8.0
MIN_MEMORY_MB = 64
MAX_MEMORY_MB = 8192
MAX_PIDS = 1024
MIN_OUTPUT_CHARS = 200
#: Código de salida convencional de «expiró el tiempo» (como ``timeout(1)``).
EXIT_TIMEOUT = 124

#: Referencia de imagen: sin espacios y sin empezar por ``-`` para que el
#: valor de ``AM_SANDBOX_IMAGE`` no pueda colar un flag al CLI de Docker.
_IMAGE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")
_USER_PATTERN = re.compile(r"^(\d+):(\d+)$")

#: Módulos de la stdlib que un fragmento de cálculo necesita de verdad.
#: ``AM_SANDBOX_ALLOWED_IMPORTS`` lo sustituye (``*`` = cualquiera que no
#: esté bloqueado). Se casa por prefijo con puntos: ``urllib.parse`` sí,
#: ``urllib`` o ``urllib.request`` no.
DEFAULT_ALLOWED_IMPORTS: frozenset[str] = frozenset({
    "__future__", "abc", "array", "base64", "binascii", "bisect", "calendar",
    "cmath", "collections", "contextlib", "copy", "csv", "dataclasses",
    "datetime", "decimal", "difflib", "enum", "fnmatch", "fractions",
    "functools", "graphlib", "hashlib", "heapq", "hmac", "html", "io",
    "ipaddress", "itertools", "json", "keyword", "math", "numbers", "operator",
    "pprint", "queue", "random", "re", "secrets", "statistics", "string",
    "struct", "textwrap", "time", "typing", "unicodedata", "urllib.parse",
    "uuid", "zlib", "zoneinfo",
})

#: Imports que no se habilitan ni con ``*``: red, procesos, señales,
#: ficheros, FFI y las vías para saltarse esta validación o cargar código.
BLOCKED_IMPORTS: frozenset[str] = frozenset({
    # procesos, señales y recursos del sistema
    "os", "posix", "nt", "subprocess", "_posixsubprocess", "multiprocessing",
    "signal", "resource", "pty", "tty", "termios", "pwd", "grp", "shutil",
    "sys", "gc", "ctypes", "_ctypes", "cffi",
    # red
    "socket", "_socket", "ssl", "_ssl", "asyncio", "select", "selectors",
    "http", "urllib.request", "urllib.error", "urllib.robotparser", "urllib3",
    "requests", "httpx", "aiohttp", "ftplib", "smtplib", "imaplib", "poplib",
    "nntplib", "telnetlib", "xmlrpc", "socketserver", "wsgiref", "webbrowser",
    # sistema de ficheros
    "pathlib", "tempfile", "glob", "fileinput", "shelve", "dbm", "sqlite3",
    "zipfile", "tarfile", "mmap",
    # saltarse esta validación, inspeccionar frames o cargar código
    "importlib", "builtins", "code", "codeop", "pdb", "runpy", "pkgutil",
    "zipimport", "marshal", "pickle", "inspect", "traceback", "types",
})

#: Nombres cuyo mero uso se rechaza: ejecutan código, importan dinámicamente
#: (saltándose la lista de imports), abren ficheros, alcanzan los builtins,
#: crean o mutan tipos por reflexión (``type``/``setattr``) o abren un fichero
#: del host por la puerta de atrás de ``site`` (``credits``/``license``/
#: ``copyright`` son instancias de ``_Printer`` con ``_Printer__filenames``).
BLOCKED_NAMES: frozenset[str] = frozenset({
    "__import__", "__builtins__", "__loader__", "__spec__",
    "exec", "eval", "compile", "open", "input", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr", "type",
    "credits", "license", "copyright", "help", "exit", "quit",
})

#: Atributos de las fugas clásicas (``().__class__.__bases__[0]
#: .__subclasses__()``...), de los frames (``f_globals``) y los alias con
#: los que la stdlib expone ``os``/``sys`` (``random._os``), más las
#: aperturas de fichero que no pasan por ``open``.
BLOCKED_ATTRS: frozenset[str] = frozenset({
    "__subclasses__", "__globals__", "__builtins__", "__code__", "__closure__",
    "__loader__", "__spec__", "__bases__", "__base__", "__mro__", "__class__",
    "__class_getitem__", "__dict__", "__getattribute__", "__reduce__",
    "__reduce_ex__", "__import__", "__func__", "__self__",
    # ``'{0.__class__}'.format(())`` alcanza un atributo mágico vía la plantilla;
    # f-strings y ``%`` siguen disponibles para formatear.
    "format", "format_map",
    "f_globals", "f_locals", "f_back", "f_builtins", "f_code",
    "gi_frame", "cr_frame", "ag_frame", "tb_frame",
    "os", "_os", "sys", "_sys", "subprocess", "_subprocess", "builtins",
    "importlib", "_importlib", "socket", "_socket", "shutil", "signal", "ctypes",
    "open", "FileIO", "open_code",
})

#: Los mismos nombres «mágicos» como CADENA: ``operator.attrgetter(
#: "__class__")`` o ``"__subclasses__"`` pasado a un ``getattr`` indirecto
#: llegan al atributo sin que el AST vea un ``ast.Attribute``. Solo los
#: dunders y los campos de frame: una cadena ``"os"`` en un texto normal
#: no es sospechosa.
BLOCKED_STRINGS: frozenset[str] = frozenset(
    nombre for nombre in BLOCKED_ATTRS | BLOCKED_NAMES
    if nombre.startswith(("__", "f_", "gi_", "cr_", "ag_", "tb_"))
)

#: Cualquier dunder (``__x__``) dentro de una CADENA: alcanza un atributo
#: mágico sin que el AST vea un ``ast.Attribute`` (plantillas de ``format``,
#: ``getattr`` indirectos). Más amplio que ``BLOCKED_STRINGS`` a propósito: no
#: hace falta enumerar cada dunder peligroso.
_DUNDER_STRING_RE = re.compile(r"__\w+__")
#: Atributo con name-mangling (``obj._Clase__privado``): la vía de
#: ``credits._Printer__filenames`` para leer un fichero del host. Se aplica al
#: NOMBRE del atributo (``ast.Attribute``), no a las cadenas, para no chocar con
#: nombres de fichero legítimos como ``datos_v2``.
_MANGLED_ATTR_RE = re.compile(r"_[A-Za-z]\w*__\w+")


class SandboxError(Exception):
    """Base de los errores del sandbox."""


class SandboxConfigError(SandboxError):
    """La configuración ``AM_SANDBOX_*`` no respeta la política."""


class SandboxViolation(SandboxError):
    """El código no pasa la validación previa: no se ejecuta."""


# ----------------------------------------------------------------------
# Política
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class SandboxPolicy:
    """Límites del sandbox. ``validate()`` falla cerrado ante lo relajado."""

    backend: str = "auto"
    image: str = "python:3.12-slim"
    timeout_s: float = 30.0
    memory_mb: int = 512
    cpus: float = 1.0
    pids: int = 64
    max_output_chars: int = 8000
    #: ``None`` = cualquier módulo no bloqueado (``AM_SANDBOX_ALLOWED_IMPORTS=*``).
    allowed_imports: frozenset[str] | None = DEFAULT_ALLOWED_IMPORTS
    #: Invariantes: no son configurables, pero se declaran para que una
    #: política relajada a mano sea un error explícito y no un silencio.
    network_disabled: bool = True
    read_only_fs: bool = True
    #: Sin privilegios y sin entrada en ``/etc/passwd`` de la imagen
    #: (``nobody``): vale para cualquier imagen.
    user: str = "65534:65534"
    tmpfs_mb: int = 64
    max_capture_bytes: int = MAX_CAPTURE_BYTES

    def validate(self) -> None:
        """Comprueba la política. Lanza ``SandboxConfigError``."""
        if self.backend not in BACKENDS:
            raise SandboxConfigError(
                f"AM_SANDBOX_BACKEND={self.backend!r} no es uno de {list(BACKENDS)}"
            )
        if not self.network_disabled:
            raise SandboxConfigError("la red del sandbox no se puede habilitar")
        if not self.read_only_fs:
            raise SandboxConfigError("el sistema de ficheros del sandbox es de solo lectura")
        if not math.isfinite(self.timeout_s) or not 0 < self.timeout_s <= MAX_TIMEOUT_S:
            raise SandboxConfigError(
                f"AM_SANDBOX_TIMEOUT_S debe estar en (0, {MAX_TIMEOUT_S:g}] s"
            )
        if not math.isfinite(self.cpus) or not 0 < self.cpus <= MAX_CPUS:
            raise SandboxConfigError(f"AM_SANDBOX_CPUS debe estar en (0, {MAX_CPUS:g}]")
        if not MIN_MEMORY_MB <= self.memory_mb <= MAX_MEMORY_MB:
            raise SandboxConfigError(
                f"AM_SANDBOX_MEMORY_MB debe estar en [{MIN_MEMORY_MB}, {MAX_MEMORY_MB}]"
            )
        if not 1 <= self.pids <= MAX_PIDS:
            raise SandboxConfigError(f"AM_SANDBOX_PIDS debe estar en [1, {MAX_PIDS}]")
        if self.max_output_chars < MIN_OUTPUT_CHARS:
            raise SandboxConfigError(
                f"AM_SANDBOX_MAX_OUTPUT_CHARS debe ser al menos {MIN_OUTPUT_CHARS}"
            )
        if not 1 <= self.tmpfs_mb <= self.memory_mb:
            raise SandboxConfigError("el tmpfs debe tener entre 1 MB y la memoria del sandbox")
        if self.max_capture_bytes < 1024:
            raise SandboxConfigError("la captura de salida debe ser de al menos 1 KB")
        if not _IMAGE_PATTERN.match(self.image):
            raise SandboxConfigError(
                f"AM_SANDBOX_IMAGE={self.image!r} no es una referencia de imagen válida"
            )
        usuario = _USER_PATTERN.match(self.user)
        if usuario is None or "0" in usuario.groups():
            raise SandboxConfigError("el sandbox corre como uid:gid numéricos y nunca como root")
        if self.allowed_imports is not None:
            bloqueados = sorted(m for m in self.allowed_imports if _is_blocked_import(m))
            if bloqueados:
                raise SandboxConfigError(
                    f"AM_SANDBOX_ALLOWED_IMPORTS incluye módulos bloqueados: {bloqueados}"
                )

    @classmethod
    def from_settings(cls, settings: Settings) -> SandboxPolicy:
        """Construye y valida la política a partir de ``AM_SANDBOX_*``."""
        policy = cls(
            backend=settings.sandbox_backend.strip().lower(),
            image=settings.sandbox_image.strip(),
            timeout_s=float(settings.sandbox_timeout_s),
            memory_mb=int(settings.sandbox_memory_mb),
            cpus=float(settings.sandbox_cpus),
            pids=int(settings.sandbox_pids),
            max_output_chars=int(settings.sandbox_max_output_chars),
            allowed_imports=parse_allowed_imports(settings.sandbox_allowed_imports),
        )
        policy.validate()
        return policy

    def describe(self) -> dict[str, Any]:
        """Vista para logs: qué límites están en vigor."""
        return {
            "backend": self.backend,
            "image": self.image,
            "timeout_s": self.timeout_s,
            "memory_mb": self.memory_mb,
            "cpus": self.cpus,
            "pids": self.pids,
            "network": "none",
            "read_only_fs": True,
            "user": self.user,
            "allowed_imports": (
                "*" if self.allowed_imports is None else sorted(self.allowed_imports)
            ),
        }


def parse_allowed_imports(raw: str) -> frozenset[str] | None:
    """``AM_SANDBOX_ALLOWED_IMPORTS``: vacío = lista por defecto, ``*`` = todo."""
    valor = (raw or "").strip()
    if not valor:
        return DEFAULT_ALLOWED_IMPORTS
    if valor == "*":
        return None
    return frozenset(m.strip() for m in valor.split(",") if m.strip())


# ----------------------------------------------------------------------
# Validación estática del código
# ----------------------------------------------------------------------
def _prefixes(module: str) -> list[str]:
    """``a.b.c`` -> ``["a", "a.b", "a.b.c"]``."""
    partes = module.split(".")
    return [".".join(partes[: i + 1]) for i in range(len(partes))]


def _is_blocked_import(module: str) -> bool:
    return any(prefijo in BLOCKED_IMPORTS for prefijo in _prefixes(module))


def _check_import(module: str, allowed: frozenset[str] | None, lineno: int) -> None:
    if _is_blocked_import(module):
        raise SandboxViolation(f"import bloqueado: '{module}' (línea {lineno})")
    if allowed is not None and not any(p in allowed for p in _prefixes(module)):
        raise SandboxViolation(
            f"import no permitido: '{module}' (línea {lineno}); "
            f"solo la stdlib permitida: {', '.join(sorted(allowed))}"
        )


def validate_code(code: str, policy: SandboxPolicy | None = None) -> None:
    """Rechaza, ANTES de ejecutar, lo que la política no admite.

    Lanza ``SandboxViolation`` con el motivo y la línea. Un error de
    sintaxis también se rechaza aquí: no hace falta levantar un contenedor
    para descubrirlo.
    """
    allowed = policy.allowed_imports if policy is not None else DEFAULT_ALLOWED_IMPORTS
    if not code or not code.strip():
        raise SandboxViolation("no hay código que ejecutar")
    if len(code) > MAX_CODE_CHARS:
        raise SandboxViolation(f"el código supera los {MAX_CODE_CHARS} caracteres")
    if "\x00" in code:
        raise SandboxViolation("el código contiene bytes nulos")
    try:
        tree = ast.parse(code, filename="<sandbox>")
    except (SyntaxError, ValueError) as exc:
        linea = getattr(exc, "lineno", None) or "?"
        msg = getattr(exc, "msg", None) or str(exc)
        raise SandboxViolation(f"error de sintaxis en la línea {linea}: {msg}") from None

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _check_import(alias.name, allowed, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                raise SandboxViolation(f"import relativo no permitido (línea {node.lineno})")
            # ``from urllib import request`` importa el SUBMÓDULO: se valida
            # cada nombre como ``paquete.nombre``, no solo el paquete.
            nombres = [alias.name for alias in node.names]
            if "*" in nombres:
                _check_import(node.module, allowed, node.lineno)
            for nombre in nombres:
                if nombre != "*":
                    _check_import(f"{node.module}.{nombre}", allowed, node.lineno)
        elif isinstance(node, ast.Name) and node.id in BLOCKED_NAMES:
            raise SandboxViolation(f"uso de '{node.id}' no permitido (línea {node.lineno})")
        elif isinstance(node, ast.Attribute):
            if node.attr in BLOCKED_ATTRS:
                raise SandboxViolation(
                    f"acceso al atributo '{node.attr}' no permitido (línea {node.lineno})"
                )
            if _MANGLED_ATTR_RE.fullmatch(node.attr):
                raise SandboxViolation(
                    f"acceso al atributo con name-mangling '{node.attr}' no permitido "
                    f"(línea {node.lineno})"
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            texto = node.value
            if texto.strip() in BLOCKED_STRINGS:
                raise SandboxViolation(
                    f"la cadena '{texto.strip()}' no está permitida: acceso dinámico a un "
                    f"atributo bloqueado (línea {node.lineno})"
                )
            if _DUNDER_STRING_RE.search(texto):
                raise SandboxViolation(
                    f"la cadena contiene un dunder ('__...__') no permitido: posible acceso "
                    f"dinámico a un atributo mágico (línea {node.lineno})"
                )


# ----------------------------------------------------------------------
# Resultado
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class SandboxResult:
    """Qué pasó. ``error`` es un fallo del SANDBOX o de la política, no del código."""

    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    backend: str
    duration_s: float
    timed_out: bool = False
    truncated: bool = False
    error: str | None = None

    @classmethod
    def failure(cls, error: str, *, backend: str = "-", duration_s: float = 0.0) -> SandboxResult:
        return cls(
            ok=False, exit_code=-1, stdout="", stderr="", backend=backend,
            duration_s=duration_s, error=error,
        )

    def to_dict(self) -> dict[str, Any]:
        """Lo que recibe el LLM (vía JSON): ``error`` solo cuando lo hay."""
        datos: dict[str, Any] = {
            "ok": self.ok,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "backend": self.backend,
            "duration_s": round(self.duration_s, 3),
        }
        if self.timed_out:
            datos["timed_out"] = True
        if self.truncated:
            datos["truncated"] = True
        if self.error:
            datos["error"] = self.error
        return datos

    def summary(self) -> str:
        """Resumen legible (logs)."""
        cabecera = "OK" if self.ok else "ERROR"
        if self.error:
            return f"[{cabecera}] {self.error}"
        return (
            f"[{cabecera}] exit={self.exit_code} backend={self.backend} "
            f"{self.duration_s:.2f}s\nSTDOUT:\n{self.stdout}\nSTDERR:\n{self.stderr}"
        )


def _truncate(text: str, limit: int, *, keep_tail: bool) -> tuple[str, bool]:
    """Acota un texto para el LLM. stderr conserva la COLA: ahí está el error."""
    if len(text) <= limit:
        return text, False
    if keep_tail:
        return f"[...truncado: {len(text)} caracteres]\n" + text[-limit:], True
    return text[:limit] + f"\n[...truncado: {len(text)} caracteres]", True


# ----------------------------------------------------------------------
# Ejecución de procesos (común a ambos backends)
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class CommandOutput:
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    overflowed: bool = False


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Mata al proceso Y a su descendencia (grupo propio por ``start_new_session``)."""
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:  # pragma: no cover — sin grupos de procesos (Windows)
            proc.kill()
    except OSError:
        # ProcessLookupError incluido: ya había terminado.
        pass


def _run_command(
    argv: list[str],
    *,
    stdin: bytes,
    timeout_s: float,
    env: dict[str, str] | None,
    cwd: str | None,
    max_capture: int,
) -> CommandOutput:
    """Lanza ``argv`` con captura ACOTADA y lo mata (con su grupo) al expirar.

    Cada stream se lee en un hilo hasta ``max_capture`` bytes; pasado el
    tope se mata el proceso en vez de seguir acumulando en memoria.
    """
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    )
    capturado: dict[str, bytes] = {"stdout": b"", "stderr": b""}
    desbordado = threading.Event()

    def leer(nombre: str, stream: Any) -> None:
        datos = stream.read(max_capture + 1)
        if len(datos) > max_capture:
            desbordado.set()
            _kill_tree(proc)
            datos = datos[:max_capture]
        capturado[nombre] = datos

    hilos = [
        threading.Thread(target=leer, args=("stdout", proc.stdout), daemon=True),
        threading.Thread(target=leer, args=("stderr", proc.stderr), daemon=True),
    ]
    for hilo in hilos:
        hilo.start()
    try:
        if proc.stdin is not None:
            proc.stdin.write(stdin)
            proc.stdin.close()
    except OSError:
        # BrokenPipe: el proceso murió antes de leer; el motivo va por stderr.
        pass
    timed_out = False
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        proc.wait()
    for hilo in hilos:
        hilo.join(timeout=5)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()
    exit_code = EXIT_TIMEOUT if timed_out else int(proc.returncode)
    return CommandOutput(
        exit_code=exit_code,
        stdout=capturado["stdout"],
        stderr=capturado["stderr"],
        timed_out=timed_out,
        overflowed=desbordado.is_set(),
    )


#: Arranque que corre DENTRO del sandbox: fija los ``resource`` limits en el
#: propio hijo (sin ``preexec_fn``, que no es seguro con hilos), arma el
#: timeout, lee el código por stdin y lo ejecuta como ``__main__`` con
#: nombre ``<sandbox>`` para que los tracebacks señalen la línea del
#: fragmento (sin los frames de este arranque). Soft y hard iguales: el
#: código no puede volver a subir el límite.
#:
#: El fragmento del LLM se ejecuta con un ``__builtins__`` MÍNIMO CURADO (lista
#: blanca de funciones/tipos puros y excepciones) en vez de con los builtins
#: completos: sin él, ``exec(codigo, {})`` inyecta TODOS los builtins y deja al
#: alcance ``open``, ``getattr``, ``type`` y los ``_Printer`` de ``site``
#: (``credits``/``license``/``copyright``), cuyo ``_Printer__filenames`` lee un
#: fichero arbitrario del host. Los imports pasan por un ``__import__``
#: restringido que aplica la misma política que ``validate_code`` (allowlist y
#: lista negra). Es defensa en profundidad: vale aunque el fragmento se saltara
#: la validación estática previa. NO sustituye al contenedor (no frena el
#: recorrido de atributos ``().__class__...``, que solo ataja el AST o aísla
#: Docker).
#:
#: El timeout se arma AQUÍ con ``alarm`` y no solo desde fuera: en el
#: contenedor el intérprete es PID 1 y, sin un handler instalado, el
#: kernel ni siquiera le entrega la señal; con él, el proceso termina solo
#: al expirar (código 124) en vez de esperar a que el cliente lo mate
#: pasado el margen de arranque. ``RLIMIT_CPU`` va un segundo por detrás
#: como red para los bucles en C que no dejan correr al handler.
#:
#: ``RLIMIT_NPROC`` limita procesos POR UID: en el backend ``subprocess`` ese
#: UID es el de la app, así que es un tope compartido (lo impone de verdad el
#: ``--pids-limit`` del contenedor); se deja como defensa best-effort. Este
#: código es nuestro y no pasa por ``validate_code``: el fragmento del LLM
#: corre en un diccionario de globals aparte y no alcanza nada de lo de aquí.
#:
#: Dividido en cabecera (valores de la política, interpolados) y cuerpo
#: (estático, con llaves reales) para no escapar cada ``{`` de los literales.
_BOOTSTRAP_BODY = r'''
import os, signal, sys

def _limites(mem, cpu, pids, fsize):
    try:
        import resource
    except ImportError:
        return
    for nombre, valor in (("RLIMIT_AS", mem), ("RLIMIT_CPU", cpu),
                          ("RLIMIT_NPROC", pids), ("RLIMIT_FSIZE", fsize),
                          ("RLIMIT_CORE", 0)):
        limite = getattr(resource, nombre, None)
        if limite is None:
            continue
        try:
            resource.setrlimit(limite, (valor, valor))
        except (ValueError, OSError):
            pass

def _expira(*_):
    try:
        sys.stdout.flush()
    finally:
        os._exit(_EXIT_TIMEOUT)

def _prefijos(modulo):
    partes = modulo.split(".")
    return [".".join(partes[: i + 1]) for i in range(len(partes))]

def _verifica_import(modulo):
    pref = _prefijos(modulo)
    if any(p in _BLOCKED for p in pref):
        raise ImportError("import bloqueado en el sandbox: " + modulo)
    if _ALLOWED is not None and not any(p in _ALLOWED for p in pref):
        raise ImportError("import no permitido en el sandbox: " + modulo)

_real_import = __import__

def _import_guardado(name, globals=None, locals=None, fromlist=(), level=0):
    # Misma política que validate_code: sin relativos y con allowlist/lista
    # negra, comprobando ``paquete.sub`` en los ``from x import y``.
    if level != 0:
        raise ImportError("import relativo no permitido en el sandbox")
    if fromlist:
        for pieza in fromlist:
            _verifica_import(name if pieza == "*" else name + "." + pieza)
    else:
        _verifica_import(name)
    return _real_import(name, globals, locals, fromlist, level)

# Lista blanca de builtins puros. SIN open/getattr/setattr/delattr/type/vars/
# globals/locals/compile/exec/eval/input/help/credits/license/copyright/exit/
# quit/breakpoint/memoryview; __import__ va restringido.
_SEGUROS = (
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes",
    "callable", "chr", "classmethod", "complex", "dict", "divmod", "enumerate",
    "filter", "float", "format", "frozenset", "hash", "hex", "int", "isinstance",
    "issubclass", "iter", "len", "list", "map", "max", "min", "next", "object",
    "oct", "ord", "pow", "print", "property", "range", "repr", "reversed",
    "round", "set", "slice", "sorted", "staticmethod", "str", "sum", "super",
    "tuple", "zip",
)
import builtins as _b
# __build_class__ es imprescindible para que ``class ...:`` funcione.
_CURADOS = {"__build_class__": _b.__build_class__, "__import__": _import_guardado}
for _n in _SEGUROS:
    _obj = getattr(_b, _n, None)
    if _obj is not None:
        _CURADOS[_n] = _obj
# Todas las excepciones/avisos estándar, para que el código pueda capturarlas.
for _n in dir(_b):
    _obj = getattr(_b, _n)
    if isinstance(_obj, type) and issubclass(_obj, BaseException):
        _CURADOS[_n] = _obj
for _k, _v in (("True", True), ("False", False), ("None", None),
               ("NotImplemented", NotImplemented), ("Ellipsis", Ellipsis),
               ("__debug__", __debug__)):
    _CURADOS[_k] = _v

_limites(_MEM, _CPU, _PIDS, _FSIZE)
if hasattr(signal, "alarm"):
    signal.signal(signal.SIGALRM, _expira)
    signal.alarm(_ALARM)
_codigo = compile(sys.stdin.read(), "<sandbox>", "exec")
try:
    exec(_codigo, {"__name__": "__main__", "__builtins__": _CURADOS})
except SystemExit:
    raise
except BaseException as _exc:
    import traceback
    traceback.print_exception(type(_exc), _exc, _exc.__traceback__.tb_next)
    raise SystemExit(1)
'''


def _bootstrap(policy: SandboxPolicy) -> str:
    alarma = max(1, math.ceil(policy.timeout_s))
    allowed = (
        "None" if policy.allowed_imports is None
        else f"frozenset({sorted(policy.allowed_imports)!r})"
    )
    cabecera = (
        f"_MEM = {policy.memory_mb * 1024 * 1024}\n"
        f"_CPU = {alarma + 1}\n"
        f"_PIDS = {policy.pids}\n"
        f"_FSIZE = {MAX_FILE_MB * 1024 * 1024}\n"
        f"_ALARM = {alarma}\n"
        f"_EXIT_TIMEOUT = {EXIT_TIMEOUT}\n"
        f"_ALLOWED = {allowed}\n"
        f"_BLOCKED = frozenset({sorted(BLOCKED_IMPORTS)!r})\n"
    )
    return cabecera + _BOOTSTRAP_BODY


def docker_available(binary: str = "docker", timeout_s: float = 10.0) -> bool:
    """¿Hay CLI de Docker Y un daemon que responde?"""
    ruta = shutil.which(binary)
    if ruta is None:
        return False
    try:
        salida = subprocess.run(
            [ruta, "version", "--format", "{{.Server.Version}}"],
            capture_output=True, timeout=timeout_s, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return salida.returncode == 0


#: Señales que significan «se acabó el tiempo»: la alarma del arranque (si
#: el handler no llegó a correr) y el límite de CPU del kernel.
_TIMEOUT_SIGNALS: frozenset[int] = frozenset(
    int(valor) for valor in (getattr(signal, "SIGALRM", None), getattr(signal, "SIGXCPU", None))
    if valor is not None
)


def _signal_name(numero: int) -> str:
    try:
        return signal.Signals(numero).name
    except ValueError:
        return f"señal {numero}"


# ----------------------------------------------------------------------
# Runner
# ----------------------------------------------------------------------
class SandboxRunner:
    """Valida el código y lo ejecuta en el backend que la política permite."""

    def __init__(
        self,
        policy: SandboxPolicy | None = None,
        *,
        docker_probe: Any = None,
        docker_binary: str = "docker",
    ) -> None:
        self.policy = policy or SandboxPolicy()
        self.policy.validate()
        self._docker_probe = docker_probe or (lambda: docker_available(docker_binary))
        self._docker_binary = docker_binary
        self._backend: str | None = None

    # -- backend ---------------------------------------------------------
    def resolve_backend(self) -> str:
        """``docker``, ``subprocess`` o ``unavailable`` (sin Docker usable).

        Falla cerrado: ``auto`` SIN Docker devuelve ``unavailable`` (no degrada
        a ``subprocess``, que no aísla del host). El backend ``subprocess`` solo
        se usa si se pide EXPLÍCITAMENTE con ``AM_SANDBOX_BACKEND=subprocess``,
        avisando de que no aísla. Se decide una vez por proceso: sondear el
        daemon en cada llamada costaría más que la propia ejecución.
        """
        if self._backend is not None:
            return self._backend
        pedido = self.policy.backend
        if pedido == "subprocess":
            self._backend = "subprocess"
            logger.warning(
                "Sandbox con backend subprocess: aislamiento reducido, NO aísla del host "
                "(comparte usuario y sistema de ficheros con la app). Solo para desarrollo; "
                "en producción usa Docker."
            )
        elif pedido == "docker":
            self._backend = "docker" if self._docker_probe() else "unavailable"
            if self._backend == "unavailable":
                logger.error(
                    "AM_SANDBOX_BACKEND=docker pero el daemon no responde: "
                    "run_python devolverá error en vez de degradar."
                )
        elif self._docker_probe():  # auto
            self._backend = "docker"
        else:  # auto sin Docker: falla cerrado, NO degrada a subprocess
            self._backend = "unavailable"
            logger.error(
                "Sandbox: AM_SANDBOX_BACKEND=auto y Docker no responde: run_python devolverá "
                "error (no degrada a subprocess, que no aísla del host). Instala Docker, fija "
                "AM_SANDBOX_BACKEND=docker, o AM_SANDBOX_BACKEND=subprocess si aceptas ejecutar "
                "sin aislamiento (solo desarrollo)."
            )
        logger.info("Sandbox listo: backend=%s %s", self._backend, self.policy.describe())
        return self._backend

    # -- ejecución --------------------------------------------------------
    def run(self, code: str) -> SandboxResult:
        """Valida y ejecuta. Nunca lanza: todo fallo vuelve como ``SandboxResult``."""
        inicio = time.perf_counter()
        try:
            validate_code(code, self.policy)
        except SandboxViolation as exc:
            return SandboxResult.failure(f"código rechazado por la política del sandbox: {exc}")
        backend = self.resolve_backend()
        if backend == "unavailable":
            return SandboxResult.failure(
                "el sandbox exige Docker y el daemon no responde; no se ejecuta nada sin "
                "aislamiento (fija AM_SANDBOX_BACKEND=subprocess para ejecutar sin aislar, "
                "solo en desarrollo)",
            )
        try:
            salida = self._run_docker(code) if backend == "docker" else self._run_subprocess(code)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            return SandboxResult.failure(
                f"fallo al lanzar el sandbox ({type(exc).__name__}: {exc})"[:400],
                backend=backend, duration_s=time.perf_counter() - inicio,
            )
        return self._to_result(salida, backend, time.perf_counter() - inicio)

    async def arun(self, code: str) -> SandboxResult:
        """``run`` en un hilo: la ejecución es bloqueante y el grafo es asíncrono."""
        return await asyncio.to_thread(self.run, code)

    def docker_argv(self, container_name: str) -> list[str]:
        """Línea de ``docker run`` con la política aplicada (sin el código)."""
        p = self.policy
        return [
            self._docker_binary, "run", "--rm", "-i", "--name", container_name,
            # Sin red: ni exfiltrar ni descargar nada.
            "--network", "none",
            # Rootfs de solo lectura; /tmp en tmpfs sin ejecución ni setuid.
            "--read-only",
            "--tmpfs", f"/tmp:rw,noexec,nosuid,size={p.tmpfs_mb}m",
            "--workdir", "/tmp",
            # Sin capacidades ni escalada; usuario sin privilegios.
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", p.user,
            # Límites: fork bombs, memoria y CPU.
            "--pids-limit", str(p.pids),
            "--memory", f"{p.memory_mb}m",
            "--cpus", f"{p.cpus:g}",
            # La imagen tiene que estar ya en el host: sin red no se descarga
            # y un pull implícito tardaría más que el timeout.
            "--pull", "never",
            "--env", "LANG=C.UTF-8",
            "--label", "agentmesh.sandbox=1",
            p.image,
            "python3", "-I", "-c", _bootstrap(p),
        ]

    def _run_docker(self, code: str) -> CommandOutput:
        nombre = f"agentmesh-sandbox-{uuid.uuid4().hex[:12]}"
        salida = _run_command(
            self.docker_argv(nombre),
            stdin=code.encode("utf-8"),
            timeout_s=self.policy.timeout_s + DOCKER_STARTUP_GRACE_S,
            # El CLI necesita su entorno (contexto, socket); el contenedor
            # NO lo hereda: `docker run` solo pasa los `--env` explícitos.
            env=None,
            cwd=None,
            max_capture=self.policy.max_capture_bytes,
        )
        if salida.timed_out or salida.overflowed:
            # Matar al cliente no mata al contenedor: se destruye aparte.
            _run_command(
                [self._docker_binary, "rm", "-f", nombre],
                stdin=b"", timeout_s=15.0, env=None, cwd=None, max_capture=4096,
            )
        return salida

    def _run_subprocess(self, code: str) -> CommandOutput:
        with tempfile.TemporaryDirectory(prefix="agentmesh-sandbox-") as cwd:
            entorno = {
                # Mínimo y SIN el entorno de la app: ni AM_*, ni claves de
                # proveedores, ni el secreto de aprobación.
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "HOME": cwd,
                "TMPDIR": cwd,
            }
            return _run_command(
                # -I: aislado (ignora PYTHON*, sin site de usuario ni cwd en sys.path).
                [sys.executable, "-I", "-c", _bootstrap(self.policy)],
                stdin=code.encode("utf-8"),
                timeout_s=self.policy.timeout_s + SUBPROCESS_GRACE_S,
                env=entorno,
                cwd=cwd,
                max_capture=self.policy.max_capture_bytes,
            )

    def _to_result(self, salida: CommandOutput, backend: str, duration: float) -> SandboxResult:
        p = self.policy
        stdout, trunc_out = _truncate(
            salida.stdout.decode("utf-8", "replace"), p.max_output_chars, keep_tail=False
        )
        stderr, trunc_err = _truncate(
            salida.stderr.decode("utf-8", "replace"), p.max_output_chars, keep_tail=True
        )
        error: str | None = None
        # Muerte por señal: negativo en subprocess, 128+n en el contenedor.
        senal = -salida.exit_code if salida.exit_code < 0 else 0
        if backend == "docker" and salida.exit_code > 128:
            senal = salida.exit_code - 128
        # Expiró: lo mató el cliente (``timed_out``), salió solo por la
        # alarma del arranque (124) o el kernel le envió la señal de tiempo.
        timed_out = (
            salida.timed_out or salida.exit_code == EXIT_TIMEOUT or senal in _TIMEOUT_SIGNALS
        )
        if timed_out:
            error = f"el código superó el tiempo máximo ({p.timeout_s:g} s) y se mató el proceso"
        elif salida.overflowed:
            error = (
                f"el código produjo más de {p.max_capture_bytes} bytes de salida "
                "y se mató el proceso"
            )
        elif backend == "docker" and salida.exit_code in (125, 126, 127) and (
            "docker:" in stderr or "Error response from daemon" in stderr
        ):
            # Fallo del CLI/daemon (imagen ausente, sin permiso...), no del
            # código: se distingue para que el agente no «corrija» su fragmento.
            error = f"fallo del sandbox docker (exit {salida.exit_code}): {stderr.strip()[:300]}"
        elif senal:
            error = (
                f"el proceso murió por {_signal_name(senal)}: "
                "límite de CPU, memoria o procesos superado"
            )
        return SandboxResult(
            ok=salida.exit_code == 0 and error is None,
            exit_code=EXIT_TIMEOUT if timed_out else salida.exit_code,
            stdout=stdout,
            stderr=stderr,
            backend=backend,
            duration_s=duration,
            timed_out=timed_out,
            truncated=trunc_out or trunc_err or salida.overflowed,
            error=error,
        )

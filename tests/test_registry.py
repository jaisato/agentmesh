"""``TaskRegistry`` real (los tests de la API usan un doble, así que no lo cubrían)."""

import asyncio

from agentmesh.api.registry import TaskRegistry


async def _dormir(segundos: float = 60) -> None:
    await asyncio.sleep(segundos)


async def test_registra_y_cancela():
    registry = TaskRegistry()
    task = asyncio.create_task(_dormir())
    registry.register("t1", task)

    assert registry.is_running("t1")
    assert registry.cancel("t1") is True
    await asyncio.gather(task, return_exceptions=True)
    assert not registry.is_running("t1")


async def test_cancelar_lo_que_no_existe_o_ya_terminó():
    registry = TaskRegistry()
    assert registry.cancel("inexistente") is False

    task = asyncio.create_task(_dormir(0))
    registry.register("t2", task)
    await task
    assert registry.cancel("t2") is False


async def test_la_task_antigua_no_desaloja_a_la_nueva():
    """El ``done_callback`` borraba por clave, sin mirar QUÉ task terminó.

    ``/approve`` y ``/resume`` registran una segunda task para el mismo
    ``thread_id`` mientras la de ``/chat`` sigue viva; al terminar la vieja,
    desalojaba a la nueva y ``is_running``/``cancel`` dejaban de verla.
    """
    registry = TaskRegistry()
    vieja = asyncio.create_task(_dormir(0.01))
    registry.register("t3", vieja)

    nueva = asyncio.create_task(_dormir())
    registry.register("t3", nueva)

    await vieja  # la vieja termina y dispara su callback
    await asyncio.sleep(0)  # deja correr los callbacks pendientes

    assert registry.is_running("t3"), "la task nueva ha sido desalojada por la vieja"
    assert registry.cancel("t3") is True
    await asyncio.gather(nueva, return_exceptions=True)


async def test_active_threads_solo_lista_las_vivas():
    registry = TaskRegistry()
    viva = asyncio.create_task(_dormir())
    muerta = asyncio.create_task(_dormir(0))
    registry.register("viva", viva)
    registry.register("muerta", muerta)
    await muerta
    await asyncio.sleep(0)

    assert registry.active_threads() == ["viva"]
    registry.cancel("viva")
    await asyncio.gather(viva, return_exceptions=True)

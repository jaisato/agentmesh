"""Registro de tasks asyncio en curso, por ``thread_id``.

Permite que ``POST /sessions/{id}/cancel`` aborte la ejecución del grafo
de esa sesión. Como cada super-paso queda checkpointeado, el estado es
consistente en el último checkpoint y ``/resume`` continúa desde ahí.
"""

from __future__ import annotations

import asyncio


class TaskRegistry:
    """Mapa thread_id -> task asyncio en ejecución."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task] = {}

    def register(self, thread_id: str, task: asyncio.Task) -> None:
        self._tasks[thread_id] = task

        def _limpiar(finalizada: asyncio.Task) -> None:
            # Solo desregistrar si la entrada sigue siendo ESTA task: si
            # /approve o /resume ya registró otra para el mismo thread_id,
            # borrar por clave desalojaba a la nueva y dejaba de verse.
            if self._tasks.get(thread_id) is finalizada:
                del self._tasks[thread_id]

        task.add_done_callback(_limpiar)

    def cancel(self, thread_id: str) -> bool:
        """Cancela la task de la sesión. Devuelve False si no había ninguna."""
        task = self._tasks.get(thread_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    def is_running(self, thread_id: str) -> bool:
        task = self._tasks.get(thread_id)
        return task is not None and not task.done()

    def active_threads(self) -> list[str]:
        return [tid for tid, task in self._tasks.items() if not task.done()]

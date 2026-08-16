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
        task.add_done_callback(lambda _t: self._tasks.pop(thread_id, None))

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

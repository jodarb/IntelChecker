"""Shares one call between the requests that need it at the same moment.

The company sources run in parallel (one request per source), and the threat
landscape needs the results of several of them (Wikidata, GLEIF, the national
registries) to place the company. `shared` makes those concurrent callers await the
same task instead of querying the provider twice, and keeps a good result for a
few seconds so a caller that starts slightly later still reuses it. This is
deduplication, not a cache: nothing outlives `_KEEP`, and errors are never kept.
"""
import asyncio
import functools
import time
from typing import Any, Awaitable, Callable

_KEEP = 30.0
_tasks: dict[tuple, asyncio.Task] = {}
_done_at: dict[int, float] = {}


def _ok(task: asyncio.Task) -> bool:
    if task.cancelled() or task.exception() is not None:
        return False
    r = task.result()
    return not (isinstance(r, dict) and "error" in r)


def shared(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    @functools.wraps(fn)
    async def wrapper(*args):
        key = (fn.__module__, fn.__qualname__, *args)
        now = time.monotonic()
        for k, task in list(_tasks.items()):
            if task.done() and (now - _done_at.get(id(task), now) > _KEEP or not _ok(task)):
                _done_at.pop(id(_tasks.pop(k)), None)
        task = _tasks.get(key)
        if task is None:
            task = asyncio.ensure_future(fn(*args))
            task.add_done_callback(lambda t: _done_at.__setitem__(id(t), time.monotonic()))
            _tasks[key] = task
        # shield: one caller giving up (client gone) doesn't cancel the others' call.
        return await asyncio.shield(task)

    wrapper.uncached = fn  # type: ignore[attr-defined]
    return wrapper


def clear() -> None:
    _tasks.clear()
    _done_at.clear()

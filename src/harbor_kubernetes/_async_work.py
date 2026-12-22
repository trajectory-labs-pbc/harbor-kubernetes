"""Wait for work that still owns resources when its caller is cancelled."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable


async def finish_task(work: asyncio.Task[object]) -> None:
    """Wait through repeated cancellation, without replacing the caller's error."""
    while not work.done():
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait({work})
    if not work.cancelled():
        work.exception()


async def shield_and_finish[T](awaitable: Awaitable[T]) -> T:
    work = asyncio.ensure_future(awaitable)
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        await finish_task(work)
        raise


async def run_file_work[T](operation: Callable[[], T]) -> T:
    return await shield_and_finish(asyncio.to_thread(operation))

"""Coordinate Apple SCIM operations within the single Uvicorn worker."""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager


class AppleScimBusy(RuntimeError):
    """Another sync or authorization is already using the Apple connection."""


class SyncSchedule:
    """Wake the single scheduler when a committed interval replaces its timer."""

    def __init__(self) -> None:
        self.changed = asyncio.Event()
        self.next_sync_at: int | None = None

    async def wait_for_change(self, seconds: int) -> bool:
        try:
            async with asyncio.timeout(seconds):
                await self.changed.wait()
        except TimeoutError:
            return self.changed.is_set()
        return True

    async def due(self, seconds: int) -> bool:
        self.next_sync_at = int(time.time()) + seconds
        try:
            return not await self.wait_for_change(seconds)
        finally:
            self.next_sync_at = None


class _Coordinator:
    def __init__(self) -> None:
        self._busy = False
        self._idle = asyncio.Event()
        self._idle.set()
        self.token_lock = asyncio.Lock()
        self.retry_not_before = 0.0
        self.schedule = SyncSchedule()

    @asynccontextmanager
    async def operation(self, *, wait: bool = False) -> AsyncIterator[None]:
        """Claim the connection, optionally waiting for an existing operation."""
        while self._busy:
            if not wait:
                raise AppleScimBusy("Another Apple SCIM operation is in progress")
            await self._idle.wait()
        self._busy = True
        self._idle.clear()
        try:
            yield
        finally:
            self._busy = False
            self._idle.set()


_coordinator: _Coordinator | None = None
_coordinator_loop: asyncio.AbstractEventLoop | None = None


def _get_coordinator() -> _Coordinator:
    """Reuse the coordinator for the current loop, including across requests."""
    global _coordinator, _coordinator_loop
    loop = asyncio.get_running_loop()
    if _coordinator is None or _coordinator_loop is not loop:
        _coordinator = _Coordinator()
        _coordinator_loop = loop
    return _coordinator


def scim_operation(*, wait: bool = False) -> AbstractAsyncContextManager[None]:
    """Return a context manager for a full sync or an OAuth code exchange."""
    return _get_coordinator().operation(wait=wait)


def token_lock() -> asyncio.Lock:
    """Serialize token refresh and authorization-code exchange/save."""
    return _get_coordinator().token_lock


def defer_sync(seconds: int) -> None:
    """Share Apple's rate-limit cooldown across syncs in this worker."""
    coordinator = _get_coordinator()
    coordinator.retry_not_before = max(coordinator.retry_not_before, time.monotonic() + seconds)


def sync_retry_after() -> int:
    """Return the seconds left before another Apple directory request is allowed."""
    return max(0, math.ceil(_get_coordinator().retry_not_before - time.monotonic()))


def sync_schedule() -> SyncSchedule:
    """Return the scheduler belonging to the current worker event loop."""
    return _get_coordinator().schedule


def sync_busy() -> bool:
    """Whether a directory sync or authorization is using the connection."""
    return _get_coordinator()._busy

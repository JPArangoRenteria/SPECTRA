import asyncio
import time
from typing import Any


class TTLCache:
    def __init__(self, ttl: int = 3600):
        self.ttl = ttl
        self._items: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        item = self._items.get(key)
        if item is None:
            return None
        expires, value = item
        if expires < time.monotonic():
            del self._items[key]
            return None
        return value

    def set(self, key: str, value: Any) -> None:
        self._items[key] = (time.monotonic() + self.ttl, value)


class AsyncRateLimiter:
    def __init__(self, calls: int, period: float):
        self.calls = calls
        self.period = period
        self.timestamps: list[float] = []
        self.lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self.lock:
            now = time.monotonic()
            self.timestamps = [t for t in self.timestamps if now - t < self.period]
            if len(self.timestamps) >= self.calls:
                await asyncio.sleep(max(0, self.period - (now - self.timestamps[0])))
                now = time.monotonic()
                self.timestamps = [t for t in self.timestamps if now - t < self.period]
            self.timestamps.append(time.monotonic())

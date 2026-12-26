"""Event sinks for live telemetry — the `events:scan:{id}` stream (and test doubles).

Events match /shared event.schema.json. In Phase 3 the Go control-plane consumes
the Redis stream and fans it out over WebSocket; here we provide the publisher and
an in-memory sink for tests.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional, Protocol, runtime_checkable

from rts_contracts import Event, event_stream


def make_event(kind: str, actor: str, data: Any, scan_id: Optional[str] = None) -> Event:
    return Event(
        ts=datetime.now(timezone.utc).isoformat(),
        actor=actor, kind=kind, scan_id=scan_id, data=data,
    )


@runtime_checkable
class EventSink(Protocol):
    async def publish(self, event: Event) -> None: ...


class InMemoryEventSink:
    """Collects events in a list. For tests and the console fallback."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    async def publish(self, event: Event) -> None:
        self.events.append(event)

    def kinds(self) -> list[str]:
        return [e.kind.value if hasattr(e.kind, "value") else e.kind for e in self.events]


class RedisEventSink:
    """Publishes to the Redis stream events:scan:{scan_id} via XADD."""

    # Cap each scan's stream so a long/looping run can't grow events:scan:* without
    # bound in RAM and AOF. ~approximate trimming keeps XADD O(1).
    MAXLEN = 10_000

    def __init__(self, redis_url: str) -> None:
        import redis.asyncio as aioredis
        # Bounded socket timeouts: without them a blackholed Redis (accepts TCP then stalls
        # on AOF/network) would hang `await xadd` forever and stall the whole scan, which
        # `except Exception` cannot catch. Non-blocking XADD finishes in ms; 2s is generous.
        self._r = aioredis.from_url(
            redis_url, socket_connect_timeout=2, socket_timeout=2,
        )

    async def publish(self, event: Event) -> None:
        if not event.scan_id:
            return
        try:
            await self._r.xadd(
                event_stream(event.scan_id), {"event": event.model_dump_json()},
                maxlen=self.MAXLEN, approximate=True,
            )
        except Exception as e:
            # Telemetry is best-effort: a Redis hiccup must never fail a scan — but don't
            # drop silently forever with zero trace (log throttled + count drops).
            dropped = getattr(self, "_dropped", 0) + 1
            self._dropped = dropped
            if dropped == 1 or dropped % 50 == 0:
                import logging
                logging.getLogger(__name__).warning(
                    "RedisEventSink dropped event (%d dropped total): %s", dropped, e
                )

    async def aclose(self) -> None:
        await self._r.aclose()

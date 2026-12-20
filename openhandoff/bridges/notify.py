"""Fan-out of new handoff requests to the configured approval channels.

``create_request`` in the service layer calls :func:`notify_new_request`;
each listener registered by :func:`openhandoff.app.create_app` runs in its
own daemon thread so a slow or failing channel never blocks (or breaks) the
REST/MCP request that created the handoff. Listeners must be idempotent and
must never raise into the caller.

v0.1 is single-process/single-app; the registry is process-global. Tests
that need determinism can call :func:`notify_new_request` with
``inline=True`` or swap ``_listeners`` via monkeypatch.
"""

from __future__ import annotations

import logging
import threading
from typing import Callable

_logger = logging.getLogger("openhandoff.bridges")

Listener = Callable[[dict], None]

_listeners: list[Listener] = []


def register(listener: Listener) -> None:
    """Register a channel listener (called with the request-info dict)."""
    _listeners.append(listener)


def listeners() -> list[Listener]:
    return list(_listeners)


def _guard(listener: Listener, info: dict) -> None:
    try:
        listener(info)
    except Exception:  # noqa: BLE001 — a channel failure must never propagate
        _logger.exception("bridge notification failed")


def notify_new_request(info: dict, inline: bool = False) -> None:
    """Notify every registered channel about a new pending handoff request.

    ``info`` carries only value-free metadata: id, key_name, reason,
    requester_name, created_at.
    """
    for listener in list(_listeners):
        if inline:
            _guard(listener, info)
        else:
            threading.Thread(
                target=_guard,
                args=(listener, info),
                daemon=True,
                name="oh-bridge-notify",
            ).start()
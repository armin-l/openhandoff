"""Approval-channel bridges (Unit 3).

Channels transport request metadata, one-time handoff codes and status —
never secret values. Three bridges ship in v0.1:

* :mod:`openhandoff.bridges.telegram` — long-polling bot with inline
  buttons and a keyword fallback.
* :mod:`openhandoff.bridges.webhook` — generic signed outbound webhook
  plus the ``?sig=`` inbound approval links any channel can use.
* :mod:`openhandoff.bridges.web` — minimal token-gated web approval page
  (fallback when no chat bridge is configured).
"""
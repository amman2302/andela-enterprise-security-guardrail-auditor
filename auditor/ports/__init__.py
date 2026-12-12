"""Ports: the interfaces at the edge of the hexagon.

- ``ports.inbound``: driving ports, the use cases offered to API and CLI.
- ``ports.outbound``: driven ports, what the application needs from the world
  (parsing, provider normalisation, persistence, policy loading, scoring,
  reporting). Adapters implement these; the core depends only on them.

Ports import ``auditor.domain`` and the standard library only.
"""

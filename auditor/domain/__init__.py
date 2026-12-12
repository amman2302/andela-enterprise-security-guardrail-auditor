"""Domain core.

Rules for this package (enforced by tests/architecture and import-linter):
- Imports only the Python standard library and other ``auditor.domain`` modules.
- No knowledge of HTTP, databases, file formats, parser libraries or cloud SDKs.
- Cloud-agnostic: provider specifics enter only as data (``Resource.provider``,
  ``Resource.resource_type``); conventions live in ``resource_types``.
"""

"""Input guards applied before any parsing (driving adapters call these).

Planned checks: allow-listed extensions (.tf, .yaml, .yml, .json, .zip),
per-file and total size limits, max file count, UTF-8 decoding, rejection of
binary content, and ZIP extraction that is done in memory with protection
against path traversal (``..``, absolute paths, drive letters), symlinks,
zip bombs (compression ratio and total uncompressed size caps) and nested
archives. Produces files in a private temporary scan directory with sanitised relative
paths, which are then handed to the parsers.
"""

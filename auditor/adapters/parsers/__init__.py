"""Parser adapters implementing ``ParserPort``.

- ``TerraformParser``: ``.tf`` via python-hcl2.
- ``CloudFormationYamlParser``: ``.yaml``/``.yml`` via a SafeLoader subclass with
  CloudFormation intrinsic-tag constructors.
- ``CloudFormationJsonParser``: ``.json`` via the standard library.

``default_parsers()`` returns them in registry priority order.
"""

from __future__ import annotations

from auditor.adapters.parsers.cloudformation_parser import (
    CloudFormationJsonParser,
    CloudFormationYamlParser,
)
from auditor.adapters.parsers.terraform_parser import TerraformParser

__all__ = [
    "CloudFormationJsonParser",
    "CloudFormationYamlParser",
    "TerraformParser",
    "default_parsers",
]


def default_parsers(
    max_bytes: int | None = None,
) -> list[TerraformParser | CloudFormationYamlParser | CloudFormationJsonParser]:
    """All built-in parsers, optionally with a custom per-file size limit."""
    kwargs = {} if max_bytes is None else {"max_bytes": max_bytes}
    return [
        TerraformParser(**kwargs),
        CloudFormationYamlParser(**kwargs),
        CloudFormationJsonParser(**kwargs),
    ]

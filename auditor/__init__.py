"""IaC Security Auditor.

Offline static analysis of Terraform and CloudFormation against a YAML
policy-as-code baseline, built with a hexagonal (ports and adapters) layout:

    domain       pure entities, value objects and domain services (stdlib only)
    ports        inbound use-case interfaces and outbound dependency interfaces
    application  use cases that orchestrate the domain through ports
    adapters     technology-specific implementations of outbound ports
    api / cli    driving adapters (FastAPI REST, Typer CLI)
    bootstrap    composition root that wires adapters into use cases
"""

__version__ = "0.1.0"

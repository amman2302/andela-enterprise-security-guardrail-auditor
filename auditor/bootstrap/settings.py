"""Typed settings read from environment variables and an optional ``.env`` file.

``DATABASE_URL`` (or ``AUDITOR_DATABASE_URL``) selects the database; default
``sqlite:///./auditor.db``. PostgreSQL: ``postgresql+psycopg://user:pass@host:5432/auditor``
(install the ``postgres`` extra). Settings are read only when ``load_settings()`` is called,
never at import time.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", frozen=True
    )

    database_url: str = Field(
        default="sqlite:///./auditor.db",
        validation_alias=AliasChoices("DATABASE_URL", "AUDITOR_DATABASE_URL"),
        min_length=1,
    )
    database_echo: bool = Field(default=False, validation_alias="AUDITOR_DATABASE_ECHO")
    policy_path: Path = Field(
        default=PROJECT_ROOT / "rules" / "baseline.yaml", validation_alias="AUDITOR_POLICY_PATH"
    )
    scoring_path: Path = Field(
        default=PROJECT_ROOT / "rules" / "scoring.yaml", validation_alias="AUDITOR_SCORING_PATH"
    )

    # API. No key is ever hardcoded: unset = unauthenticated (local development only).
    api_key: SecretStr | None = Field(default=None, validation_alias="AUDITOR_API_KEY")
    cors_origins: str = Field(
        default="http://localhost:8501,http://127.0.0.1:8501",
        validation_alias="AUDITOR_CORS_ORIGINS",
        description="Comma-separated dashboard origins.",
    )
    max_upload_bytes: int = Field(
        default=5 * 1024 * 1024,
        ge=1024,
        le=50 * 1024 * 1024,
        validation_alias="AUDITOR_MAX_UPLOAD_BYTES",
    )
    max_files_per_scan: int = Field(
        default=200, ge=1, le=5000, validation_alias="AUDITOR_MAX_FILES_PER_SCAN"
    )

    @property
    def cors_origin_list(self) -> tuple[str, ...]:
        return tuple(o.strip() for o in self.cors_origins.split(",") if o.strip())


def load_settings(**overrides: object) -> Settings:
    return Settings(**overrides)  # type: ignore[arg-type]

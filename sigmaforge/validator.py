"""Sigma rule validator — checks YAML files against the Pydantic schema.

Provides convenience functions for loading and validating Sigma rules
from files or raw YAML strings.
"""

from __future__ import annotations

import logging
from pathlib import Path

from pydantic import ValidationError
from ruamel.yaml import YAML

from sigmaforge.models import SigmaRule

logger = logging.getLogger(__name__)


class SigmaValidationError(Exception):
    """Raised when a Sigma rule fails schema validation.

    Attributes:
        errors: List of individual validation errors from Pydantic.
    """

    def __init__(self, message: str, errors: list[dict] | None = None) -> None:
        super().__init__(message)
        self.errors = errors or []


def validate_sigma_file(path: Path | str) -> SigmaRule:
    """Load a YAML file and validate it against the Sigma schema.

    Args:
        path: Path to a ``.yml`` / ``.yaml`` file.

    Returns:
        A validated ``SigmaRule`` instance.

    Raises:
        FileNotFoundError: If the file does not exist.
        SigmaValidationError: If the file content does not match the schema.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Rule file not found: {path}")

    logger.debug("Validating file: %s", path)
    content = path.read_text(encoding="utf-8")
    return validate_sigma_string(content, source=str(path))


def validate_sigma_string(content: str, *, source: str = "<string>") -> SigmaRule:
    """Parse a raw YAML string and validate it as a Sigma rule.

    Args:
        content: YAML-formatted string.
        source: Human-readable source label used in error messages.

    Returns:
        A validated ``SigmaRule`` instance.

    Raises:
        SigmaValidationError: If the content does not conform to the schema.
    """
    yaml = YAML()
    try:
        data = yaml.load(content)
    except Exception as exc:
        raise SigmaValidationError(f"YAML parse error in {source}: {exc}") from exc

    if not isinstance(data, dict):
        raise SigmaValidationError(
            f"Expected a YAML mapping at the top level in {source}, "
            f"got {type(data).__name__}."
        )

    try:
        rule = SigmaRule(**data)
    except ValidationError as exc:
        logger.warning("Validation failed for %s: %s", source, exc)
        raise SigmaValidationError(
            f"Schema validation failed for {source}:\n{exc}",
            errors=exc.errors(),
        ) from exc

    logger.info("Validation passed for %s", source)
    return rule

"""Pydantic models representing the Sigma rule specification.

Provides strict validation for every field of a Sigma detection rule,
including log-source metadata, detection logic, and severity levels.
"""

from __future__ import annotations

import uuid
from datetime import date
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class RuleStatus(str, Enum):
    """Allowed values for the ``status`` field of a Sigma rule."""

    EXPERIMENTAL = "experimental"
    TEST = "test"
    STABLE = "stable"


class RuleLevel(str, Enum):
    """Severity levels defined by the Sigma specification."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class LogSource(BaseModel):
    """Describes where the log events originate from.

    Attributes:
        category: Generic log category (e.g. ``process_creation``).
        product: Specific product name (e.g. ``windows``).
        service: Service within the product (e.g. ``security``).
    """

    category: str | None = None
    product: str | None = None
    service: str | None = None


class Detection(BaseModel):
    """Detection logic block of a Sigma rule.

    Attributes:
        selection: Key-value pairs that define the matching criteria.
        condition: Sigma condition expression (e.g. ``selection``).
    """

    selection: dict[str, Any]
    condition: str = "selection"


class SigmaRule(BaseModel):
    """Complete Sigma detection rule.

    All fields follow the official Sigma specification.
    See https://github.com/SigmaHQ/sigma-specification

    Attributes:
        title: Short, descriptive rule name.
        id: Unique UUID identifier (auto-generated if omitted).
        status: Maturity status of the rule.
        description: Detailed explanation of what the rule detects.
        references: Links to related resources (MITRE, blog posts, etc.).
        author: Rule author name or handle.
        date: Creation date in ISO format.
        tags: MITRE ATT&CK tags (e.g. ``attack.t1110``).
        logsource: Log source metadata.
        detection: Detection logic and condition.
        falsepositives: Known false-positive scenarios.
        level: Severity / confidence level.
    """

    title: str = Field(..., min_length=1, max_length=256)
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    status: RuleStatus = RuleStatus.EXPERIMENTAL
    description: str = ""
    references: list[str] = Field(default_factory=list)
    author: str = ""
    date: str = Field(default_factory=lambda: date.today().isoformat())
    tags: list[str] = Field(default_factory=list)
    logsource: LogSource
    detection: Detection
    falsepositives: list[str] = Field(default_factory=list)
    level: RuleLevel = RuleLevel.MEDIUM

    @field_validator("title")
    @classmethod
    def title_must_not_be_blank(cls, value: str) -> str:
        """Ensure the title is not just whitespace."""
        if not value.strip():
            raise ValueError("title must contain non-whitespace characters")
        return value

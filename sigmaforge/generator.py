"""SigmaGenerator — serialises ``SigmaRule`` objects to YAML.

Uses ``ruamel.yaml`` to produce human-friendly, order-preserving YAML
output that conforms to the Sigma community style.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap

from sigmaforge.models import SigmaRule

logger = logging.getLogger(__name__)

# Canonical field order expected by Sigma tooling.
_FIELD_ORDER: list[str] = [
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
]


class SigmaGenerator:
    """Generates Sigma-compliant YAML from a ``SigmaRule`` model.

    Args:
        rule: A validated ``SigmaRule`` instance.

    Example::

        rule = SigmaRule(title="Demo", logsource=LogSource(category="test"),
                         detection=Detection(selection={"field": "value"}))
        gen = SigmaGenerator(rule)
        gen.save(Path("demo.yml"))
    """

    def __init__(self, rule: SigmaRule) -> None:
        self._rule = rule
        self._yaml = YAML()
        self._yaml.default_flow_style = False
        self._yaml.indent(mapping=4, sequence=4, offset=2)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return the rule as an ordered dictionary.

        Returns:
            Dictionary with keys in canonical Sigma field order.
        """
        raw = self._rule.model_dump(mode="json", exclude_none=True)
        ordered: dict[str, Any] = {}
        for key in _FIELD_ORDER:
            if key in raw:
                ordered[key] = raw[key]
        # Append any extra keys not in the canonical order.
        for key in raw:
            if key not in ordered:
                ordered[key] = raw[key]
        return ordered

    def to_yaml(self) -> str:
        """Serialise the rule to a YAML string.

        Returns:
            A UTF-8 YAML string with block style and preserved field order.
        """
        import io

        data = self._to_commented_map(self.to_dict())
        stream = io.StringIO()
        self._yaml.dump(data, stream)
        return stream.getvalue()

    def save(self, path: Path | str) -> Path:
        """Write the rule to a YAML file on disk.

        Args:
            path: Destination file path.

        Returns:
            Resolved ``Path`` of the written file.
        """
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_yaml(), encoding="utf-8")
        logger.info("Rule saved to %s", path)
        return path.resolve()

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _to_commented_map(self, data: Any) -> Any:
        """Recursively convert dicts to ``CommentedMap`` for ruamel.yaml."""
        if isinstance(data, dict):
            cm = CommentedMap()
            for key, value in data.items():
                cm[key] = self._to_commented_map(value)
            return cm
        if isinstance(data, list):
            return [self._to_commented_map(item) for item in data]
        return data

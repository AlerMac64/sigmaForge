"""SigmaForge — Professional toolkit for Sigma detection rules.

Re-exports core classes and functions for convenient imports.
"""

from __future__ import annotations

from sigmaforge.models import SigmaRule, LogSource, Detection
from sigmaforge.generator import SigmaGenerator
from sigmaforge.validator import validate_sigma_file, validate_sigma_string

__all__ = [
    "SigmaRule",
    "LogSource",
    "Detection",
    "SigmaGenerator",
    "validate_sigma_file",
    "validate_sigma_string",
]

__version__ = "0.1.0"

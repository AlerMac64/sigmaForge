"""Helper script to generate sample Sigma rules into the ``samples/`` directory."""

from __future__ import annotations

from pathlib import Path

from sigmaforge.generator import SigmaGenerator
from sigmaforge.templates import TEMPLATE_REGISTRY


def main() -> None:
    samples_dir = Path(__file__).resolve().parent.parent / "samples"
    samples_dir.mkdir(exist_ok=True)

    for name, factory in TEMPLATE_REGISTRY.items():
        rule = factory()
        gen = SigmaGenerator(rule)
        out = samples_dir / f"{name}.yml"
        gen.save(out)
        print(f"Generated: {out}")


if __name__ == "__main__":
    main()

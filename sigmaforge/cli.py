"""SigmaForge CLI — command-line interface for rule management.

Built with Typer. Provides commands for generating, validating,
and listing Sigma detection rules.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

import typer

from sigmaforge.generator import SigmaGenerator
from sigmaforge.models import Detection, LogSource, RuleLevel, RuleStatus, SigmaRule
from sigmaforge.templates import TEMPLATE_REGISTRY
from sigmaforge.validator import SigmaValidationError, validate_sigma_file

app = typer.Typer(
    name="sigmaforge",
    help="SigmaForge — generate, validate, and template Sigma detection rules.",
    add_completion=False,
)

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def _configure_logging(verbose: bool) -> None:
    """Configure the root logger level based on the ``--verbose`` flag."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


@app.command()
def generate(
    title: str = typer.Option(..., "--title", "-t", help="Rule title."),
    category: str = typer.Option("process_creation", "--category", "-c", help="Log source category."),
    product: str = typer.Option("windows", "--product", "-p", help="Log source product."),
    field: str = typer.Option(..., "--field", "-f", help="Selection field name."),
    value: str = typer.Option(..., "--value", "-v", help="Selection field value."),
    level: RuleLevel = typer.Option(RuleLevel.MEDIUM, "--level", "-l", help="Severity level."),
    author: str = typer.Option("SigmaForge", "--author", "-a", help="Rule author."),
    output: Path = typer.Option(Path("rule.yml"), "--output", "-o", help="Output file path."),
    verbose: bool = typer.Option(False, "--verbose", help="Enable debug logging."),
) -> None:
    """Generate a Sigma rule skeleton from CLI flags."""
    _configure_logging(verbose)
    logger = logging.getLogger(__name__)

    rule = SigmaRule(
        title=title,
        author=author,
        logsource=LogSource(category=category, product=product),
        detection=Detection(selection={field: value}, condition="selection"),
        level=level,
    )

    gen = SigmaGenerator(rule)
    saved = gen.save(output)
    logger.info("Rule generated: %s", saved)
    typer.echo(f"Rule saved to {saved}")


@app.command()
def validate(
    file: Path = typer.Argument(..., help="Path to the YAML rule file to validate."),
    verbose: bool = typer.Option(False, "--verbose", help="Enable debug logging."),
) -> None:
    """Validate a Sigma rule YAML file against the schema."""
    _configure_logging(verbose)
    logger = logging.getLogger(__name__)

    try:
        rule = validate_sigma_file(file)
    except FileNotFoundError as exc:
        logger.error(str(exc))
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except SigmaValidationError as exc:
        logger.error("Validation failed:\n%s", exc)
        typer.echo(f"Validation FAILED:\n{exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Validation PASSED: {rule.title} [{rule.level.value}]")


@app.command("list-templates")
def list_templates(
    verbose: bool = typer.Option(False, "--verbose", help="Enable debug logging."),
) -> None:
    """List all available built-in rule templates."""
    _configure_logging(verbose)

    typer.echo("Available templates:\n")
    for name in sorted(TEMPLATE_REGISTRY):
        func = TEMPLATE_REGISTRY[name]
        rule = func()
        typer.echo(f"  {name:<30s}  {rule.title}")


@app.command()
def template(
    name: str = typer.Argument(..., help="Template name (use list-templates to see options)."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path."),
    verbose: bool = typer.Option(False, "--verbose", help="Enable debug logging."),
) -> None:
    """Generate a Sigma rule from a built-in preset template."""
    _configure_logging(verbose)
    logger = logging.getLogger(__name__)

    if name not in TEMPLATE_REGISTRY:
        typer.echo(
            f"Error: Unknown template '{name}'. "
            f"Use 'sigmaforge list-templates' to see available options.",
            err=True,
        )
        raise typer.Exit(code=1)

    rule = TEMPLATE_REGISTRY[name]()
    gen = SigmaGenerator(rule)

    if output is None:
        typer.echo(gen.to_yaml())
    else:
        saved = gen.save(output)
        logger.info("Template rule saved: %s", saved)
        typer.echo(f"Rule saved to {saved}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def app_entry() -> None:
    """Package entry-point registered in ``setup.py``."""
    app()


if __name__ == "__main__":
    app_entry()

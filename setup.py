"""SigmaForge — Sigma rule generation & validation toolkit."""

from setuptools import setup, find_packages

setup(
    name="sigmaforge",
    version="0.1.0",
    description="Professional toolkit for generating, validating, and templating Sigma detection rules.",
    author="SigmaForge Contributors",
    license="MIT",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "pydantic>=2.0,<3.0",
        "ruamel.yaml>=0.18,<1.0",
        "typer[all]>=0.9,<1.0",
    ],
    entry_points={
        "console_scripts": [
            "sigmaforge=sigmaforge.cli:app_entry",
        ],
    },
)

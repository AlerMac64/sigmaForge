# SigmaForge

**Professional Python toolkit for generating, validating, and templating [Sigma](https://github.com/SigmaHQ/sigma) detection rules.**

SigmaForge brings the *Security-as-Code* philosophy to threat detection: describe attack logic as Python objects, export to standards-compliant Sigma YAML, and validate rules programmatically — all from a single, well-tested toolkit.

---

## Security-as-Code

Traditional security operations rely on manual rule writing and ad-hoc validation. **Security-as-Code** treats detection logic the same way modern engineering treats infrastructure:

- **Version-controlled**: Rules live in Git alongside your codebase.
- **Programmatic**: Generate, validate, and test rules with code — no copy-paste.
- **Reproducible**: A CI pipeline can regenerate and lint every rule on each commit.
- **Composable**: Templates and presets eliminate duplication across rulesets.

SigmaForge is a building block for this workflow. It gives you a strict Pydantic schema for Sigma rules, a generator that outputs clean YAML, and a CLI that ties it all together.

---

## Installation

```bash
git clone https://github.com/your-org/sigmaforge.git
cd sigmaforge
pip install -e .
```

Dependencies (`requirements.txt`):

| Package | Purpose |
|---|---|
| `pydantic>=2.0` | Strict data validation and schema enforcement |
| `ruamel.yaml>=0.18` | Order-preserving, human-friendly YAML serialisation |
| `typer>=0.9` | Modern CLI framework |

---

## Quick Start

### Generate a rule skeleton

```bash
sigmaforge generate \
  --title "Detect Mimikatz Execution" \
  --category process_creation \
  --product windows \
  --field "Image|endswith" \
  --value "\\mimikatz.exe" \
  --level high \
  --output mimikatz.yml
```

### Use a built-in template

```bash
sigmaforge template brute_force_login -o brute_force.yml
```

### Validate an existing rule

```bash
sigmaforge validate brute_force.yml
# Output: Validation PASSED: Brute Force Login Attempt Detected [high]
```

### List available templates

```bash
sigmaforge list-templates
```

### Use the Python API

```python
from sigmaforge import SigmaRule, SigmaGenerator, LogSource, Detection

rule = SigmaRule(
    title="Custom Detection Rule",
    author="Your Team",
    logsource=LogSource(category="process_creation", product="windows"),
    detection=Detection(
        selection={"Image|endswith": "\\suspicious.exe"},
        condition="selection",
    ),
    level="high",
)

gen = SigmaGenerator(rule)
gen.save("custom_rule.yml")
```

---

## CLI Reference

| Command | Description |
|---|---|
| `sigmaforge generate` | Create a rule skeleton from CLI flags |
| `sigmaforge validate <file>` | Validate a YAML file against the Sigma schema |
| `sigmaforge template <name>` | Export a rule from a built-in preset |
| `sigmaforge list-templates` | Show all available preset names |

All commands accept `--verbose` for debug-level logging.

---

## Project Structure

```
sigmaForge/
  sigmaforge/
    __init__.py          # Package init, public re-exports
    models.py            # Pydantic v2 models (SigmaRule, LogSource, Detection)
    generator.py         # SigmaGenerator — YAML serialisation
    validator.py         # Rule validation from file or string
    templates.py         # Built-in attack presets
    cli.py               # Typer CLI application
  samples/
    brute_force_login.yml
    suspicious_process_spawn.yml
    remote_thread_injection.yml
    linux_reverse_shell.yml
    linux_cron_persistence.yml
  setup.py
  requirements.txt
  README.md
  LICENSE
```

---

## Built-in Templates

| Template | Attack Technique | Platform |
|---|---|---|
| `brute_force_login` | Credential brute-force (T1110) | Windows |
| `suspicious_process_spawn` | Suspicious child process from Office apps (T1059) | Windows |
| `remote_thread_injection` | CreateRemoteThread injection (T1055.003) | Windows |
| `linux_reverse_shell` | Reverse shell via /dev/tcp (T1059.004) | Linux |
| `linux_cron_persistence` | Crontab persistence (T1053.003) | Linux |

---

## Adding Custom Templates

Edit `sigmaforge/templates.py` and add a new factory function:

```python
def my_custom_rule() -> SigmaRule:
    return SigmaRule(
        title="My Custom Detection",
        logsource=LogSource(category="network_connection", product="windows"),
        detection=Detection(
            selection={"DestinationPort": 4444},
            condition="selection",
        ),
        level=RuleLevel.HIGH,
    )
```

Then register it in `TEMPLATE_REGISTRY`:

```python
TEMPLATE_REGISTRY["my_custom_rule"] = my_custom_rule
```

---

## License

MIT License. See [LICENSE](LICENSE) for details.

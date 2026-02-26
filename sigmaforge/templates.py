"""Built-in attack-rule presets for common threat scenarios.

Each factory function returns a fully populated ``SigmaRule`` ready
to be serialised with ``SigmaGenerator``.
"""

from __future__ import annotations

from sigmaforge.models import Detection, LogSource, RuleLevel, RuleStatus, SigmaRule


def brute_force_login() -> SigmaRule:
    """Windows brute-force authentication detection.

    Looks for a high volume of failed logon events (Event ID 4625)
    within a short time window.

    Returns:
        Pre-configured ``SigmaRule`` for brute-force login detection.
    """
    return SigmaRule(
        title="Brute Force Login Attempt Detected",
        status=RuleStatus.EXPERIMENTAL,
        description=(
            "Detects multiple failed logon attempts (Event ID 4625) "
            "that may indicate a brute-force attack against a Windows host."
        ),
        references=[
            "https://attack.mitre.org/techniques/T1110/",
        ],
        author="SigmaForge",
        tags=["attack.credential_access", "attack.t1110"],
        logsource=LogSource(product="windows", service="security"),
        detection=Detection(
            selection={
                "EventID": 4625,
            },
            condition="selection | count() by TargetUserName > 10",
        ),
        falsepositives=[
            "Legitimate users mistyping their passwords multiple times",
            "Automated service-account authentication retries",
        ],
        level=RuleLevel.HIGH,
    )


def suspicious_process_spawn() -> SigmaRule:
    """Suspicious child process spawned from Office or script hosts.

    Detects common LOLBin child processes launched by productivity
    applications, which is a hallmark of macro-based malware.

    Returns:
        Pre-configured ``SigmaRule`` for suspicious process spawning.
    """
    return SigmaRule(
        title="Suspicious Process Spawned by Office Application",
        status=RuleStatus.EXPERIMENTAL,
        description=(
            "Detects potentially malicious child processes spawned by "
            "Microsoft Office applications or Windows script hosts, "
            "commonly observed in macro-based malware execution chains."
        ),
        references=[
            "https://attack.mitre.org/techniques/T1059/",
            "https://attack.mitre.org/techniques/T1204/002/",
        ],
        author="SigmaForge",
        tags=[
            "attack.execution",
            "attack.t1059",
            "attack.t1204.002",
        ],
        logsource=LogSource(category="process_creation", product="windows"),
        detection=Detection(
            selection={
                "ParentImage|endswith": [
                    "\\winword.exe",
                    "\\excel.exe",
                    "\\powerpnt.exe",
                    "\\mshta.exe",
                    "\\wscript.exe",
                    "\\cscript.exe",
                ],
                "Image|endswith": [
                    "\\cmd.exe",
                    "\\powershell.exe",
                    "\\pwsh.exe",
                    "\\mshta.exe",
                    "\\certutil.exe",
                    "\\bitsadmin.exe",
                ],
            },
            condition="selection",
        ),
        falsepositives=[
            "Legitimate automation scripts launched from Office macros",
        ],
        level=RuleLevel.HIGH,
    )


def remote_thread_injection() -> SigmaRule:
    """Detects ``CreateRemoteThread`` API usage for process injection.

    Returns:
        Pre-configured ``SigmaRule`` for remote thread injection.
    """
    return SigmaRule(
        title="Remote Thread Injection via CreateRemoteThread",
        status=RuleStatus.EXPERIMENTAL,
        description=(
            "Detects the use of CreateRemoteThread to inject code into "
            "a remote process, a technique commonly used by malware and "
            "offensive tools for process injection."
        ),
        references=[
            "https://attack.mitre.org/techniques/T1055/003/",
        ],
        author="SigmaForge",
        tags=[
            "attack.defense_evasion",
            "attack.privilege_escalation",
            "attack.t1055.003",
        ],
        logsource=LogSource(category="create_remote_thread", product="windows"),
        detection=Detection(
            selection={
                "SourceImage|endswith": [
                    "\\powershell.exe",
                    "\\pwsh.exe",
                    "\\rundll32.exe",
                    "\\regsvr32.exe",
                    "\\mshta.exe",
                ],
            },
            condition="selection",
        ),
        falsepositives=[
            "Legitimate software using CreateRemoteThread for inter-process communication",
            "Security tools performing memory scanning",
        ],
        level=RuleLevel.CRITICAL,
    )


def linux_reverse_shell() -> SigmaRule:
    """Linux reverse-shell detection via ``/dev/tcp``.

    Returns:
        Pre-configured ``SigmaRule`` for Linux reverse shell detection.
    """
    return SigmaRule(
        title="Linux Reverse Shell via /dev/tcp",
        status=RuleStatus.EXPERIMENTAL,
        description=(
            "Detects attempts to spawn a reverse shell on a Linux host "
            "using the bash /dev/tcp redirection technique."
        ),
        references=[
            "https://attack.mitre.org/techniques/T1059/004/",
        ],
        author="SigmaForge",
        tags=[
            "attack.execution",
            "attack.t1059.004",
        ],
        logsource=LogSource(category="process_creation", product="linux"),
        detection=Detection(
            selection={
                "CommandLine|contains": [
                    "/dev/tcp/",
                    "bash -i >& /dev/tcp",
                    "0>&1",
                ],
            },
            condition="selection",
        ),
        falsepositives=[
            "Legitimate network health-check scripts using /dev/tcp",
        ],
        level=RuleLevel.CRITICAL,
    )


def linux_cron_persistence() -> SigmaRule:
    """Crontab modification for persistence on Linux.

    Returns:
        Pre-configured ``SigmaRule`` for cron-based persistence detection.
    """
    return SigmaRule(
        title="Linux Persistence via Crontab Modification",
        status=RuleStatus.EXPERIMENTAL,
        description=(
            "Detects modifications to crontab entries, which attackers "
            "commonly abuse for establishing persistence on Linux hosts."
        ),
        references=[
            "https://attack.mitre.org/techniques/T1053/003/",
        ],
        author="SigmaForge",
        tags=[
            "attack.persistence",
            "attack.t1053.003",
        ],
        logsource=LogSource(category="process_creation", product="linux"),
        detection=Detection(
            selection={
                "Image|endswith": "/crontab",
                "CommandLine|contains": ["-e", "-l", "-r"],
            },
            condition="selection",
        ),
        falsepositives=[
            "System administrators managing scheduled tasks",
            "Automated configuration management tools (Ansible, Puppet)",
        ],
        level=RuleLevel.MEDIUM,
    )


# Registry mapping template names to factory functions.
TEMPLATE_REGISTRY: dict[str, callable] = {
    "brute_force_login": brute_force_login,
    "suspicious_process_spawn": suspicious_process_spawn,
    "remote_thread_injection": remote_thread_injection,
    "linux_reverse_shell": linux_reverse_shell,
    "linux_cron_persistence": linux_cron_persistence,
}

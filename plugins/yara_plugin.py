# yara_plugin.py - scans files with rules/triage_rules.yar

from pathlib import Path

try:
    import yara
except ImportError:
    yara = None
    print("yara-python unavailable: YARA checks are skipped (python -m pip install yara-python)")

PLUGIN_NAME = "YARA Rule Scan"

BASE = Path(__file__).resolve().parent.parent
rules_file = BASE / "rules" / "triage_rules.yar"

rules = None
if yara is not None:
    try:
        rules = yara.compile(filepath=str(rules_file))
    except yara.Error as error:
        print("YARA rules could not be loaded:", error)


def run(path, record):
    if rules is None:
        return [{"severity": "INFO", "message": "YARA rules are not loaded"}]

    try:
        matches = rules.match(str(path))
    except yara.Error as error:
        return [{"severity": "INFO", "message": f"YARA scan failed: {error}"}]

    if len(matches) == 0:
        return [{"severity": "INFO", "message": "No YARA rule matched"}]

    findings = []
    # severity comes from the meta section of each rule
    for match in matches:
        severity = match.meta.get("severity", "LOW")
        description = match.meta.get("description", "no description")
        findings.append({"severity": severity, "message": f"Rule {match.rule}: {description}"})
    return findings

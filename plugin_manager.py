# plugin_manager.py | finds and loads the plugins

from pathlib import Path
import importlib

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH"]


def plugin_name(module):
    return getattr(module, "PLUGIN_NAME", module.__name__)


def load_plugins():
    folder = Path(__file__).resolve().parent / "plugins"
    loaded = []
    for path in sorted(folder.glob("*.py")):
        if path.name.startswith("_"):
            continue
        name = f"plugins.{path.stem}"
        try:
            module = importlib.import_module(name)
        except Exception as error:
            print("Could not load plugin", path.name, "-", error)
            continue
        if hasattr(module, "run"):
            loaded.append(module)
        else:
            print("Skipping plugin", path.name, "- it has no run() function")
    return loaded


# a broken plugin is recorded as a finding, the rest still run
def run_plugins(plugins, path, record):
    findings = []
    for module in plugins:
        try:
            for result in module.run(path, record):
                severity = result.get("severity", "INFO")
                if severity not in SEVERITIES:
                    severity = "INFO"
                findings.append({
                    "plugin": plugin_name(module),
                    "severity": severity,
                    "message": result.get("message", "")
                })
        except Exception as error:
            findings.append({
                "plugin": plugin_name(module),
                "severity": "INFO",
                "message": f"Plugin error: {error}"
            })
    return findings

import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from kpm import __version__
from kpm.modules.network import get_network_info
from kpm.modules.network_analysis import analyze_network


def _collect_sensitive_values(data):
    replacements = {}

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str) and item:
                    if key == "mac":
                        replacements[item] = "[REDACTED_MAC]"
                    elif key in ("address", "gateway"):
                        replacements[item] = "[REDACTED_IP]"
                    elif key == "host":
                        replacements[item] = "[REDACTED_HOST]"

                elif key == "servers" and isinstance(item, list):
                    for server in item:
                        if isinstance(server, str) and server:
                            replacements[server] = "[REDACTED_IP]"

                walk(item)

        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(data)
    return replacements


def _redact_report(report):
    result = deepcopy(report)
    replacements = _collect_sensitive_values(result.get("data", {}))

    def clean(value):
        if isinstance(value, dict):
            return {
                key: clean(item)
                for key, item in value.items()
            }

        if isinstance(value, list):
            return [clean(item) for item in value]

        if isinstance(value, str):
            for original in sorted(replacements, key=len, reverse=True):
                value = value.replace(original, replacements[original])

        return value

    return clean(result)


def generate_network_report(redact=False):
    network_data = get_network_info()

    report = {
        "tool": "Kali Privacy Manager",
        "version": __version__,
        "report_type": "network_audit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data": network_data,
        "analysis": {
            "findings": analyze_network(network_data),
        },
    }

    return _redact_report(report) if redact else report


def export_network_report(output_path, redact=False):
    report = generate_network_report(redact=redact)
    path = Path(output_path).expanduser()

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    return path

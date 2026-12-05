import json
from datetime import datetime, timezone
from pathlib import Path

from kpm import __version__
from kpm.modules.system import get_system_info


def generate_system_report():
    return {
        "tool": "Kali Privacy Manager",
        "version": __version__,
        "report_type": "system_audit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data": get_system_info(),
    }


def export_system_report(output_path):
    report = generate_system_report()
    path = Path(output_path).expanduser()

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    return path

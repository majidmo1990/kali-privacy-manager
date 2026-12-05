import json

from kpm.reports.system_json import (
    generate_system_report,
    export_system_report,
)


def test_generate_system_report():
    report = generate_system_report()

    assert report["tool"] == "Kali Privacy Manager"
    assert report["report_type"] == "system_audit"
    assert report["version"]
    assert report["generated_at"]
    assert report["data"]["os"]


def test_export_system_report(tmp_path):
    output = tmp_path / "system-report.json"

    result = export_system_report(output)

    assert result == output
    assert output.exists()

    saved_report = json.loads(output.read_text(encoding="utf-8"))

    assert saved_report["report_type"] == "system_audit"
    assert saved_report["data"]["architecture"]

import json

from kpm.reports.network_json import (
    generate_network_report,
    export_network_report,
)


def test_generate_network_report():
    report = generate_network_report()

    assert report["tool"] == "Kali Privacy Manager"
    assert report["report_type"] == "network_audit"
    assert report["version"]
    assert report["generated_at"]

    data = report["data"]

    assert "interfaces" in data
    assert "default_routes" in data
    assert "dns" in data
    assert "proxies" in data


def test_export_network_report(tmp_path):
    output = tmp_path / "network-report.json"

    result = export_network_report(output)

    assert result == output
    assert output.exists()

    saved = json.loads(output.read_text(encoding="utf-8"))

    assert saved["report_type"] == "network_audit"
    assert "interfaces" in saved["data"]


def test_generate_network_report_contains_analysis():
    report = generate_network_report()

    assert "analysis" in report
    assert "findings" in report["analysis"]
    assert isinstance(report["analysis"]["findings"], list)

    for finding in report["analysis"]["findings"]:
        assert "code" in finding
        assert "severity" in finding
        assert "title" in finding
        assert "evidence" in finding
        assert "explanation" in finding


def test_export_network_report_contains_analysis(tmp_path):
    output = tmp_path / "network-report.json"

    export_network_report(output)

    saved = json.loads(output.read_text(encoding="utf-8"))

    assert "analysis" in saved
    assert "findings" in saved["analysis"]


def test_redacted_report_hides_sensitive_values(monkeypatch):
    from kpm.reports import network_json

    fake_data = {
        "interfaces": [
            {
                "name": "wlan0",
                "state": "UP",
                "mac": "aa:bb:cc:dd:ee:ff",
                "addresses": [
                    {
                        "family": "inet",
                        "address": "192.168.10.20",
                        "prefix_length": 24,
                    }
                ],
            }
        ],
        "default_routes": [
            {
                "interface": "wlan0",
                "gateway": "192.168.10.1",
                "metric": 100,
                "protocol": "dhcp",
            }
        ],
        "dns": {
            "source": "resolvectl",
            "servers": ["192.168.10.1"],
        },
        "proxies": [
            {
                "variable": "ALL_PROXY",
                "configured": True,
                "scheme": "socks5",
                "host": "10.1.2.3",
                "port": 9050,
            }
        ],
    }

    monkeypatch.setattr(
        network_json,
        "get_network_info",
        lambda: fake_data,
    )

    report = network_json.generate_network_report(redact=True)
    serialized = json.dumps(report)

    assert "aa:bb:cc:dd:ee:ff" not in serialized
    assert "192.168.10.20" not in serialized
    assert "192.168.10.1" not in serialized
    assert "10.1.2.3" not in serialized

    assert "[REDACTED_MAC]" in serialized
    assert "[REDACTED_IP]" in serialized
    assert "[REDACTED_HOST]" in serialized

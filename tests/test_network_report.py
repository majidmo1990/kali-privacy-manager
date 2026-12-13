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
        lambda firewall_root=False: fake_data,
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

def test_redaction_covers_nested_dns_details():
    from kpm.reports.network_json import _redact_report

    report = {
        "data": {
            "dns_details": {
                "global_servers": ["9.9.9.9"],
                "links": {
                    "wlan0": ["10.223.220.230", "2001:4860:4860::8888"],
                },
                "runtime": {"servers": ["1.1.1.1"]},
            }
        }
    }

    serialized = json.dumps(_redact_report(report))

    for address in (
        "9.9.9.9",
        "10.223.220.230",
        "2001:4860:4860::8888",
        "1.1.1.1",
    ):
        assert address not in serialized

    assert serialized.count("[REDACTED_IP]") == 4



def test_dns_integrity_is_not_run_by_default(monkeypatch):
    from kpm.reports import network_json
    from kpm.modules import dns_integrity

    monkeypatch.setattr(
        network_json,
        "get_network_info",
        lambda firewall_root=False: {
            "interfaces": [],
            "default_routes": [],
            "dns": {"servers": []},
            "proxies": [],
        },
    )

    def unexpected_call():
        raise AssertionError("Active DNS integrity check must be opt-in")

    monkeypatch.setattr(dns_integrity, "run_integrity_check", unexpected_call)

    report = network_json.generate_network_report()

    assert "dns_integrity" not in report["data"]


def test_dns_integrity_is_included_when_requested(monkeypatch):
    from kpm.reports import network_json
    from kpm.modules import dns_integrity

    fake_data = {
        "interfaces": [],
        "default_routes": [],
        "dns": {"servers": []},
        "proxies": [],
    }
    fake_integrity = {
        "status": "anomaly_observed",
        "mode": "active_read_only",
        "configuration_changed": False,
        "resolver_results": [],
        "summary": {
            "unexpected_private_answers": [
                {"resolver": "Cloudflare", "name": "cloudflare-dns.com",
                 "addresses": ["10.10.34.35"]}
            ],
            "verified_dot": 0,
            "verified_doh": 0,
            "dns_response_classifications": {
                "normal_response_observed": 0,
                "suspected_rewrite": 3,
                "inconclusive": 0,
            },
            "encrypted_transport_classifications": {
                "dot_and_doh_verified": 0,
                "dot_verified": 0,
                "doh_verified": 0,
                "neither_verified": 3,
            },
        },
    }

    monkeypatch.setattr(network_json, "get_network_info", lambda firewall_root=False: fake_data)
    monkeypatch.setattr(
        dns_integrity, "run_integrity_check", lambda: fake_integrity
    )

    report = network_json.generate_network_report(
        include_dns_integrity=True
    )

    assert report["data"]["dns_integrity"] == fake_integrity
    codes = {item["code"] for item in report["analysis"]["findings"]}
    assert "DNS_RESPONSE_REWRITE_SUSPECTED" in codes
    assert "DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED" in codes


def test_dns_integrity_addresses_are_redacted(monkeypatch):
    from kpm.reports import network_json
    from kpm.modules import dns_integrity

    fake_data = {
        "interfaces": [],
        "default_routes": [],
        "dns": {"servers": []},
        "proxies": [],
    }
    fake_integrity = {
        "status": "anomaly_observed",
        "summary": {
            "unexpected_private_answers": [
                {"name": "dns.google", "addresses": ["10.10.34.35"]}
            ],
            "verified_dot": 0,
            "verified_doh": 0,
            "dns_response_classifications": {
                "normal_response_observed": 0,
                "suspected_rewrite": 1,
                "inconclusive": 0,
            },
            "encrypted_transport_classifications": {
                "dot_and_doh_verified": 0,
                "dot_verified": 0,
                "doh_verified": 0,
                "neither_verified": 1,
            },
        },
        "resolver_results": [],
    }

    monkeypatch.setattr(network_json, "get_network_info", lambda firewall_root=False: fake_data)
    monkeypatch.setattr(
        dns_integrity, "run_integrity_check", lambda: fake_integrity
    )

    report = network_json.generate_network_report(
        redact=True,
        include_dns_integrity=True,
    )
    serialized = json.dumps(report)

    assert "10.10.34.35" not in serialized
    assert "[REDACTED_IP]" in serialized


def test_tor_test_is_not_run_by_default(monkeypatch):
    from kpm.reports import network_json
    from kpm.modules import tor_manager

    monkeypatch.setattr(
        network_json, "get_network_info",
        lambda firewall_root=False: {"interfaces": [], "default_routes": [],
                 "dns": {"servers": []}, "proxies": []},
    )

    def unexpected_call():
        raise AssertionError("Tor proxy test must be opt-in")

    monkeypatch.setattr(tor_manager, "test_tor_proxy", unexpected_call)
    report = network_json.generate_network_report()
    assert "tor_test" not in report["data"]


def test_tor_test_is_included_when_requested(monkeypatch):
    from kpm.reports import network_json
    from kpm.modules import tor_manager

    fake_test = {
        "status": "verified", "verified": True,
        "is_tor": True, "exit_ip": "185.220.101.31",
    }
    monkeypatch.setattr(
        network_json, "get_network_info",
        lambda firewall_root=False: {"interfaces": [], "default_routes": [],
                 "dns": {"servers": []}, "proxies": []},
    )
    monkeypatch.setattr(tor_manager, "test_tor_proxy", lambda: fake_test)

    report = network_json.generate_network_report(include_tor_test=True)
    assert report["data"]["tor_test"] == fake_test


def test_tor_exit_ip_is_redacted(monkeypatch):
    from kpm.reports import network_json
    from kpm.modules import tor_manager

    monkeypatch.setattr(
        network_json, "get_network_info",
        lambda firewall_root=False: {"interfaces": [], "default_routes": [],
                 "dns": {"servers": []}, "proxies": []},
    )
    monkeypatch.setattr(
        tor_manager, "test_tor_proxy",
        lambda firewall_root=False: {"status": "verified", "verified": True,
                 "is_tor": True, "exit_ip": "185.220.101.31"},
    )

    report = network_json.generate_network_report(
        redact=True, include_tor_test=True
    )
    serialized = json.dumps(report)
    assert "185.220.101.31" not in serialized
    assert "[REDACTED_IP]" in serialized
    assert report["data"]["tor_test"]["verified"] is True


def test_network_report_forwards_firewall_root(monkeypatch):
    from kpm.reports import network_json

    calls = []

    def fake_get_network_info(firewall_root=False):
        calls.append(firewall_root)
        return {
            "interfaces": [],
            "default_routes": [],
            "dns": {"servers": []},
            "proxies": [],
        }

    monkeypatch.setattr(
        network_json,
        "get_network_info",
        fake_get_network_info,
    )
    monkeypatch.setattr(network_json, "analyze_network", lambda data: [])

    network_json.generate_network_report(firewall_root=True)

    assert calls == [True]

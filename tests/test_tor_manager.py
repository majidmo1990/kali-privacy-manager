import json

from kpm.modules import tor_manager


def test_local_status_detects_service_listener_and_bootstrap(monkeypatch):
    def fake_run(args, timeout=5):
        if args[:2] == ["systemctl", "is-active"]:
            return ("active", None)
        if args[:3] == ["pgrep", "-a", "-x"]:
            return ("1288 /usr/bin/tor", None)
        if args[:2] == ["ss", "-lnt"]:
            return (
                "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
                "LISTEN 0 4096 127.0.0.1:9050 0.0.0.0:*",
                None,
            )
        if args[0] == "journalctl":
            return ("Tor: Bootstrapped 100% (done): Done", None)
        return None, "unexpected"

    monkeypatch.setattr(tor_manager, "_run", fake_run)
    result = tor_manager.get_tor_status()

    assert result["status"] == "active"
    assert result["process_detected"] is True
    assert result["socks_listener_detected"] is True
    assert result["bootstrap_percent"] == 100


def test_local_status_does_not_claim_traffic_verified(monkeypatch):
    monkeypatch.setattr(
        tor_manager, "_run",
        lambda args, timeout=5: ("inactive", None)
        if args[:2] == ["systemctl", "is-active"]
        else (None, "command_failed"),
    )
    result = tor_manager.get_tor_status()
    assert result["status"] == "not_active_or_unknown"
    assert any("do not prove" in item for item in result["limitations"])


def test_tor_proxy_test_parses_verified_api_response(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps({"IsTor": True, "IP": "185.220.101.31"})
        stderr = ""

    monkeypatch.setattr(tor_manager.shutil, "which", lambda name: "/usr/bin/curl")
    monkeypatch.setattr(tor_manager.subprocess, "run", lambda *a, **k: Result())

    result = tor_manager.test_tor_proxy()
    assert result["status"] == "verified"
    assert result["verified"] is True
    assert result["exit_ip"] == "185.220.101.31"


def test_tor_proxy_test_does_not_verify_false_response(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps({"IsTor": False, "IP": "8.8.8.8"})
        stderr = ""

    monkeypatch.setattr(tor_manager.shutil, "which", lambda name: "/usr/bin/curl")
    monkeypatch.setattr(tor_manager.subprocess, "run", lambda *a, **k: Result())

    result = tor_manager.test_tor_proxy()
    assert result["status"] == "not_verified"
    assert result["verified"] is False


def test_local_status_distinguishes_service_from_readiness(monkeypatch):
    def fake_run(args, timeout=5):
        if args[:2] == ["systemctl", "is-active"]:
            return ("active", None)
        if args[:3] == ["pgrep", "-a", "-x"]:
            return ("1288 /usr/bin/tor", None)
        if args[:2] == ["ss", "-lnt"]:
            return ("LISTEN 0 4096 127.0.0.1:9050 0.0.0.0:*", None)
        if args[0] == "journalctl":
            return ("Tor: Bootstrapped 70% (loading): Loading", None)
        return None, "unexpected"

    monkeypatch.setattr(tor_manager, "_run", fake_run)
    result = tor_manager.get_tor_status()

    assert result["status"] == "active"
    assert result["local_readiness"] == "partial"
    assert result["local_ready"] is False
    assert result["local_checks"]["service_active"] is True
    assert result["local_checks"]["bootstrap_complete"] is False


def test_tor_proxy_test_rejects_non_object_response(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps(["unexpected"])
        stderr = ""

    monkeypatch.setattr(tor_manager.shutil, "which", lambda name: "/usr/bin/curl")
    monkeypatch.setattr(tor_manager.subprocess, "run", lambda *a, **k: Result())

    result = tor_manager.test_tor_proxy()
    assert result["status"] == "inconclusive"
    assert result["verified"] is False


def test_tor_proxy_test_rejects_invalid_exit_ip(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps({"IsTor": True, "IP": "not-an-ip"})
        stderr = ""

    monkeypatch.setattr(tor_manager.shutil, "which", lambda name: "/usr/bin/curl")
    monkeypatch.setattr(tor_manager.subprocess, "run", lambda *a, **k: Result())

    result = tor_manager.test_tor_proxy()
    assert result["status"] == "inconclusive"
    assert result["error"] == "invalid_exit_ip"


def test_tor_proxy_test_rejects_incomplete_api_response(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps({"IsTor": True})
        stderr = ""

    monkeypatch.setattr(tor_manager.shutil, "which", lambda name: "/usr/bin/curl")
    monkeypatch.setattr(tor_manager.subprocess, "run", lambda *a, **k: Result())

    result = tor_manager.test_tor_proxy()
    assert result["status"] == "inconclusive"
    assert result["error"] == "incomplete_api_response"

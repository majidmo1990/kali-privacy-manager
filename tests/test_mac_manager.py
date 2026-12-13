from pathlib import Path

import pytest

from kpm.modules import mac_manager


def test_validate_mac():
    assert mac_manager.validate_mac("02:11:22:33:44:55")
    assert mac_manager.validate_mac("90:de:80:c0:7b:54")


@pytest.mark.parametrize("mac", [
    "invalid",
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
    "01:00:5e:00:00:01",
    "02:11:22:33:44",
    "02:11:22:33:44:ZZ",
])
def test_invalid_mac_addresses(mac):
    assert not mac_manager.validate_mac(mac)


def test_random_mac_is_valid_and_locally_administered():
    for _ in range(100):
        mac = mac_manager.generate_random_mac()
        first_octet = int(mac[:2], 16)

        assert mac_manager.validate_mac(mac)
        assert first_octet & 0x02
        assert not first_octet & 0x01


def test_list_interfaces(monkeypatch, tmp_path):
    (tmp_path / "lo").mkdir()
    (tmp_path / "wlan0").mkdir()

    monkeypatch.setattr(mac_manager, "SYS_CLASS_NET", tmp_path)

    assert mac_manager.list_interfaces() == ["lo", "wlan0"]


def test_get_interface_info(monkeypatch, tmp_path):
    interface = tmp_path / "wlan0"
    interface.mkdir()

    (interface / "address").write_text("90:de:80:c0:7b:54")
    (interface / "operstate").write_text("up")
    (interface / "addr_assign_type").write_text("3")
    (interface / "wireless").mkdir()

    monkeypatch.setattr(mac_manager, "SYS_CLASS_NET", tmp_path)

    result = mac_manager.get_interface_info("wlan0")

    assert result["mac"] == "90:de:80:c0:7b:54"
    assert result["state"] == "up"
    assert result["is_wireless"] is True


def test_missing_interface(monkeypatch, tmp_path):
    monkeypatch.setattr(mac_manager, "SYS_CLASS_NET", tmp_path)

    with pytest.raises(ValueError):
        mac_manager.get_interface_info("wlan0")


def test_change_plan_does_not_apply_changes(monkeypatch):
    monkeypatch.setattr(
        mac_manager,
        "get_interface_info",
        lambda interface: {
            "name": interface,
            "mac": "90:de:80:c0:7b:54",
            "state": "up",
            "is_wireless": True,
        },
    )

    plan = mac_manager.build_change_plan(
        "wlan0",
        "02:11:22:33:44:55",
    )

    assert plan["current_mac"] == "90:de:80:c0:7b:54"
    assert plan["new_mac"] == "02:11:22:33:44:55"
    assert plan["requires_root"] is True
    assert plan["changes_applied"] is False


import json
from types import SimpleNamespace


def fake_result(stdout="", returncode=0, stderr=""):
    return SimpleNamespace(
        stdout=stdout,
        stderr=stderr,
        returncode=returncode,
    )


def test_apply_requires_root(monkeypatch):
    monkeypatch.setattr(mac_manager.os, "geteuid", lambda: 1000)

    with pytest.raises(PermissionError):
        mac_manager.apply_mac_change(
            "wlan0", "02:11:22:33:44:55"
        )


def test_default_route_is_protected(monkeypatch):
    monkeypatch.setattr(mac_manager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        mac_manager,
        "get_interface_info",
        lambda name: {
            "name": name,
            "mac": "90:de:80:c0:7b:54",
            "state": "up",
            "is_wireless": True,
        },
    )

    monkeypatch.setattr(
        mac_manager,
        "_run_ip",
        lambda args: fake_result(
            json.dumps([{"dev": "wlan0"}])
        ),
    )

    with pytest.raises(RuntimeError, match="default route"):
        mac_manager.apply_mac_change(
            "wlan0", "02:11:22:33:44:55"
        )


def test_successful_mac_change(monkeypatch):
    monkeypatch.setattr(mac_manager.os, "geteuid", lambda: 0)

    values = iter([
        "90:de:80:c0:7b:54",
        "02:11:22:33:44:55",
    ])

    monkeypatch.setattr(
        mac_manager,
        "get_interface_info",
        lambda name: {
            "name": name,
            "mac": next(values),
            "state": "up",
            "is_wireless": True,
        },
    )

    calls = []

    def fake_ip(args):
        calls.append(args)

        if args in (["-j", "route", "show", "default"], ["-6", "-j", "route", "show", "default"]):
            return fake_result("[]")

        if args[:3] == ["-j", "link", "show"]:
            return fake_result(json.dumps([{"flags": ["UP"]}]))

        return fake_result()

    monkeypatch.setattr(mac_manager, "_run_ip", fake_ip)

    result = mac_manager.apply_mac_change(
        "wlan0", "02:11:22:33:44:55"
    )

    assert result["changed"] is True
    assert result["verified"] is True
    assert result["previous_mac"] == "90:de:80:c0:7b:54"
    assert result["current_mac"] == "02:11:22:33:44:55"
    assert len(calls) == 6


def test_failed_change_attempts_rollback(monkeypatch):
    monkeypatch.setattr(mac_manager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        mac_manager,
        "get_interface_info",
        lambda name: {
            "name": name,
            "mac": "90:de:80:c0:7b:54",
            "state": "up",
            "is_wireless": True,
        },
    )

    calls = []

    def fake_ip(args):
        calls.append(args)

        if args in (["-j", "route", "show", "default"], ["-6", "-j", "route", "show", "default"]):
            return fake_result("[]")

        if args[:3] == ["-j", "link", "show"]:
            return fake_result(json.dumps([{"flags": ["UP"]}]))

        if args[:4] == [
            "link", "set", "dev", "wlan0"
        ] and "address" in args:
            if "02:11:22:33:44:55" in args:
                return fake_result(
                    returncode=1,
                    stderr="Simulated failure",
                )

        return fake_result()

    monkeypatch.setattr(mac_manager, "_run_ip", fake_ip)

    with pytest.raises(RuntimeError, match="Rollback verified"):
        mac_manager.apply_mac_change(
            "wlan0", "02:11:22:33:44:55"
        )

    assert any(
        "90:de:80:c0:7b:54" in call for call in calls
    )


def test_invalid_mac_never_runs_commands(monkeypatch):
    monkeypatch.setattr(mac_manager.os, "geteuid", lambda: 0)

    def unexpected_call(args):
        pytest.fail("Network command must not run")

    monkeypatch.setattr(mac_manager, "_run_ip", unexpected_call)

    with pytest.raises(ValueError):
        mac_manager.apply_mac_change("wlan0", "invalid")

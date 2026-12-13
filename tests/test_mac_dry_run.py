import json
from types import SimpleNamespace

import pytest

from kpm.modules import connection_manager, mac_manager


def setup_dry_run(monkeypatch, ipv4=None, ipv6=None):
    monkeypatch.setattr(
        mac_manager,
        "get_interface_info",
        lambda interface: {
            "mac": "90:de:80:c0:7b:54",
            "is_wireless": True,
        },
    )

    monkeypatch.setattr(
        connection_manager,
        "is_device_managed",
        lambda interface: True,
    )

    monkeypatch.setattr(
        connection_manager,
        "get_managed_active_profile",
        lambda interface: {
            "uuid": "test-profile-uuid",
            "mac_randomization": "default",
        },
    )

    def fake_run_ip(args):
        routes = ipv4 if "-4" in args else ipv6
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(routes or []),
        )

    monkeypatch.setattr(
        mac_manager,
        "_run_ip",
        fake_run_ip,
    )


def test_dry_run_detects_ipv4_default_route(monkeypatch):
    setup_dry_run(
        monkeypatch,
        ipv4=[{"dev": "wlan0", "gateway": "10.0.0.1"}],
    )

    result = connection_manager.build_mac_dry_run(
        "wlan0", "52:c7:02:11:dc:de"
    )

    assert result["has_ipv4_default_route"] is True
    assert result["has_ipv6_default_route"] is False
    assert result["requires_allow_disconnect"] is True
    assert result["changes_applied"] is False


def test_dry_run_detects_ipv6_default_route(monkeypatch):
    setup_dry_run(
        monkeypatch,
        ipv6=[{"dev": "wlan0", "gateway": "fe80::1"}],
    )

    result = connection_manager.build_mac_dry_run(
        "wlan0", "52:c7:02:11:dc:de"
    )

    assert result["has_ipv6_default_route"] is True
    assert result["has_default_route"] is True
    assert result["requires_allow_disconnect"] is True


def test_dry_run_does_not_flag_route_on_other_interface(monkeypatch):
    setup_dry_run(
        monkeypatch,
        ipv4=[{"dev": "eth0", "gateway": "10.0.0.1"}],
    )

    result = connection_manager.build_mac_dry_run(
        "wlan0", "52:c7:02:11:dc:de"
    )

    assert result["has_default_route"] is False
    assert result["requires_allow_disconnect"] is False


def test_dry_run_rejects_invalid_mac(monkeypatch):
    with pytest.raises(ValueError):
        connection_manager.build_mac_dry_run(
            "wlan0", "invalid-mac"
        )


def test_dry_run_rejects_managed_wired_interface(monkeypatch):
    monkeypatch.setattr(
        mac_manager,
        "get_interface_info",
        lambda interface: {
            "mac": "90:de:80:c0:7b:54",
            "is_wireless": False,
        },
    )
    monkeypatch.setattr(
        connection_manager,
        "is_device_managed",
        lambda interface: True,
    )

    with pytest.raises(RuntimeError, match="wired"):
        connection_manager.build_mac_dry_run(
            "eth0", "52:c7:02:11:dc:de"
        )

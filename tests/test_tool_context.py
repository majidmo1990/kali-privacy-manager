from pathlib import Path

import pytest

from kpm.modules import tool_context


def test_unknown_operation_raises():
    with pytest.raises(ValueError):
        tool_context.collect_operation_context("unknown.operation")


def test_default_route_detected(tmp_path, monkeypatch):
    route = tmp_path / "route"
    route.write_text(
        "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
        "wlan0 00000000 01DCA30A 0003 0 0 600 00000000\n"
    )
    monkeypatch.setattr(tool_context, "PROC_ROUTE", route)

    present, error = tool_context._read_default_route()
    assert present is True
    assert error is None


def test_default_route_absent(tmp_path, monkeypatch):
    route = tmp_path / "route"
    route.write_text(
        "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
        "wlan0 00DCA30A 00000000 0001 0 0 600 00FFFFFF\n"
    )
    monkeypatch.setattr(tool_context, "PROC_ROUTE", route)

    present, error = tool_context._read_default_route()
    assert present is False
    assert error is None


def test_route_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(
        tool_context, "PROC_ROUTE", tmp_path / "missing-route"
    )
    present, error = tool_context._read_default_route()
    assert present is None
    assert error is not None


def test_interface_states(tmp_path, monkeypatch):
    interface = tmp_path / "wlan0"
    interface.mkdir()
    (interface / "operstate").write_text("up\n")
    monkeypatch.setattr(tool_context, "SYS_CLASS_NET", tmp_path)

    interfaces, limitations = tool_context._read_interface_state()
    assert interfaces == [{"name": "wlan0", "state": "up", "up": True}]
    assert limitations == []


def test_collector_does_not_claim_network_connectivity(monkeypatch):
    result = tool_context.collect_operation_context("ip.inspect")

    assert result["context"]["network_available"] is None
    assert result["evidence"]["network_connectivity_verified"] is False
    assert result["commands_executed"] is False
    assert result["system_modified"] is False
    assert result["read_only"] is True


def test_authorization_is_never_assumed():
    result = tool_context.collect_operation_context("nmap.discovery")

    assert result["context"]["target_authorized"] is None


def test_local_change_authorization_is_never_assumed():
    result = tool_context.collect_operation_context("wget.download")

    assert result["context"]["change_authorized"] is None


def test_unknown_interface_state_is_not_marked_up(tmp_path, monkeypatch):
    interface = tmp_path / "lo"
    interface.mkdir()
    (interface / "operstate").write_text("unknown\n")
    monkeypatch.setattr(tool_context, "SYS_CLASS_NET", tmp_path)

    interfaces, _ = tool_context._read_interface_state()
    assert interfaces[0]["state"] == "unknown"
    assert interfaces[0]["up"] is False


def test_operation_context_reuses_supplied_snapshot(monkeypatch):
    snapshot = {
        "context": {
            "network_available": None,
            "root_available": False,
            "target_authorized": None,
            "change_authorized": None,
        },
        "evidence": {
            "effective_uid": 1000,
            "root_available": False,
            "interfaces": [{"name": "wlan0", "state": "up", "up": True}],
            "default_ipv4_route_present": True,
            "network_connectivity_verified": False,
        },
        "limitations": ["Test snapshot"],
        "read_only": True,
        "commands_executed": False,
        "system_modified": False,
    }

    monkeypatch.setattr(
        tool_context,
        "collect_system_snapshot",
        lambda: pytest.fail("Snapshot should have been reused."),
    )

    result = tool_context.collect_operation_context(
        "ip.inspect",
        snapshot=snapshot,
    )

    assert result["evidence"]["effective_uid"] == 1000
    assert result["limitations"] == ["Test snapshot"]
    assert result["system_modified"] is False

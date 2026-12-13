import pytest
from contextlib import contextmanager

from kpm.modules import connection_manager as cm
from kpm.modules import mac_transaction


def _mock_transaction(monkeypatch):
    rollback_calls = []

    @contextmanager
    def fake_begin_transaction(**kwargs):
        yield {
            "transaction_id": "test-transaction-id",
            "rollback_seconds": 120,
            "timer_unit": "kpm-mac-rollback-test.timer",
        }

    def fake_rollback(transaction_id):
        rollback_calls.append(transaction_id)
        return {"status": "rolled_back"}

    monkeypatch.setattr(
        mac_transaction, "begin_transaction", fake_begin_transaction
    )
    monkeypatch.setattr(
        mac_transaction, "rollback_transaction", fake_rollback
    )

    return rollback_calls


def test_get_profile_info(monkeypatch):
    values = iter([
        "test-uuid",
        "wlan0",
        "yes",
        "--",
        "default",
    ])

    monkeypatch.setattr(
        cm,
        "_run_nmcli",
        lambda args: next(values),
    )

    result = cm.get_profile_info("AccessAli")

    assert result["uuid"] == "test-uuid"
    assert result["interface"] == "wlan0"
    assert result["cloned_mac"] == "--"


def test_invalid_profile():
    with pytest.raises(ValueError):
        cm.get_profile_info("")


def test_connection_plan(monkeypatch):
    monkeypatch.setattr(
        cm,
        "get_profile_info",
        lambda profile: {
            "profile": profile,
            "uuid": "test-uuid",
            "interface": "wlan0",
            "autoconnect": "yes",
            "cloned_mac": "--",
            "mac_randomization": "default",
        },
    )

    plan = cm.build_connection_plan(
        "AccessAli",
        "02:11:22:33:44:55",
    )

    assert plan["interface"] == "wlan0"
    assert plan["previous_cloned_mac"] == "--"
    assert plan["new_cloned_mac"] == "02:11:22:33:44:55"
    assert plan["changes_applied"] is False


def test_invalid_mac_never_reads_profile(monkeypatch):
    def unexpected_call(profile):
        pytest.fail("Profile must not be read.")

    monkeypatch.setattr(cm, "get_profile_info", unexpected_call)

    with pytest.raises(ValueError):
        cm.build_connection_plan("AccessAli", "invalid")


def test_apply_profile_mac_requires_root(monkeypatch):
    monkeypatch.setattr(cm.os, "geteuid", lambda: 1000)

    with pytest.raises(PermissionError):
        cm.apply_profile_mac(
            "AccessAli", "02:11:22:33:44:55"
        )


def test_apply_profile_mac_protects_default_route(monkeypatch):
    from types import SimpleNamespace
    from kpm.modules import mac_manager

    monkeypatch.setattr(cm.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        cm, "build_connection_plan",
        lambda profile, mac: {
            "profile": profile,
            "uuid": "test-uuid",
            "interface": "wlan0",
            "previous_cloned_mac": "--",
        },
    )
    monkeypatch.setattr(
        cm, "get_active_profile_uuid",
        lambda interface: "test-uuid",
    )
    monkeypatch.setattr(
        mac_manager, "_run_ip",
        lambda args: SimpleNamespace(
            returncode=0,
            stdout='[{"dev":"wlan0"}]',
        ),
    )

    with pytest.raises(RuntimeError, match="default route"):
        cm.apply_profile_mac(
            "AccessAli", "02:11:22:33:44:55"
        )


def test_apply_profile_mac_requires_active_profile(monkeypatch):
    monkeypatch.setattr(cm.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        cm, "build_connection_plan",
        lambda profile, mac: {
            "profile": profile,
            "uuid": "expected-uuid",
            "interface": "wlan0",
            "previous_cloned_mac": "--",
        },
    )
    monkeypatch.setattr(
        cm, "get_active_profile_uuid",
        lambda interface: "other-uuid",
    )

    with pytest.raises(RuntimeError, match="not active"):
        cm.apply_profile_mac(
            "AccessAli", "02:11:22:33:44:55"
        )


def test_apply_profile_mac_success(monkeypatch):
    monkeypatch.setattr(
        cm, "_verify_reconnected_profile",
        lambda interface, profile_uuid, expected_mac: {
            "profile_active": True,
            "mac_verified": True,
            "network_verified": True,
            "default_route_verified": True,
            "ipv4": ["192.168.1.20"],
            "ipv6": [],
        },
    )
    from types import SimpleNamespace
    from kpm.modules import mac_manager

    monkeypatch.setattr(cm.os, "geteuid", lambda: 0)
    rollback_calls = _mock_transaction(monkeypatch)

    monkeypatch.setattr(
        cm, "build_connection_plan",
        lambda profile, mac: {
            "profile": profile,
            "uuid": "test-uuid",
            "interface": "wlan0",
            "previous_cloned_mac": "--",
            "previous_randomization": "default",
            "new_cloned_mac": mac,
        },
    )

    monkeypatch.setattr(
        cm, "get_active_profile_uuid",
        lambda interface: "test-uuid",
    )

    route_results = iter([
        SimpleNamespace(returncode=0, stdout="[]"),
        SimpleNamespace(returncode=0, stdout="[]"),
    ])

    monkeypatch.setattr(
        mac_manager, "_run_ip",
        lambda args: next(route_results),
    )

    mac_values = iter([
        "90:de:80:c0:7b:54",
        "02:11:22:33:44:55",
    ])

    monkeypatch.setattr(
        mac_manager, "get_interface_info",
        lambda interface: {"mac": next(mac_values)},
    )

    commands = []
    monkeypatch.setattr(
        cm, "_run_nmcli",
        lambda args: commands.append(args) or "",
    )
    monkeypatch.setattr(
        cm, "get_profile_info",
        lambda profile: {
            "cloned_mac": "02:11:22:33:44:55",
            "mac_randomization": "default",
        },
    )

    result = cm.apply_profile_mac(
        "AccessAli",
        "02:11:22:33:44:55",
    )

    assert result["changed"] is True
    assert result["verified"] is True
    assert result["confirmation_required"] is True
    assert result["transaction_id"] == "test-transaction-id"
    assert result["rollback_seconds"] == 120
    assert len(commands) == 2
    assert rollback_calls == []


def test_apply_profile_mac_rolls_back_after_reconnect_failure(monkeypatch):
    monkeypatch.setattr(
        cm, "_verify_reconnected_profile",
        lambda interface, profile_uuid, expected_mac: {
            "profile_active": True,
            "mac_verified": True,
            "network_verified": True,
            "default_route_verified": True,
            "ipv4": ["192.168.1.20"],
            "ipv6": [],
        },
    )
    from types import SimpleNamespace
    from kpm.modules import mac_manager

    monkeypatch.setattr(cm.os, "geteuid", lambda: 0)
    rollback_calls = _mock_transaction(monkeypatch)

    monkeypatch.setattr(
        cm, "build_connection_plan",
        lambda profile, mac: {
            "profile": profile,
            "uuid": "test-uuid",
            "interface": "wlan0",
            "previous_cloned_mac": "--",
            "previous_randomization": "default",
            "new_cloned_mac": mac,
        },
    )

    monkeypatch.setattr(
        cm, "get_active_profile_uuid",
        lambda interface: "test-uuid",
    )

    monkeypatch.setattr(
        mac_manager, "_run_ip",
        lambda args: SimpleNamespace(returncode=0, stdout="[]"),
    )

    monkeypatch.setattr(
        mac_manager, "get_interface_info",
        lambda interface: {"mac": "90:de:80:c0:7b:54"},
    )

    monkeypatch.setattr(
        cm, "get_profile_info",
        lambda profile: {"cloned_mac": "", "mac_randomization": "default"},
    )

    commands = []

    reconnect_attempts = 0

    def fake_nmcli(args):
        nonlocal reconnect_attempts
        commands.append(args)

        if args[:2] == ["--wait", "30"]:
            reconnect_attempts += 1
            if reconnect_attempts == 1:
                raise RuntimeError("Simulated reconnect failure")

        return ""

    monkeypatch.setattr(cm, "_run_nmcli", fake_nmcli)

    with pytest.raises(RuntimeError, match="restored by KPM"):
        cm.apply_profile_mac(
            "AccessAli",
            "02:11:22:33:44:55",
        )

    # The profile change was attempted, but rollback is delegated to
    # the transaction helper after the transaction lock is released.
    assert any(
        "802-11-wireless.cloned-mac-address" in command
        and command[-1] == "02:11:22:33:44:55"
        for command in commands
    )
    assert rollback_calls == ["test-transaction-id"]
    assert not any(
        "802-11-wireless.cloned-mac-address" in command
        and command[-1] == ""
        for command in commands
    )

def test_apply_profile_mac_rejects_invalid_mac_before_commands(monkeypatch):
    monkeypatch.setattr(cm.os, "geteuid", lambda: 0)

    def unexpected_call(*args, **kwargs):
        pytest.fail("No system operation should occur.")

    from kpm.modules import mac_manager

    monkeypatch.setattr(
        mac_manager, "validate_mac",
        lambda mac: False,
    )

    with pytest.raises(ValueError):
        cm.apply_profile_mac("AccessAli", "invalid")


def test_verify_network_connection(monkeypatch):
    from types import SimpleNamespace
    from kpm.modules import mac_manager

    results = iter([
        SimpleNamespace(
            returncode=0,
            stdout='[{"flags":["UP","LOWER_UP"]}]',
        ),
        SimpleNamespace(
            returncode=0,
            stdout=(
                '[{"addr_info":['
                '{"family":"inet","local":"192.168.1.20","scope":"global"},'
                '{"family":"inet6","local":"fe80::1","scope":"link"}'
                ']}]'
            ),
        ),
    ])

    monkeypatch.setattr(
        mac_manager, "_run_ip",
        lambda args: next(results),
    )

    result = cm.verify_network_connection("wlan0")

    assert result["link_up"] is True
    assert result["ipv4"] == ["192.168.1.20"]
    assert result["ipv6"] == []
    assert result["verified"] is True


def test_verify_network_connection_without_global_ip(monkeypatch):
    from types import SimpleNamespace
    from kpm.modules import mac_manager

    results = iter([
        SimpleNamespace(
            returncode=0,
            stdout='[{"flags":["UP"]}]',
        ),
        SimpleNamespace(
            returncode=0,
            stdout='[{"addr_info":[{"family":"inet6","local":"fe80::1","scope":"link"}]}]',
        ),
    ])

    monkeypatch.setattr(
        mac_manager, "_run_ip",
        lambda args: next(results),
    )

    result = cm.verify_network_connection("wlan0")

    assert result["link_up"] is True
    assert result["verified"] is False
    assert result["has_global_address"] is False



def test_is_device_managed_yes(monkeypatch):
    monkeypatch.setattr(cm, "_run_nmcli", lambda args: "yes")
    assert cm.is_device_managed("wlan0") is True


def test_is_device_managed_no(monkeypatch):
    monkeypatch.setattr(cm, "_run_nmcli", lambda args: "no")
    assert cm.is_device_managed("wlan0") is False


def test_is_device_managed_unknown(monkeypatch):
    monkeypatch.setattr(cm, "_run_nmcli", lambda args: "unknown")

    with pytest.raises(RuntimeError, match="management state"):
        cm.is_device_managed("wlan0")


def test_get_managed_active_profile_unmanaged(monkeypatch):
    monkeypatch.setattr(cm, "is_device_managed", lambda interface: False)

    assert cm.get_managed_active_profile("wlan0") is None



def test_apply_profile_mac_reports_rollback_failure(monkeypatch):
    from types import SimpleNamespace
    from kpm.modules import mac_manager

    monkeypatch.setattr(cm.os, "geteuid", lambda: 0)
    rollback_calls = _mock_transaction(monkeypatch)

    def fail_rollback(transaction_id):
        rollback_calls.append(transaction_id)
        raise RuntimeError("Simulated rollback failure")

    monkeypatch.setattr(
        mac_transaction, "rollback_transaction", fail_rollback
    )
    monkeypatch.setattr(
        cm, "build_connection_plan",
        lambda profile, mac: {
            "profile": profile,
            "uuid": "test-uuid",
            "interface": "wlan0",
            "previous_cloned_mac": "--",
            "previous_randomization": "default",
            "new_cloned_mac": mac,
        },
    )
    monkeypatch.setattr(
        cm, "get_active_profile_uuid",
        lambda interface: "test-uuid",
    )
    monkeypatch.setattr(
        mac_manager, "_run_ip",
        lambda args: SimpleNamespace(returncode=0, stdout="[]"),
    )
    monkeypatch.setattr(
        mac_manager, "get_interface_info",
        lambda interface: {"mac": "90:de:80:c0:7b:54"},
    )

    def fake_nmcli(args):
        if args[:2] == ["--wait", "30"]:
            raise RuntimeError("Simulated reconnect failure")
        return ""

    monkeypatch.setattr(cm, "_run_nmcli", fake_nmcli)

    with pytest.raises(
        RuntimeError,
        match="Automatic rollback could not be verified",
    ) as exc:
        cm.apply_profile_mac("AccessAli", "02:11:22:33:44:55")

    assert "Simulated rollback failure" in str(exc.value)
    assert "pending transaction" in str(exc.value)
    assert rollback_calls == ["test-transaction-id"]

import pytest
from typer.testing import CliRunner

from kpm import cli


runner = CliRunner()

TEST_MAC = "02:11:22:33:44:55"


def setup_managed_wireless(monkeypatch, apply_mock):
    monkeypatch.setattr(
        cli, "get_interface_info",
        lambda interface: {
            "name": interface,
            "mac": "90:de:80:c0:7b:54",
            "state": "up",
            "is_wireless": True,
        },
    )

    monkeypatch.setattr(
        cli.connection_manager,
        "is_device_managed",
        lambda interface: True,
    )

    monkeypatch.setattr(
        cli.connection_manager,
        "get_managed_active_profile",
        lambda interface: {
            "uuid": "test-profile",
            "interface": interface,
        },
    )

    monkeypatch.setattr(
        cli.connection_manager,
        "build_connection_plan",
        lambda profile, mac: {
            "uuid": profile,
            "interface": "wlan0",
            "new_cloned_mac": mac,
        },
    )

    monkeypatch.setattr(
        cli.connection_manager,
        "apply_profile_mac",
        apply_mock,
    )


def test_cli_managed_wifi_uses_networkmanager(monkeypatch):
    calls = []

    def fake_apply(profile, mac, allow_disconnect=False):
        calls.append((profile, mac, allow_disconnect))
        return {"changed": True, "verified": True}

    setup_managed_wireless(monkeypatch, fake_apply)

    monkeypatch.setattr(
        cli, "apply_mac_change",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Direct MAC change must not be used.")
        ),
    )

    result = runner.invoke(
        cli.app,
        [
            "mac", "--interface", "wlan0",
            "--address", TEST_MAC, "--apply",
        ],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert calls == [("test-profile", TEST_MAC, False)]


def test_cli_cancel_does_not_apply(monkeypatch):
    calls = []

    setup_managed_wireless(
        monkeypatch,
        lambda *args, **kwargs: calls.append(args),
    )

    result = runner.invoke(
        cli.app,
        [
            "mac", "--interface", "wlan0",
            "--address", TEST_MAC, "--apply",
        ],
        input="n\n",
    )

    assert result.exit_code == 0
    assert calls == []
    assert "Cancelled" in result.output


def test_cli_passes_disconnect_permission(monkeypatch):
    calls = []

    def fake_apply(profile, mac, allow_disconnect=False):
        calls.append(allow_disconnect)
        return {"changed": True, "verified": True}

    setup_managed_wireless(monkeypatch, fake_apply)

    result = runner.invoke(
        cli.app,
        [
            "mac", "--interface", "wlan0",
            "--address", TEST_MAC, "--apply",
            "--allow-disconnect",
        ],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert calls == [True]


def test_cli_managed_wired_interface_is_rejected(monkeypatch):
    monkeypatch.setattr(
        cli, "get_interface_info",
        lambda interface: {
            "name": interface,
            "mac": "90:de:80:c0:7b:54",
            "state": "up",
            "is_wireless": False,
        },
    )

    monkeypatch.setattr(
        cli.connection_manager,
        "is_device_managed",
        lambda interface: True,
    )

    result = runner.invoke(
        cli.app,
        [
            "mac", "--interface", "eth0",
            "--address", TEST_MAC, "--apply",
        ],
    )

    assert result.exit_code == 1
    assert "not yet supported" in result.output


def test_cli_pending_transaction_displays_confirmation_command(monkeypatch):
    transaction_id = "12345678-1234-4234-8234-123456789abc"

    setup_managed_wireless(
        monkeypatch,
        lambda *args, **kwargs: {
            "changed": True,
            "verified": True,
            "confirmation_required": True,
            "transaction_id": transaction_id,
            "rollback_seconds": 120,
            "rollback_timer": "kpm-mac-rollback-test.timer",
        },
    )

    result = runner.invoke(
        cli.app,
        [
            "mac", "--interface", "wlan0",
            "--address", TEST_MAC, "--apply",
        ],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert transaction_id in result.output
    assert f"sudo kpm mac-confirm --transaction-id {transaction_id}" in result.output
    assert "Rollback timer is active" in result.output
    assert "MAC change verified." not in result.output


def test_cli_mac_confirm_success(monkeypatch):
    calls = []

    monkeypatch.setattr(
        cli.mac_transaction,
        "confirm_transaction",
        lambda transaction_id: calls.append(transaction_id)
        or "KPM: MAC change confirmed; automatic rollback cancelled.",
    )

    transaction_id = "12345678-1234-4234-8234-123456789abc"

    result = runner.invoke(
        cli.app,
        ["mac-confirm", "--transaction-id", transaction_id],
    )

    assert result.exit_code == 0, result.output
    assert calls == [transaction_id]
    assert "MAC change confirmed" in result.output


def test_cli_mac_confirm_rejects_invalid_transaction(monkeypatch):
    def reject(transaction_id):
        raise ValueError("Invalid transaction ID.")

    monkeypatch.setattr(
        cli.mac_transaction,
        "confirm_transaction",
        reject,
    )

    result = runner.invoke(
        cli.app,
        ["mac-confirm", "--transaction-id", "invalid"],
    )

    assert result.exit_code == 1
    assert "Invalid transaction ID" in result.output

def test_interactive_menu_network_option(monkeypatch):
    calls = []

    monkeypatch.setattr(
        cli,
        "show_network_info",
        lambda firewall_root=False: calls.append(firewall_root),
    )

    result = runner.invoke(cli.app, [], input="2\n")

    assert result.exit_code == 0, result.output
    assert calls == [False]



def test_network_firewall_root_is_forwarded(monkeypatch):
    calls = []

    def fake_get_network_info(firewall_root=False):
        calls.append(firewall_root)
        return {
            "interfaces": [],
            "default_routes": [],
            "dns": {"source": "test", "servers": []},
            "dns_details": {},
            "proxies": [],
            "traffic_routing": {},
        }

    monkeypatch.setattr(cli, "get_network_info", fake_get_network_info)
    monkeypatch.setattr(cli, "show_network_findings", lambda info: None)

    result = runner.invoke(
        cli.app,
        ["network", "--firewall-root"],
    )

    assert result.exit_code == 0, result.output
    assert calls == [True]

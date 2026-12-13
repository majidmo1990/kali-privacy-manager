import pytest

from kpm.modules import dns_manager


PROFILE_UUID = "12345678-1234-4234-8234-123456789abc"


def test_split_dns_values():
    result = dns_manager._split_dns_values(
        "1.1.1.1, 8.8.8.8\n2001:4860:4860::8888"
    )

    assert result == [
        "1.1.1.1",
        "8.8.8.8",
        "2001:4860:4860::8888",
    ]


def test_split_dns_values_rejects_invalid_addresses():
    assert dns_manager._split_dns_values(
        "invalid 999.1.1.1"
    ) == []


def test_profile_dns_reads_ipv4_and_ipv6(monkeypatch):
    values = {
        "ipv4.method": "auto",
        "ipv4.dns": "1.1.1.1\n8.8.8.8",
        "ipv4.ignore-auto-dns": "yes",
        "ipv6.method": "auto",
        "ipv6.dns": "2001:4860:4860::8888",
        "ipv6.ignore-auto-dns": "no",
    }

    monkeypatch.setattr(
        dns_manager,
        "_run_nmcli",
        lambda args: values[args[1]],
    )

    result = dns_manager._get_profile_dns(PROFILE_UUID)

    assert result["ipv4_method"] == "auto"
    assert result["ipv4_dns"] == ["1.1.1.1", "8.8.8.8"]
    assert result["ipv4_ignore_auto_dns"] is True
    assert result["ipv6_dns"] == ["2001:4860:4860::8888"]
    assert result["ipv6_ignore_auto_dns"] is False


def test_get_dns_status_for_managed_interface(monkeypatch):
    def fake_nmcli(args):
        if args[:2] == ["-g", "GENERAL.CON-UUID"]:
            return PROFILE_UUID
        return "auto"

    monkeypatch.setattr(dns_manager, "_run_nmcli", fake_nmcli)
    monkeypatch.setattr(
        dns_manager,
        "_get_profile_dns",
        lambda uuid: {"ipv4_dns": ["1.1.1.1"]},
    )
    monkeypatch.setattr(
        dns_manager,
        "_get_runtime_dns",
        lambda interface: {
            "source": "resolvectl",
            "servers": ["192.168.1.1"],
        },
    )

    result = dns_manager.get_dns_status("wlan0")

    assert result["managed"] is True
    assert result["profile_uuid"] == PROFILE_UUID
    assert result["profile"]["ipv4_dns"] == ["1.1.1.1"]
    assert result["runtime"]["servers"] == ["192.168.1.1"]


def test_get_dns_status_for_unmanaged_interface(monkeypatch):
    monkeypatch.setattr(
        dns_manager,
        "_run_nmcli",
        lambda args: "",
    )
    monkeypatch.setattr(
        dns_manager,
        "_get_runtime_dns",
        lambda interface: {
            "source": "resolvectl",
            "servers": [],
        },
    )

    result = dns_manager.get_dns_status("wlan0")

    assert result["managed"] is False
    assert result["profile"] is None


def test_invalid_interface_is_rejected():
    with pytest.raises(ValueError):
        dns_manager.get_dns_status("wlan0;shutdown")


def test_invalid_profile_uuid_is_rejected():
    with pytest.raises(ValueError):
        dns_manager._get_profile_dns("not-a-uuid")


def test_runtime_dns_uses_only_requested_interface(monkeypatch):
    monkeypatch.setattr(
        dns_manager,
        "_run_resolvectl",
        lambda interface: (
            "Global: 8.8.8.8\n"
            "Link 3 (wlan0): 192.168.1.1 1.1.1.1\n"
            "Link 4 (eth0): 9.9.9.9\n"
        ),
    )

    result = dns_manager._get_runtime_dns("wlan0")

    assert result["servers"] == ["192.168.1.1", "1.1.1.1"]


def test_system_dns_status_parses_links(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(
        dns_manager.shutil,
        "which",
        lambda name: "/usr/bin/resolvectl",
    )

    monkeypatch.setattr(
        dns_manager.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                "Global:\n"
                "Link 3 (wlan0): 10.50.215.73\n"
                "Link 4 (eth0): 9.9.9.9\n"
            ),
            stderr="",
        ),
    )

    result = dns_manager.get_system_dns_status()

    assert result["available"] is True
    assert result["global_servers"] == []
    assert result["links"]["wlan0"] == ["10.50.215.73"]
    assert result["links"]["eth0"] == ["9.9.9.9"]


def test_raw_profile_settings_preserve_original_values(monkeypatch):
    values = {
        "ipv4.method": "auto",
        "ipv4.dns": "1.1.1.1,8.8.8.8",
        "ipv4.ignore-auto-dns": "no",
        "ipv6.method": "auto",
        "ipv6.dns": "2001:4860:4860::8888",
        "ipv6.ignore-auto-dns": "yes",
    }
    calls = []

    def fake_nmcli(args):
        calls.append(args)
        return values[args[1]]

    monkeypatch.setattr(dns_manager, "_run_nmcli", fake_nmcli)

    result = dns_manager._get_profile_settings_raw(PROFILE_UUID)

    assert result == values
    assert len(calls) == 6
    assert all(
        call[0] == "-g"
        and call[2:] == ["connection", "show", PROFILE_UUID]
        for call in calls
    )


def test_raw_profile_settings_reject_invalid_uuid():
    with pytest.raises(ValueError):
        dns_manager._get_profile_settings_raw("invalid-uuid")


def test_raw_profile_settings_preserve_empty_dns(monkeypatch):
    values = {
        "ipv4.method": "auto",
        "ipv4.dns": "",
        "ipv4.ignore-auto-dns": "no",
        "ipv6.method": "auto",
        "ipv6.dns": "",
        "ipv6.ignore-auto-dns": "no",
    }

    monkeypatch.setattr(
        dns_manager,
        "_run_nmcli",
        lambda args: values[args[1]],
    )

    result = dns_manager._get_profile_settings_raw(PROFILE_UUID)

    assert result["ipv4.dns"] == ""
    assert result["ipv6.dns"] == ""


def test_build_dns_dry_run_is_read_only(monkeypatch):
    import json
    from types import SimpleNamespace
    from kpm.modules import connection_manager, mac_manager

    previous = {
        "ipv4.method": "auto",
        "ipv4.dns": "",
        "ipv4.ignore-auto-dns": "no",
        "ipv6.method": "auto",
        "ipv6.dns": "",
        "ipv6.ignore-auto-dns": "no",
    }

    monkeypatch.setattr(
        connection_manager,
        "get_managed_active_profile",
        lambda interface: {"uuid": PROFILE_UUID, "interface": interface},
    )
    monkeypatch.setattr(
        dns_manager,
        "_get_profile_settings_raw",
        lambda profile_uuid: dict(previous),
    )
    monkeypatch.setattr(
        mac_manager,
        "_run_ip",
        lambda args: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                [{"dev": "wlan0"}] if "-4" in args else []
            ),
        ),
    )

    result = dns_manager.build_dns_dry_run(
        "wlan0",
        ipv4_dns=["1.1.1.1", "8.8.8.8"],
    )

    assert result["changes_applied"] is False
    assert result["changed"] is True
    assert result["has_ipv4_default_route"] is True
    assert result["has_ipv6_default_route"] is False
    assert result["requires_allow_disconnect"] is True
    assert result["previous_settings"] == previous
    assert result["new_settings"]["ipv4.dns"] == "1.1.1.1,8.8.8.8"
    assert result["new_settings"]["ipv4.ignore-auto-dns"] == "yes"
    assert result["new_settings"]["ipv6.dns"] == ""


@pytest.mark.parametrize(
    ("field", "servers"),
    [
        ("ipv4", ["2001:4860:4860::8888"]),
        ("ipv6", ["8.8.8.8"]),
    ],
)
def test_build_dns_dry_run_rejects_wrong_address_family(field, servers):
    with pytest.raises(ValueError):
        dns_manager._normalize_dns_input(
            servers, 4 if field == "ipv4" else 6
        )


def test_build_dns_dry_run_rejects_invalid_interface():
    with pytest.raises(ValueError):
        dns_manager.build_dns_dry_run(
            "wlan0;bad",
            ipv4_dns=["1.1.1.1"],
        )


def _apply_test_preview():
    previous = {
        "ipv4.method": "auto",
        "ipv4.dns": "",
        "ipv4.ignore-auto-dns": "no",
        "ipv6.method": "auto",
        "ipv6.dns": "",
        "ipv6.ignore-auto-dns": "no",
    }
    new = dict(previous)
    new["ipv4.dns"] = "1.1.1.1,1.0.0.1"
    new["ipv4.ignore-auto-dns"] = "yes"

    return {
        "interface": "wlan0",
        "profile_uuid": PROFILE_UUID,
        "previous_settings": previous,
        "new_settings": new,
        "changed": True,
        "has_default_route": True,
        "requires_allow_disconnect": True,
    }


def test_apply_dns_settings_success(monkeypatch):
    from contextlib import contextmanager
    from kpm.modules import dns_transaction

    preview = _apply_test_preview()
    calls = []

    monkeypatch.setattr(dns_manager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        dns_manager, "build_dns_dry_run", lambda *a, **k: preview
    )
    monkeypatch.setattr(
        dns_manager, "_run_nmcli",
        lambda args: PROFILE_UUID,
    )
    monkeypatch.setattr(
        dns_manager, "_get_profile_settings_raw",
        lambda profile: dict(preview["previous_settings"]),
    )
    monkeypatch.setattr(
        dns_manager, "_run_nmcli_apply",
        lambda args, timeout=50: calls.append(args) or "",
    )
    monkeypatch.setattr(
        dns_manager, "_verify_dns_apply",
        lambda *a: {"profile_verified": True},
    )

    @contextmanager
    def fake_transaction(**kwargs):
        calls.append(("transaction", kwargs))
        yield {
            "transaction_id": "12345678-1234-4234-8234-123456789abc",
            "timer_unit": "kpm-dns-rollback-test.timer",
        }

    monkeypatch.setattr(
        dns_transaction, "begin_transaction", fake_transaction
    )

    result = dns_manager.apply_dns_settings(
        "wlan0",
        ipv4_dns=["1.1.1.1", "1.0.0.1"],
        allow_disconnect=True,
    )

    assert result["status"] == "pending_confirmation"
    assert result["changes_applied"] is True
    assert result["confirmation_required"] is True
    assert result["transaction_id"] == (
        "12345678-1234-4234-8234-123456789abc"
    )
    assert len(calls) == 3


def test_apply_dns_settings_rejects_profile_change(monkeypatch):
    from contextlib import contextmanager
    from kpm.modules import dns_transaction

    preview = _apply_test_preview()
    rollback_calls = []
    profile_calls = iter(["different-profile"])

    monkeypatch.setattr(dns_manager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        dns_manager, "build_dns_dry_run", lambda *a, **k: preview
    )
    monkeypatch.setattr(
        dns_manager, "_run_nmcli",
        lambda args: next(profile_calls),
    )

    @contextmanager
    def fake_transaction(**kwargs):
        yield {
            "transaction_id": "12345678-1234-4234-8234-123456789abc",
            "timer_unit": "test.timer",
        }

    monkeypatch.setattr(
        dns_transaction, "begin_transaction", fake_transaction
    )
    monkeypatch.setattr(
        dns_transaction, "rollback_transaction",
        lambda transaction_id: rollback_calls.append(transaction_id),
    )

    with pytest.raises(RuntimeError, match="Active profile changed"):
        dns_manager.apply_dns_settings(
            "wlan0",
            ipv4_dns=["1.1.1.1"],
            allow_disconnect=True,
        )

    assert rollback_calls == [
        "12345678-1234-4234-8234-123456789abc"
    ]


def test_apply_dns_settings_rolls_back_after_apply_failure(monkeypatch):
    from contextlib import contextmanager
    from kpm.modules import dns_transaction

    preview = _apply_test_preview()
    rollback_calls = []

    monkeypatch.setattr(dns_manager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        dns_manager, "build_dns_dry_run", lambda *a, **k: preview
    )
    monkeypatch.setattr(
        dns_manager, "_run_nmcli", lambda args: PROFILE_UUID
    )
    monkeypatch.setattr(
        dns_manager, "_get_profile_settings_raw",
        lambda profile: dict(preview["previous_settings"]),
    )

    def fail_apply(args, timeout=50):
        raise RuntimeError("simulated NetworkManager failure")

    monkeypatch.setattr(
        dns_manager, "_run_nmcli_apply", fail_apply
    )

    @contextmanager
    def fake_transaction(**kwargs):
        yield {
            "transaction_id": "12345678-1234-4234-8234-123456789abc",
            "timer_unit": "test.timer",
        }

    monkeypatch.setattr(
        dns_transaction, "begin_transaction", fake_transaction
    )
    monkeypatch.setattr(
        dns_transaction, "rollback_transaction",
        lambda transaction_id: rollback_calls.append(transaction_id),
    )

    with pytest.raises(RuntimeError, match="simulated NetworkManager failure"):
        dns_manager.apply_dns_settings(
            "wlan0",
            ipv4_dns=["1.1.1.1"],
            allow_disconnect=True,
        )

    assert rollback_calls == [
        "12345678-1234-4234-8234-123456789abc"
    ]


def test_apply_dns_settings_requires_disconnect_permission(monkeypatch):
    preview = _apply_test_preview()

    monkeypatch.setattr(dns_manager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        dns_manager, "build_dns_dry_run", lambda *a, **k: preview
    )

    with pytest.raises(PermissionError, match="allow_disconnect"):
        dns_manager.apply_dns_settings(
            "wlan0",
            ipv4_dns=["1.1.1.1"],
            allow_disconnect=False,
        )


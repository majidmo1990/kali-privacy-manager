import importlib.util
import importlib.machinery
from pathlib import Path

import pytest

HELPER_PATH = (
    Path(__file__).resolve().parents[1]
    / "scripts" / "kpm-dns-rollback"
)

loader = importlib.machinery.SourceFileLoader(
    "kpm_dns_rollback_helper", str(HELPER_PATH)
)
spec = importlib.util.spec_from_loader(loader.name, loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)

TXID = "12345678-1234-4234-8234-123456789abc"
PROFILE = "5afe2457-7e48-486c-aaa9-b9cee0d3022f"

SETTINGS = {
    "ipv4.method": "auto",
    "ipv4.dns": "",
    "ipv4.ignore-auto-dns": "no",
    "ipv6.method": "auto",
    "ipv6.dns": "",
    "ipv6.ignore-auto-dns": "no",
}

DATA = {
    "transaction_id": TXID,
    "status": "pending",
    "interface": "wlan0",
    "profile_uuid": PROFILE,
    "previous_settings": SETTINGS.copy(),
    "new_settings": {
        **SETTINGS,
        "ipv4.dns": "1.1.1.1,8.8.8.8",
        "ipv4.ignore-auto-dns": "yes",
    },
}


def test_validate_settings_accepts_auto_dns():
    helper.validate_settings(SETTINGS)


def test_validate_settings_rejects_invalid_dns():
    bad = {**SETTINGS, "ipv4.dns": "not-an-ip"}
    with pytest.raises(RuntimeError, match="Invalid DNS address"):
        helper.validate_settings(bad)


def test_validate_settings_rejects_unknown_fields():
    bad = {**SETTINGS, "extra": "value"}
    with pytest.raises(RuntimeError, match="schema"):
        helper.validate_settings(bad)


def test_validate_settings_rejects_unsupported_method():
    bad = {**SETTINGS, "ipv4.method": "unknown"}
    with pytest.raises(RuntimeError, match="Unsupported method"):
        helper.validate_settings(bad)


def test_validate_id_rejects_noncanonical_uuid():
    with pytest.raises(RuntimeError, match="Non-canonical"):
        helper.validate_id(TXID.upper())


def test_stop_timer_accepts_elapsed_timer(monkeypatch):
    calls = []

    def fake_run(args, timeout=45):
        calls.append(args)
        return "not-found"

    monkeypatch.setattr(helper, "run", fake_run)
    helper.stop_timer(TXID)

    assert len(calls) == 1
    assert "--property=LoadState" in calls[0]


def test_stop_timer_stops_and_verifies(monkeypatch):
    responses = iter(["loaded", "", "inactive"])
    calls = []

    def fake_run(args, timeout=45):
        calls.append(args)
        return next(responses)

    monkeypatch.setattr(helper, "run", fake_run)
    helper.stop_timer(TXID)

    assert len(calls) == 3
    assert calls[1][1:3] == [
        "stop", helper.timer_unit(TXID) + ".timer"
    ]


def test_stop_timer_rejects_active_timer(monkeypatch):
    responses = iter(["loaded", "", "active"])
    monkeypatch.setattr(
        helper, "run", lambda *a, **k: next(responses)
    )

    with pytest.raises(RuntimeError, match="still active"):
        helper.stop_timer(TXID)


def test_apply_settings_refuses_changed_active_profile(monkeypatch):
    calls = []

    monkeypatch.setattr(helper, "active_profile", lambda iface: "wrong-uuid")
    monkeypatch.setattr(
        helper, "run", lambda *a, **k: calls.append(a)
    )

    with pytest.raises(RuntimeError, match="profile changed"):
        helper.apply_settings(DATA, SETTINGS)

    assert calls == []


def test_apply_settings_modifies_only_expected_profile(monkeypatch):
    calls = []

    monkeypatch.setattr(
        helper, "active_profile", lambda iface: PROFILE
    )
    monkeypatch.setattr(
        helper, "run", lambda args, timeout=45: (
            calls.append(args) or ""
        )
    )
    monkeypatch.setattr(helper, "verify_network", lambda *a: True)

    helper.apply_settings(DATA, SETTINGS)

    assert len(calls) == 2
    assert calls[0][:4] == [
        helper.NMCLI, "connection", "modify", PROFILE
    ]
    assert calls[1] == [
        helper.NMCLI, "--wait", "30", "connection", "up",
        PROFILE, "ifname", "wlan0",
    ]


def test_rollback_keeps_state_if_restore_fails(monkeypatch):
    calls = []

    def fail_restore(*args):
        calls.append("restore")
        raise RuntimeError("reconnect failed")

    monkeypatch.setattr(helper, "apply_settings", fail_restore)
    monkeypatch.setattr(
        helper, "stop_timer", lambda *a: calls.append("stop")
    )
    monkeypatch.setattr(
        helper, "remove_state", lambda: calls.append("remove")
    )

    with pytest.raises(RuntimeError, match="reconnect failed"):
        helper.rollback(DATA, TXID)

    assert calls == ["restore"]


def test_rollback_restores_before_stopping_timer(monkeypatch, capsys):
    calls = []

    monkeypatch.setattr(
        helper, "apply_settings",
        lambda data, settings: calls.append(("restore", settings))
    )
    monkeypatch.setattr(
        helper, "stop_timer", lambda txid: calls.append(("stop", txid))
    )
    monkeypatch.setattr(
        helper, "remove_state", lambda: calls.append(("remove",))
    )

    helper.rollback(DATA, TXID)

    assert calls == [
        ("restore", DATA["previous_settings"]),
        ("stop", TXID),
        ("remove",),
    ]
    assert "restored and verified" in capsys.readouterr().out


def test_rollback_rejects_wrong_transaction_id(monkeypatch):
    monkeypatch.setattr(
        helper, "apply_settings",
        lambda *a: pytest.fail("Must not modify profile")
    )

    with pytest.raises(RuntimeError, match="ID mismatch"):
        helper.rollback(DATA, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")


def test_confirm_verifies_before_removing_state(monkeypatch):
    calls = []

    monkeypatch.setattr(
        helper, "verify_network",
        lambda data, settings: calls.append(("verify", settings))
    )
    monkeypatch.setattr(
        helper, "stop_timer", lambda txid: calls.append(("stop", txid))
    )
    monkeypatch.setattr(
        helper, "remove_state", lambda: calls.append(("remove",))
    )

    helper.confirm(DATA, TXID)

    assert calls == [
        ("verify", DATA["new_settings"]),
        ("stop", TXID),
        ("remove",),
    ]


def test_confirm_keeps_state_if_verification_fails(monkeypatch):
    calls = []

    def fail_verify(*args):
        calls.append("verify")
        raise RuntimeError("DNS verification failed")

    monkeypatch.setattr(helper, "verify_network", fail_verify)
    monkeypatch.setattr(
        helper, "stop_timer", lambda *a: calls.append("stop")
    )
    monkeypatch.setattr(
        helper, "remove_state", lambda: calls.append("remove")
    )

    with pytest.raises(RuntimeError, match="verification failed"):
        helper.confirm(DATA, TXID)

    assert calls == ["verify"]


def test_recover_pending_rolls_back_state(monkeypatch, tmp_path):
    state = tmp_path / "dns-transaction.json"
    state.write_text("{}")

    calls = []
    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(helper, "read_state", lambda: DATA)
    monkeypatch.setattr(
        helper, "rollback",
        lambda data, txid: calls.append((data, txid))
    )

    helper.recover_pending()

    assert calls == [(DATA, TXID)]


def test_recover_pending_without_state_does_nothing(
    monkeypatch, tmp_path, capsys
):
    state = tmp_path / "dns-transaction.json"
    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(
        helper, "read_state",
        lambda: pytest.fail("Must not read absent state")
    )

    helper.recover_pending()

    assert "no pending DNS transaction" in capsys.readouterr().out


def test_read_state_accepts_valid_protected_state(monkeypatch, tmp_path):
    import json
    from types import SimpleNamespace
    import stat

    state = tmp_path / "dns-transaction.json"
    state.write_text(json.dumps(DATA))
    state.chmod(0o600)

    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(
        helper.os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_nlink=1,
            st_size=4096,
        ),
    )

    assert helper.read_state() == DATA


def test_read_state_rejects_symlink(monkeypatch, tmp_path):
    state = tmp_path / "dns-transaction.json"
    target = tmp_path / "target.json"
    target.write_text("{}")
    state.symlink_to(target)

    monkeypatch.setattr(helper, "STATE", state)

    with pytest.raises(OSError):
        helper.read_state()


def test_read_state_rejects_invalid_schema(monkeypatch, tmp_path):
    import json
    from types import SimpleNamespace
    import stat

    state = tmp_path / "dns-transaction.json"
    state.write_text(json.dumps({"unexpected": "data"}))
    state.chmod(0o600)

    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(
        helper.os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_nlink=1,
            st_size=4096,
        ),
    )

    with pytest.raises(RuntimeError, match="schema"):
        helper.read_state()


def test_verify_network_checks_active_profile_and_manual_dns(monkeypatch):
    expected = {
        **SETTINGS,
        "ipv4.dns": "1.1.1.1,8.8.8.8",
        "ipv4.ignore-auto-dns": "yes",
    }

    monkeypatch.setattr(helper, "active_profile", lambda iface: PROFILE)
    monkeypatch.setattr(helper, "read_profile", lambda profile: expected)
    monkeypatch.setattr(
        helper,
        "runtime_dns",
        lambda iface: ["1.1.1.1", "8.8.8.8"],
    )

    def fake_run(args, timeout=45):
        if args[1:4] == ["-j", "address", "show"]:
            return '[{"addr_info":[{"scope":"global","family":"inet"}]}]'
        if args[1:5] == ["-j", "route", "show", "default"]:
            return '[{"dev":"wlan0"}]'
        if args[1:6] == ["-6", "-j", "route", "show", "default"]:
            return "[]"
        raise AssertionError(args)

    monkeypatch.setattr(helper, "run", fake_run)

    assert helper.verify_network(DATA, expected) is True


def test_verify_network_rejects_missing_manual_dns(monkeypatch):
    expected = {
        **SETTINGS,
        "ipv4.dns": "1.1.1.1",
        "ipv4.ignore-auto-dns": "yes",
    }

    monkeypatch.setattr(helper, "active_profile", lambda iface: PROFILE)
    monkeypatch.setattr(helper, "read_profile", lambda profile: expected)
    monkeypatch.setattr(helper, "runtime_dns", lambda iface: [])

    def fake_run(args, timeout=45):
        if args[1:4] == ["-j", "address", "show"]:
            return '[{"addr_info":[{"scope":"global","family":"inet"}]}]'
        if args[1:5] == ["-j", "route", "show", "default"]:
            return '[{"dev":"wlan0"}]'
        if args[1:6] == ["-6", "-j", "route", "show", "default"]:
            return "[]"
        raise AssertionError(args)

    monkeypatch.setattr(helper, "run", fake_run)

    with pytest.raises(RuntimeError, match="not active"):
        helper.verify_network(DATA, expected)


def test_verify_network_rejects_profile_mismatch(monkeypatch):
    monkeypatch.setattr(helper, "active_profile", lambda iface: "wrong-profile")

    with pytest.raises(RuntimeError, match="not active"):
        helper.verify_network(DATA, SETTINGS)


def test_read_state_rejects_oversized_file(monkeypatch, tmp_path):
    import json
    from types import SimpleNamespace
    import stat

    state = tmp_path / "dns-transaction.json"
    state.write_text(json.dumps(DATA))
    state.chmod(0o600)

    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(
        helper.os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_nlink=1,
            st_size=helper.MAX_STATE_SIZE + 1,
        ),
    )

    with pytest.raises(RuntimeError, match="oversized"):
        helper.read_state()


def test_state_exists_detects_dangling_symlink(monkeypatch, tmp_path):
    state = tmp_path / "dns-transaction.json"
    state.symlink_to(tmp_path / "missing-target")

    monkeypatch.setattr(helper, "STATE", state)

    assert helper.state_exists() is True


def test_recover_pending_rejects_dangling_symlink(monkeypatch, tmp_path):
    state = tmp_path / "dns-transaction.json"
    state.symlink_to(tmp_path / "missing-target")

    monkeypatch.setattr(helper, "STATE", state)

    with pytest.raises(OSError):
        helper.recover_pending()


def test_verify_network_allows_no_dns_for_manual_and_disabled_methods(
    monkeypatch,
):
    expected = {
        **SETTINGS,
        "ipv4.method": "manual",
        "ipv6.method": "disabled",
    }

    monkeypatch.setattr(helper, "active_profile", lambda iface: PROFILE)
    monkeypatch.setattr(helper, "read_profile", lambda profile: expected)
    monkeypatch.setattr(helper, "runtime_dns", lambda iface: [])

    def fake_run(args, timeout=45):
        if args[1:4] == ["-j", "address", "show"]:
            return '[{"addr_info":[{"scope":"global","family":"inet"}]}]'
        if args[1:5] == ["-j", "route", "show", "default"]:
            return '[{"dev":"wlan0"}]'
        if args[1:6] == ["-6", "-j", "route", "show", "default"]:
            return "[]"
        raise AssertionError(args)

    monkeypatch.setattr(helper, "run", fake_run)

    assert helper.verify_network(DATA, expected) is True


def test_verify_network_requires_dns_for_automatic_method(monkeypatch):
    expected = SETTINGS.copy()

    monkeypatch.setattr(helper, "active_profile", lambda iface: PROFILE)
    monkeypatch.setattr(helper, "read_profile", lambda profile: expected)
    monkeypatch.setattr(helper, "runtime_dns", lambda iface: [])

    def fake_run(args, timeout=45):
        if args[1:4] == ["-j", "address", "show"]:
            return '[{"addr_info":[{"scope":"global","family":"inet"}]}]'
        if args[1:5] == ["-j", "route", "show", "default"]:
            return '[{"dev":"wlan0"}]'
        if args[1:6] == ["-6", "-j", "route", "show", "default"]:
            return "[]"
        raise AssertionError(args)

    monkeypatch.setattr(helper, "run", fake_run)

    with pytest.raises(RuntimeError, match="No runtime DNS"):
        helper.verify_network(DATA, expected)

def test_validate_settings_accepts_whitespace_separated_dns():
    settings = dict(SETTINGS)
    settings["ipv4.dns"] = "1.1.1.1 8.8.8.8"
    settings["ipv6.dns"] = (
        "2606:4700:4700::1111 2606:4700:4700::1001"
    )
    helper.validate_settings(settings)


def test_acquire_lock_closes_fd_when_flock_fails(monkeypatch, tmp_path):
    import os
    from types import SimpleNamespace
    from unittest.mock import patch

    lock_path = tmp_path / "dns-test.lock"
    monkeypatch.setattr(helper, "LOCK", lock_path)

    real_open = os.open
    real_fstat = os.fstat
    opened = []

    def track_open(*args, **kwargs):
        fd = real_open(*args, **kwargs)
        opened.append(fd)
        return fd

    monkeypatch.setattr(helper.os, "open", track_open)

    with patch.object(
        helper.os,
        "fstat",
        return_value=SimpleNamespace(
            st_mode=0o100600,
            st_uid=0,
            st_nlink=1,
        ),
    ):
        with patch.object(
            helper.fcntl,
            "flock",
            side_effect=OSError("simulated flock failure"),
        ):
            with pytest.raises(OSError, match="simulated flock failure"):
                helper.acquire_lock()

    assert len(opened) == 1
    with pytest.raises(OSError):
        real_fstat(opened[0])


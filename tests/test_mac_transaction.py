import json
import os
import uuid

import pytest

from kpm.modules import mac_transaction as tx


def setup_paths(monkeypatch, tmp_path):
    base = tmp_path / "kpm"
    base.mkdir(mode=0o700)
    base.chmod(0o700)

    monkeypatch.setattr(tx, "BASE", base)
    monkeypatch.setattr(tx, "STATE", base / "mac-transaction.json")
    monkeypatch.setattr(tx, "DNS_STATE", base / "dns-transaction.json")
    monkeypatch.setattr(tx, "LOCK", base / "mac-transaction.lock")
    # Temporary test directory belongs to the test user, not root.
    monkeypatch.setattr(tx, "_check_directory", lambda: None)
    monkeypatch.setattr(tx, "_is_safe_root_file", lambda fd, expected_mode=None: True)


def valid_args():
    return {
        "interface": "wlan0",
        "profile_uuid": "5afe2457-7e48-486c-aaa9-b9cee0d3022f",
        "previous_mac": "90:de:80:c0:7b:54",
        "new_mac": "02:11:22:33:44:55",
        "previous_cloned_mac": "--",
        "previous_randomization": "default",
    }


def test_create_transaction_saves_state_and_schedules_timer(
    monkeypatch, tmp_path
):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    calls = []
    monkeypatch.setattr(
        tx,
        "_run",
        lambda args, timeout=30: calls.append(args) or "",
    )

    result = tx.create_transaction(**valid_args())

    assert result["status"] == "pending"
    assert result["rollback_seconds"] == 120
    assert tx.STATE.exists()

    state = json.loads(tx.STATE.read_text())
    assert state["transaction_id"] == result["transaction_id"]
    assert state["status"] == "pending"

    assert calls
    assert calls[0][0] == tx.SYSTEMD_RUN
    assert result["transaction_id"] in calls[0][-1]


def test_schedule_failure_removes_state(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    def fail(*args, **kwargs):
        raise RuntimeError("systemd unavailable")

    monkeypatch.setattr(tx, "_run", fail)

    with pytest.raises(RuntimeError, match="systemd unavailable"):
        tx.create_transaction(**valid_args())

    assert not tx.STATE.exists()


def test_existing_transaction_blocks_new_one(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)
    tx.STATE.write_text("{}")

    with pytest.raises(RuntimeError, match="existing"):
        tx.create_transaction(**valid_args())


def test_invalid_rollback_delay(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    with pytest.raises(ValueError):
        tx.create_transaction(**valid_args(), rollback_seconds=10)


def test_confirm_requires_valid_id(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    with pytest.raises(ValueError):
        tx.confirm_transaction("../../invalid")


def test_confirm_invokes_root_helper(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    transaction_id = str(uuid.uuid4())
    calls = []

    monkeypatch.setattr(
        tx,
        "_run",
        lambda args, timeout=30: calls.append(args) or "confirmed",
    )

    result = tx.confirm_transaction(transaction_id)

    assert result == "confirmed"
    assert calls == [[tx.HELPER, "confirm", transaction_id]]


def test_transaction_status(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    data = {
        "transaction_id": str(uuid.uuid4()),
        "status": "pending",
        **valid_args(),
    }
    tx.STATE.write_text(json.dumps(data))
    tx.STATE.chmod(0o600)

    assert tx.transaction_status() == data


def test_transaction_status_rejects_incomplete_state(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    tx.STATE.write_text(json.dumps({
        "transaction_id": str(uuid.uuid4()),
        "status": "pending",
    }))
    tx.STATE.chmod(0o600)

    with pytest.raises(RuntimeError, match="schema"):
        tx.transaction_status()


def test_transaction_status_rejects_oversized_state(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    tx.STATE.write_text(" " * (tx.MAX_STATE_SIZE + 1))
    tx.STATE.chmod(0o600)

    with pytest.raises(RuntimeError, match="Unsafe transaction state"):
        tx.transaction_status()


def test_transaction_status_rejects_symlink(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    target = tmp_path / "target"
    target.write_text("{}")
    tx.STATE.symlink_to(target)

    with pytest.raises(RuntimeError, match="Unsafe transaction state"):
        tx.transaction_status()


def test_check_directory_rejects_symlink(monkeypatch, tmp_path):
    real_check_directory = tx._check_directory
    setup_paths(monkeypatch, tmp_path)

    target = tmp_path / "real-kpm"
    target.mkdir(mode=0o700)
    target.chmod(0o700)

    link = tmp_path / "kpm-link"
    link.symlink_to(target, target_is_directory=True)
    monkeypatch.setattr(tx, "BASE", link)

    with pytest.raises(RuntimeError, match="Unsafe KPM"):
        real_check_directory()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("interface", "invalid interface"),
        ("profile_uuid", "not-a-uuid"),
        ("previous_mac", "invalid"),
        ("new_mac", "invalid"),
        ("previous_cloned_mac", "invalid"),
        ("previous_randomization", "unsupported"),
    ],
)
def test_create_transaction_rejects_invalid_inputs(
    monkeypatch, tmp_path, field, value
):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    args = valid_args()
    args[field] = value

    with pytest.raises(ValueError):
        tx.create_transaction(**args)


def test_no_transaction_status(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    assert tx.transaction_status() is None



def test_pending_dns_transaction_blocks_mac_transaction(
    monkeypatch, tmp_path
):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)
    tx.DNS_STATE.write_text("{}")

    with pytest.raises(RuntimeError, match="DNS transaction"):
        tx.create_transaction(**valid_args())

def test_symlink_dns_state_blocks_mac(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)
    target = tmp_path / "target"
    target.write_text("{}")
    tx.DNS_STATE.symlink_to(target)
    with pytest.raises(RuntimeError, match="Unsafe DNS"):
        tx.create_transaction(**valid_args())

def test_corrupt_dns_state_blocks_mac(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)
    tx.DNS_STATE.write_text("{invalid")
    with pytest.raises(RuntimeError, match="Invalid DNS"):
        tx.create_transaction(**valid_args())

def test_unsafe_dns_state_blocks_mac(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)
    tx.DNS_STATE.write_text("{}")
    original_check = tx._is_safe_root_file

    def reject_dns_state(fd, expected_mode=None):
        import os
        from pathlib import Path

        target = Path(f"/proc/self/fd/{fd}").resolve()
        if target == tx.DNS_STATE.resolve():
            return False
        return original_check(fd, expected_mode)

    monkeypatch.setattr(tx, "_is_safe_root_file", reject_dns_state)

    with pytest.raises(RuntimeError, match="Unsafe DNS"):
        tx.create_transaction(**valid_args())

@pytest.mark.parametrize("delay", [True, False])
def test_boolean_rollback_delay_rejected(monkeypatch, tmp_path, delay):
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)
    with pytest.raises(ValueError, match="Rollback delay"):
        tx.create_transaction(**valid_args(), rollback_seconds=delay)

def test_run_uses_restricted_environment(monkeypatch):
    captured = {}

    class Result:
        returncode = 0
        stdout = "ok"
        stderr = ""

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured.update(kwargs)
        return Result()

    monkeypatch.setattr(tx.subprocess, "run", fake_run)

    assert tx._run(["/usr/bin/example"]) == "ok"
    assert captured["cwd"] == "/"
    assert captured["env"] == {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    assert captured["shell"] is False
    assert captured["close_fds"] is True

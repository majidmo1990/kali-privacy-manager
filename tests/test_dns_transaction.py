import json
import uuid
from contextlib import contextmanager

import pytest

from kpm.modules import dns_transaction as tx


def setup_paths(monkeypatch, tmp_path):
    base = tmp_path / "kpm"
    base.mkdir(mode=0o700)
    base.chmod(0o700)

    monkeypatch.setattr(tx, "BASE", base)
    monkeypatch.setattr(tx, "STATE", base / "dns-transaction.json")
    monkeypatch.setattr(tx, "MAC_STATE", base / "mac-transaction.json")
    monkeypatch.setattr(tx, "LOCK", base / "mac-transaction.lock")
    monkeypatch.setattr(tx, "_check_directory", lambda: None)
    monkeypatch.setattr(tx, "_is_safe_state_file", lambda fd: True)
    monkeypatch.setattr(tx.os, "geteuid", lambda: 0)

    @contextmanager
    def fake_lock():
        yield

    monkeypatch.setattr(tx, "_locked", fake_lock)


def valid_args():
    return {
        "interface": "wlan0",
        "profile_uuid": "5afe2457-7e48-486c-aaa9-b9cee0d3022f",
        "previous_settings": {
            "ipv4.method": "auto",
            "ipv4.dns": "",
            "ipv4.ignore-auto-dns": "no",
            "ipv6.method": "auto",
            "ipv6.dns": "",
            "ipv6.ignore-auto-dns": "no",
        },
        "new_settings": {
            "ipv4.method": "auto",
            "ipv4.dns": "1.1.1.1",
            "ipv4.ignore-auto-dns": "yes",
            "ipv6.method": "auto",
            "ipv6.dns": "",
            "ipv6.ignore-auto-dns": "no",
        },
    }


def test_create_transaction_saves_state_and_schedules_timer(
    monkeypatch, tmp_path
):
    setup_paths(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(
        tx, "_run", lambda args, timeout=30: calls.append(args) or ""
    )

    result = tx.create_transaction(**valid_args())

    assert result["status"] == "pending"
    assert result["rollback_seconds"] == 120
    assert tx.STATE.exists()

    saved = json.loads(tx.STATE.read_text())
    assert saved["transaction_id"] == result["transaction_id"]
    assert saved["status"] == "pending"
    assert calls[0][0] == tx.SYSTEMD_RUN
    assert result["transaction_id"] in calls[0][-1]


def test_schedule_failure_removes_state(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)

    def fail(*args, **kwargs):
        raise RuntimeError("systemd unavailable")

    monkeypatch.setattr(tx, "_run", fail)

    with pytest.raises(RuntimeError, match="systemd unavailable"):
        tx.create_transaction(**valid_args())

    assert not tx.STATE.exists()


def test_existing_mac_transaction_blocks_dns(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.MAC_STATE.write_text("{}")
    monkeypatch.setattr(tx, "_run", lambda *args, **kwargs: "")

    with pytest.raises(RuntimeError, match="MAC transaction"):
        tx.create_transaction(**valid_args())


def test_existing_dns_transaction_blocks_dns(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.STATE.write_text("{}")
    monkeypatch.setattr(tx, "_run", lambda *args, **kwargs: "")

    with pytest.raises(RuntimeError, match="DNS transaction"):
        tx.create_transaction(**valid_args())


def test_invalid_rollback_delay(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    with pytest.raises(ValueError):
        tx.create_transaction(**valid_args(), rollback_seconds=10)


def test_invalid_interface_rejected(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    args = valid_args()
    args["interface"] = "../wlan0"

    with pytest.raises(ValueError, match="interface"):
        tx.create_transaction(**args)


def test_invalid_settings_rejected(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    args = valid_args()
    args["new_settings"] = {"ipv4.dns": "1.1.1.1"}

    with pytest.raises(ValueError, match="DNS profile settings"):
        tx.create_transaction(**args)


def test_confirm_requires_valid_id(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="transaction ID"):
        tx.confirm_transaction("../../invalid")


def test_confirm_invokes_helper(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(
        tx, "_run", lambda args, timeout=30: calls.append(args) or "confirmed"
    )
    transaction_id = str(uuid.uuid4())

    assert tx.confirm_transaction(transaction_id) == "confirmed"
    assert calls == [[tx.HELPER, "confirm", transaction_id]]


def test_transaction_status(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    args = valid_args()
    data = {
        "transaction_id": str(uuid.uuid4()),
        "status": "pending",
        "interface": args["interface"],
        "profile_uuid": args["profile_uuid"],
        "previous_settings": args["previous_settings"],
        "new_settings": args["new_settings"],
    }
    tx.STATE.write_text(json.dumps(data))
    tx.STATE.chmod(0o600)

    assert tx.transaction_status() == data


def test_transaction_status_rejects_invalid_schema(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.STATE.write_text(json.dumps({
        "transaction_id": str(uuid.uuid4()),
        "status": "pending",
    }))
    tx.STATE.chmod(0o600)

    with pytest.raises(RuntimeError, match="schema"):
        tx.transaction_status()


def test_transaction_status_detects_dangling_symlink(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.STATE.symlink_to(tmp_path / "missing-target")

    with pytest.raises(OSError):
        tx.transaction_status()


def test_write_state_refuses_dangling_symlink(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.STATE.symlink_to(tmp_path / "missing-target")

    with pytest.raises(RuntimeError, match="existing DNS transaction"):
        tx._write_state({"status": "pending"})


def test_no_transaction_status(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    assert tx.transaction_status() is None

def test_symlink_mac_state_blocks_dns(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    target = tmp_path / "target"
    target.write_text("{}")
    tx.MAC_STATE.symlink_to(target)
    with pytest.raises(RuntimeError, match="Unsafe MAC"):
        tx.create_transaction(**valid_args())

def test_corrupt_mac_state_blocks_dns(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.MAC_STATE.write_text("{invalid")
    with pytest.raises(RuntimeError, match="Invalid MAC"):
        tx.create_transaction(**valid_args())

def test_unsafe_mac_state_blocks_dns(monkeypatch, tmp_path):
    setup_paths(monkeypatch, tmp_path)
    tx.MAC_STATE.write_text("{}")
    monkeypatch.setattr(tx, "_is_safe_state_file", lambda fd: False)
    with pytest.raises(RuntimeError, match="Unsafe MAC"):
        tx.create_transaction(**valid_args())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ipv4.method", "invalid"),
        ("ipv6.method", "invalid"),
        ("ipv4.ignore-auto-dns", "maybe"),
        ("ipv6.ignore-auto-dns", "true"),
        ("ipv4.dns", "not-an-ip"),
        ("ipv6.dns", "999.1.1.1"),
        ("ipv4.dns", "1.1.1.1;invalid"),
    ],
)
def test_dns_validator_rejects_invalid_values(field, value):
    args = valid_args()
    args["new_settings"][field] = value
    with pytest.raises(ValueError):
        tx._validate_settings(args["new_settings"])


def test_dns_validator_accepts_valid_dns_addresses():
    args = valid_args()
    args["new_settings"]["ipv4.dns"] = "1.1.1.1;8.8.8.8"
    args["new_settings"]["ipv6.dns"] = "2001:4860:4860::8888"
    tx._validate_settings(args["new_settings"])


def test_dns_validator_accepts_supported_methods():
    args = valid_args()
    args["new_settings"]["ipv4.method"] = "shared"
    args["new_settings"]["ipv6.method"] = "ignore"
    tx._validate_settings(args["new_settings"])


def test_dns_validator_accepts_whitespace_separated_addresses():
    args = valid_args()
    args["new_settings"]["ipv4.dns"] = "1.1.1.1 8.8.8.8"
    args["new_settings"]["ipv6.dns"] = (
        "2606:4700:4700::1111 2606:4700:4700::1001"
    )
    tx._validate_settings(args["new_settings"])

@pytest.mark.parametrize("delay", [True, False])
def test_boolean_rollback_delay_rejected(monkeypatch, tmp_path, delay):
    setup_paths(monkeypatch, tmp_path)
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





def test_locked_closes_fd_when_flock_fails(monkeypatch, tmp_path):
    real_locked = tx._locked
    setup_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(tx, "_locked", real_locked)

    import os
    from unittest.mock import patch

    opened_fds = []
    real_open = os.open
    real_fstat = os.fstat

    def track_open(*args, **kwargs):
        fd = real_open(*args, **kwargs)
        opened_fds.append(fd)
        return fd

    monkeypatch.setattr(tx.os, "open", track_open)

    with patch.object(tx.os, "fstat") as mocked_fstat:
        mocked_fstat.side_effect = lambda fd: type(
            "Info", (), {
                "st_uid": 0,
                "st_nlink": 1,
                "st_mode": 0o100600,
            }
        )()

        with patch.object(
            tx.fcntl,
            "flock",
            side_effect=OSError("simulated flock failure"),
        ):
            with pytest.raises(OSError, match="simulated flock failure"):
                with tx._locked():
                    pass

    assert len(opened_fds) == 1
    with pytest.raises(OSError):
        real_fstat(opened_fds[0])

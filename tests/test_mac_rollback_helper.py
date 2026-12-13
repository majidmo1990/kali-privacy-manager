import importlib.util
import importlib.machinery
from pathlib import Path

import pytest


HELPER_PATH = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "kpm-mac-rollback"
)

loader = importlib.machinery.SourceFileLoader(
    "kpm_rollback_helper", str(HELPER_PATH)
)
spec = importlib.util.spec_from_loader(loader.name, loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


def test_stop_timer_accepts_already_elapsed_timer(monkeypatch):
    calls = []

    def fake_run(args, timeout=45):
        calls.append(args)
        return "not-found"

    monkeypatch.setattr(helper, "run", fake_run)

    helper.stop_timer("12345678-1234-4234-8234-123456789abc")

    assert len(calls) == 1
    assert "--property=LoadState" in calls[0]


def test_stop_timer_stops_and_verifies_timer(monkeypatch):
    responses = iter(["loaded", "", "inactive"])
    calls = []

    def fake_run(args, timeout=45):
        calls.append(args)
        return next(responses)

    monkeypatch.setattr(helper, "run", fake_run)

    helper.stop_timer("12345678-1234-4234-8234-123456789abc")

    assert len(calls) == 3
    assert calls[1][1:3] == ["stop", helper.timer_unit(
        "12345678-1234-4234-8234-123456789abc"
    ) + ".timer"]


def test_stop_timer_fails_closed_when_stop_fails(monkeypatch):
    calls = []

    def fake_run(args, timeout=45):
        calls.append(args)
        if len(calls) == 1:
            return "loaded"
        raise RuntimeError("systemctl stop failed")

    monkeypatch.setattr(helper, "run", fake_run)

    with pytest.raises(RuntimeError, match="systemctl stop failed"):
        helper.stop_timer("12345678-1234-4234-8234-123456789abc")

    assert len(calls) == 2


def test_stop_timer_rejects_still_active_timer(monkeypatch):
    responses = iter(["loaded", "", "active"])
    monkeypatch.setattr(
        helper, "run", lambda *args, **kwargs: next(responses)
    )

    with pytest.raises(RuntimeError, match="still active"):
        helper.stop_timer("12345678-1234-4234-8234-123456789abc")


def test_recover_pending_rolls_back_saved_transaction(
    monkeypatch, tmp_path
):
    transaction_id = "12345678-1234-4234-8234-123456789abc"
    state_path = tmp_path / "mac-transaction.json"
    state_path.write_text("{}")

    data = {"transaction_id": transaction_id}
    calls = []

    monkeypatch.setattr(helper, "STATE", state_path)
    monkeypatch.setattr(helper, "read_state", lambda: data)
    monkeypatch.setattr(
        helper,
        "rollback",
        lambda saved, txid: calls.append((saved, txid)),
    )

    helper.recover_pending()

    assert calls == [(data, transaction_id)]


def test_recover_pending_does_nothing_without_state(
    monkeypatch, tmp_path, capsys
):
    state_path = tmp_path / "mac-transaction.json"
    monkeypatch.setattr(helper, "STATE", state_path)

    def unexpected_call():
        pytest.fail("read_state must not run without a state file")

    monkeypatch.setattr(helper, "read_state", unexpected_call)

    helper.recover_pending()

    assert "no pending transaction" in capsys.readouterr().out


def _valid_state():
    return {
        "transaction_id": "12345678-1234-4234-8234-123456789abc",
        "status": "pending",
        "interface": "wlan0",
        "profile_uuid": "5afe2457-7e48-486c-aaa9-b9cee0d3022f",
        "previous_mac": "90:de:80:c0:7b:54",
        "new_mac": "02:11:22:33:44:55",
        "previous_cloned_mac": "--",
        "previous_randomization": "default",
    }


def _fake_state_stat(monkeypatch, *, nlink=1, size=2):
    import stat
    from types import SimpleNamespace

    monkeypatch.setattr(
        helper.os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_nlink=nlink,
            st_size=size,
        ),
    )


def test_read_state_accepts_safe_state_file(monkeypatch, tmp_path):
    import json

    path = tmp_path / "mac-transaction.json"
    path.write_text(json.dumps(_valid_state()))
    path.chmod(0o600)
    monkeypatch.setattr(helper, "STATE", path)
    _fake_state_stat(monkeypatch, size=path.stat().st_size)

    assert helper.read_state() == _valid_state()


def test_read_state_rejects_hard_link(monkeypatch, tmp_path):
    path = tmp_path / "mac-transaction.json"
    path.write_text("{}")
    path.chmod(0o600)
    monkeypatch.setattr(helper, "STATE", path)
    _fake_state_stat(monkeypatch, nlink=2, size=2)

    with pytest.raises(RuntimeError, match="Unsafe transaction state"):
        helper.read_state()


def test_read_state_rejects_oversized_file(monkeypatch, tmp_path):
    path = tmp_path / "mac-transaction.json"
    path.write_text("{}")
    path.chmod(0o600)
    monkeypatch.setattr(helper, "STATE", path)
    _fake_state_stat(monkeypatch, size=helper.MAX_STATE_SIZE + 1)

    with pytest.raises(RuntimeError, match="too large"):
        helper.read_state()


def test_state_exists_rejects_dangling_symlink(monkeypatch, tmp_path):
    path = tmp_path / "mac-transaction.json"
    path.symlink_to(tmp_path / "missing-target")
    monkeypatch.setattr(helper, "STATE", path)

    with pytest.raises(RuntimeError, match="Unsafe transaction state"):
        helper.state_exists()


def test_check_directory_rejects_symlink(monkeypatch, tmp_path):
    target = tmp_path / "real-kpm"
    target.mkdir(mode=0o700)
    target.chmod(0o700)
    link = tmp_path / "kpm-link"
    link.symlink_to(target, target_is_directory=True)
    monkeypatch.setattr(helper, "BASE", link)

    with pytest.raises(RuntimeError, match="Unsafe KPM state directory"):
        helper.check_directory()

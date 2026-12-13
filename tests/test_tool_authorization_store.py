import json
import os
import stat
import uuid

import pytest

from kpm.modules.tool_authorization import create_authorization_grant
from kpm.modules.tool_authorization_store import (
    AuthorizationStore,
    AuthorizationStoreError,
)


@pytest.fixture
def store(tmp_path):
    return AuthorizationStore(tmp_path / "kpm" / "authorizations")


@pytest.fixture
def grant():
    return create_authorization_grant(
        "nmap.discovery",
        "target",
        "192.0.2.10",
        confirmed=True,
        now=1000,
        uid=os.geteuid(),
    )


def test_save_and_load_grant(store, grant):
    store.save(grant)
    loaded = store.load(grant.grant_id)
    assert loaded == grant


def test_directory_and_file_permissions(store, grant):
    store.save(grant)
    assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(
        (store.directory / f"{grant.grant_id}.json").stat().st_mode
    ) == 0o600


def test_list_grants(store, grant):
    store.save(grant)
    assert store.list() == [grant]


def test_revoke_persists(store, grant):
    store.save(grant)
    revoked = store.revoke(grant.grant_id)
    assert revoked.revoked is True
    assert store.load(grant.grant_id).revoked is True


def test_missing_grant_returns_none(store):
    assert store.load(str(uuid.uuid4())) is None


def test_revoke_missing_grant_fails(store):
    with pytest.raises(AuthorizationStoreError):
        store.revoke(str(uuid.uuid4()))


def test_symlink_directory_rejected(tmp_path):
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)

    store = AuthorizationStore(link)
    with pytest.raises(AuthorizationStoreError):
        store.list()


def test_parent_traversal_path_rejected_before_creation(tmp_path):
    base = tmp_path / "base"
    target = tmp_path / "target"
    target.mkdir()

    store = AuthorizationStore(base / ".." / "target" / "authorizations")

    with pytest.raises(AuthorizationStoreError):
        store.list()

    assert not (target / "authorizations").exists()


def test_symlink_parent_directory_rejected(tmp_path):
    real_parent = tmp_path / "real"
    real_parent.mkdir(mode=0o700)

    link = tmp_path / "linked"
    link.symlink_to(real_parent, target_is_directory=True)

    store = AuthorizationStore(link / "kpm" / "authorizations")
    with pytest.raises(AuthorizationStoreError):
        store.list()


def test_symlink_grant_file_rejected(store, grant):
    store._prepare_directory()
    path = store.directory / f"{grant.grant_id}.json"
    path.symlink_to("/etc/passwd")

    with pytest.raises((OSError, AuthorizationStoreError)):
        store.load(grant.grant_id)


def test_wrong_file_permissions_rejected(store, grant):
    store.save(grant)
    path = store.directory / f"{grant.grant_id}.json"
    path.chmod(0o644)

    with pytest.raises(AuthorizationStoreError):
        store.load(grant.grant_id)


def test_corrupt_grant_rejected(store, grant):
    store.save(grant)
    path = store.directory / f"{grant.grant_id}.json"
    path.write_text('{"invalid": true}')

    with pytest.raises(AuthorizationStoreError):
        store.load(grant.grant_id)


def test_invalid_grant_id_rejected(store):
    with pytest.raises(AuthorizationStoreError):
        store.load("../outside")

def test_save_rejects_invalid_grant_fields(store, grant):
    from dataclasses import replace

    invalid_grant = replace(grant, revoked="false")

    with pytest.raises(AuthorizationStoreError):
        store.save(invalid_grant)

    assert not (store.directory / f"{grant.grant_id}.json").exists()


def test_save_rejects_oversized_grant(store, grant):
    from dataclasses import replace

    oversized_grant = replace(
        grant,
        scope_value="x" * (store.MAX_FILE_SIZE + 1),
    )

    with pytest.raises(AuthorizationStoreError, match="too large"):
        store.save(oversized_grant)

    assert not (store.directory / f"{grant.grant_id}.json").exists()


@pytest.mark.parametrize("ttl", [0, 29, 3601, 7200])
def test_save_rejects_out_of_range_authorization_ttl(store, grant, ttl):
    from dataclasses import replace

    invalid_grant = replace(
        grant,
        expires_at=grant.created_at + ttl,
    )

    with pytest.raises(AuthorizationStoreError):
        store.save(invalid_grant)


@pytest.mark.parametrize("ttl", [0, 29, 3601, 7200])
def test_load_rejects_tampered_authorization_ttl(store, grant, ttl):
    store.save(grant)
    path = store.directory / f"{grant.grant_id}.json"

    data = json.loads(path.read_text())
    data["expires_at"] = data["created_at"] + ttl
    path.write_text(json.dumps(data))

    with pytest.raises(AuthorizationStoreError):
        store.load(grant.grant_id)


def test_open_directory_closes_descriptor_when_component_open_fails(
    store, monkeypatch
):
    import kpm.modules.tool_authorization_store as store_module

    real_open = os.open
    opened_descriptors = []

    def failing_open(path, flags, *args, **kwargs):
        if path == "/":
            fd = real_open(path, flags, *args, **kwargs)
            opened_descriptors.append(fd)
            return fd
        if opened_descriptors:
            raise PermissionError("Simulated directory access failure")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(store_module.os, "open", failing_open)

    with pytest.raises(AuthorizationStoreError):
        store.list()

    assert len(opened_descriptors) == 1
    with pytest.raises(OSError):
        os.fstat(opened_descriptors[0])



def test_write_failure_removes_temporary_file(store, grant, monkeypatch):
    import kpm.modules.tool_authorization_store as store_module

    class FailingStream:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def write(self, data):
            raise OSError("Simulated write failure")

        def flush(self):
            pass

    monkeypatch.setattr(
        store_module.os,
        "fdopen",
        lambda *args, **kwargs: FailingStream(),
    )

    with pytest.raises(OSError, match="Simulated write failure"):
        store.save(grant)

    assert not list(store.directory.glob(".tmp-*"))
    assert not (store.directory / f"{grant.grant_id}.json").exists()


def test_unsafe_lock_permissions_rejected(store):
    store.list()
    lock_path = store.directory / ".lock"
    lock_path.chmod(0o644)

    with pytest.raises(AuthorizationStoreError, match="Unsafe authorization lock"):
        store.list()

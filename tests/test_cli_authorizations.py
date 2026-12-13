import os

import pytest
from typer.testing import CliRunner

from kpm import cli
from kpm.modules import tool_authorization_store

runner = CliRunner()


@pytest.fixture
def store(tmp_path, monkeypatch):
    instance = tool_authorization_store.AuthorizationStore(
        tmp_path / "kpm" / "authorizations"
    )
    monkeypatch.setattr(
        tool_authorization_store,
        "AuthorizationStore",
        lambda: instance,
    )
    return instance


def test_authorize_requires_explicit_confirmation(store):
    result = runner.invoke(
        cli.app,
        ["tools", "authorize", "nmap.discovery", "--target", "192.0.2.10"],
    )
    assert result.exit_code == 2
    assert "confirmation" in result.output.lower()
    assert store.list() == []


def test_authorize_target_grant(store):
    result = runner.invoke(
        cli.app,
        [
            "tools", "authorize", "nmap.discovery",
            "--target", "192.0.2.10", "--confirm",
        ],
    )
    assert result.exit_code == 0, result.output
    grants = store.list()
    assert len(grants) == 1
    assert grants[0].scope_kind == "target"
    assert grants[0].scope_value == "192.0.2.10"
    assert grants[0].approved_by_uid == os.geteuid()


def test_authorize_rejects_wrong_scope(store):
    result = runner.invoke(
        cli.app,
        [
            "tools", "authorize", "nmap.discovery",
            "--path", "/tmp/scan", "--confirm",
        ],
    )
    assert result.exit_code == 1
    assert store.list() == []


def test_authorize_rejects_ambiguous_scope(store):
    result = runner.invoke(
        cli.app,
        [
            "tools", "authorize", "nmap.discovery",
            "--target", "192.0.2.10",
            "--path", "/tmp/file",
            "--confirm",
        ],
    )
    assert result.exit_code == 2
    assert store.list() == []


def test_list_and_revoke_grant(store):
    created = runner.invoke(
        cli.app,
        [
            "tools", "authorize", "nmap.discovery",
            "--target", "192.0.2.10", "--confirm",
        ],
    )
    assert created.exit_code == 0, created.output
    grant = store.list()[0]

    listed = runner.invoke(cli.app, ["tools", "authorizations", "--json"])
    assert listed.exit_code == 0, listed.output
    assert grant.grant_id in listed.output

    revoked = runner.invoke(cli.app, ["tools", "revoke", grant.grant_id])
    assert revoked.exit_code == 0, revoked.output
    assert store.load(grant.grant_id).revoked is True


def test_revoke_unknown_grant_fails(store):
    import uuid

    result = runner.invoke(cli.app, ["tools", "revoke", str(uuid.uuid4())])
    assert result.exit_code == 1

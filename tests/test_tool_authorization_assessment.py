import os

import pytest

from kpm.modules.tool_authorization import create_authorization_grant
from kpm.modules.tool_authorization_assessment import (
    assess_stored_authorization,
)
from kpm.modules.tool_authorization_store import AuthorizationStore
from kpm.modules.tool_operations import get_operation_profile


@pytest.fixture
def store(tmp_path):
    return AuthorizationStore(tmp_path / "kpm" / "authorizations")


def nmap_profile():
    return get_operation_profile("nmap.discovery")


def make_grant(store, **kwargs):
    values = {
        "operation_id": "nmap.discovery",
        "scope_kind": "target",
        "scope_value": "192.0.2.10",
        "confirmed": True,
        "now": 1000,
        "uid": os.geteuid(),
    }
    values.update(kwargs)
    grant = create_authorization_grant(**values)
    store.save(grant)
    return grant


def test_missing_grant_keeps_review_state(store):
    result = assess_stored_authorization(nmap_profile(), store=store)
    assert result["status"] == "not_provided"
    assert result["valid"] is None


def test_valid_stored_grant_is_accepted(store):
    grant = make_grant(store)
    result = assess_stored_authorization(
        nmap_profile(), grant.grant_id, "192.0.2.10",
        store=store, now=1010, uid=os.geteuid(),
    )
    assert result["status"] == "valid"
    assert result["valid"] is True


def test_wrong_scope_is_rejected(store):
    grant = make_grant(store)
    result = assess_stored_authorization(
        nmap_profile(), grant.grant_id, "192.0.2.11",
        store=store, now=1010, uid=os.geteuid(),
    )
    assert result["valid"] is False


def test_expired_grant_is_rejected(store):
    grant = make_grant(store)
    result = assess_stored_authorization(
        nmap_profile(), grant.grant_id, "192.0.2.10",
        store=store, now=grant.expires_at, uid=os.geteuid(),
    )
    assert result["status"] == "invalid"


def test_revoked_grant_is_rejected(store):
    grant = make_grant(store)
    store.revoke(grant.grant_id)
    result = assess_stored_authorization(
        nmap_profile(), grant.grant_id, "192.0.2.10",
        store=store, now=1010, uid=os.geteuid(),
    )
    assert result["valid"] is False


def test_missing_grant_id_is_invalid_when_requested(store):
    result = assess_stored_authorization(
        nmap_profile(), "00000000-0000-0000-0000-000000000001",
        "192.0.2.10", store=store,
    )
    assert result["valid"] is False


def test_scope_requires_grant_id(store):
    with pytest.raises(ValueError):
        assess_stored_authorization(
            nmap_profile(), scope_value="192.0.2.10", store=store
        )


def test_non_authorized_operation_does_not_require_grant(store):
    result = assess_stored_authorization(
        get_operation_profile("ip.inspect"), store=store
    )
    assert result["status"] == "not_required"
    assert result["valid"] is None

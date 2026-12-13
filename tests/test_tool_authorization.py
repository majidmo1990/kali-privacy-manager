import pytest

from kpm.modules.tool_authorization import (
    create_authorization_grant,
    validate_authorization_grant,
    revoke_authorization_grant,
)


def make_nmap_grant(**kwargs):
    defaults = {
        "operation_id": "nmap.discovery",
        "scope_kind": "target",
        "scope_value": "192.0.2.10",
        "confirmed": True,
        "now": 1000,
        "uid": 1000,
    }
    defaults.update(kwargs)
    return create_authorization_grant(**defaults)


def test_grant_requires_explicit_confirmation():
    with pytest.raises(PermissionError):
        make_nmap_grant(confirmed=False)


def test_grant_rejects_wrong_scope_type():
    with pytest.raises(ValueError):
        make_nmap_grant(scope_kind="path")


def test_grant_rejects_empty_scope():
    with pytest.raises(ValueError):
        make_nmap_grant(scope_value="  ")


def test_grant_rejects_unknown_operation():
    with pytest.raises(ValueError):
        make_nmap_grant(operation_id="unknown.operation")


def test_grant_has_limited_expiry():
    grant = make_nmap_grant(ttl_seconds=60)
    result = validate_authorization_grant(
        grant, "nmap.discovery", "target", "192.0.2.10",
        now=1059, uid=1000,
    )
    assert result["valid"] is True

    expired = validate_authorization_grant(
        grant, "nmap.discovery", "target", "192.0.2.10",
        now=1060, uid=1000,
    )
    assert expired["valid"] is False


def test_grant_requires_exact_target():
    grant = make_nmap_grant()
    result = validate_authorization_grant(
        grant, "nmap.discovery", "target", "192.0.2.11",
        now=1010, uid=1000,
    )
    assert result["valid"] is False


def test_grant_is_bound_to_operation_and_user():
    grant = make_nmap_grant()

    wrong_operation = validate_authorization_grant(
        grant, "curl.fetch", "target", "192.0.2.10",
        now=1010, uid=1000,
    )
    wrong_user = validate_authorization_grant(
        grant, "nmap.discovery", "target", "192.0.2.10",
        now=1010, uid=1001,
    )

    assert wrong_operation["valid"] is False
    assert wrong_user["valid"] is False


def test_revoked_grant_is_invalid():
    grant = revoke_authorization_grant(make_nmap_grant())
    result = validate_authorization_grant(
        grant, "nmap.discovery", "target", "192.0.2.10",
        now=1010, uid=1000,
    )
    assert result["valid"] is False
    assert "revoked" in result["reasons"][0].lower()


def test_download_grant_is_bound_to_exact_path():
    grant = create_authorization_grant(
        "wget.download",
        "path",
        "/tmp/example.bin",
        confirmed=True,
        now=1000,
        uid=1000,
    )
    assert validate_authorization_grant(
        grant, "wget.download", "path", "/tmp/example.bin",
        now=1010, uid=1000,
    )["valid"]

    assert not validate_authorization_grant(
        grant, "wget.download", "path", "/tmp/other.bin",
        now=1010, uid=1000,
    )["valid"]


@pytest.mark.parametrize("ttl", [0, 29, 3601, -1])
def test_invalid_ttl_is_rejected(ttl):
    with pytest.raises(ValueError):
        make_nmap_grant(ttl_seconds=ttl)



@pytest.mark.parametrize("confirmed", [1, "yes", None])
def test_confirmation_requires_exact_boolean_true(confirmed):
    with pytest.raises(PermissionError):
        make_nmap_grant(confirmed=confirmed)


@pytest.mark.parametrize("ttl", [True, False, 30.0, "300"])
def test_ttl_requires_exact_integer(ttl):
    with pytest.raises(ValueError):
        make_nmap_grant(ttl_seconds=ttl)


@pytest.mark.parametrize("uid", [True, False, 1000.0, "1000"])
def test_approving_uid_requires_exact_integer(uid):
    with pytest.raises(ValueError):
        make_nmap_grant(uid=uid)


@pytest.mark.parametrize("now", [True, 1000.0, "1000"])
def test_creation_timestamp_requires_exact_integer(now):
    with pytest.raises(ValueError):
        make_nmap_grant(now=now)


def test_validation_timestamp_requires_exact_integer():
    grant = make_nmap_grant()
    with pytest.raises(ValueError):
        validate_authorization_grant(
            grant, "nmap.discovery", "target", "192.0.2.10",
            now=True, uid=1000,
        )

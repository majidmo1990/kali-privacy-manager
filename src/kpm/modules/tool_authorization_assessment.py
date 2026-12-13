"""Read-only assessment of persisted operation authorizations."""

from kpm.modules.tool_authorization import validate_authorization_grant
from kpm.modules.tool_authorization_store import (
    AuthorizationStore,
    AuthorizationStoreError,
)


def required_scope_kind(profile):
    if profile.requires_target_authorization:
        return "target"
    if profile.modifies_local_state:
        return "path"
    return None


def assess_stored_authorization(
    profile,
    grant_id=None,
    scope_value=None,
    *,
    store=None,
    now=None,
    uid=None,
):
    scope_kind = required_scope_kind(profile)

    if scope_kind is None:
        return {
            "status": "not_required",
            "valid": None,
            "grant_id": None,
            "scope_kind": None,
            "scope_value": None,
            "reasons": [],
        }

    if grant_id is None:
        if scope_value is not None:
            raise ValueError("A grant ID is required when a scope is supplied.")
        return {
            "status": "not_provided",
            "valid": None,
            "grant_id": None,
            "scope_kind": scope_kind,
            "scope_value": None,
            "reasons": ["No authorization grant was supplied."],
        }

    if not isinstance(scope_value, str) or not scope_value.strip():
        raise ValueError("An exact non-empty scope value is required.")

    store = store or AuthorizationStore()

    try:
        grant = store.load(grant_id)
    except (AuthorizationStoreError, OSError) as exc:
        return {
            "status": "invalid",
            "valid": False,
            "grant_id": grant_id,
            "scope_kind": scope_kind,
            "scope_value": scope_value,
            "reasons": [f"Authorization could not be safely loaded: {exc}"],
        }

    if grant is None:
        return {
            "status": "invalid",
            "valid": False,
            "grant_id": grant_id,
            "scope_kind": scope_kind,
            "scope_value": scope_value,
            "reasons": ["Authorization grant was not found."],
        }

    result = validate_authorization_grant(
        grant,
        profile.operation_id,
        scope_kind,
        scope_value,
        now=now,
        uid=uid,
    )

    return {
        "status": "valid" if result["valid"] else "invalid",
        "valid": result["valid"],
        "grant_id": result["grant_id"],
        "scope_kind": scope_kind,
        "scope_value": scope_value,
        "reasons": result["reasons"],
    }

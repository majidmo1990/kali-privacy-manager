"""Scoped, time-limited authorization model. No persistence or execution."""

import os
import time
import uuid
from dataclasses import asdict, dataclass, replace


VALID_SCOPE_KINDS = {"target", "path"}
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 3600


@dataclass(frozen=True, slots=True)
class AuthorizationGrant:
    grant_id: str
    operation_id: str
    scope_kind: str
    scope_value: str
    approved_by_uid: int
    created_at: int
    expires_at: int
    revoked: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _required_scope(profile):
    if profile.requires_target_authorization:
        return "target"
    if profile.modifies_local_state:
        return "path"
    return None


def create_authorization_grant(
    operation_id: str,
    scope_kind: str,
    scope_value: str,
    *,
    confirmed: bool,
    ttl_seconds: int = 300,
    now: int | None = None,
    uid: int | None = None,
) -> AuthorizationGrant:
    """Create a scoped grant only after explicit confirmation."""
    from kpm.modules.tool_operations import get_operation_profile

    profile = get_operation_profile(operation_id)
    if profile is None:
        raise ValueError("Unknown operation.")

    required_scope = _required_scope(profile)
    if required_scope is None or scope_kind != required_scope:
        raise ValueError("Scope type does not match operation requirements.")

    if not isinstance(scope_value, str) or not scope_value.strip():
        raise ValueError("A non-empty exact scope value is required.")

    if confirmed is not True:
        raise PermissionError("Explicit user confirmation is required.")

    if type(ttl_seconds) is not int or not MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError("Authorization TTL must be between 30 and 3600 seconds.")

    if uid is None:
        if not hasattr(os, "geteuid"):
            raise RuntimeError("Effective user ID is unavailable.")
        uid = os.geteuid()

    if type(uid) is not int or uid < 0:
        raise ValueError("Invalid approving user ID.")

    if now is not None and type(now) is not int:
        raise ValueError("Invalid creation timestamp.")
    created_at = int(time.time()) if now is None else now

    return AuthorizationGrant(
        grant_id=str(uuid.uuid4()),
        operation_id=operation_id,
        scope_kind=scope_kind,
        scope_value=scope_value,
        approved_by_uid=uid,
        created_at=created_at,
        expires_at=created_at + ttl_seconds,
    )


def validate_authorization_grant(
    grant: AuthorizationGrant,
    operation_id: str,
    scope_kind: str,
    scope_value: str,
    *,
    now: int | None = None,
    uid: int | None = None,
) -> dict:
    """Validate exact operation, scope, user, expiry and revocation."""
    if now is not None and type(now) is not int:
        raise ValueError("Invalid validation timestamp.")
    current_time = int(time.time()) if now is None else now

    if uid is None:
        uid = os.geteuid() if hasattr(os, "geteuid") else None
    if uid is not None and type(uid) is not int:
        raise ValueError("Invalid user ID.")

    reasons = []

    if grant.revoked:
        reasons.append("Authorization has been revoked.")
    if grant.operation_id != operation_id:
        reasons.append("Authorization belongs to another operation.")
    if grant.scope_kind != scope_kind:
        reasons.append("Authorization scope type does not match.")
    if grant.scope_value != scope_value:
        reasons.append("Authorization scope value does not match.")
    if grant.approved_by_uid != uid:
        reasons.append("Authorization belongs to another user.")
    if current_time >= grant.expires_at:
        reasons.append("Authorization has expired.")

    return {
        "valid": not reasons,
        "grant_id": grant.grant_id,
        "operation_id": operation_id,
        "scope_kind": scope_kind,
        "reasons": reasons,
    }


def revoke_authorization_grant(
    grant: AuthorizationGrant,
) -> AuthorizationGrant:
    """Return a revoked immutable copy of a grant."""
    return replace(grant, revoked=True)

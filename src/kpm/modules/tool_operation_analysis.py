from kpm.modules.tool_operations import ToolOperationProfile
from kpm.modules.tool_models import ToolInfo, ToolStatus


VALID_STATES = {"ready", "review_required", "blocked", "unknown"}


def assess_operation_readiness(
    profile: ToolOperationProfile,
    context: dict | None = None,
    tool: ToolInfo | None = None,
) -> dict:
    """
    Assess prerequisites for one operation.

    This function never executes commands and never grants execution permission.
    Context must contain explicitly verified facts from trusted KPM checks.
    """
    context = context or {}
    reasons = []
    state = "ready"

    priority = {
        "ready": 0,
        "review_required": 1,
        "unknown": 2,
        "blocked": 3,
    }

    def add(new_state: str, reason: str):
        nonlocal state
        reasons.append(reason)
        if priority[new_state] > priority[state]:
            state = new_state

    if tool is not None:
        if tool.name != profile.tool_name:
            add("blocked", "Tool does not match the operation profile.")
        elif tool.status != ToolStatus.AVAILABLE:
            add("blocked", "Tool executable is not available.")

    if profile.risk.value in {"high", "critical"}:
        add("review_required", "Operation risk requires user review.")

    if profile.network_interaction:
        network = context.get("network_available")
        if network is False:
            add("blocked", "Required network access is unavailable.")
        elif network is not True:
            add("unknown", "Network availability has not been verified.")

    if profile.requires_root is True:
        root = context.get("root_available")
        if root is False:
            add("blocked", "Operation requires root privileges.")
        elif root is not True:
            add("unknown", "Root privilege availability is unknown.")
    elif profile.requires_root is None:
        add("unknown", "Root privilege requirement is not established.")

    if profile.requires_target_authorization:
        authorized = context.get("target_authorized")
        if authorized is False:
            add("blocked", "Target authorization was denied.")
        elif authorized is not True:
            add("review_required", "Target authorization must be confirmed.")

    if profile.modifies_local_state:
        authorized = context.get("change_authorized")
        if authorized is False:
            add("blocked", "Local state change was not authorized.")
        elif authorized is not True:
            add("review_required", "Local state change requires explicit authorization.")
        else:
            add("review_required", "Local state change still requires final review.")

    if context.get("tor_required") is True:
        tor_verified = context.get("tor_routing_verified")
        if tor_verified is False:
            add("blocked", "Required Tor routing is not verified.")
        elif tor_verified is not True:
            add("unknown", "Tor routing has not been verified.")

    context_keys = (
        "network_available",
        "root_available",
        "target_authorized",
        "change_authorized",
        "tor_required",
        "tor_routing_verified",
    )

    return {
        "operation_id": profile.operation_id,
        "tool": profile.tool_name,
        "state": state,
        "risk": profile.risk.value,
        "reasons": reasons,
        "execution_allowed": False,
        "execution_performed": False,
        "context": {
            key: context[key]
            for key in context_keys
            if key in context
        },
        "authorization": context.get("authorization"),
    }

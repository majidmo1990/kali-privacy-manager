from kpm.modules.tool_models import ToolInfo, ToolRisk, ToolStatus


VALID_STATES = {"ready", "review_required", "blocked", "unknown"}


def assess_tool_readiness(tool: ToolInfo, context: dict | None = None) -> dict:
    """
    Assess execution prerequisites without executing or modifying anything.

    Context values must be explicitly supplied by trusted KPM checks.
    Missing or unverified information is never treated as success.
    """
    context = context or {}
    reasons = []
    state = "ready"

    def add(new_state: str, reason: str):
        nonlocal state

        reasons.append(reason)

        priority = {
            "ready": 0,
            "unknown": 1,
            "review_required": 2,
            "blocked": 3,
        }

        if priority[new_state] > priority[state]:
            state = new_state

    if tool.status == ToolStatus.MISSING:
        add("blocked", "Tool executable is missing.")
    elif tool.status != ToolStatus.AVAILABLE:
        add("blocked", "Tool executable is not available for execution.")

    if tool.risk == ToolRisk.UNKNOWN:
        add("unknown", "Tool operational risk has not been assessed.")
    elif tool.risk in {ToolRisk.HIGH, ToolRisk.CRITICAL}:
        add("review_required", "Tool requires review before execution.")

    if tool.read_only is False:
        add("review_required", "Tool may modify system or network state.")
    elif tool.read_only is None:
        add("unknown", "Read-only behavior has not been established.")

    if tool.requires_root is True:
        root_available = context.get("root_available")

        if root_available is False:
            add("blocked", "Required root privileges are unavailable.")
        elif root_available is None:
            add("unknown", "Root privilege availability is unknown.")

    elif tool.requires_root is None:
        add("unknown", "Root privilege requirements are not established.")

    if tool.network_required is True:
        network_available = context.get("network_available")

        if network_available is False:
            add("blocked", "Tool requires network access, but none is available.")
        elif network_available is None:
            add("unknown", "Network availability has not been verified.")

    if context.get("tor_required") is True:
        tor_verified = context.get("tor_routing_verified")

        if tor_verified is False:
            add("blocked", "Required Tor traffic routing is not verified.")
        elif tor_verified is None:
            add("unknown", "Tor traffic routing has not been verified.")

    if tool.category == "network_scanner":
        authorized = context.get("target_authorized")

        if authorized is False:
            add("blocked", "Target authorization has not been established.")
        elif authorized is None:
            add("review_required", "Target authorization must be confirmed.")

    return {
        "tool": tool.name,
        "state": state,
        "executable": tool.executable,
        "risk": tool.risk.value,
        "reasons": reasons,
        "execution_allowed": False,
        "execution_performed": False,
        "context": {
            key: context.get(key)
            for key in (
                "network_available",
                "root_available",
                "tor_required",
                "tor_routing_verified",
                "target_authorized",
            )
            if key in context
        },
    }

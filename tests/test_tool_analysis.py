from kpm.modules.tool_analysis import assess_tool_readiness
from kpm.modules.tool_models import ToolInfo, ToolRisk, ToolStatus


def make_tool(**overrides):
    values = {
        "name": "curl",
        "executable": "/usr/bin/curl",
        "status": ToolStatus.AVAILABLE,
        "risk": ToolRisk.MEDIUM,
        "category": "network_client",
        "read_only": True,
        "requires_root": False,
        "network_required": True,
    }
    values.update(overrides)
    return ToolInfo(**values)


def test_ready_tool_with_verified_context():
    result = assess_tool_readiness(
        make_tool(),
        {"network_available": True},
    )

    assert result["state"] == "ready"
    assert result["execution_allowed"] is False
    assert result["execution_performed"] is False


def test_missing_tool_is_blocked():
    result = assess_tool_readiness(
        make_tool(
            executable=None,
            status=ToolStatus.MISSING,
        )
    )

    assert result["state"] == "blocked"


def test_unverified_network_is_unknown():
    result = assess_tool_readiness(make_tool())

    assert result["state"] == "unknown"


def test_high_risk_tool_requires_review():
    result = assess_tool_readiness(
        make_tool(risk=ToolRisk.HIGH),
        {"network_available": True},
    )

    assert result["state"] == "review_required"


def test_unverified_tor_routing_is_not_assumed():
    result = assess_tool_readiness(
        make_tool(),
        {
            "network_available": True,
            "tor_required": True,
            "tor_routing_verified": None,
        },
    )

    assert result["state"] == "unknown"


def test_unverified_tor_routing_blocks_required_tor():
    result = assess_tool_readiness(
        make_tool(),
        {
            "network_available": True,
            "tor_required": True,
            "tor_routing_verified": False,
        },
    )

    assert result["state"] == "blocked"


def test_network_scanner_requires_target_authorization():
    result = assess_tool_readiness(
        make_tool(
            name="nmap",
            risk=ToolRisk.HIGH,
            category="network_scanner",
            network_required=True,
        ),
        {"network_available": True},
    )

    assert result["state"] == "review_required"
    assert any("authorization" in reason.lower() for reason in result["reasons"])


def test_unauthorized_target_is_blocked():
    result = assess_tool_readiness(
        make_tool(
            name="nmap",
            risk=ToolRisk.HIGH,
            category="network_scanner",
            network_required=True,
        ),
        {
            "network_available": True,
            "target_authorized": False,
        },
    )

    assert result["state"] == "blocked"


def test_root_requirement_is_enforced():
    result = assess_tool_readiness(
        make_tool(requires_root=True),
        {
            "network_available": True,
            "root_available": False,
        },
    )

    assert result["state"] == "blocked"


def test_unknown_properties_are_not_assumed_safe():
    result = assess_tool_readiness(
        make_tool(
            risk=ToolRisk.UNKNOWN,
            read_only=None,
            requires_root=None,
        ),
        {"network_available": True},
    )

    assert result["state"] == "unknown"


def test_blocked_state_has_priority_over_review():
    result = assess_tool_readiness(
        make_tool(
            risk=ToolRisk.CRITICAL,
            network_required=True,
        ),
        {"network_available": False},
    )

    assert result["state"] == "blocked"


def test_assessment_never_executes_tools():
    result = assess_tool_readiness(
        make_tool(),
        {"network_available": True},
    )

    assert result["execution_allowed"] is False
    assert result["execution_performed"] is False

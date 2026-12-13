from kpm.modules.tool_operation_analysis import (
    assess_operation_readiness,
)
from kpm.modules.tool_operations import get_operation_profile
from kpm.modules.tool_models import ToolInfo, ToolRisk, ToolStatus


def profile(name):
    result = get_operation_profile(name)
    assert result is not None
    return result


def make_tool(name="nmap", status=ToolStatus.AVAILABLE):
    return ToolInfo(
        name=name,
        executable="/usr/bin/" + name,
        status=status,
        risk=ToolRisk.HIGH,
    )


def test_verified_ip_inspection_is_ready():
    result = assess_operation_readiness(
        profile("ip.inspect"),
    )
    assert result["state"] == "ready"


def test_network_requirement_unknown():
    result = assess_operation_readiness(profile("nmap.discovery"))
    assert result["state"] == "unknown"


def test_network_unavailable_blocks_operation():
    result = assess_operation_readiness(
        profile("nmap.discovery"),
        {"network_available": False},
    )
    assert result["state"] == "blocked"


def test_nmap_requires_authorization():
    result = assess_operation_readiness(
        profile("nmap.discovery"),
        {"network_available": True},
    )
    assert result["state"] == "review_required"


def test_authorized_nmap_still_requires_review_for_high_risk():
    result = assess_operation_readiness(
        profile("nmap.discovery"),
        {
            "network_available": True,
            "target_authorized": True,
        },
    )
    assert result["state"] == "review_required"


def test_unauthorized_nmap_is_blocked():
    result = assess_operation_readiness(
        profile("nmap.discovery"),
        {
            "network_available": True,
            "target_authorized": False,
        },
    )
    assert result["state"] == "blocked"


def test_tcpdump_requires_root():
    result = assess_operation_readiness(
        profile("tcpdump.capture"),
        {
            "network_available": True,
            "root_available": False,
        },
    )
    assert result["state"] == "blocked"


def test_tcpdump_unknown_root_is_unknown():
    result = assess_operation_readiness(
        profile("tcpdump.capture"),
        {"network_available": True},
    )
    assert result["state"] == "unknown"


def test_download_requires_change_authorization():
    result = assess_operation_readiness(
        profile("wget.download"),
        {"network_available": True},
    )
    assert result["state"] == "review_required"


def test_denied_local_change_is_blocked():
    result = assess_operation_readiness(
        profile("wget.download"),
        {
            "network_available": True,
            "change_authorized": False,
        },
    )
    assert result["state"] == "blocked"


def test_authorized_download_still_requires_review():
    result = assess_operation_readiness(
        profile("wget.download"),
        {
            "network_available": True,
            "change_authorized": True,
        },
    )
    assert result["state"] == "review_required"


def test_missing_tool_is_blocked():
    result = assess_operation_readiness(
        profile("nmap.discovery"),
        {"network_available": True},
        make_tool(status=ToolStatus.MISSING),
    )
    assert result["state"] == "blocked"


def test_mismatched_tool_is_blocked():
    result = assess_operation_readiness(
        profile("nmap.discovery"),
        {"network_available": True},
        make_tool(name="curl"),
    )
    assert result["state"] == "blocked"


def test_tor_requirement_is_not_assumed():
    result = assess_operation_readiness(
        profile("curl.fetch"),
        {
            "network_available": True,
            "tor_required": True,
        },
    )
    assert result["state"] == "unknown"


def test_unverified_tor_routing_blocks_no_assumption():
    result = assess_operation_readiness(
        profile("curl.fetch"),
        {
            "network_available": True,
            "tor_required": True,
            "tor_routing_verified": False,
        },
    )
    assert result["state"] == "blocked"


def test_ready_never_grants_execution():
    result = assess_operation_readiness(profile("ip.inspect"))
    assert result["state"] == "ready"
    assert result["execution_allowed"] is False
    assert result["execution_performed"] is False


def test_unknown_root_requirement_keeps_readiness_unknown():
    result = assess_operation_readiness(profile("nft.inspect"))
    assert result["state"] == "unknown"

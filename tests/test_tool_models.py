from kpm.modules.tool_models import (
    ToolInfo,
    ToolRisk,
    ToolStatus,
)


def test_tool_info_serialization():
    tool = ToolInfo(
        name="nmap",
        executable="/usr/bin/nmap",
        status=ToolStatus.AVAILABLE,
        risk=ToolRisk.HIGH,
        category="network_scanner",
        read_only=None,
        requires_root=False,
        network_required=True,
        limitations=("Execution behavior depends on arguments.",),
    )

    result = tool.to_dict()

    assert result["name"] == "nmap"
    assert result["status"] == "available"
    assert result["risk"] == "high"
    assert result["limitations"] == [
        "Execution behavior depends on arguments."
    ]


def test_missing_tool_model():
    tool = ToolInfo(
        name="missing-tool",
        executable=None,
        status=ToolStatus.MISSING,
    )

    assert tool.to_dict()["executable"] is None
    assert tool.to_dict()["status"] == "missing"


def test_tool_defaults_are_conservative():
    tool = ToolInfo(
        name="unknown",
        executable="/usr/bin/unknown",
        status=ToolStatus.AVAILABLE,
    )

    assert tool.risk == ToolRisk.UNKNOWN
    assert tool.read_only is None
    assert tool.requires_root is None
    assert tool.network_required is None

import json
import pytest
from typer.testing import CliRunner

from kpm import cli
from kpm.modules import tool_context, tool_operation_analysis, tool_registry
from kpm.modules.tool_models import ToolInfo, ToolRisk, ToolStatus

runner = CliRunner()


@pytest.fixture
def plan_environment(monkeypatch):
    def fake_discover(names):
        name = names[0]
        return [ToolInfo(
            name=name,
            executable=f"/usr/bin/{name}",
            status=ToolStatus.AVAILABLE,
            risk=ToolRisk.LOW,
        )]

    monkeypatch.setattr(tool_registry, "discover_tools", fake_discover)
    monkeypatch.setattr(
        tool_context, "collect_operation_context",
        lambda operation_id: {
            "context": {"network_available": True, "root_available": False},
            "evidence": {"effective_uid": 1000},
            "limitations": [],
            "read_only": True,
            "commands_executed": False,
            "system_modified": False,
        },
    )
    monkeypatch.setattr(
        tool_operation_analysis, "assess_operation_readiness",
        lambda profile, context, tool: {
            "operation_id": profile.operation_id,
            "state": "ready",
            "reasons": [],
            "execution_allowed": False,
            "execution_performed": False,
        },
    )


@pytest.mark.parametrize("operation_id,args", [
    ("ip.inspect", ["-brief", "address", "show"]),
    ("nmcli.inspect", ["--terse", "--fields", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"]),
    ("resolvectl.inspect", ["status"]),
])
def test_plan_command_displays_fixed_dry_run(plan_environment, operation_id, args):
    result = runner.invoke(cli.app, ["tools", "operations", "plan", operation_id])
    assert result.exit_code == 0, result.output
    assert "DRY RUN" in result.output
    assert "NO COMMAND EXECUTED" in result.output
    for arg in args:
        assert arg in result.output


def test_plan_json_is_never_executable(plan_environment):
    result = runner.invoke(
        cli.app, ["tools", "operations", "plan", "ip.inspect", "--json"]
    )
    assert result.exit_code == 0, result.output
    plan = json.loads(result.stdout)["plan"]
    assert plan["dry_run"] is True
    assert plan["shell"] is False
    assert plan["execution_allowed"] is False
    assert plan["execution_performed"] is False
    assert plan["argv"] == ["/usr/bin/ip", "-brief", "address", "show"]


def test_plan_rejects_unknown_operation():
    result = runner.invoke(
        cli.app, ["tools", "operations", "plan", "unknown.operation"]
    )
    assert result.exit_code == 2
    assert "Unknown operation" in result.output

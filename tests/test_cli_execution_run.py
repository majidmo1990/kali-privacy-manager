import json

import pytest
from typer.testing import CliRunner

from kpm import cli
from kpm.modules import (
    execution_engine, tool_context, tool_operation_analysis, tool_registry,
)
from kpm.modules.tool_models import ToolInfo, ToolRisk, ToolStatus

runner = CliRunner()


@pytest.fixture
def run_environment(monkeypatch):
    def fake_discover(names):
        return [ToolInfo(
            name=names[0],
            executable=f"/usr/bin/{names[0]}",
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


def test_run_requires_confirmation_and_executes_fixed_plan(run_environment, monkeypatch):
    calls = []
    monkeypatch.setattr(
        execution_engine, "execute_plan",
        lambda plan, confirmed=False: (
            calls.append((plan, confirmed))
            or execution_engine.ExecutionResult(
                operation_id=plan.operation_id,
                status="completed",
                returncode=0,
                stdout="test output",
                stderr="",
                duration_seconds=0.01,
                output_bytes=11,
                confirmed=True,
            )
        ),
    )
    result = runner.invoke(
        cli.app, ["tools", "operations", "run", "ip.inspect"], input="y\n"
    )
    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    assert calls[0][1] is True
    assert calls[0][0].operation_id == "ip.inspect"
    assert "completed" in result.output


def test_run_cancelled_does_not_execute(run_environment, monkeypatch):
    monkeypatch.setattr(
        execution_engine, "execute_plan",
        lambda *args, **kwargs: pytest.fail("Must not execute after cancellation"),
    )
    result = runner.invoke(
        cli.app, ["tools", "operations", "run", "ip.inspect"], input="n\n"
    )
    assert result.exit_code == 0, result.output
    assert "cancelled" in result.output.lower()


def test_run_unknown_operation_is_rejected():
    result = runner.invoke(
        cli.app, ["tools", "operations", "run", "unknown.operation"]
    )
    assert result.exit_code == 2
    assert "Unknown operation" in result.output

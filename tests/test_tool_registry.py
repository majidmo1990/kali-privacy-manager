from pathlib import Path

import pytest

from kpm.modules import tool_registry
from kpm.modules.tool_models import ToolRisk, ToolStatus


def test_discovery_finds_available_tool(monkeypatch, tmp_path):
    executable = tmp_path / "curl"
    executable.write_text("#!/bin/sh\n")
    executable.chmod(0o755)

    monkeypatch.setattr(
        tool_registry.shutil,
        "which",
        lambda name: str(executable),
    )

    result = tool_registry.discover_tools(["curl"])

    assert len(result) == 1
    assert result[0].name == "curl"
    assert result[0].status == ToolStatus.AVAILABLE
    assert result[0].risk == ToolRisk.MEDIUM


def test_discovery_reports_missing_tool(monkeypatch):
    monkeypatch.setattr(tool_registry.shutil, "which", lambda name: None)

    result = tool_registry.discover_tools(["nmap"])

    assert result[0].status == ToolStatus.MISSING
    assert result[0].executable is None


def test_discovery_rejects_non_executable_file(monkeypatch, tmp_path):
    executable = tmp_path / "nmap"
    executable.write_text("not executable")
    executable.chmod(0o644)

    monkeypatch.setattr(
        tool_registry.shutil,
        "which",
        lambda name: str(executable),
    )

    result = tool_registry.discover_tools(["nmap"])

    assert result[0].status == ToolStatus.NOT_EXECUTABLE


def test_discovery_rejects_unknown_tool():
    with pytest.raises(ValueError):
        tool_registry.discover_tools(["unknown-tool"])


def test_discovery_rejects_duplicate_names():
    with pytest.raises(ValueError):
        tool_registry.discover_tools(["curl", "curl"])


def test_discovery_returns_catalog_entries_in_order(monkeypatch):
    monkeypatch.setattr(tool_registry.shutil, "which", lambda name: None)

    result = tool_registry.discover_tools(["curl", "nmap", "tor"])

    assert [item.name for item in result] == ["curl", "nmap", "tor"]
    assert all(item.status == ToolStatus.MISSING for item in result)


def test_discovery_does_not_execute_tools(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("External execution is forbidden.")

    monkeypatch.setattr(tool_registry.shutil, "which", lambda name: None)

    # Registry has no subprocess execution path.
    import subprocess
    monkeypatch.setattr(subprocess, "run", forbidden)

    result = tool_registry.discover_tools(["curl"])

    assert result[0].status == ToolStatus.MISSING

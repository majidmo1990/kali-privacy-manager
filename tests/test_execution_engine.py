import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from kpm.modules import execution_engine as engine
from kpm.modules.execution_engine import (
    ExecutionError,
    _run_bounded,
    execute_plan,
)


def make_plan(tmp_path, **overrides):
    executable = tmp_path / "ip"
    executable.write_text("#!/bin/sh\n")
    executable.chmod(0o755)

    values = {
        "operation_id": "ip.inspect",
        "tool": "ip",
        "executable": str(executable),
        "argv": (str(executable), "-brief", "address", "show"),
        "readiness_state": "ready",
        "reasons": (),
        "timeout_seconds": 5,
        "max_output_bytes": 4096,
        "shell": False,
        "dry_run": True,
        "execution_allowed": False,
        "execution_performed": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values), executable


def test_execution_requires_confirmation(tmp_path, monkeypatch):
    plan, _ = make_plan(tmp_path)
    monkeypatch.setattr(
        engine, "_run_bounded",
        lambda *args: pytest.fail("Process must not start"),
    )
    with pytest.raises(ExecutionError, match="confirmation"):
        execute_plan(plan)


def test_non_ready_plan_is_rejected(tmp_path, monkeypatch):
    plan, _ = make_plan(tmp_path, readiness_state="unknown")
    monkeypatch.setattr(
        engine, "_run_bounded",
        lambda *args: pytest.fail("Process must not start"),
    )
    with pytest.raises(ExecutionError, match="readiness"):
        execute_plan(plan, confirmed=True)


def test_unknown_operation_is_rejected(tmp_path):
    plan, _ = make_plan(tmp_path, operation_id="nmap.discovery")
    with pytest.raises(ExecutionError, match="not approved"):
        execute_plan(plan, confirmed=True)


def test_argument_injection_is_rejected(tmp_path):
    plan, _ = make_plan(
        tmp_path,
        argv=("/tmp/ip", "-brief", "address", "show; id"),
    )
    with pytest.raises(ExecutionError, match="arguments"):
        execute_plan(plan, confirmed=True)


def test_shell_execution_is_rejected(tmp_path):
    plan, _ = make_plan(tmp_path, shell=True)
    with pytest.raises(ExecutionError, match="Shell"):
        execute_plan(plan, confirmed=True)


def test_excessive_timeout_is_rejected(tmp_path):
    plan, _ = make_plan(tmp_path, timeout_seconds=60)
    with pytest.raises(ExecutionError, match="timeout"):
        execute_plan(plan, confirmed=True)


def test_excessive_output_limit_is_rejected(tmp_path):
    plan, _ = make_plan(tmp_path, max_output_bytes=1000000)
    with pytest.raises(ExecutionError, match="Output limit"):
        execute_plan(plan, confirmed=True)


def test_executable_path_is_revalidated(tmp_path, monkeypatch):
    plan, executable = make_plan(tmp_path)
    other = tmp_path / "other-ip"
    other.write_text("#!/bin/sh\n")
    other.chmod(0o755)

    monkeypatch.setattr(engine.shutil, "which", lambda name: str(other))
    with pytest.raises(ExecutionError, match="changed"):
        execute_plan(plan, confirmed=True)


def test_successful_execution_result(tmp_path, monkeypatch):
    plan, executable = make_plan(tmp_path)
    monkeypatch.setattr(engine.shutil, "which", lambda name: str(executable))
    monkeypatch.setattr(
        engine, "_run_bounded",
        lambda argv, timeout, limit: {
            "status": "completed",
            "returncode": 0,
            "stdout": "wlan0 UP",
            "stderr": "",
            "duration_seconds": 0.01,
            "output_bytes": 9,
        },
    )

    result = execute_plan(plan, confirmed=True)
    assert result.status == "completed"
    assert result.stdout == "wlan0 UP"
    assert result.execution_performed is True
    assert result.confirmed is True


def test_bounded_runner_captures_output():
    result = _run_bounded(
        (sys.executable, "-c", "print('KPM-TEST')"),
        3,
        1024,
    )
    assert result["status"] == "completed"
    assert result["returncode"] == 0
    assert "KPM-TEST" in result["stdout"]


def test_bounded_runner_enforces_output_limit():
    result = _run_bounded(
        (sys.executable, "-c", "print('X' * 10000)"),
        3,
        128,
    )
    assert result["status"] == "output_limit_exceeded"
    assert result["output_bytes"] >= 128
    assert len(result["stdout"].encode()) <= 128


def test_bounded_runner_enforces_timeout():
    result = _run_bounded(
        (sys.executable, "-c", "import time; time.sleep(3)"),
        1,
        1024,
    )
    assert result["status"] == "timeout"
    assert result["duration_seconds"] < 3

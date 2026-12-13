"""Bounded execution engine for explicitly approved read-only operations."""

import os
import selectors
import shutil
import signal
import subprocess
import time

from dataclasses import asdict, dataclass
from pathlib import Path



from kpm.modules.tool_models import ToolInfo, ToolStatus
from kpm.modules.tool_operations import ToolOperationProfile


@dataclass(frozen=True, slots=True)
class ExecutionPlan:
    operation_id: str
    tool: str
    executable: str
    argv: tuple[str, ...]
    readiness_state: str
    reasons: tuple[str, ...]
    timeout_seconds: int = 15
    max_output_bytes: int = 65536
    shell: bool = False
    dry_run: bool = True
    execution_allowed: bool = False
    execution_performed: bool = False

    def to_dict(self):
        result = asdict(self)
        result["argv"] = list(self.argv)
        result["reasons"] = list(self.reasons)
        return result


class ExecutionPlanError(ValueError):
    pass


_COMMAND_TEMPLATES = {
    "ip.inspect": ("-brief", "address", "show"),
    "nmcli.inspect": (
        "--terse", "--fields", "DEVICE,TYPE,STATE,CONNECTION",
        "device", "status",
    ),
    "resolvectl.inspect": ("status",),
}


def build_execution_plan(
    profile: ToolOperationProfile,
    tool: ToolInfo,
    readiness: dict,
) -> ExecutionPlan:
    """Build a fixed command preview without launching a process."""
    template = _COMMAND_TEMPLATES.get(profile.operation_id)
    if template is None:
        raise ExecutionPlanError("Operation has no approved command template.")

    if tool.name != profile.tool_name:
        raise ExecutionPlanError("Tool does not match operation profile.")

    if tool.status != ToolStatus.AVAILABLE:
        raise ExecutionPlanError("Required executable is not available.")

    if not isinstance(tool.executable, str):
        raise ExecutionPlanError("Executable path is unavailable.")

    executable = Path(tool.executable)
    if not executable.is_absolute():
        raise ExecutionPlanError("Executable path must be absolute.")

    if readiness.get("operation_id") != profile.operation_id:
        raise ExecutionPlanError("Readiness assessment does not match operation.")

    reasons = readiness.get("reasons", ())
    if not isinstance(reasons, (list, tuple)):
        raise ExecutionPlanError("Invalid readiness reasons.")

    return ExecutionPlan(
        operation_id=profile.operation_id,
        tool=profile.tool_name,
        executable=str(executable),
        argv=(str(executable), *template),
        readiness_state=str(readiness.get("state", "unknown")),
        reasons=tuple(str(reason) for reason in reasons),
    )


APPROVED_COMMANDS = {
    "ip.inspect": ("ip", ("-brief", "address", "show")),
    "nmcli.inspect": (
        "nmcli",
        ("--terse", "--fields", "DEVICE,TYPE,STATE,CONNECTION",
         "device", "status"),
    ),
    "resolvectl.inspect": ("resolvectl", ("status",)),
}

MAX_TIMEOUT_SECONDS = 15
MAX_OUTPUT_BYTES = 65536


class ExecutionError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    operation_id: str
    status: str
    returncode: int | None
    stdout: str
    stderr: str
    duration_seconds: float
    output_bytes: int
    confirmed: bool
    execution_performed: bool = True

    def to_dict(self):
        return asdict(self)


def _terminate_process(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        process.kill()


def _run_bounded(argv, timeout_seconds, max_output_bytes):
    """Run a fixed argv without a shell; bound time and retained output."""
    started = time.monotonic()
    process = subprocess.Popen(
        list(argv),
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd="/",
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"},
        close_fds=True,
        start_new_session=True,
        bufsize=0,
    )

    selector = None
    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    total = 0
    status = "completed"

    try:
        selector = selectors.DefaultSelector()
        for stream in streams:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)

        while selector.get_map():
            remaining = timeout_seconds - (time.monotonic() - started)
            if remaining <= 0:
                status = "timeout"
                break

            for key, _ in selector.select(min(remaining, 0.1)):
                chunk = os.read(key.fd, 4096)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue

                available = max_output_bytes - total
                retained = chunk[:max(0, available)]
                streams[key.fileobj].extend(retained)
                total += len(retained)

                if len(chunk) > len(retained):
                    status = "output_limit_exceeded"
                    break

            if status != "completed":
                break

        if status != "completed":
            _terminate_process(process)

        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            _terminate_process(process)
            process.wait()

    finally:
        if process.poll() is None:
            _terminate_process(process)
            process.wait()

        if selector is not None:
            selector.close()

        for stream in streams:
            if not stream.closed:
                stream.close()

    duration = round(time.monotonic() - started, 3)
    returncode = process.returncode

    if status == "completed" and returncode != 0:
        status = "nonzero_exit"

    return {
        "status": status,
        "returncode": returncode,
        "stdout": bytes(streams[process.stdout]).decode("utf-8", "replace"),
        "stderr": bytes(streams[process.stderr]).decode("utf-8", "replace"),
        "duration_seconds": duration,
        "output_bytes": total,
    }


def execute_plan(plan, *, confirmed=False):
    """Execute one approved plan after explicit per-run confirmation."""
    if confirmed is not True:
        raise ExecutionError("Explicit confirmation is required.")

    approved = APPROVED_COMMANDS.get(plan.operation_id)
    if approved is None:
        raise ExecutionError("Operation is not approved for execution.")

    expected_tool, expected_args = approved

    if plan.tool != expected_tool:
        raise ExecutionError("Tool does not match approved operation.")

    if plan.readiness_state != "ready":
        raise ExecutionError("Operation readiness must be ready.")

    if (
        plan.dry_run is not True
        or plan.execution_allowed is not False
        or plan.execution_performed is not False
    ):
        raise ExecutionError("Invalid execution plan state.")

    if plan.shell is not False:
        raise ExecutionError("Shell execution is forbidden.")

    if (
        not isinstance(plan.argv, (tuple, list))
        or len(plan.argv) != len(expected_args) + 1
        or plan.argv[1:] != expected_args
        or plan.argv[0] != plan.executable
    ):
        raise ExecutionError("Command arguments do not match approved template.")

    if not isinstance(plan.executable, str) or not Path(plan.executable).is_absolute():
        raise ExecutionError("Executable path must be absolute.")

    if not 1 <= plan.timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ExecutionError("Execution timeout exceeds the allowed limit.")

    if not 1 <= plan.max_output_bytes <= MAX_OUTPUT_BYTES:
        raise ExecutionError("Output limit exceeds the allowed maximum.")

    discovered = shutil.which(expected_tool)
    if not discovered:
        raise ExecutionError("Approved executable is no longer available.")

    expected_path = Path(discovered).resolve(strict=True)
    supplied_path = Path(plan.executable).resolve(strict=True)

    if supplied_path != expected_path:
        raise ExecutionError("Executable path changed since discovery.")

    if not supplied_path.is_file() or not os.access(supplied_path, os.X_OK):
        raise ExecutionError("Executable is not a runnable regular file.")

    result = _run_bounded(
        (str(supplied_path), *expected_args),
        plan.timeout_seconds,
        plan.max_output_bytes,
    )

    return ExecutionResult(
        operation_id=plan.operation_id,
        status=result["status"],
        returncode=result["returncode"],
        stdout=result["stdout"],
        stderr=result["stderr"],
        duration_seconds=result["duration_seconds"],
        output_bytes=result["output_bytes"],
        confirmed=True,
    )

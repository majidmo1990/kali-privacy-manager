"""Read-only local context collection for KPM tool operations."""

import os
from pathlib import Path

from kpm.modules.tool_registry import discover_tools


PROC_ROUTE = Path("/proc/net/route")
SYS_CLASS_NET = Path("/sys/class/net")


def _read_interface_state():
    interfaces = []
    limitations = []

    try:
        entries = sorted(SYS_CLASS_NET.iterdir())
    except OSError:
        return interfaces, ["Network interface information is unavailable."]

    for entry in entries:
        try:
            state = (entry / "operstate").read_text().strip().lower()
            interfaces.append({
                "name": entry.name,
                "state": state,
                "up": state == "up",
            })
        except OSError:
            limitations.append(
                f"Could not read state for interface {entry.name}."
            )

    return interfaces, limitations


def _read_default_route():
    try:
        lines = PROC_ROUTE.read_text().splitlines()
    except OSError:
        return None, "IPv4 routing table is unavailable."

    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue

        try:
            flags = int(fields[3], 16)
        except ValueError:
            continue

        if fields[1] == "00000000" and flags & 0x1:
            return True, None

    return False, None


def collect_system_snapshot() -> dict:
    """Collect system-wide evidence once, without external commands."""
    try:
        effective_uid = os.geteuid()
        root_available = effective_uid == 0
    except AttributeError:
        effective_uid = None
        root_available = None

    interfaces, limitations = _read_interface_state()
    default_route, route_limitation = _read_default_route()

    if route_limitation:
        limitations.append(route_limitation)

    if default_route is True:
        limitations.append(
            "Default route exists; internet connectivity is not verified."
        )

    return {
        "context": {
            "network_available": None,
            "root_available": root_available,
            "target_authorized": None,
            "change_authorized": None,
        },
        "evidence": {
            "effective_uid": effective_uid,
            "root_available": root_available,
            "interfaces": interfaces,
            "default_ipv4_route_present": default_route,
            "network_connectivity_verified": False,
        },
        "limitations": limitations,
        "read_only": True,
        "commands_executed": False,
        "system_modified": False,
    }


def collect_operation_context(
    operation_id: str,
    snapshot: dict | None = None,
) -> dict:
    """Combine a system snapshot with operation-specific tool discovery."""
    from kpm.modules.tool_operations import get_operation_profile

    profile = get_operation_profile(operation_id)
    if profile is None:
        raise ValueError(f"Unknown operation: {operation_id}")

    system = snapshot if snapshot is not None else collect_system_snapshot()
    tools = discover_tools([profile.tool_name])
    tool = tools[0]

    evidence = dict(system["evidence"])
    evidence["interfaces"] = [
        dict(interface) for interface in evidence["interfaces"]
    ]
    evidence["tool_available"] = tool.status.value == "available"

    limitations = list(system["limitations"])
    if not evidence["tool_available"]:
        limitations.append("Required tool is not available.")

    return {
        "operation_id": operation_id,
        "tool": tool.to_dict(),
        "context": dict(system["context"]),
        "evidence": evidence,
        "limitations": limitations,
        "read_only": system["read_only"],
        "commands_executed": system["commands_executed"],
        "system_modified": system["system_modified"],
    }

import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path


SYS_CLASS_NET = Path("/sys/class/net")
MAC_PATTERN = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def validate_mac(mac):
    if not isinstance(mac, str) or not MAC_PATTERN.fullmatch(mac):
        return False

    octets = bytes.fromhex(mac.replace(":", ""))

    if octets == b"\x00" * 6 or octets == b"\xff" * 6:
        return False

    # Multicast addresses are not valid interface MAC targets.
    if octets[0] & 0x01:
        return False

    return True


def generate_random_mac():
    octets = bytearray(secrets.token_bytes(6))

    # Locally administered, unicast MAC.
    octets[0] = (octets[0] | 0x02) & 0xFE

    return ":".join(f"{value:02x}" for value in octets)


def list_interfaces():
    try:
        return sorted(
            item.name for item in SYS_CLASS_NET.iterdir()
            if item.is_dir()
        )
    except OSError:
        return []


def get_interface_info(interface):
    if not isinstance(interface, str) or not interface:
        raise ValueError("Invalid interface name.")

    if "/" in interface or interface in {".", ".."}:
        raise ValueError("Invalid interface name.")

    path = SYS_CLASS_NET / interface

    if not path.is_dir():
        raise ValueError(f"Interface not found: {interface}")

    def read_value(filename):
        try:
            return (path / filename).read_text().strip()
        except OSError:
            return None

    return {
        "name": interface,
        "mac": read_value("address"),
        "state": read_value("operstate"),
        "addr_assign_type": read_value("addr_assign_type"),
        "is_wireless": (path / "wireless").exists(),
    }


def build_change_plan(interface, new_mac):
    if not validate_mac(new_mac):
        raise ValueError("Invalid MAC address.")

    info = get_interface_info(interface)

    if not info["mac"] or not validate_mac(info["mac"]):
        raise RuntimeError("Current MAC address could not be verified.")

    return {
        "interface": interface,
        "current_mac": info["mac"],
        "new_mac": new_mac.lower(),
        "wireless": info["is_wireless"],
        "interface_state": info["state"],
        "requires_root": True,
        "requires_disconnect": True,
        "changes_applied": False,
    }



def _run_ip(args):
    executable = shutil.which("ip")
    if not executable:
        raise RuntimeError("The ip command is unavailable.")

    try:
        return subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Network command failed: {exc}") from exc



def apply_mac_change(interface, new_mac, allow_disconnect=False):
    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required.")

    plan = build_change_plan(interface, new_mac)
    old_mac = plan["current_mac"].lower()
    new_mac = new_mac.lower()

    if old_mac == new_mac:
        return {
            "interface": interface,
            "previous_mac": old_mac,
            "current_mac": old_mac,
            "changed": False,
            "verified": True,
            "rollback_available": False,
        }

    # Inspect both IPv4 and IPv6 default routes.
    uses_default_route = False

    for family_args in (
        ["-j", "route", "show", "default"],
        ["-6", "-j", "route", "show", "default"],
    ):
        result = _run_ip(family_args)

        if result.returncode != 0:
            raise RuntimeError("Could not inspect network routes.")

        try:
            routes = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError("Invalid route information.") from exc

        if any(route.get("dev") == interface for route in routes):
            uses_default_route = True

    if uses_default_route and not allow_disconnect:
        raise RuntimeError(
            "This interface has a default route. "
            "Use explicit disconnect permission to proceed."
        )

    link_result = _run_ip(["-j", "link", "show", "dev", interface])

    if link_result.returncode != 0:
        raise RuntimeError("Could not inspect interface state.")

    try:
        link_data = json.loads(link_result.stdout)
        if not link_data:
            raise ValueError("Empty interface information.")
        was_up = "UP" in link_data[0].get("flags", [])
    except (json.JSONDecodeError, IndexError, TypeError, ValueError):
        raise RuntimeError("Could not determine interface state.")

    def run_step(args):
        result = _run_ip(args)
        if result.returncode != 0:
            detail = result.stderr.strip() or "Unknown network error"
            raise RuntimeError(detail)

    try:
        run_step(["link", "set", "dev", interface, "down"])
        run_step(["link", "set", "dev", interface, "address", new_mac])

        if was_up:
            run_step(["link", "set", "dev", interface, "up"])

        current = get_interface_info(interface)["mac"]

        if not current or current.lower() != new_mac:
            raise RuntimeError("MAC verification failed.")

    except Exception as exc:
        rollback_errors = []

        try:
            down_result = _run_ip([
                "link", "set", "dev", interface, "down"
            ])
            if down_result.returncode != 0:
                rollback_errors.append("Could not bring interface down.")

            restore = _run_ip([
                "link", "set", "dev", interface, "address", old_mac
            ])
            if restore.returncode != 0:
                rollback_errors.append("Could not restore previous MAC.")

            if was_up:
                restore_up = _run_ip([
                    "link", "set", "dev", interface, "up"
                ])
                if restore_up.returncode != 0:
                    rollback_errors.append("Could not restore interface state.")

            restored_mac = get_interface_info(interface)["mac"]
            if not restored_mac or restored_mac.lower() != old_mac:
                rollback_errors.append("Previous MAC verification failed.")

            link_check = _run_ip([
                "-j", "link", "show", "dev", interface
            ])

            if link_check.returncode != 0:
                rollback_errors.append("Could not verify interface state.")
            else:
                restored_link = json.loads(link_check.stdout)
                restored_up = "UP" in restored_link[0].get("flags", [])
                if restored_up != was_up:
                    rollback_errors.append("Interface state verification failed.")

        except Exception as rollback_exc:
            rollback_errors.append(f"Rollback verification error: {rollback_exc}")

        if rollback_errors:
            status = "Rollback NOT verified: " + " ".join(rollback_errors)
        else:
            status = "Rollback verified."

        raise RuntimeError(
            f"MAC change failed: {exc}. {status}"
        ) from exc

    return {
        "interface": interface,
        "previous_mac": old_mac,
        "current_mac": new_mac,
        "changed": True,
        "verified": True,
        "rollback_available": True,
    }

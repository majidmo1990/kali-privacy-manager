import os
import shutil
import subprocess


NMCLI_FIELDS = {
    "uuid": "connection.uuid",
    "interface": "connection.interface-name",
    "autoconnect": "connection.autoconnect",
    "cloned_mac": "802-11-wireless.cloned-mac-address",
    "mac_randomization": "802-11-wireless.mac-address-randomization",
}


def _run_nmcli(args):
    executable = shutil.which("nmcli")
    if not executable:
        raise RuntimeError("nmcli is unavailable.")

    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"NetworkManager command failed: {exc}") from exc

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "NetworkManager command failed."
        )

    return result.stdout.strip()


def get_profile_info(profile):
    if not isinstance(profile, str) or not profile.strip():
        raise ValueError("Invalid connection profile.")

    result = {"profile": profile}

    for key, field in NMCLI_FIELDS.items():
        result[key] = _run_nmcli([
            "-g", field, "connection", "show", profile
        ])

    return result


def build_connection_plan(profile, new_mac):
    from .mac_manager import validate_mac

    if not validate_mac(new_mac):
        raise ValueError("Invalid MAC address.")

    info = get_profile_info(profile)

    if not info["interface"]:
        raise RuntimeError(
            "The profile is not bound to a specific interface."
        )

    return {
        "profile": profile,
        "uuid": info["uuid"],
        "interface": info["interface"],
        "previous_cloned_mac": info["cloned_mac"] or "--",
        "new_cloned_mac": new_mac.lower(),
        "previous_randomization": info["mac_randomization"],
        "requires_reconnect": True,
        "changes_applied": False,
    }


def get_active_profile_uuid(interface):
    return _run_nmcli([
        "-g", "GENERAL.CON-UUID",
        "device", "show", interface,
    ])



def _verify_reconnected_profile(interface, profile_uuid, expected_mac):
    import json
    from . import mac_manager

    if get_active_profile_uuid(interface) != profile_uuid:
        raise RuntimeError("The expected connection profile is not active.")

    current_mac = mac_manager.get_interface_info(interface)["mac"]

    if not current_mac or current_mac.lower() != expected_mac.lower():
        raise RuntimeError("Interface MAC verification failed.")

    network = verify_network_connection(interface)

    if not network["verified"]:
        raise RuntimeError("The interface has no global IP address.")

    has_default_route = False

    for args in (
        ["-j", "route", "show", "default"],
        ["-6", "-j", "route", "show", "default"],
    ):
        result = mac_manager._run_ip(args)

        if result.returncode != 0:
            raise RuntimeError("Could not verify default routes.")

        try:
            routes = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError("Invalid route information.") from exc

        if any(route.get("dev") == interface for route in routes):
            has_default_route = True

    if not has_default_route:
        raise RuntimeError("No default route is available after reconnect.")

    return {
        "profile_active": True,
        "mac_verified": True,
        "network_verified": True,
        "default_route_verified": True,
        "ipv4": network["ipv4"],
        "ipv6": network["ipv6"],
    }



def apply_profile_mac(profile, new_mac, allow_disconnect=False):
    import json
    import os

    from . import mac_manager, mac_transaction

    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required.")

    plan = build_connection_plan(profile, new_mac)
    interface = plan["interface"]
    profile_uuid = plan["uuid"]

    active_uuid = get_active_profile_uuid(interface)
    if active_uuid != profile_uuid:
        raise RuntimeError(
            "The selected profile is not active on this interface."
        )

    for route_args in (
        ["-j", "route", "show", "default"],
        ["-6", "-j", "route", "show", "default"],
    ):
        result = mac_manager._run_ip(route_args)
        if result.returncode != 0:
            raise RuntimeError("Could not inspect default routes.")

        try:
            routes = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError("Invalid route information.") from exc

        if any(route.get("dev") == interface for route in routes):
            if not allow_disconnect:
                raise RuntimeError(
                    "This interface has the default route. "
                    "Explicit disconnect permission is required."
                )

    old_mac = mac_manager.get_interface_info(interface)["mac"]
    if not mac_manager.validate_mac(old_mac):
        raise RuntimeError("Current interface MAC could not be verified.")

    new_mac = new_mac.lower()

    if old_mac.lower() == new_mac:
        return {
            **plan,
            "previous_mac": old_mac,
            "current_mac": old_mac,
            "changed": False,
            "verified": True,
        }

    transaction_info = None

    try:
        with mac_transaction.begin_transaction(
            interface=interface,
            profile_uuid=profile_uuid,
            previous_mac=old_mac,
            new_mac=new_mac,
            previous_cloned_mac=plan["previous_cloned_mac"],
            previous_randomization=plan["previous_randomization"],
        ) as transaction_info:

            _run_nmcli([
                "connection", "modify", profile_uuid,
                "802-11-wireless.cloned-mac-address", new_mac,
            ])

            _run_nmcli([
                "--wait", "30",
                "connection", "up", profile_uuid,
                "ifname", interface,
            ])

            verification = _verify_reconnected_profile(
                interface, profile_uuid, new_mac
            )

            current_settings = get_profile_info(profile_uuid)

            if current_settings["mac_randomization"] != plan["previous_randomization"]:
                raise RuntimeError(
                    "MAC randomization setting changed unexpectedly."
                )

            if current_settings["cloned_mac"].lower() != new_mac:
                raise RuntimeError(
                    "New cloned MAC profile setting could not be verified."
                )

    except Exception as exc:
        if transaction_info is not None:
            try:
                mac_transaction.rollback_transaction(
                    transaction_info["transaction_id"]
                )
            except Exception as rollback_exc:
                raise RuntimeError(
                    f"MAC change failed: {exc}. "
                    f"Automatic rollback could not be verified: {rollback_exc}. "
                    "Inspect the interface and pending transaction immediately."
                ) from exc

            raise RuntimeError(
                f"MAC change failed: {exc}. "
                "Previous MAC and profile settings were restored by KPM."
            ) from exc

        raise

    return {
        **plan,
        "previous_mac": old_mac,
        "current_mac": new_mac,
        "changed": True,
        "verified": True,
        "network_verification": verification,
        "transaction_id": transaction_info["transaction_id"],
        "rollback_seconds": transaction_info["rollback_seconds"],
        "rollback_timer": transaction_info["timer_unit"],
        "confirmation_required": True,
    }


def verify_network_connection(interface):
    import json
    from . import mac_manager

    link = mac_manager._run_ip([
        "-j", "link", "show", "dev", interface
    ])

    if link.returncode != 0:
        raise RuntimeError("Could not inspect interface.")

    try:
        link_data = json.loads(link.stdout)
        if not link_data or "UP" not in link_data[0].get("flags", []):
            return {
                "interface": interface,
                "link_up": False,
                "ipv4": [],
                "ipv6": [],
                "verified": False,
            }
    except (ValueError, TypeError, IndexError):
        raise RuntimeError("Invalid interface state.")

    address = mac_manager._run_ip([
        "-j", "address", "show", "dev", interface
    ])

    if address.returncode != 0:
        raise RuntimeError("Could not inspect interface addresses.")

    try:
        entries = json.loads(address.stdout)
        addresses = entries[0].get("addr_info", [])
    except (ValueError, TypeError, IndexError):
        raise RuntimeError("Invalid address information.")

    ipv4 = [
        item["local"] for item in addresses
        if item.get("family") == "inet"
        and item.get("scope") == "global"
    ]

    ipv6 = [
        item["local"] for item in addresses
        if item.get("family") == "inet6"
        and item.get("scope") == "global"
    ]

    return {
        "interface": interface,
        "link_up": True,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "has_global_address": bool(ipv4 or ipv6),
        "verified": bool(ipv4 or ipv6),
    }



def is_device_managed(interface):
    """Return whether NetworkManager manages the given interface."""
    managed = _run_nmcli([
        "-g", "GENERAL.NM-MANAGED",
        "device", "show", interface,
    ]).strip().lower()

    if managed in ("yes", "true"):
        return True
    if managed in ("no", "false"):
        return False

    raise RuntimeError("Could not determine NetworkManager management state.")


def get_managed_active_profile(interface):
    """Return the active NetworkManager profile for a managed interface."""
    if not is_device_managed(interface):
        return None

    profile_uuid = get_active_profile_uuid(interface)

    if not profile_uuid or profile_uuid == "--":
        raise RuntimeError(
            "Interface is NetworkManager-managed but has no active profile."
        )

    info = get_profile_info(profile_uuid)

    if info["interface"] and info["interface"] != interface:
        raise RuntimeError("Active profile interface mismatch.")

    return info


def build_mac_dry_run(interface, new_mac):
    """Build a read-only MAC change preview."""
    import json
    from . import mac_manager

    if not mac_manager.validate_mac(new_mac):
        raise ValueError("Invalid MAC address.")

    info = mac_manager.get_interface_info(interface)

    if not info["mac"]:
        raise RuntimeError("Current MAC address could not be determined.")

    managed = is_device_managed(interface)
    profile = None

    if info["is_wireless"] and managed:
        profile = get_managed_active_profile(interface)
        if not profile:
            raise RuntimeError("No active NetworkManager profile found.")

    if managed and not info["is_wireless"]:
        raise RuntimeError(
            "NetworkManager-managed wired interfaces are not yet supported."
        )

    default_routes = {"ipv4": [], "ipv6": []}

    for family, key in (("-4", "ipv4"), ("-6", "ipv6")):
        result = mac_manager._run_ip([
            "-j", family, "route", "show", "default",
        ])

        if result.returncode != 0:
            raise RuntimeError(f"Could not inspect {key} default routes.")

        try:
            routes = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid {key} route information.") from exc

        if not isinstance(routes, list):
            raise RuntimeError(f"Unexpected {key} route data.")

        default_routes[key] = [
            route for route in routes
            if route.get("dev") == interface
        ]

    has_ipv4 = bool(default_routes["ipv4"])
    has_ipv6 = bool(default_routes["ipv6"])
    has_default = has_ipv4 or has_ipv6

    return {
        "interface": interface,
        "current_mac": info["mac"],
        "new_mac": new_mac.lower(),
        "already_configured": info["mac"].lower() == new_mac.lower(),
        "wireless": info["is_wireless"],
        "networkmanager_managed": managed,
        "profile_uuid": profile["uuid"] if profile else None,
        "mac_randomization": profile["mac_randomization"] if profile else None,
        "has_ipv4_default_route": has_ipv4,
        "has_ipv6_default_route": has_ipv6,
        "has_default_route": has_default,
        "requires_allow_disconnect": has_default,
        "connection_may_drop": True,
        "requires_root_to_apply": True,
        "rollback_strategy": (
            "Restore NetworkManager profile and reconnect"
            if profile else
            "Restore previous interface MAC and link state"
        ),
        "changes_applied": False,
    }

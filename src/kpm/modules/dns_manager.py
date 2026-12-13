import ipaddress
import json
import os
import re
import shutil
import subprocess
from pathlib import Path


PROFILE_FIELDS = {
    "ipv4_method": "ipv4.method",
    "ipv4_dns": "ipv4.dns",
    "ipv4_ignore_auto_dns": "ipv4.ignore-auto-dns",
    "ipv6_method": "ipv6.method",
    "ipv6_dns": "ipv6.dns",
    "ipv6_ignore_auto_dns": "ipv6.ignore-auto-dns",
}

UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

INTERFACE_PATTERN = re.compile(r"^[a-zA-Z0-9_.:-]{1,64}$")


def _run_nmcli(args):
    executable = shutil.which("nmcli")

    if not executable:
        raise RuntimeError("nmcli is unavailable.")

    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"NetworkManager query failed: {exc}") from exc

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "NetworkManager query failed."
        )

    return result.stdout.strip()


def _run_resolvectl(interface):
    executable = shutil.which("resolvectl")

    if not executable:
        return None

    try:
        result = subprocess.run(
            [executable, "dns", interface],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    return result.stdout if result.returncode == 0 else None


def _split_dns_values(value):
    if not value or value.strip() in ("--", "unknown"):
        return []

    values = []

    for item in re.split(r"[\s,]+", value.strip()):
        if not item or item in values:
            continue

        try:
            ipaddress.ip_address(item)
        except ValueError:
            continue

        values.append(item)

    return values


def _get_runtime_dns(interface):
    output = _run_resolvectl(interface)

    if not output:
        return {
            "source": "unavailable",
            "servers": [],
        }

    servers = []

    for line in output.splitlines():
        if not re.search(
            rf"\({re.escape(interface)}\)\s*:",
            line,
        ):
            continue

        _, values = line.split(":", 1)
        servers.extend(_split_dns_values(values))

    return {
        "source": "resolvectl",
        "servers": list(dict.fromkeys(servers)),
    }


def _get_profile_dns(profile_uuid):
    if not isinstance(profile_uuid, str) or not UUID_PATTERN.fullmatch(
        profile_uuid
    ):
        raise ValueError("Invalid NetworkManager profile UUID.")

    settings = {}

    for key, field in PROFILE_FIELDS.items():
        value = _run_nmcli([
            "-g", field,
            "connection", "show", profile_uuid,
        ])

        if key.endswith("_ignore_auto_dns"):
            settings[key] = value.strip().lower() in (
                "yes", "true", "1"
            )
        elif key.endswith("_dns"):
            settings[key] = _split_dns_values(value)
        else:
            settings[key] = value or "unknown"

    return settings



def _get_profile_settings_raw(profile_uuid):
    """Return the six raw NetworkManager DNS profile settings."""
    if not isinstance(profile_uuid, str) or not UUID_PATTERN.fullmatch(
        profile_uuid
    ):
        raise ValueError("Invalid NetworkManager profile UUID.")

    settings = {}
    for field in PROFILE_FIELDS.values():
        settings[field] = _run_nmcli([
            "-g", field,
            "connection", "show", profile_uuid,
        ])

    if set(settings) != {
        "ipv4.method",
        "ipv4.dns",
        "ipv4.ignore-auto-dns",
        "ipv6.method",
        "ipv6.dns",
        "ipv6.ignore-auto-dns",
    }:
        raise RuntimeError("Incomplete DNS profile settings.")

    return settings



def _normalize_dns_input(values, version):
    if not isinstance(values, (list, tuple)):
        raise ValueError("DNS servers must be provided as a list.")

    normalized = []
    for value in values:
        if not isinstance(value, str):
            raise ValueError("DNS server must be a string.")
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("Invalid DNS server address.") from exc

        if address.version != version:
            raise ValueError(
                f"An IPv{version} DNS server was expected."
            )

        normalized.append(str(address))

    return list(dict.fromkeys(normalized))


def build_dns_dry_run(
    interface,
    ipv4_dns=None,
    ipv6_dns=None,
    ignore_auto_dns=True,
):
    """Build a read-only DNS change preview for an active NM profile."""
    if (
        not isinstance(interface, str)
        or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", interface)
    ):
        raise ValueError("Invalid network interface.")

    if ipv4_dns is None and ipv6_dns is None:
        raise ValueError("At least one DNS address list must be provided.")

    if not isinstance(ignore_auto_dns, bool):
        raise ValueError("ignore_auto_dns must be a Boolean.")

    from . import connection_manager, mac_manager, dns_transaction

    profile = connection_manager.get_managed_active_profile(interface)
    if not profile:
        raise RuntimeError(
            "A managed active NetworkManager profile is required."
        )

    profile_uuid = profile.get("uuid")
    if not isinstance(profile_uuid, str) or not UUID_PATTERN.fullmatch(
        profile_uuid
    ):
        raise RuntimeError("Active profile UUID could not be verified.")

    previous = _get_profile_settings_raw(profile_uuid)
    new = dict(previous)

    if ipv4_dns is not None:
        servers = _normalize_dns_input(ipv4_dns, 4)
        new["ipv4.dns"] = ",".join(servers)
        new["ipv4.ignore-auto-dns"] = (
            "yes" if ignore_auto_dns else "no"
        )

    if ipv6_dns is not None:
        servers = _normalize_dns_input(ipv6_dns, 6)
        new["ipv6.dns"] = ",".join(servers)
        new["ipv6.ignore-auto-dns"] = (
            "yes" if ignore_auto_dns else "no"
        )

    dns_transaction._validate_settings(previous)
    dns_transaction._validate_settings(new)

    default_routes = {"ipv4": [], "ipv6": []}

    for family, key in (("-4", "ipv4"), ("-6", "ipv6")):
        result = mac_manager._run_ip([
            "-j", family, "route", "show", "default",
        ])

        if result.returncode != 0:
            raise RuntimeError(
                f"Could not inspect {key} default routes."
            )

        try:
            routes = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Invalid {key} default route information."
            ) from exc

        if not isinstance(routes, list):
            raise RuntimeError(f"Unexpected {key} route data.")

        if any(not isinstance(route, dict) for route in routes):
            raise RuntimeError(f"Malformed {key} route data.")

        default_routes[key] = [
            route for route in routes
            if route.get("dev") == interface
        ]

    has_ipv4 = bool(default_routes["ipv4"])
    has_ipv6 = bool(default_routes["ipv6"])
    has_default = has_ipv4 or has_ipv6

    return {
        "interface": interface,
        "profile_uuid": profile_uuid,
        "previous_settings": previous,
        "new_settings": new,
        "changed": previous != new,
        "has_ipv4_default_route": has_ipv4,
        "has_ipv6_default_route": has_ipv6,
        "has_default_route": has_default,
        "requires_allow_disconnect": has_default,
        "connection_may_drop": has_default,
        "requires_root_to_apply": True,
        "rollback_strategy": (
            "Restore previous NetworkManager DNS settings and reconnect"
        ),
        "changes_applied": False,
    }



def _run_nmcli_apply(args, timeout=50):
    executable = shutil.which("nmcli")
    if not executable:
        raise RuntimeError("nmcli is unavailable.")

    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"NetworkManager apply failed: {exc}") from exc

    if result.returncode:
        raise RuntimeError(
            result.stderr.strip() or "NetworkManager apply failed."
        )
    return result.stdout.strip()


def _verify_dns_apply(interface, profile_uuid, expected):
    from . import mac_manager

    active = _run_nmcli([
        "-g", "GENERAL.CON-UUID", "device", "show", interface,
    ])
    if active != profile_uuid:
        raise RuntimeError("Active NetworkManager profile verification failed.")

    actual = _get_profile_settings_raw(profile_uuid)
    if actual != expected:
        raise RuntimeError("DNS profile settings verification failed.")

    address_result = mac_manager._run_ip([
        "-j", "address", "show", "dev", interface,
    ])
    if address_result.returncode != 0:
        raise RuntimeError("Could not verify network addresses.")

    try:
        addresses = json.loads(address_result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError("Invalid network address information.") from exc

    has_global_address = any(
        item.get("scope") == "global"
        and item.get("family") in ("inet", "inet6")
        for entry in addresses if isinstance(entry, dict)
        for item in entry.get("addr_info", [])
        if isinstance(item, dict)
    )
    if not has_global_address:
        raise RuntimeError("No global network address after DNS reconnect.")

    routes = []
    for family in ("-4", "-6"):
        result = mac_manager._run_ip([
            "-j", family, "route", "show", "default",
        ])
        if result.returncode != 0:
            raise RuntimeError("Could not verify default network routes.")
        try:
            family_routes = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError("Invalid default route information.") from exc
        if not isinstance(family_routes, list):
            raise RuntimeError("Unexpected default route information.")
        routes.extend(
            route for route in family_routes
            if isinstance(route, dict) and route.get("dev") == interface
        )

    if not routes:
        raise RuntimeError("No default route remains on the interface.")

    runtime = _get_runtime_dns(interface)
    servers = runtime.get("servers", []) if isinstance(runtime, dict) else []
    manual = []
    for family in ("ipv4", "ipv6"):
        manual.extend(
            item for item in re.split(
                r"[,;\s]+", expected[f"{family}.dns"]
            ) if item
        )

    if manual and not set(manual).issubset(set(servers)):
        raise RuntimeError(
            "Configured DNS servers were not verified at runtime."
        )

    return {
        "profile_verified": True,
        "address_verified": True,
        "default_route_verified": True,
        "runtime_dns_servers": servers,
    }


def apply_dns_settings(
    interface,
    ipv4_dns=None,
    ipv6_dns=None,
    ignore_auto_dns=True,
    allow_disconnect=False,
    rollback_seconds=120,
):
    """Apply DNS settings under a timed rollback transaction."""
    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required.")

    from . import dns_transaction

    preview = build_dns_dry_run(
        interface,
        ipv4_dns=ipv4_dns,
        ipv6_dns=ipv6_dns,
        ignore_auto_dns=ignore_auto_dns,
    )

    if preview["requires_allow_disconnect"] and not allow_disconnect:
        raise PermissionError(
            "This interface has a default route. "
            "Explicit allow_disconnect=True is required."
        )

    if not preview["changed"]:
        return {
            "status": "unchanged",
            "changes_applied": False,
            "interface": interface,
        }

    transaction_id = None
    try:
        with dns_transaction.begin_transaction(
            interface=interface,
            profile_uuid=preview["profile_uuid"],
            previous_settings=preview["previous_settings"],
            new_settings=preview["new_settings"],
            rollback_seconds=rollback_seconds,
        ) as transaction:
            transaction_id = transaction["transaction_id"]

            # Recheck after acquiring the shared transaction lock.
            current_profile = _run_nmcli([
                "-g", "GENERAL.CON-UUID", "device", "show", interface,
            ])
            if current_profile != preview["profile_uuid"]:
                raise RuntimeError(
                    "Active profile changed; DNS modification refused."
                )

            current_settings = _get_profile_settings_raw(current_profile)
            if current_settings != preview["previous_settings"]:
                raise RuntimeError(
                    "DNS profile changed since preview; refusing stale apply."
                )

            args = ["connection", "modify", current_profile]
            for field in sorted(dns_transaction.DNS_FIELDS):
                value = preview["new_settings"][field]
                if field.endswith(".dns") and value:
                    value = " ".join(value.split(","))
                args.extend([field, value])

            _run_nmcli_apply(args, timeout=30)
            _run_nmcli_apply([
                "--wait", "30", "connection", "up",
                current_profile, "ifname", interface,
            ], timeout=50)

            verification = _verify_dns_apply(
                interface,
                current_profile,
                preview["new_settings"],
            )

        return {
            "status": "pending_confirmation",
            "transaction_id": transaction_id,
            "rollback_seconds": rollback_seconds,
            "timer_unit": transaction["timer_unit"],
            "confirmation_required": True,
            "interface": interface,
            "verification": verification,
            "changes_applied": True,
        }

    except Exception as apply_error:
        if transaction_id is not None:
            try:
                # The transaction context has released the shared lock here.
                dns_transaction.rollback_transaction(transaction_id)
            except Exception as rollback_error:
                raise RuntimeError(
                    "DNS apply failed and automatic rollback could not be "
                    f"confirmed. Pending transaction {transaction_id} "
                    f"remains for recovery. Apply error: {apply_error}. "
                    f"Rollback error: {rollback_error}"
                ) from apply_error
        raise

def get_dns_status(interface):
    """Read DNS configuration without changing system settings."""
    if (
        not isinstance(interface, str)
        or not INTERFACE_PATTERN.fullmatch(interface)
    ):
        raise ValueError("Invalid network interface name.")

    profile_uuid = _run_nmcli([
        "-g", "GENERAL.CON-UUID",
        "device", "show", interface,
    ])

    if not profile_uuid or not UUID_PATTERN.fullmatch(profile_uuid):
        return {
            "interface": interface,
            "managed": False,
            "profile_uuid": None,
            "profile": None,
            "runtime": _get_runtime_dns(interface),
        }

    return {
        "interface": interface,
        "managed": True,
        "profile_uuid": profile_uuid,
        "profile": _get_profile_dns(profile_uuid),
        "runtime": _get_runtime_dns(interface),
    }


def get_resolv_conf_status():
    path = Path("/etc/resolv.conf")

    result = {
        "path": str(path),
        "exists": path.exists(),
        "is_symlink": path.is_symlink(),
        "target": None,
        "resolved_path": None,
        "readable": False,
        "servers": [],
    }

    try:
        if path.is_symlink():
            result["target"] = os.readlink(path)

        result["resolved_path"] = str(path.resolve(strict=True))
        content = path.read_text(encoding="utf-8")
        result["readable"] = True

        for line in content.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                try:
                    address = str(ipaddress.ip_address(parts[1]))
                except ValueError:
                    continue
                if address not in result["servers"]:
                    result["servers"].append(address)

    except OSError:
        pass

    return result


def get_system_dns_status():
    executable = shutil.which("resolvectl")

    if not executable:
        return {
            "available": False,
            "source": "unavailable",
            "global_servers": [],
            "links": {},
        }

    try:
        result = subprocess.run(
            [executable, "dns"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "available": False,
            "source": "resolvectl",
            "global_servers": [],
            "links": {},
        }

    if result.returncode != 0:
        return {
            "available": False,
            "source": "resolvectl",
            "global_servers": [],
            "links": {},
        }

    global_servers = []
    links = {}

    for line in result.stdout.splitlines():
        if ":" not in line:
            continue

        label, values = line.split(":", 1)
        servers = _split_dns_values(values)

        if label.strip() == "Global":
            global_servers = servers
            continue

        match = re.search(r"Link\s+\d+\s+\(([^)]+)\)", label)

        if match:
            links[match.group(1)] = servers

    return {
        "available": True,
        "source": "resolvectl",
        "global_servers": global_servers,
        "links": links,
    }


def get_dns_audit(interfaces):
    interface_status = []

    for interface in interfaces:
        try:
            interface_status.append(get_dns_status(interface))
        except (ValueError, RuntimeError):
            interface_status.append({
                "interface": interface,
                "available": False,
            })

    return {
        "system": get_system_dns_status(),
        "resolv_conf": get_resolv_conf_status(),
        "interfaces": interface_status,
    }
